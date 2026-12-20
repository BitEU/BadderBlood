<#
.SYNOPSIS
    One-click builder for the BadderBlood lab VM (Springfield Box Factory, spboxfactory.com):
    Windows 10/11 host -> QEMU + WHPX -> Windows Server 2022 DC with BadderBlood, the vulnerable
    services, hMailServer and the activity simulator.

.DESCRIPTION
    Stage-based and resumable. Completed stages are recorded in <WorkDir>\state.txt; a re-run
    skips them and continues at the first incomplete stage. After every guest stage the VM is shut
    down and an internal qcow2 snapshot is taken, so a failed stage is retried from the last good
    snapshot. Everything is logged to <WorkDir>\setup.log.

    Policy: NO FALLBACKS. Every failure stops the run with a message naming what was attempted,
    what failed and what to do. Nothing is silently substituted, guessed or skipped.

    Stages (in order):  download, sshkey, configiso, install-os, promote-dc, prereqs,
                        badderblood, services, mail, simulator, labnet, simulator-vm, finalize
    Snapshots:          clean-os, dc-promoted, pre-badderblood, badderblood, services, mail, full-lab,
                        lab-network, simulator-vm, student-ready (dc01.qcow2); simulator-vm (sim.qcow2)

    The answer key is generated on DC01 during the badderblood stage, then moved off it: the
    simulator-vm stage copies it to the simulator VM (C:\BLACKTEAM\AnswerKey) and to
    <WorkDir>\answer-key, and the finalize stage deletes it - with the other build leftovers students
    could read (the BadderBlood/ADServices scripts, the user password list, C:\BBSetup) - from DC01.

    Lab network: DC01 has a second NIC on the shared lab segment (VM_setup\LabNetwork.ps1: a MAC-learning
    switch process on 127.0.0.1, 10.10.0.0/24, DC01 = 10.10.0.10). Every VM start makes sure it runs; the
    labnet stage gives DC01 its lab address and makes it the only address the DC publishes in DNS.

    Simulator VM: the simulator-vm stage clones the SBF Desktop template (VM_setup\desktop; built
    first if missing, ~90 min) into SBF-SIM, a workgroup VM at 10.10.0.20 that runs the five runtime
    activity generators (Simulator\Invoke-*.ps1) as supervised startup tasks. It is out of scope for
    students: all inbound traffic from the lab network is blocked, and its random Administrator
    password is only in <WorkDir>\simulator-admin-password.txt. -StartVm / -StopVm handle both VMs.

    Normally started by double-clicking Start-BadderBloodLab.cmd (self-elevates).

.PARAMETER WorkDir
    Where ISOs, the disk, keys, logs, screenshots and state live. Default: %USERPROFILE%\BadderBloodLab.
.PARAMETER FromStage
    Restart from this stage: it and every later stage are marked incomplete, and guest stages
    revert the disk to the snapshot of the stage before it.
.PARAMETER PreflightOnly
    Read-only: run every preflight check, print PASS/FAIL for each, change nothing, exit 0/1.
.PARAMETER StartVm
    Just boot the lab (DC01, then the simulator VM once it exists) with the exact QEMU flags, P-core
    pinning and the cold-restart watchdog, and wait for each to answer over SSH.
.PARAMETER StopVm
    Gracefully shut the lab down (simulator VM first, then DC01: Stop-Computer over SSH) and stop QEMU.
.PARAMETER RevertToSnapshot
    With the VMs stopped, revert dc01.qcow2 to the named snapshot (does not change state.txt). For
    'simulator-vm' and 'student-ready' the simulator VM's disk is reverted (to its simulator-vm
    snapshot) too.
.PARAMETER SyncRepo
    With a re-run (typically -FromStage), copy the CURRENT repo folders over the guest's copies
    at the start of the first guest stage that runs (generated files in the guest, and the
    Simulator\credentials.json the simulator stage writes, are kept).
.PARAMETER AllowNonElevated
    Run without administrator rights. Only the host installs need them (Windows Hypervisor
    Platform, OpenSSH client, QEMU); with this switch those stop with an error if they are needed,
    and everything else (stages, snapshots, -StartVm) runs normally. QEMU started by an earlier
    ELEVATED run is invisible to a non-elevated one: shut it down first (monitor 'quit').
#>
[CmdletBinding()]
param(
    [string]$WorkDir = (Join-Path $env:USERPROFILE 'BadderBloodLab'),

    [ValidateSet('download', 'sshkey', 'configiso', 'install-os', 'promote-dc', 'prereqs', 'badderblood', 'services', 'mail', 'simulator', 'labnet', 'simulator-vm', 'finalize')]
    [string]$FromStage,

    [switch]$PreflightOnly,
    [switch]$StartVm,
    [switch]$StopVm,
    [string]$RevertToSnapshot,
    [switch]$SyncRepo,
    [switch]$AllowNonElevated,

    [ValidateRange(4, 256)][int]$VmMemoryGB = 16,
    [ValidateRange(0, 64)][int]$VmCpus = 0,            # 0 = auto: min(4, number of P-core logical processors)
    [ValidateRange(60, 2048)][int]$DiskSizeGB = 80,

    [ValidateRange(1, 65535)][int]$SshPort = 2222,
    [ValidateRange(1, 65535)][int]$RdpPort = 3390,
    [ValidateRange(1, 65535)][int]$MonitorPort = 4444,

    # Simulator VM (stage simulator-vm)
    [ValidateRange(2, 64)][int]$SimMemoryGB = 4,
    [ValidateRange(1, 16)][int]$SimCpus = 2,
    [ValidateRange(1, 65535)][int]$SimSshPort = 2223,
    [ValidateRange(1, 65535)][int]$SimRdpPort = 3391,
    [ValidateRange(1, 65535)][int]$SimMonitorPort = 4445,
    [ValidateRange(5, 120)][int]$SimVerifyMinutes = 40,    # the supplier chain (reorder -> vendor ships -> received) takes ~20 min

    [string]$AdminPassword = 'BadderBl00d!Lab',        # guest Administrator AND DSRM password
    [string]$HMailServerInstaller,                     # optional: local hMailServer 5.6.8 .exe

    [ValidateRange(10, 600)][int]$InstallTimeoutMinutes = 90,
    [ValidateRange(5, 600)][int]$BootTimeoutMinutes = 30,
    [ValidateRange(10, 1440)][int]$StepTimeoutMinutes = 240,
    [ValidateRange(5, 600)][int]$StallMinutes = 30,
    [ValidateRange(1, 200)][int]$MaxColdRestarts = 25
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# =====================================================================================
# CONSTANTS
# =====================================================================================
$DomainName       = 'spboxfactory.com'
$GuestUser        = 'Administrator'
$GuestScriptDir   = 'C:\BBSetup'
$ServerIsoUrl     = 'https://go.microsoft.com/fwlink/p/?LinkID=2195280&clcid=0x409&culture=en-us&country=US'
# hMailServer 5.6.8 build 2574 (the final 5.6.8 build) from the project's GitHub "legacy-releases".
# Verified 2026-12-18: HTTP 302 -> 200, application/octet-stream, 4,377,845 bytes, PE ("MZ") file.
$HMailUrl         = 'https://github.com/hmailserver/hmailserver/releases/download/legacy-releases/hMailServer-5.6.8-B2574.exe'
$HMailFileName    = 'hMailServer-5.6.8-B2574.exe'
$HMailSize        = 4377845
$HMailSha256      = 'B7239676CD5EB9F21BF49C9AE170E7004B8ABECB7EEA08108930866A37D72659'
$HMailBrowserUrl  = 'https://www.hmailserver.com/download_getfile?performdownload=1&downloadid=271'

$AllStages   = @('download', 'sshkey', 'configiso', 'install-os', 'promote-dc', 'prereqs', 'badderblood', 'services', 'mail', 'simulator', 'labnet', 'simulator-vm', 'finalize')
$GuestStages = @('install-os', 'promote-dc', 'prereqs', 'badderblood', 'services', 'mail', 'simulator', 'labnet', 'simulator-vm', 'finalize')
$StageSnapshot = @{
    'install-os'   = 'clean-os'
    'promote-dc'   = 'dc-promoted'
    'prereqs'      = 'pre-badderblood'
    'badderblood'  = 'badderblood'
    'services'     = 'services'
    'mail'         = 'mail'
    'simulator'    = 'full-lab'
    'labnet'       = 'lab-network'
    'simulator-vm' = 'simulator-vm'    # also the name of the simulator VM's own snapshot (sim.qcow2)
    'finalize'     = 'student-ready'   # the lab as students get it; the reset point
}
# Runtime generators the simulator VM runs (Simulator\); the rest of that folder is DC-side deployment
$SimGenerators = @('Invoke-LockoutSimulator', 'Invoke-HelpdeskAutoResolve', 'Invoke-UserSessionSimulator', 'Invoke-OrderSimulator', 'Invoke-EmailSimulator', 'Invoke-SupplierSimulator')
$SimComputerName = 'SBF-SIM'
$RepoFolders = @('BadderBlood', 'content', 'ADServices', 'Simulator', 'tests')
# Generated by the lab itself (see the root .gitignore); never shipped into the guest.
$RepoGeneratedFiles = @('content\employee_master.csv', 'content\all_user_passwords.csv')
# Repo files the deployment rewrites in place in the guest; -SyncRepo never copies these over the
# guest's copy. credentials.json is written by the simulator stage (BlackTeam passwords, 'hosts').
$GuestWrittenRepoFiles = @('Simulator\credentials.json')

$QemuDir      = Join-Path $env:ProgramFiles 'qemu'
$QemuExe      = Join-Path $QemuDir 'qemu-system-x86_64.exe'
$QemuImgExe   = Join-Path $QemuDir 'qemu-img.exe'
$OpenSshDir   = Join-Path $env:SystemRoot 'System32\OpenSSH'
$SshExe       = Join-Path $OpenSshDir 'ssh.exe'
$ScpExe       = Join-Path $OpenSshDir 'scp.exe'
$SshKeygenExe = Join-Path $OpenSshDir 'ssh-keygen.exe'

$ScriptDir    = $PSScriptRoot
$RepoRoot     = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$WorkDir      = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkDir)

# Shared lab segment: $LabNet, Get-LabNicQemuArgs, Start-LabSwitch (also used by the endpoint tooling)
. (Join-Path $ScriptDir 'LabNetwork.ps1')
$LabSubnet = '{0}.0/{1}' -f $LabNet.Prefix, $LabNet.PrefixLength    # hMailServer's open-relay range (simulator stage)

$LogFile        = Join-Path $WorkDir 'setup.log'
$StateFile      = Join-Path $WorkDir 'state.txt'
$ServerIsoPath  = Join-Path $WorkDir 'ws2022-eval.iso'
$ConfigIsoPath  = Join-Path $WorkDir 'config.iso'
$ConfigStaging  = Join-Path $WorkDir 'config-staging'
$DiskPath       = Join-Path $WorkDir 'dc01.qcow2'
$KeyPath        = Join-Path $WorkDir 'lab_key'
$PubKeyPath     = Join-Path $WorkDir 'lab_key.pub'
$KnownHostsPath = Join-Path $WorkDir 'known_hosts'
$LogsDir        = Join-Path $WorkDir 'logs'
$ScreensDir     = Join-Path $WorkDir 'screens'
$TmpDir         = Join-Path $WorkDir 'tmp'
$DownloadsDir   = Join-Path $WorkDir 'downloads'
$QemuStderr     = Join-Path $WorkDir 'qemu-stderr.log'
$QemuStdout     = Join-Path $WorkDir 'qemu-stdout.log'
# Simulator VM
$SimDiskPath      = Join-Path $WorkDir 'sim.qcow2'
$SimConfigIsoPath = Join-Path $WorkDir 'sim-config.iso'
$SimPasswordPath  = Join-Path $WorkDir 'simulator-admin-password.txt'
$TemplatePath     = Join-Path $WorkDir 'templates\sbf-desktop-template.qcow2'
$TemplateBuilder  = Join-Path $ScriptDir 'desktop\Build-SbfDesktopTemplate.ps1'

$script:LogReady        = $false
$script:Utf8NoBom       = New-Object System.Text.UTF8Encoding($false)
$script:QemuProc        = $null
$script:ColdRestarts    = 0
$script:CurrentStage    = 'init'
$script:CpuInfo         = $null
$script:WhpxAccel       = $null   # -accel value, set by Invoke-Preflight from what this QEMU supports
$script:RepoSynced      = $false
$script:RunStart        = Get-Date

# Two VMs share the QEMU / SSH / snapshot helpers below. Those read $DiskPath, $SshPort, $RdpPort,
# $MonitorPort, $KnownHostsPath, $QemuStderr, $QemuStdout and $script:QemuProc; Use-Vm points them at
# one VM: 'dc' (DC01, the default) or 'sim' (the simulator VM).
$script:Vms = @{
    dc  = @{ Name = 'BadderBlood-DC01'; Disk = $DiskPath; Ssh = $SshPort; Rdp = $RdpPort; Mon = $MonitorPort; KnownHosts = $KnownHostsPath
             Stderr = $QemuStderr; Stdout = $QemuStdout; MemGB = $VmMemoryGB; Cdroms = @($ServerIsoPath, $ConfigIsoPath); Slot = $LabNet.DcSlot; Proc = $null }
    sim = @{ Name = 'BadderBlood-SIM'; Disk = $SimDiskPath; Ssh = $SimSshPort; Rdp = $SimRdpPort; Mon = $SimMonitorPort; KnownHosts = (Join-Path $WorkDir 'known_hosts-sim')
             Stderr = (Join-Path $WorkDir 'qemu-sim-stderr.log'); Stdout = (Join-Path $WorkDir 'qemu-sim-stdout.log'); MemGB = $SimMemoryGB; Cdroms = @(); Slot = $LabNet.SimSlot; Proc = $null }
}
$script:ActiveVm = 'dc'
function Use-Vm {
    param([Parameter(Mandatory = $true)][ValidateSet('dc', 'sim')][string]$Vm)
    $script:Vms[$script:ActiveVm].Proc = $script:QemuProc
    $v = $script:Vms[$Vm]
    $script:DiskPath = $v.Disk; $script:SshPort = $v.Ssh; $script:RdpPort = $v.Rdp; $script:MonitorPort = $v.Mon
    $script:KnownHostsPath = $v.KnownHosts; $script:QemuStderr = $v.Stderr; $script:QemuStdout = $v.Stdout
    $script:QemuProc = $v.Proc
    $script:ActiveVm = $Vm
}

# =====================================================================================
# LOGGING / ERRORS
# =====================================================================================
function Write-Log {
    param([AllowEmptyString()][string]$Message, [ValidateSet('INFO', 'OK', 'WARN', 'ERROR', 'STEP', 'GUEST', 'CMD')][string]$Level = 'INFO')
    $line = '{0} [{1,-5}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    $color = switch ($Level) {
        'OK' { 'Green' } 'WARN' { 'Yellow' } 'ERROR' { 'Red' } 'STEP' { 'Cyan' } 'GUEST' { 'Gray' } 'CMD' { 'DarkGray' } default { 'White' }
    }
    Write-Host $line -ForegroundColor $color
    if ($script:LogReady) { [System.IO.File]::AppendAllText($LogFile, $line + "`r`n", $script:Utf8NoBom) }
}

# Builds the standard failure text: what was attempted, what failed, what to do.
function New-SetupError {
    param([string]$Attempted, [string]$Failed, [string]$Fix)
    return "`r`n  ATTEMPTED: $Attempted`r`n  FAILED:    $Failed`r`n  WHAT TO DO: $Fix"
}

# =====================================================================================
# NATIVE PROCESS RUNNER (exit codes always checked, output streamed to setup.log)
# =====================================================================================
function ConvertTo-CmdArg {
    param([AllowEmptyString()][string]$Arg)
    if ($Arg -eq '') { return '""' }
    if ($Arg -notmatch '[\s"]') { return $Arg }
    # MSVCRT quoting rules: backslashes before a quote are doubled, quotes escaped.
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $bs = 0
    foreach ($ch in $Arg.ToCharArray()) {
        if ($ch -eq '\') { $bs++; continue }
        if ($ch -eq '"') { [void]$sb.Append(('\' * ($bs * 2 + 1))); [void]$sb.Append('"'); $bs = 0; continue }
        if ($bs -gt 0) { [void]$sb.Append(('\' * $bs)); $bs = 0 }
        [void]$sb.Append($ch)
    }
    if ($bs -gt 0) { [void]$sb.Append(('\' * ($bs * 2))) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Join-CmdArgs {
    param([string[]]$Arguments)
    return (($Arguments | ForEach-Object { ConvertTo-CmdArg $_ }) -join ' ')
}

# Reads whatever was appended to a file since the last call (file may still be open for writing).
function Read-NewOutput {
    param([hashtable]$Tail, [string]$Prefix, [switch]$Echo, [switch]$Flush)
    if (Test-Path -LiteralPath $Tail.Path -PathType Leaf) {
        $fs = [System.IO.File]::Open($Tail.Path, 'Open', 'Read', 'ReadWrite, Delete')
        try {
            if ($fs.Length -gt $Tail.Offset) {
                [void]$fs.Seek($Tail.Offset, 'Begin')
                $count = [int]($fs.Length - $Tail.Offset)
                $buf = New-Object byte[] $count
                $read = $fs.Read($buf, 0, $count)
                $Tail.Offset += $read
                $text = $script:Utf8NoBom.GetString($buf, 0, $read)
                [void]$Tail.All.Append($text)
                $Tail.Partial += $text
            }
        } finally { $fs.Dispose() }
    }
    $parts = $Tail.Partial -split "`r?`n"
    $complete = $parts.Count - 1
    if ($Flush) { $complete = $parts.Count }
    for ($i = 0; $i -lt $complete; $i++) {
        if ($Echo -and $parts[$i].Trim() -ne '') { Write-Log ($Prefix + $parts[$i]) 'GUEST' }
    }
    if ($Flush) { $Tail.Partial = '' } else { $Tail.Partial = $parts[$parts.Count - 1] }
}

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @(),
        [Parameter(Mandatory = $true)][string]$Description,
        [int[]]$AllowedExitCodes = @(0),
        [switch]$NoThrow,                 # caller inspects .ExitCode itself
        [int]$TimeoutSeconds = 600,
        [switch]$Stream,                  # echo output lines live to console + log
        [string]$StreamPrefix = '',
        [switch]$QuietCommandLine,        # do not log the command line (polling probes)
        [switch]$TimeoutIsResult,         # polling probes: a timeout returns TimedOut=$true instead of throwing
        [string[]]$Redact = @()
    )
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        throw (New-SetupError -Attempted "$Description" -Failed "Executable '$FilePath' does not exist." -Fix "Re-run the setup; preflight installs/validates required tools.")
    }
    $argLine = Join-CmdArgs $Arguments
    $shown = "`"$FilePath`" $argLine"
    foreach ($r in $Redact) { if ($r) { $shown = $shown.Replace($r, '<redacted>') } }
    if (-not $QuietCommandLine) { Write-Log "$Description :: $shown" 'CMD' }

    # -PreflightOnly must not create anything in WorkDir, so its temp files go to %TEMP%.
    $tmpBase = $TmpDir
    if ($PreflightOnly) { $tmpBase = [System.IO.Path]::GetTempPath() }
    if (-not (Test-Path -LiteralPath $tmpBase -PathType Container)) { New-Item -ItemType Directory -Path $tmpBase | Out-Null }
    $id = [guid]::NewGuid().ToString('N')
    $outFile = Join-Path $tmpBase "bblab-$id.out"
    $errFile = Join-Path $tmpBase "bblab-$id.err"
    $spArgs = @{ FilePath = $FilePath; NoNewWindow = $true; PassThru = $true; RedirectStandardOutput = $outFile; RedirectStandardError = $errFile }
    if ($argLine -ne '') { $spArgs.ArgumentList = $argLine }
    $p = Start-Process @spArgs
    $null = $p.Handle   # makes ExitCode available after exit (PS 5.1 quirk)
    $outT = @{ Path = $outFile; Offset = 0; Partial = ''; All = (New-Object System.Text.StringBuilder) }
    $errT = @{ Path = $errFile; Offset = 0; Partial = ''; All = (New-Object System.Text.StringBuilder) }
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $timedOut = $false
    while (-not $p.HasExited) {
        Read-NewOutput -Tail $outT -Prefix $StreamPrefix -Echo:$Stream
        Read-NewOutput -Tail $errT -Prefix ($StreamPrefix + '[stderr] ') -Echo:$Stream
        if ((Get-Date) -gt $deadline) {
            $timedOut = $true
            Stop-Process -Id $p.Id -Force
            [void]$p.WaitForExit(30000)
            break
        }
        Start-Sleep -Milliseconds 400
    }
    $p.WaitForExit()
    Read-NewOutput -Tail $outT -Prefix $StreamPrefix -Echo:$Stream -Flush
    Read-NewOutput -Tail $errT -Prefix ($StreamPrefix + '[stderr] ') -Echo:$Stream -Flush
    $code = $p.ExitCode
    $stdout = $outT.All.ToString()
    $stderr = $errT.All.ToString()
    Remove-Item -LiteralPath $outFile, $errFile -Force
    $result = [pscustomobject]@{ ExitCode = $code; StdOut = $stdout; StdErr = $stderr; TimedOut = $timedOut }
    if ($timedOut -and $TimeoutIsResult) {
        Write-Log "$Description did not answer within $TimeoutSeconds s (killed; treated as 'no answer yet')" 'WARN'
        $result.ExitCode = -1
        return $result
    }
    if ($timedOut) {
        throw (New-SetupError -Attempted "$Description :: $shown" -Failed "Did not finish within $TimeoutSeconds s; the process was killed. Last output:`r`n$(Get-TextTail ($stdout + $stderr) 30)" -Fix "See $LogFile. Re-run to retry the stage (raise -StepTimeoutMinutes if it was merely slow).")
    }
    if (-not $NoThrow -and ($AllowedExitCodes -notcontains $code)) {
        throw (New-SetupError -Attempted "$Description :: $shown" -Failed "Exit code $code (allowed: $($AllowedExitCodes -join ',')). Output:`r`n$(Get-TextTail ($stdout + "`r`n" + $stderr) 40)" -Fix "Read the output above and $LogFile, fix the cause, then re-run (completed stages are skipped).")
    }
    return $result
}

function Get-TextTail {
    param([AllowEmptyString()][string]$Text, [int]$Lines = 30)
    $all = @($Text -split "`r?`n" | Where-Object { $_.Trim() -ne '' })
    if ($all.Count -eq 0) { return '    (no output)' }
    $start = [Math]::Max(0, $all.Count - $Lines)
    return (($all[$start..($all.Count - 1)] | ForEach-Object { '    ' + $_ }) -join "`r`n")
}

function Get-FileTailText {
    param([string]$Path, [int]$Lines = 25)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return "    ($Path does not exist)" }
    $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        $sr = New-Object System.IO.StreamReader($fs)
        $text = $sr.ReadToEnd()
    } finally { $fs.Dispose() }
    return (Get-TextTail $text $Lines)
}

# =====================================================================================
# SMALL HELPERS (unit-testable without a VM)
# =====================================================================================
function Get-Md5Hex {
    param([Parameter(Mandatory = $true)][string]$Text)
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try { $bytes = $md5.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($Text)) } finally { $md5.Dispose() }
    return (-join ($bytes | ForEach-Object { $_.ToString('x2') }))
}

function Get-Sha256Hex {
    param([Parameter(Mandatory = $true)][string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()
}

# Parses the reply of the QEMU HMP command "info status".
#   "VM status: running"            -> State=running, Detail=''
#   "VM status: paused (shutdown)"  -> State=paused,  Detail=shutdown
function ConvertFrom-MonitorStatus {
    param([AllowEmptyString()][string]$Text)
    $clean = [regex]::Replace($Text, "\x1B\[[0-9;]*[A-Za-z]", '')
    $m = [regex]::Match($clean, 'VM status: (\w+)(?: \(([^)]+)\))?')
    if (-not $m.Success) {
        throw "Could not find 'VM status: <state>' in the QEMU monitor reply: [$($clean.Trim())]"
    }
    $detail = ''
    if ($m.Groups[2].Success) { $detail = $m.Groups[2].Value }
    return [pscustomobject]@{ State = $m.Groups[1].Value; Detail = $detail; Raw = $m.Value }
}

function Test-AdminPasswordComplexity {
    param([string]$Password)
    $problems = @()
    if ($Password.Length -lt 8) { $problems += 'shorter than 8 characters' }
    $classes = 0
    if ($Password -cmatch '[A-Z]') { $classes++ }
    if ($Password -cmatch '[a-z]') { $classes++ }
    if ($Password -match '[0-9]') { $classes++ }
    if ($Password -match '[^A-Za-z0-9]') { $classes++ }
    if ($classes -lt 3) { $problems += 'needs 3 of: uppercase, lowercase, digit, symbol' }
    if ($Password -match 'administrator') { $problems += 'contains the account name "Administrator"' }
    if ($Password.Contains('"')) { $problems += 'contains a double quote' }
    return $problems
}

# =====================================================================================
# CPU TOPOLOGY (hybrid P-core / E-core detection via GetSystemCpuSetInformation)
# =====================================================================================
function Initialize-NativeHelpers {
    if (-not ('BBLab.CpuSets' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace BBLab {
    public static class CpuSets {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetSystemCpuSetInformation(IntPtr information, uint bufferLength, out uint returnedLength, IntPtr process, uint flags);

        // Returns one int[4] per logical processor: { Group, LogicalProcessorIndex, EfficiencyClass, CoreIndex }
        public static int[][] Get() {
            uint len;
            GetSystemCpuSetInformation(IntPtr.Zero, 0, out len, IntPtr.Zero, 0);
            int err = Marshal.GetLastWin32Error();
            if (len == 0) { throw new Win32Exception(err, "GetSystemCpuSetInformation size query returned 0 bytes"); }
            IntPtr buf = Marshal.AllocHGlobal((int)len);
            try {
                uint got;
                if (!GetSystemCpuSetInformation(buf, len, out got, IntPtr.Zero, 0)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetSystemCpuSetInformation failed");
                }
                List<int[]> list = new List<int[]>();
                int off = 0;
                while (off < (int)got) {
                    int size = Marshal.ReadInt32(buf, off);       // SYSTEM_CPU_SET_INFORMATION.Size
                    int type = Marshal.ReadInt32(buf, off + 4);   // CPU_SET_INFORMATION_TYPE (0 = CpuSetInformation)
                    if (size <= 0) { throw new InvalidOperationException("SYSTEM_CPU_SET_INFORMATION record at offset " + off + " has size " + size); }
                    if (type == 0) {
                        int group = Marshal.ReadInt16(buf, off + 12);
                        int lp    = Marshal.ReadByte(buf, off + 14);
                        int core  = Marshal.ReadByte(buf, off + 15);
                        int eff   = Marshal.ReadByte(buf, off + 18);
                        list.Add(new int[] { group, lp, eff, core });
                    }
                    off += size;
                }
                return list.ToArray();
            } finally {
                Marshal.FreeHGlobal(buf);
            }
        }
    }

    public static class Whp {
        [DllImport("WinHvPlatform.dll")]
        private static extern int WHvGetCapability(int capabilityCode, out int capabilityBuffer, uint capabilityBufferSizeInBytes, out uint writtenSizeInBytes);

        // { HRESULT, HypervisorPresent } for WHvCapabilityCodeHypervisorPresent (0) - the same call
        // QEMU's whpx accelerator makes at startup ("WHPX: No accelerator found" when it fails).
        public static int[] HypervisorPresent() {
            int present; uint written;
            int hr = WHvGetCapability(0, out present, 4, out written);
            return new int[] { hr, present };
        }
    }

    public static class IsoWriter {
        // Copies the IMAPI2 result IStream to a new file; returns bytes written.
        public static long Write(object comStream, string path) {
            System.Runtime.InteropServices.ComTypes.IStream s = comStream as System.Runtime.InteropServices.ComTypes.IStream;
            if (s == null) { throw new ArgumentException("ImageStream is not an IStream"); }
            byte[] buf = new byte[1024 * 1024];
            IntPtr pcb = Marshal.AllocHGlobal(4);
            long written = 0;
            try {
                using (System.IO.FileStream fs = new System.IO.FileStream(path, System.IO.FileMode.CreateNew, System.IO.FileAccess.Write)) {
                    while (true) {
                        Marshal.WriteInt32(pcb, 0);
                        s.Read(buf, buf.Length, pcb);
                        int n = Marshal.ReadInt32(pcb);
                        if (n <= 0) { break; }
                        fs.Write(buf, 0, n);
                        written += n;
                    }
                }
            } finally {
                Marshal.FreeHGlobal(pcb);
            }
            return written;
        }
    }
}
'@
    }
}

function Get-CpuTopology {
    Initialize-NativeHelpers
    $raw = [BBLab.CpuSets]::Get()
    if ($raw.Count -eq 0) { throw "GetSystemCpuSetInformation returned no CPU set records." }
    $lps = @($raw | ForEach-Object { [pscustomobject]@{ Group = $_[0]; Index = $_[1]; EfficiencyClass = $_[2]; Core = $_[3] } })
    $classes = @($lps | ForEach-Object { $_.EfficiencyClass } | Sort-Object -Unique)
    $hybrid = $classes.Count -gt 1
    $info = [ordered]@{
        LogicalCount = $lps.Count
        Classes      = $classes
        Hybrid       = $hybrid
        PCoreLPs     = @()
        Mask         = [int64]0
    }
    if ($hybrid) {
        $top = ($classes | Measure-Object -Maximum).Maximum
        $p = @($lps | Where-Object { $_.EfficiencyClass -eq $top } | Sort-Object Group, Index)
        foreach ($lp in $p) {
            if ($lp.Group -ne 0 -or $lp.Index -ge 63) {
                throw (New-SetupError -Attempted "Building a P-core affinity mask from GetSystemCpuSetInformation" -Failed "P-core logical processor $($lp.Index) is in processor group $($lp.Group); Process.ProcessorAffinity only covers group 0, indexes 0-62." -Fix "This host has more than 63 logical processors; pinning is not supported by this script. Run QEMU manually.")
            }
        }
        $mask = [int64]0
        foreach ($lp in $p) { $mask = $mask -bor ([int64]1 -shl $lp.Index) }
        $info.PCoreLPs = @($p | ForEach-Object { $_.Index })
        $info.Mask = $mask
        $info.PCount = $p.Count
    } else {
        $info.PCount = $lps.Count
    }
    return [pscustomobject]$info
}

# =====================================================================================
# STATE FILE
# =====================================================================================
function Read-State {
    $state = @{ Complete = @{}; Values = @{} }
    if (Test-Path -LiteralPath $StateFile -PathType Leaf) {
        foreach ($line in [System.IO.File]::ReadAllLines($StateFile)) {
            if ($line.Trim() -eq '' -or $line.StartsWith('#')) { continue }
            $f = $line -split "`t"
            if ($f[0] -eq 'COMPLETE' -and $f.Count -ge 3) { $state.Complete[$f[1]] = $f[2] }
            elseif ($f[0] -eq 'VALUE' -and $f.Count -ge 3) { $state.Values[$f[1]] = $f[2] }
            else { throw (New-SetupError -Attempted "Reading $StateFile" -Failed "Unrecognised line: [$line]" -Fix "Fix or delete the line (deleting $StateFile restarts the whole pipeline).") }
        }
    }
    return $state
}

function Write-State {
    param([hashtable]$State)
    $lines = @('# BadderBlood lab setup state - written by Setup-BadderBloodLab.ps1')
    foreach ($s in $AllStages) { if ($State.Complete.ContainsKey($s)) { $lines += "COMPLETE`t$s`t$($State.Complete[$s])" } }
    foreach ($k in ($State.Values.Keys | Sort-Object)) { $lines += "VALUE`t$k`t$($State.Values[$k])" }
    [System.IO.File]::WriteAllLines($StateFile, [string[]]$lines, $script:Utf8NoBom)
}

function Set-StageComplete {
    param([string]$Stage)
    $st = Read-State
    $st.Complete[$Stage] = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    Write-State $st
    Write-Log "Stage '$Stage' COMPLETE (recorded in $StateFile)" 'OK'
}

function Set-StateValue {
    param([string]$Name, [string]$Value)
    $st = Read-State
    $st.Values[$Name] = $Value
    Write-State $st
}

function Add-ColdRestartCount {
    $script:ColdRestarts++
    $st = Read-State
    $total = 0
    if ($st.Values.ContainsKey('TotalColdRestarts')) { $total = [int]$st.Values['TotalColdRestarts'] }
    $st.Values['TotalColdRestarts'] = [string]($total + 1)
    Write-State $st
}

# =====================================================================================
# PORTS
# =====================================================================================
function Get-PortListener {
    param([int]$Port)
    $listeners = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
    return @($listeners | Where-Object { $_.Port -eq $Port })
}

function Get-PortOwnerText {
    param([int]$Port)
    $conns = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -eq $Port })
    if ($conns.Count -eq 0) { return 'owner unknown' }
    $procId = $conns[0].OwningProcess
    $procs = @(Get-Process | Where-Object { $_.Id -eq $procId })
    if ($procs.Count -eq 0) { return "PID $procId" }
    return "PID $procId ($($procs[0].ProcessName))"
}

function Assert-PortsFree {
    $p = ''
    if ($script:ActiveVm -eq 'sim') { $p = 'Sim' }
    foreach ($pair in @(@("SSH (-${p}SshPort)", $SshPort), @("RDP (-${p}RdpPort)", $RdpPort), @("QEMU monitor (-${p}MonitorPort)", $MonitorPort))) {
        if (@(Get-PortListener -Port $pair[1]).Count -gt 0) {
            throw (New-SetupError -Attempted "Checking that TCP port $($pair[1]) for $($pair[0]) is free on this host" -Failed "Port $($pair[1]) is already in use ($(Get-PortOwnerText $pair[1]))." -Fix "Stop whatever uses port $($pair[1]), or run Setup-BadderBloodLab.ps1 with a different $($pair[0].Split('(')[1].TrimEnd(')')) value.")
        }
    }
}

# =====================================================================================
# QEMU MONITOR
# =====================================================================================
function Invoke-MonitorCommand {
    param([Parameter(Mandatory = $true)][string]$Command, [int]$TimeoutMs = 6000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect('127.0.0.1', $MonitorPort, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(3000)) { throw "connect to 127.0.0.1:$MonitorPort timed out" }
        $client.EndConnect($iar)
        $stream = $client.GetStream()
        $buf = New-Object byte[] 8192
        $sb = New-Object System.Text.StringBuilder
        $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
        # banner + first prompt
        while (([regex]::Matches($sb.ToString(), '\(qemu\)')).Count -lt 1) {
            if ((Get-Date) -gt $deadline) { throw "no '(qemu)' prompt from the monitor; got [$($sb.ToString())]" }
            if ($stream.DataAvailable) { $n = $stream.Read($buf, 0, $buf.Length); [void]$sb.Append([System.Text.Encoding]::ASCII.GetString($buf, 0, $n)) } else { Start-Sleep -Milliseconds 50 }
        }
        $cmdBytes = [System.Text.Encoding]::ASCII.GetBytes($Command + "`n")
        $stream.Write($cmdBytes, 0, $cmdBytes.Length)
        while (([regex]::Matches($sb.ToString(), '\(qemu\)')).Count -lt 2) {
            if ((Get-Date) -gt $deadline) { throw "monitor did not answer '$Command' within $TimeoutMs ms; got [$($sb.ToString())]" }
            if ($stream.DataAvailable) { $n = $stream.Read($buf, 0, $buf.Length); [void]$sb.Append([System.Text.Encoding]::ASCII.GetString($buf, 0, $n)) } else { Start-Sleep -Milliseconds 50 }
        }
        return $sb.ToString()
    } finally {
        $client.Close()
    }
}

# Returns the parsed status, or $null when the monitor cannot be reached (logged, never hidden).
function Get-VmStatus {
    try {
        $reply = Invoke-MonitorCommand -Command 'info status'
    } catch {
        Write-Log "QEMU monitor (127.0.0.1:$MonitorPort) not reachable for 'info status': $($_.Exception.Message)" 'WARN'
        return $null
    }
    return (ConvertFrom-MonitorStatus $reply)
}

# Saves a PNG of the VM screen into WorkDir\screens. Returns the path or $null (failure is logged).
function Save-Screenshot {
    param([string]$Label)
    if (-not (Test-Path -LiteralPath $ScreensDir -PathType Container)) { New-Item -ItemType Directory -Path $ScreensDir | Out-Null }
    $path = Join-Path $ScreensDir ('{0}-{1}-{2}.png' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), $script:CurrentStage, $Label)
    $qpath = $path -replace '\\', '/'
    try {
        [void](Invoke-MonitorCommand -Command "screendump `"$qpath`" -f png")
    } catch {
        Write-Log "Screenshot via monitor 'screendump' failed: $($_.Exception.Message)" 'WARN'
        return $null
    }
    $deadline = (Get-Date).AddSeconds(8)
    while (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        if ((Get-Date) -gt $deadline) { Write-Log "Screenshot: monitor accepted screendump but $path did not appear within 8 s" 'WARN'; return $null }
        Start-Sleep -Milliseconds 250
    }
    Write-Log "Screenshot saved: $path"
    return $path
}

# =====================================================================================
# QEMU PROCESS CONTROL
# =====================================================================================
function Get-QemuArgs {
    param([switch]$InstallBoot)
    $v = $script:Vms[$script:ActiveVm]
    $smp = $SimCpus
    if ($script:ActiveVm -eq 'dc') { $smp = $script:VmCpuCount }
    if (-not $script:WhpxAccel) { throw (New-SetupError -Attempted 'Building the QEMU command line' -Failed 'The -accel value was not determined (Invoke-Preflight did not run its QEMU check).' -Fix 'This is a script bug: Get-QemuArgs must only be called after Invoke-Preflight.') }
    $a = @(
        '-name', $v.Name,
        '-accel', $script:WhpxAccel, '-machine', 'q35',            # NEVER kernel-irqchip=off (guest hangs at 100% CPU)
        '-cpu', 'Haswell-v4,vendor=GenuineIntel,-xsave',           # no +hypervisor / +kvm_pv_unhalt / xsave (WHPX crashes)
        '-m', "$($v.MemGB)G",
        '-smp', "$smp,sockets=1,cores=$smp,threads=1",
        '-drive', "file=$DiskPath,format=qcow2,if=ide,index=0"      # SATA/AHCI on q35: no virtio drivers needed
    )
    # DC01: the install ISO (always attached: sources\sxs for .NET 3.5) and its config ISO.
    # Simulator VM: its config ISO (unattend.xml) during the simulator-vm stage only.
    $i = 1
    foreach ($c in $v.Cdroms) { $a += @('-drive', "file=$c,if=ide,index=$i,media=cdrom"); $i++ }
    $a += @(
        '-netdev', "user,id=n0,hostfwd=tcp:127.0.0.1:$SshPort-:22,hostfwd=tcp:127.0.0.1:$RdpPort-:3389",
        '-device', 'e1000,netdev=n0',
        '-vga', 'std',
        '-monitor', "tcp:127.0.0.1:$MonitorPort,server,nowait",
        '-no-shutdown',                                            # guest power-off PAUSES qemu: shutdown vs crash distinguishable
        '-rtc', 'base=localtime'                                   # Windows guest clock = host local time
    )
    # Second NIC on the shared lab segment (switch started by Start-LabVm); configured by the labnet /
    # simulator-vm stages
    $a += Get-LabNicQemuArgs -Slot $v.Slot
    if ($InstallBoot) { $a += @('-boot', 'once=d') }
    return $a
}

# QEMU processes whose command line references OUR disk image (never touches any other VM).
function Get-OurQemuProcesses {
    $all = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'qemu-system-x86_64.exe'")
    return @($all | Where-Object { $_.CommandLine -and $_.CommandLine.IndexOf($DiskPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 })
}

function Stop-QemuProcess {
    param([string]$Why)
    $targets = @()
    if ($script:QemuProc -and -not $script:QemuProc.HasExited) { $targets += $script:QemuProc.Id }
    foreach ($p in (Get-OurQemuProcesses)) { if ($targets -notcontains [int]$p.ProcessId) { $targets += [int]$p.ProcessId } }
    foreach ($procId in $targets) {
        Write-Log "Stopping QEMU PID $procId ($Why)"
        Stop-Process -Id $procId -Force
        $deadline = (Get-Date).AddSeconds(60)
        while (@(Get-Process | Where-Object { $_.Id -eq $procId }).Count -gt 0) {
            if ((Get-Date) -gt $deadline) {
                throw (New-SetupError -Attempted "Stopping QEMU (PID $procId)" -Failed "Process still running 60 s after Stop-Process -Force." -Fix "End qemu-system-x86_64.exe PID $procId in Task Manager, then re-run.")
            }
            Start-Sleep -Milliseconds 500
        }
    }
    $script:QemuProc = $null
}

function Start-LabVm {
    param([switch]$InstallBoot)
    foreach ($f in @($DiskPath) + @($script:Vms[$script:ActiveVm].Cdroms)) {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) {
            throw (New-SetupError -Attempted "Starting the VM ($($script:Vms[$script:ActiveVm].Name))" -Failed "Required file '$f' is missing." -Fix "Re-run with -FromStage set to the stage that creates it (download / configiso / install-os / simulator-vm).")
        }
    }
    $left = @(Get-OurQemuProcesses)
    if ($left.Count -gt 0) {
        Write-Log "QEMU already running on $DiskPath (PID(s) $(($left | ForEach-Object { $_.ProcessId }) -join ', ')) - left over from an earlier run; stopping it before relaunch." 'WARN'
        Stop-QemuProcess -Why 'leftover from an earlier run'
    }
    Assert-PortsFree

    if (-not (Test-Path -LiteralPath $LogsDir -PathType Container)) { New-Item -ItemType Directory -Path $LogsDir | Out-Null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    foreach ($f in @($QemuStderr, $QemuStdout)) {     # qemu-stderr.log / qemu-sim-stderr.log ...
        if (Test-Path -LiteralPath $f -PathType Leaf) {
            Move-Item -LiteralPath $f -Destination (Join-Path $LogsDir "$([IO.Path]::GetFileNameWithoutExtension($f)).$stamp.log")
        }
    }

    try { Write-Log (Start-LabSwitch -LogDir $LogsDir) } catch {
        throw (New-SetupError -Attempted 'Starting the lab switch (shared lab segment, VM_setup\LabSwitch.ps1)' -Failed $_.Exception.Message -Fix "Check $LogsDir\labswitch-stderr.log; free the UDP port or stop the program using it, then re-run.")
    }
    $qargs = Get-QemuArgs -InstallBoot:$InstallBoot
    $argLine = Join-CmdArgs $qargs
    Write-Log "Launching QEMU: `"$QemuExe`" $argLine" 'CMD'
    $p = Start-Process -FilePath $QemuExe -ArgumentList $argLine -WorkingDirectory $WorkDir -PassThru -RedirectStandardError $QemuStderr -RedirectStandardOutput $QemuStdout
    $null = $p.Handle
    $script:QemuProc = $p
    Write-Log "QEMU started, PID $($p.Id)"

    if ($script:CpuInfo.Hybrid) {
        $p.ProcessorAffinity = [IntPtr]$script:CpuInfo.Mask
        $p.Refresh()
        $actual = [int64]$p.ProcessorAffinity
        if ($actual -ne $script:CpuInfo.Mask) {
            throw (New-SetupError -Attempted "Pinning QEMU PID $($p.Id) to the P-cores (mask 0x$('{0:X}' -f $script:CpuInfo.Mask))" -Failed "ProcessorAffinity reads back as 0x$('{0:X}' -f $actual)." -Fix "Unpinned WHPX guests crash on hybrid CPUs. Check for software that manages affinity (e.g. Process Lasso) and re-run.")
        }
        Write-Log ("QEMU pinned to P-cores: logical processors {0} (affinity mask 0x{1:X})" -f ($script:CpuInfo.PCoreLPs -join ','), $actual) 'OK'
    }

    Start-Sleep -Seconds 10
    if ($p.HasExited) {
        throw (New-SetupError -Attempted "Launching QEMU ($QemuExe)" -Failed "QEMU exited within 10 s with exit code $($p.ExitCode). qemu-stderr.log:`r`n$(Get-FileTailText $QemuStderr 25)" -Fix "If the error mentions WHPX, make sure 'Windows Hypervisor Platform' is enabled and the host was rebooted after enabling it, and that virtualization is enabled in the BIOS/UEFI.")
    }
}

function Test-StderrWhpxExit {
    if (-not (Test-Path -LiteralPath $QemuStderr -PathType Leaf)) { return $null }
    $fs = [System.IO.File]::Open($QemuStderr, 'Open', 'Read', 'ReadWrite, Delete')
    try { $text = (New-Object System.IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Dispose() }
    $m = [regex]::Match($text, '.*exit code.*')
    if ($m.Success) { return $m.Value.Trim() }
    return $null
}

# qcow2 size read through an attribute-only handle: accurate while QEMU holds the file open
# (the directory entry that Get-Item reads can lag behind for files open for writing).
function Get-DiskFileSize {
    $fs = New-Object System.IO.FileStream($DiskPath, [System.IO.FileMode]::Open, [System.Security.AccessControl.FileSystemRights]::ReadAttributes, [System.IO.FileShare]'ReadWrite, Delete', 4096, [System.IO.FileOptions]::None)
    try { return $fs.Length } finally { $fs.Dispose() }
}

function Invoke-ColdRestart {
    param([string]$Reason)
    Add-ColdRestartCount
    Write-Log "Guest reboot/crash detected ($Reason) -> COLD RESTART #$($script:ColdRestarts) this run (WHPX cannot reboot a Windows guest)" 'WARN'
    if ($script:QemuProc -and -not $script:QemuProc.HasExited) { [void](Save-Screenshot -Label "before-cold-restart-$($script:ColdRestarts)") }
    Write-Log "qemu-stderr.log at restart:`r`n$(Get-FileTailText $QemuStderr 8)"
    Stop-QemuProcess -Why 'cold restart'
    Start-Sleep -Seconds 3
    Start-LabVm
}

# Port of watch.sh. Polls every 15 s until the SSH probe succeeds. Cold-restarts QEMU when the
# process exited, qemu-stderr.log shows a WHPX VP exit (a guest reboot), or the monitor reports
# the VM paused. Fails on timeout, on a stalled disk, or on probe exit code 77.
function Wait-ForGuest {
    param(
        [Parameter(Mandatory = $true)][string]$Probe,
        [Parameter(Mandatory = $true)][int]$TimeoutMinutes,
        [Parameter(Mandatory = $true)][string]$Purpose
    )
    $start = Get-Date
    $deadline = $start.AddMinutes($TimeoutMinutes)
    $lastSize = Get-DiskFileSize
    $lastChange = Get-Date
    $lastShot = Get-Date
    $restartsHere = 0
    $iter = 0
    Write-Log "Waiting for guest: $Purpose (timeout $TimeoutMinutes min, stall limit $StallMinutes min, probe: $Probe)" 'STEP'
    while ($true) {
        $iter++
        $reason = $null
        if ($null -eq $script:QemuProc -or $script:QemuProc.HasExited) {
            $code = 'n/a'
            if ($script:QemuProc) { $code = $script:QemuProc.ExitCode }
            $reason = "QEMU process exited (exit code $code)"
        } else {
            $whpx = Test-StderrWhpxExit
            if ($whpx) { $reason = "qemu-stderr.log: '$whpx'" }
        }

        if (-not $reason) {
            $r = Invoke-Guest -Command $Probe -TimeoutSeconds 180 -Quiet -TimeoutIsResult
            if ($r.ExitCode -eq 0) {
                $elapsed = [int]((Get-Date) - $start).TotalMinutes
                Write-Log "Guest ready: $Purpose after $elapsed min (cold restarts during this wait: $restartsHere). Probe output: $($r.StdOut.Trim())" 'OK'
                return $r.StdOut
            }
            if ($r.ExitCode -eq 77) {
                $shot = Save-Screenshot -Label 'probe-fatal'
                throw (New-SetupError -Attempted "Waiting for guest ($Purpose), probe: $Probe" -Failed "The guest reported a definitive failure:`r`n$(Get-TextTail ($r.StdOut + $r.StdErr) 30)" -Fix "Inspect the guest (RDP 127.0.0.1:$RdpPort, screenshot: $shot), fix the cause and re-run.")
            }
        }

        if (-not $reason -and ($iter % 4) -eq 0) {
            $st = Get-VmStatus
            $size = Get-DiskFileSize
            if ($size -ne $lastSize) { $lastSize = $size; $lastChange = Get-Date }
            $stText = 'unknown'
            if ($st) { $stText = $st.Raw }
            Write-Log ("  waiting ({0} min): {1}, disk {2:N0} MB, unchanged for {3} min" -f [int]((Get-Date) - $start).TotalMinutes, $stText, ($size / 1MB), [int]((Get-Date) - $lastChange).TotalMinutes)
            if ($st -and $st.State -eq 'paused') { $reason = "monitor reports '$($st.Raw)'" }
        }

        if ($reason) {
            $restartsHere++
            if ($restartsHere -gt $MaxColdRestarts) {
                throw (New-SetupError -Attempted "Waiting for guest ($Purpose)" -Failed "More than $MaxColdRestarts cold restarts in one wait (last reason: $reason). qemu-stderr.log:`r`n$(Get-FileTailText $QemuStderr 25)" -Fix "The guest is crash-looping. Look at the screenshots in $ScreensDir and the logs in $LogsDir.")
            }
            Invoke-ColdRestart -Reason $reason
            $lastChange = Get-Date
            $lastSize = Get-DiskFileSize
            continue
        }

        if (((Get-Date) - $lastShot).TotalMinutes -ge 5) { [void](Save-Screenshot -Label 'wait'); $lastShot = Get-Date }

        if (((Get-Date) - $lastChange).TotalMinutes -ge $StallMinutes) {
            $shot = Save-Screenshot -Label 'stalled'
            throw (New-SetupError -Attempted "Waiting for guest ($Purpose)" -Failed "STALLED: $DiskPath has not changed size for $StallMinutes minutes. Screenshot: $shot. qemu-stderr.log:`r`n$(Get-FileTailText $QemuStderr 25)" -Fix "Look at the screenshot / connect a viewer to the QEMU window. The VM is left running for inspection; re-run to retry this stage from its last snapshot.")
        }
        if ((Get-Date) -gt $deadline) {
            $shot = Save-Screenshot -Label 'timeout'
            throw (New-SetupError -Attempted "Waiting for guest ($Purpose), probe: $Probe" -Failed "TIMEOUT after $TimeoutMinutes minutes. Screenshot: $shot. qemu-stderr.log:`r`n$(Get-FileTailText $QemuStderr 25)" -Fix "Check the screenshots in $ScreensDir. If it was only slow, re-run with a larger -InstallTimeoutMinutes / -BootTimeoutMinutes.")
        }
        Start-Sleep -Seconds 15
    }
}

# Graceful shutdown: Stop-Computer over SSH, wait for 'paused (shutdown)' (-no-shutdown), kill QEMU.
function Stop-LabVm {
    param([int]$TimeoutMinutes = 15)
    if ($null -eq $script:QemuProc -or $script:QemuProc.HasExited) {
        throw (New-SetupError -Attempted "Shutting down the guest" -Failed "QEMU is not running (no process to shut down)." -Fix "Re-run; the stage restarts from its last snapshot.")
    }
    Write-Log "Shutting the guest down (Stop-Computer -Force over SSH)" 'STEP'
    $r = Invoke-Guest -Command 'Stop-Computer -Force' -TimeoutSeconds 150 -TimeoutIsResult
    Write-Log "ssh Stop-Computer returned exit code $($r.ExitCode) (the connection may drop as Windows shuts down; the verdict comes from the QEMU monitor)"
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    while ($true) {
        if ($script:QemuProc.HasExited) {
            throw (New-SetupError -Attempted "Waiting for the guest to power off" -Failed "QEMU exited (code $($script:QemuProc.ExitCode)) instead of pausing; with -no-shutdown that means a crash. qemu-stderr.log:`r`n$(Get-FileTailText $QemuStderr 25)" -Fix "Re-run; the stage restarts from its last snapshot.")
        }
        $whpx = Test-StderrWhpxExit
        if ($whpx) {
            throw (New-SetupError -Attempted "Waiting for the guest to power off" -Failed "The guest reset instead of powering off ('$whpx'). The disk may not be in a clean state." -Fix "Re-run; the stage restarts from its last snapshot.")
        }
        $st = Get-VmStatus
        if ($st -and $st.State -ne 'running') {
            if ($st.State -eq 'paused' -and $st.Detail -eq 'shutdown') { break }
            throw (New-SetupError -Attempted "Waiting for the guest to power off" -Failed "Monitor reports '$($st.Raw)', expected 'paused (shutdown)'." -Fix "Re-run; the stage restarts from its last snapshot.")
        }
        if ((Get-Date) -gt $deadline) {
            $shot = Save-Screenshot -Label 'shutdown-timeout'
            throw (New-SetupError -Attempted "Waiting for the guest to power off" -Failed "Still running after $TimeoutMinutes minutes. Screenshot: $shot" -Fix "Inspect the guest via RDP 127.0.0.1:$RdpPort; re-run to retry the stage.")
        }
        Start-Sleep -Seconds 5
    }
    Write-Log "Guest powered off (monitor: 'paused (shutdown)'); stopping QEMU" 'OK'
    Stop-QemuProcess -Why 'guest powered off'
}

# =====================================================================================
# SNAPSHOTS (only while QEMU is NOT running)
# =====================================================================================
function Assert-QemuStopped {
    $running = @(Get-OurQemuProcesses)
    if ($running.Count -gt 0) {
        throw (New-SetupError -Attempted "Snapshot operation on $DiskPath" -Failed "QEMU is running on this disk (PID $(($running | ForEach-Object { $_.ProcessId }) -join ', '))." -Fix "Stop the VM first (Setup-BadderBloodLab.ps1 -StopVm).")
    }
}

function Get-DiskSnapshots {
    $r = Invoke-Native -FilePath $QemuImgExe -Arguments @('snapshot', '-l', $DiskPath) -Description 'List qcow2 snapshots' -QuietCommandLine
    $names = @()
    foreach ($line in ($r.StdOut -split "`r?`n")) {
        $m = [regex]::Match($line, '^\s*(\d+)\s+(\S+)\s')
        if ($m.Success) { $names += $m.Groups[2].Value }
    }
    return $names
}

function New-DiskSnapshot {
    param([string]$Name)
    Assert-QemuStopped
    if ((Get-DiskSnapshots) -contains $Name) {
        Write-Log "Snapshot '$Name' already exists from an earlier attempt - deleting it so it can be retaken"
        [void](Invoke-Native -FilePath $QemuImgExe -Arguments @('snapshot', '-d', $Name, $DiskPath) -Description "Delete stale snapshot $Name")
    }
    [void](Invoke-Native -FilePath $QemuImgExe -Arguments @('snapshot', '-c', $Name, $DiskPath) -Description "Create snapshot $Name")
    if ((Get-DiskSnapshots) -notcontains $Name) {
        throw (New-SetupError -Attempted "qemu-img snapshot -c $Name" -Failed "qemu-img exited 0 but the snapshot is not listed." -Fix "Run '$QemuImgExe snapshot -l $DiskPath' and check the disk.")
    }
    Write-Log "Snapshot '$Name' created" 'OK'
}

function Restore-DiskSnapshot {
    param([string]$Name)
    Assert-QemuStopped
    $have = @(Get-DiskSnapshots)
    if ($have -notcontains $Name) {
        throw (New-SetupError -Attempted "Reverting $DiskPath to snapshot '$Name'" -Failed "No such snapshot. Present: $($have -join ', ')" -Fix "Use -FromStage with an earlier stage (its snapshot must exist).")
    }
    [void](Invoke-Native -FilePath $QemuImgExe -Arguments @('snapshot', '-a', $Name, $DiskPath) -Description "Revert to snapshot $Name")
    Write-Log "Disk reverted to snapshot '$Name'" 'OK'
}

# =====================================================================================
# SSH / SCP
# =====================================================================================
function Get-SshOptions {
    $kh = $KnownHostsPath -replace '\\', '/'
    return @('-i', $KeyPath,
        '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no',
        '-o', "UserKnownHostsFile=`"$kh`"",
        '-o', 'LogLevel=ERROR', '-o', 'ServerAliveInterval=30', '-o', 'ConnectTimeout=10')
}

# Runs a PowerShell command in the guest (default shell = PowerShell). Returns the result object;
# callers check ExitCode. The command must not contain double quotes (ssh/PowerShell mangle them).
function Invoke-Guest {
    param(
        [Parameter(Mandatory = $true)][string]$Command,
        [int]$TimeoutSeconds = 300,
        [switch]$Stream,
        [switch]$Quiet,
        [switch]$TimeoutIsResult,
        [string[]]$Redact = @()
    )
    if ($Command.Contains('"')) { throw "Internal error: guest command contains a double quote (copy a script instead): $Command" }
    $sshArgs = (Get-SshOptions) + @('-n', '-p', [string]$SshPort, "$GuestUser@127.0.0.1", $Command)
    return (Invoke-Native -FilePath $SshExe -Arguments $sshArgs -Description 'ssh' -NoThrow -TimeoutSeconds $TimeoutSeconds -Stream:$Stream -StreamPrefix '[guest] ' -QuietCommandLine:$Quiet -TimeoutIsResult:$TimeoutIsResult -Redact $Redact)
}

# Runs a short, repeatable ssh/scp call and retries it when the connection itself failed (exit 255).
# Win32-OpenSSH in the guest now and then drops a connection before authentication (sshd logs
# 'ssh_dispatch_run_fatal ... Unknown error [preauth]'), and a build opens hundreds of them.
# Only for calls that are safe to repeat: a 255 from a long guest script means a crash or reboot.
function Invoke-SshRetry {
    param([Parameter(Mandatory = $true)][scriptblock]$Call, [Parameter(Mandatory = $true)][string]$What)
    for ($attempt = 1; ; $attempt++) {
        $res = & $Call
        if ($res.ExitCode -ne 255 -or $attempt -ge 3) { return $res }
        Write-Log "$What : SSH connection dropped (exit 255, attempt $attempt of 3): $(($res.StdErr + ' ' + $res.StdOut).Trim()) - retrying in 5 s" 'WARN'
        Start-Sleep -Seconds 5
    }
}

function Copy-ToGuest {
    param([Parameter(Mandatory = $true)][string]$LocalPath, [Parameter(Mandatory = $true)][string]$RemoteName)
    if ($RemoteName -match '[\s"'']') { throw "Internal error: remote file name must not contain spaces or quotes: $RemoteName" }
    $len = (Get-Item -LiteralPath $LocalPath).Length
    $r = Invoke-SshRetry -What "Creating $GuestScriptDir in the guest" -Call { Invoke-Guest -Command "New-Item -ItemType Directory -Path $GuestScriptDir -Force | Out-Null" -TimeoutSeconds 120 }
    if ($r.ExitCode -ne 0) { throw (New-SetupError -Attempted "Creating $GuestScriptDir in the guest" -Failed "ssh exit $($r.ExitCode): $($r.StdOut)$($r.StdErr)" -Fix "Check SSH connectivity (see $LogFile).") }
    $remote = "$GuestUser@127.0.0.1:" + (($GuestScriptDir -replace '\\', '/') + '/' + $RemoteName)
    $scpArgs = (Get-SshOptions) + @('-P', [string]$SshPort, $LocalPath, $remote)
    $r = Invoke-SshRetry -What "scp $RemoteName to guest" -Call { Invoke-Native -FilePath $ScpExe -Arguments $scpArgs -Description "scp $RemoteName to guest" -TimeoutSeconds 900 -NoThrow }
    if ($r.ExitCode -ne 0) {
        throw (New-SetupError -Attempted "scp $LocalPath to guest $GuestScriptDir\$RemoteName" -Failed "Exit code $($r.ExitCode). Output:`r`n$(Get-TextTail ($r.StdOut + "`r`n" + $r.StdErr) 40)" -Fix "Read the output above and $LogFile, fix the cause, then re-run (completed stages are skipped).")
    }
    $r = Invoke-SshRetry -What "Checking $GuestScriptDir\$RemoteName in the guest" -Call { Invoke-Guest -Command "(Get-Item -LiteralPath $GuestScriptDir\$RemoteName).Length" -TimeoutSeconds 120 -Quiet }
    if ($r.ExitCode -ne 0 -or $r.StdOut.Trim() -ne [string]$len) {
        throw (New-SetupError -Attempted "Verifying $GuestScriptDir\$RemoteName after scp" -Failed "Expected $len bytes, guest reports [$($r.StdOut.Trim())] (ssh exit $($r.ExitCode)) $($r.StdErr)" -Fix "Re-run; check free space in the guest.")
    }
    Write-Log "Copied $LocalPath -> guest $GuestScriptDir\$RemoteName ($len bytes, verified)"
}

function Copy-GuestScripts {
    foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $ScriptDir 'guest') -Filter '*.ps1' -File)) {
        Copy-ToGuest -LocalPath $f.FullName -RemoteName $f.Name
    }
}

# Runs a .ps1 that already exists in the guest, streaming its output; throws unless it exits 0.
function Invoke-GuestScript {
    param([Parameter(Mandatory = $true)][string]$GuestPath, [string]$Arguments = '', [Parameter(Mandatory = $true)][string]$Description, [string[]]$Redact = @())
    $cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $GuestPath $Arguments; exit `$LASTEXITCODE"
    $shown = $cmd
    foreach ($x in $Redact) { if ($x) { $shown = $shown.Replace($x, '<redacted>') } }
    Write-Log "Guest step: $Description :: $shown" 'STEP'
    $t0 = Get-Date
    $r = Invoke-Guest -Command $cmd -TimeoutSeconds ($StepTimeoutMinutes * 60) -Stream -Quiet -Redact $Redact
    $mins = [Math]::Round(((Get-Date) - $t0).TotalMinutes, 1)
    if ($r.ExitCode -ne 0) {
        $extra = ''
        if ($r.ExitCode -eq 255) { $extra = " Exit 255 is an SSH-level failure (connection lost): the guest may have crashed or rebooted. qemu-stderr.log:`r`n$(Get-FileTailText $QemuStderr 10)" }
        throw (New-SetupError -Attempted "$Description ($shown) in the guest" -Failed "Exit code $($r.ExitCode) after $mins min.$extra Last output:`r`n$(Get-TextTail ($r.StdOut + "`r`n" + $r.StdErr) 40)" -Fix "Full output is in $LogFile. Fix the cause (repo script or guest state), then re-run: this stage restarts from its last snapshot (add -SyncRepo to push repo fixes into the guest).")
    }
    Write-Log "$Description finished OK in $mins min" 'OK'
}

# =====================================================================================
# REPO STAGING (used for the config ISO and -SyncRepo)
# =====================================================================================
function Copy-RepoTo {
    param([string]$Destination)
    foreach ($d in $RepoFolders) {
        $src = Join-Path $RepoRoot $d
        if (-not (Test-Path -LiteralPath $src -PathType Container)) {
            throw (New-SetupError -Attempted "Copying repo folder '$d' from $RepoRoot" -Failed "'$src' does not exist." -Fix "Run this script from inside a complete BadderBlood checkout (VM_setup\ next to BadderBlood\, content\, ADServices\, Simulator\, tests\).")
        }
        Copy-Item -LiteralPath $src -Destination (Join-Path $Destination $d) -Recurse
    }
    foreach ($g in $RepoGeneratedFiles) {
        $p = Join-Path $Destination $g
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            Remove-Item -LiteralPath $p -Force
            Write-Log "Excluded generated file $g (it is produced inside the guest by Invoke-BadderBlood; see .gitignore)" 'WARN'
        }
    }
}

# =====================================================================================
# ISO (native IMAPI2, ISO9660 + Joliet)
# =====================================================================================
function New-IsoFromFolder {
    param([Parameter(Mandatory = $true)][string]$SourceDir, [Parameter(Mandatory = $true)][string]$IsoPath, [string]$VolumeName = 'BBCONFIG')
    Initialize-NativeHelpers
    if (Test-Path -LiteralPath $IsoPath) { throw "Internal error: $IsoPath already exists (caller must remove it)." }
    # IMAPI2 keeps the source files open until every COM object (root, result, stream) is
    # released; they are all released explicitly and collected so the staging folder can be deleted.
    $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $root = $null; $result = $null; $stream = $null
    try {
        $fsi.FileSystemsToCreate = 3      # FsiFileSystemISO9660 (1) | FsiFileSystemJoliet (2)
        $fsi.VolumeName = $VolumeName
        $root = $fsi.Root
        $root.AddTree($SourceDir, $false)
        $result = $fsi.CreateResultImage()
        $expected = [int64]$result.TotalBlocks * [int64]$result.BlockSize
        $stream = $result.ImageStream
        $written = [BBLab.IsoWriter]::Write($stream, $IsoPath)
        if ($written -ne $expected) {
            throw (New-SetupError -Attempted "Writing ISO $IsoPath with IMAPI2" -Failed "Wrote $written bytes, image reports $expected." -Fix "Delete $IsoPath and re-run.")
        }
        return [pscustomobject]@{ Path = $IsoPath; Bytes = $written; FileCount = [int]$fsi.FileCount; DirectoryCount = [int]$fsi.DirectoryCount }
    } finally {
        foreach ($o in @($stream, $result, $root, $fsi)) {
            if ($null -ne $o) { [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($o) }
        }
        $stream = $null; $result = $null; $root = $null; $fsi = $null
        [System.GC]::Collect(); [System.GC]::WaitForPendingFinalizers(); [System.GC]::Collect()
    }
}

# =====================================================================================
# DOWNLOADS
# =====================================================================================
function Get-RemoteFileInfo {
    param([string]$Url)
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
    try {
        $resp = Invoke-WebRequest -Uri $Url -Method Head -UseBasicParsing -MaximumRedirection 10
    } catch {
        throw (New-SetupError -Attempted "HTTP HEAD $Url" -Failed $_.Exception.Message -Fix "Check the internet connection / proxy and re-run.")
    }
    $len = [int64]0
    if (-not [int64]::TryParse([string]$resp.Headers['Content-Length'], [ref]$len) -or $len -le 0) {
        throw (New-SetupError -Attempted "HTTP HEAD $Url" -Failed "No usable Content-Length header (got '$($resp.Headers['Content-Length'])')." -Fix "The download link may have changed; check it in a browser.")
    }
    $final = $resp.BaseResponse.ResponseUri.AbsoluteUri
    return [pscustomobject]@{ Length = $len; FinalUrl = $final }
}

function Invoke-BitsDownload {
    param([string]$Url, [string]$Destination, [int64]$ExpectedBytes, [string]$Name)
    $partial = "$Destination.partial"
    if (Test-Path -LiteralPath $partial) { Write-Log "Removing incomplete earlier download $partial"; Remove-Item -LiteralPath $partial -Force }
    Write-Log "Downloading $Name ($([Math]::Round($ExpectedBytes / 1GB, 2)) GB) with BITS from $Url"
    $job = Start-BitsTransfer -Source $Url -Destination $partial -Asynchronous -DisplayName "BadderBlood: $Name" -Priority Foreground
    $lastPct = -10
    $transientSince = $null
    while ($true) {
        $state = "$($job.JobState)"
        if ($state -eq 'Transferred') { break }
        if ($state -eq 'Error' -or $state -eq 'Cancelled') {
            $desc = "$($job.ErrorDescription)"
            Remove-BitsTransfer -BitsJob $job
            throw (New-SetupError -Attempted "BITS download of $Name from $Url" -Failed "BITS job state $state : $desc" -Fix "Check the internet connection / free disk space and re-run (the download restarts).")
        }
        if ($state -eq 'TransientError') {
            if ($null -eq $transientSince) { $transientSince = Get-Date; Write-Log "BITS transient error ($($job.ErrorDescription)); BITS is retrying" 'WARN' }
            if (((Get-Date) - $transientSince).TotalMinutes -gt 15) {
                $desc = "$($job.ErrorDescription)"
                Remove-BitsTransfer -BitsJob $job
                throw (New-SetupError -Attempted "BITS download of $Name" -Failed "Stuck in TransientError for 15 minutes: $desc" -Fix "Check the network and re-run.")
            }
        } else { $transientSince = $null }
        if ($job.BytesTotal -gt 0 -and $job.BytesTotal -ne [uint64]::MaxValue) {
            $pct = [int](100 * $job.BytesTransferred / $job.BytesTotal)
            Write-Progress -Activity "Downloading $Name" -Status "$pct% ($([Math]::Round($job.BytesTransferred / 1MB)) MB)" -PercentComplete $pct
            if ($pct -ge $lastPct + 10) { Write-Log "  $Name : $pct% ($([Math]::Round($job.BytesTransferred / 1MB)) / $([Math]::Round($job.BytesTotal / 1MB)) MB)"; $lastPct = $pct }
        }
        Start-Sleep -Seconds 5
    }
    Complete-BitsTransfer -BitsJob $job
    Write-Progress -Activity "Downloading $Name" -Completed
    $size = (Get-Item -LiteralPath $partial).Length
    if ($size -ne $ExpectedBytes) {
        throw (New-SetupError -Attempted "Verifying downloaded $Name" -Failed "Size $size bytes, expected $ExpectedBytes." -Fix "Re-run to download again.")
    }
    Move-Item -LiteralPath $partial -Destination $Destination
    Write-Log "$Name downloaded and size-verified ($size bytes)" 'OK'
}

function Test-PeFile {
    param([string]$Path)
    $fs = [System.IO.File]::OpenRead($Path)
    try { $b0 = $fs.ReadByte(); $b1 = $fs.ReadByte() } finally { $fs.Dispose() }
    return ($b0 -eq 0x4D -and $b1 -eq 0x5A)
}

function Assert-PeFile {
    param([string]$Path, [string]$What)
    if (-not (Test-PeFile $Path)) {
        throw (New-SetupError -Attempted "Checking $What '$Path'" -Failed "The file does not start with 'MZ' - it is not a Windows executable (hmailserver.com's Cloudflare challenge saves an HTML page under the .exe name)." -Fix "Download hMailServer 5.6.8 in a real browser from $HMailBrowserUrl and pass it with -HMailServerInstaller <path>.")
    }
}

function Get-HMailInstallerPath {
    if ($HMailServerInstaller) { return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($HMailServerInstaller) }
    return (Join-Path $DownloadsDir $HMailFileName)
}

# =====================================================================================
# PREFLIGHT
# =====================================================================================
$script:PreflightResults = New-Object System.Collections.ArrayList
function Add-PreflightResult {
    param([string]$Check, [bool]$Ok, [string]$Detail, [switch]$Warning)
    $status = 'PASS'
    if (-not $Ok) { $status = 'FAIL' } elseif ($Warning) { $status = 'WARN' }
    [void]$script:PreflightResults.Add([pscustomobject]@{ Check = $Check; Status = $status; Detail = $Detail })
    $lvl = 'OK'
    if ($status -eq 'FAIL') { $lvl = 'ERROR' } elseif ($status -eq 'WARN') { $lvl = 'WARN' }
    Write-Log ("[{0}] {1}: {2}" -f $status, $Check, $Detail) $lvl
    if (-not $Ok -and -not $PreflightOnly) { throw $Detail }
}

function Invoke-Preflight {
    Write-Log "PREFLIGHT$(if ($PreflightOnly) { ' (read-only: nothing will be installed or changed)' })" 'STEP'

    # 64-bit PowerShell
    Add-PreflightResult '64-bit PowerShell' ([Environment]::Is64BitProcess) $(if ([Environment]::Is64BitProcess) { "PowerShell $($PSVersionTable.PSVersion) 64-bit" } else { New-SetupError -Attempted 'Checking the PowerShell bitness' -Failed 'Running in 32-bit PowerShell (System32 paths are redirected).' -Fix 'Start the script via Start-BadderBloodLab.cmd or 64-bit powershell.exe.' })

    # Admin
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin -and $AllowNonElevated) {
        Add-PreflightResult 'Administrator rights' $true 'NOT elevated (-AllowNonElevated): fine unless WHPX, OpenSSH or QEMU still has to be installed' -Warning
    } else {
        Add-PreflightResult 'Administrator rights' $isAdmin $(if ($isAdmin) { 'elevated' } else { New-SetupError -Attempted 'Checking for administrator rights' -Failed 'This PowerShell is not elevated.' -Fix 'Double-click Start-BadderBloodLab.cmd (it asks for UAC elevation) or run from an elevated PowerShell.' })
    }
    $needAdminFix = 'Run elevated (double-click Start-BadderBloodLab.cmd) once so it can install this; -AllowNonElevated only works when nothing needs installing.'

    # OS
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    Add-PreflightResult 'Windows version' ($build -ge 19041) $(if ($build -ge 19041) { "$($os.Caption) build $build" } else { New-SetupError -Attempted 'Checking the Windows build' -Failed "$($os.Caption) build $build is older than Windows 10 2004 (19041)." -Fix 'Update Windows.' })

    # Windows Hypervisor Platform API (what QEMU -accel whpx needs). Tested directly with the same
    # WHvGetCapability(HypervisorPresent) call QEMU makes: on current Windows 11 builds the API also
    # works with only VirtualMachinePlatform enabled, so the feature state alone is not the truth.
    $feat = @(Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name = 'HypervisorPlatform' OR Name = 'VirtualMachinePlatform'")
    $featText = ($feat | ForEach-Object { "$($_.Name)=$(if ([int]$_.InstallState -eq 1) { 'enabled' } else { 'not enabled' })" }) -join ', '
    $hpFeatureOn = @($feat | Where-Object { $_.Name -eq 'HypervisorPlatform' -and [int]$_.InstallState -eq 1 }).Count -eq 1
    $whpDll = Join-Path $env:SystemRoot 'System32\WinHvPlatform.dll'
    $whpOk = $false
    $whpWhy = ''
    if (-not (Test-Path -LiteralPath $whpDll -PathType Leaf)) {
        $whpWhy = "$whpDll does not exist"
    } else {
        Initialize-NativeHelpers
        $probe = [BBLab.Whp]::HypervisorPresent()
        if ($probe[0] -ne 0) { $whpWhy = ('WHvGetCapability(HypervisorPresent) failed, HRESULT 0x{0:X8}' -f $probe[0]) }
        elseif ($probe[1] -eq 0) { $whpWhy = 'WHvGetCapability reports HypervisorPresent = FALSE (the Windows hypervisor is not running)' }
        else { $whpOk = $true }
    }
    if ($whpOk) {
        Add-PreflightResult 'Windows Hypervisor Platform' $true "WHvGetCapability: hypervisor present ($featText)"
    } elseif ($hpFeatureOn) {
        Add-PreflightResult 'Windows Hypervisor Platform' $false (New-SetupError -Attempted 'Calling WHvGetCapability(HypervisorPresent) in WinHvPlatform.dll (what QEMU -accel whpx does)' -Failed "$whpWhy, although the HypervisorPlatform feature is already enabled ($featText)." -Fix 'Reboot if you enabled it recently. Otherwise enable CPU virtualization (Intel VT-x / AMD-V, "SVM") in the BIOS/UEFI setup and check that "bcdedit /enum {current}" does not show hypervisorlaunchtype Off (fix: bcdedit /set hypervisorlaunchtype auto, then reboot).')
    } elseif ($PreflightOnly) {
        Add-PreflightResult 'Windows Hypervisor Platform' $false "$whpWhy ($featText). A real run would enable the HypervisorPlatform feature and ask you to reboot."
    } else {
        Write-Log "WHPX not usable: $whpWhy ($featText)" 'WARN'
        if (-not $isAdmin) { throw (New-SetupError -Attempted 'Enabling Windows Hypervisor Platform (required by QEMU -accel whpx)' -Failed "WHPX is not usable ($whpWhy) and this PowerShell is not elevated." -Fix $needAdminFix) }
        Write-Log "Enabling the Windows Hypervisor Platform feature (Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All -NoRestart)" 'STEP'
        $res = Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All -NoRestart
        Write-Log "Enable-WindowsOptionalFeature finished, RestartNeeded=$($res.RestartNeeded)"
        throw (New-SetupError -Attempted 'Enabling Windows Hypervisor Platform (required by QEMU -accel whpx)' -Failed "WHPX was not usable ($whpWhy); the HypervisorPlatform feature was just enabled and only works after a reboot." -Fix 'REBOOT this PC, then double-click Start-BadderBloodLab.cmd again.')
    }

    # RAM
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $hostGB = [Math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
    $left = $hostGB - $VmMemoryGB - $SimMemoryGB
    $ramOk = $left -ge 6
    $ramDetail = "host $hostGB GB, DC01 $VmMemoryGB GB + simulator VM $SimMemoryGB GB, left for host $([Math]::Round($left, 1)) GB"
    if (-not $ramOk) { $ramDetail = New-SetupError -Attempted 'Checking host RAM' -Failed "$ramDetail (< 6 GB)." -Fix 'Lower -VmMemoryGB (min 4; BadderBlood + SQL + IIS want 12+) or -SimMemoryGB (min 2), or add RAM.' }
    Add-PreflightResult 'RAM' $ramOk $ramDetail -Warning:($ramOk -and $hostGB -lt 24)
    if ($ramOk -and $hostGB -lt 24) { Write-Log "Host has $hostGB GB RAM; 24 GB or more is recommended." 'WARN' }

    # WorkDir path sanity
    $pathOk = $true; $pathDetail = $WorkDir
    if ($WorkDir.Contains(',')) { $pathOk = $false; $pathDetail = New-SetupError -Attempted "Validating -WorkDir '$WorkDir'" -Failed 'The path contains a comma, which QEMU -drive option parsing cannot handle.' -Fix 'Pass -WorkDir without commas, e.g. C:\BadderBloodLab.' }
    $repoPrefix = $RepoRoot.TrimEnd('\') + '\'
    $vmsPrefix = (Join-Path $RepoRoot 'VM_setup').TrimEnd('\') + '\'
    if ($pathOk -and ($WorkDir + '\').StartsWith($repoPrefix, [System.StringComparison]::OrdinalIgnoreCase) -and -not ($WorkDir + '\').StartsWith($vmsPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $pathOk = $false; $pathDetail = New-SetupError -Attempted "Validating -WorkDir '$WorkDir'" -Failed 'WorkDir is inside the repo but outside VM_setup\ (generated keys/ISOs/disks could be committed).' -Fix 'Use the default (%USERPROFILE%\BadderBloodLab) or another folder outside the repo.'
    }
    Add-PreflightResult 'WorkDir path' $pathOk $pathDetail

    # Disk space (100 GB total budget, minus what already exists from an earlier run)
    $root = [System.IO.Path]::GetPathRoot($WorkDir)
    $drive = New-Object System.IO.DriveInfo($root)
    $freeGB = [Math]::Round($drive.AvailableFreeSpace / 1GB, 1)
    $existing = [int64]0
    foreach ($f in @($ServerIsoPath, $DiskPath)) { if (Test-Path -LiteralPath $f -PathType Leaf) { $existing += (Get-Item -LiteralPath $f).Length } }
    $needGB = [Math]::Max(0, [Math]::Round(100 - ($existing / 1GB), 1))
    $diskOk = $freeGB -ge $needGB
    $diskDetail = "$freeGB GB free on $root, need $needGB GB (100 GB budget minus $([Math]::Round($existing / 1GB, 1)) GB already present)"
    if (-not $diskOk) { $diskDetail = New-SetupError -Attempted "Checking free space on $root" -Failed $diskDetail -Fix 'Free up space or pass -WorkDir on a drive with 100 GB free.' }
    Add-PreflightResult 'Free disk space' $diskOk $diskDetail

    # OpenSSH client
    $sshMissing = @($SshExe, $ScpExe, $SshKeygenExe | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) })
    if ($sshMissing.Count -gt 0 -and -not $PreflightOnly) {
        if (-not $isAdmin) { throw (New-SetupError -Attempted 'Installing the Windows OpenSSH client' -Failed "Missing: $($sshMissing -join ', '), and this PowerShell is not elevated." -Fix $needAdminFix) }
        Write-Log "OpenSSH client missing ($($sshMissing -join ', ')); installing capability OpenSSH.Client~~~~0.0.1.0" 'STEP'
        $capRes = Add-WindowsCapability -Online -Name 'OpenSSH.Client~~~~0.0.1.0'
        Write-Log "Add-WindowsCapability OpenSSH.Client finished, RestartNeeded=$($capRes.RestartNeeded)"
        $sshMissing = @($SshExe, $ScpExe, $SshKeygenExe | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) })
    }
    $sshOk = $sshMissing.Count -eq 0
    $sshDetail = "ssh.exe, scp.exe, ssh-keygen.exe present in $OpenSshDir"
    if (-not $sshOk) { $sshDetail = New-SetupError -Attempted 'Locating the Windows OpenSSH client' -Failed "Missing: $($sshMissing -join ', ')$(if ($PreflightOnly) { ' (a real run would install OpenSSH.Client)' })" -Fix 'Settings > Apps > Optional features > add "OpenSSH Client", then re-run.' }
    Add-PreflightResult 'OpenSSH client' $sshOk $sshDetail

    # QEMU
    $qemuMissing = @($QemuExe, $QemuImgExe | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) })
    if ($qemuMissing.Count -gt 0 -and -not $PreflightOnly) {
        if (-not $isAdmin) { throw (New-SetupError -Attempted 'Installing QEMU with winget' -Failed "QEMU is not installed ($($qemuMissing -join ', ') missing) and this PowerShell is not elevated." -Fix $needAdminFix) }
        $winget = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe'
        if (-not (Test-Path -LiteralPath $winget -PathType Leaf)) {
            throw (New-SetupError -Attempted 'Installing QEMU with winget' -Failed "QEMU is not installed ($($qemuMissing -join ', ') missing) and winget was not found at $winget." -Fix 'Install "App Installer" from the Microsoft Store (provides winget), or install QEMU from https://qemu.weilnetz.de/w64/ into C:\Program Files\qemu, then re-run.')
        }
        [void](Invoke-Native -FilePath $winget -Arguments @('install', '--id', 'SoftwareFreedomConservancy.QEMU', '-e', '--silent', '--accept-package-agreements', '--accept-source-agreements') -Description 'winget install QEMU' -TimeoutSeconds 1800 -Stream)
        $qemuMissing = @($QemuExe, $QemuImgExe | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) })
    }
    $qemuOk = $qemuMissing.Count -eq 0
    if ($qemuOk) {
        $v = Invoke-Native -FilePath $QemuImgExe -Arguments @('--version') -Description 'qemu-img --version' -QuietCommandLine
        Add-PreflightResult 'QEMU' $true "$QemuDir ($(($v.StdOut -split "`r?`n")[0]))"
        # QEMU builds with a whpx-accel 'hyperv' option (seen on 10.2.90 / v11.0.0-rc0) expose Hyper-V
        # enlightenments by default. Windows then idles its vCPUs through HV_X64_MSR_GUEST_IDLE
        # (0x400000F0), which this WHPX path does not implement ("Unsupported MSR access" ~120x/s in
        # qemu-stderr.log), and Setup stalls at "Getting files ready for installation (0%)" with no
        # ISO reads: ~100 MB written in 25 min vs 6 GB in 3 min with hyperv=off. Builds without the
        # option cannot take it (QEMU refuses to start), so they keep plain 'whpx'.
        $wo = Invoke-Native -FilePath $QemuExe -Arguments @('-object', 'whpx-accel,help') -Description 'qemu -object whpx-accel,help' -QuietCommandLine
        if ($wo.StdOut -match '(?m)^\s*hyperv=') {
            $script:WhpxAccel = 'whpx,hyperv=off'
            Write-Log "QEMU whpx-accel has a 'hyperv' option: using -accel whpx,hyperv=off (avoids the guest-idle MSR stall)"
        } else {
            $script:WhpxAccel = 'whpx'
            Write-Log "QEMU whpx-accel has no 'hyperv' option: using -accel whpx"
        }
    } else {
        Add-PreflightResult 'QEMU' $false (New-SetupError -Attempted "Locating QEMU in $QemuDir" -Failed "Missing: $($qemuMissing -join ', ')$(if ($PreflightOnly) { ' (a real run would install it with winget)' } else { ' even after winget install' })" -Fix 'Install QEMU for Windows (https://qemu.weilnetz.de/w64/) to C:\Program Files\qemu and re-run.')
    }

    # Ports (DC01 and the simulator VM)
    $allPorts = @($SshPort, $RdpPort, $MonitorPort, $SimSshPort, $SimRdpPort, $SimMonitorPort)
    $distinct = @($allPorts | Sort-Object -Unique).Count -eq $allPorts.Count
    Add-PreflightResult 'Distinct ports' $distinct $(if ($distinct) { "DC01: SSH $SshPort, RDP $RdpPort, monitor $MonitorPort; simulator VM: SSH $SimSshPort, RDP $SimRdpPort, monitor $SimMonitorPort" } else { New-SetupError -Attempted 'Validating port parameters' -Failed "The six ports ($($allPorts -join ', ')) are not all different." -Fix 'Pass different -SshPort/-RdpPort/-MonitorPort/-SimSshPort/-SimRdpPort/-SimMonitorPort values.' })
    foreach ($vmKey in 'dc', 'sim') {
        Use-Vm $vmKey
        $ourQemu = @()
        if (-not $PreflightOnly -or (Test-Path -LiteralPath $DiskPath -PathType Leaf)) { $ourQemu = @(Get-OurQemuProcesses) }
        $who = 'DC01'; $p = ''
        if ($vmKey -eq 'sim') { $who = 'simulator VM'; $p = 'Sim' }
        foreach ($pair in @(@("$who SSH", $SshPort, "-${p}SshPort"), @("$who RDP", $RdpPort, "-${p}RdpPort"), @("$who monitor", $MonitorPort, "-${p}MonitorPort"))) {
            $busy = @(Get-PortListener -Port $pair[1]).Count -gt 0
            if ($busy -and $ourQemu.Count -gt 0) {
                Add-PreflightResult "Port $($pair[1]) ($($pair[0]))" $true "in use by this lab's own QEMU (PID $($ourQemu[0].ProcessId)); it is stopped before relaunch" -Warning
            } elseif ($busy) {
                Add-PreflightResult "Port $($pair[1]) ($($pair[0]))" $false (New-SetupError -Attempted "Checking TCP port $($pair[1]) for $($pair[0])" -Failed "Port $($pair[1]) is in use ($(Get-PortOwnerText $pair[1]))." -Fix "Free the port or pass $($pair[2]) <other port>.")
            } else {
                Add-PreflightResult "Port $($pair[1]) ($($pair[0]))" $true 'free'
            }
        }
    }
    Use-Vm dc

    # Simulator VM template (stage simulator-vm)
    if (Test-Path -LiteralPath $TemplatePath -PathType Leaf) {
        Add-PreflightResult 'SBF Desktop template' $true ('{0} ({1:N2} GB)' -f $TemplatePath, ((Get-Item -LiteralPath $TemplatePath).Length / 1GB))
    } else {
        Add-PreflightResult 'SBF Desktop template' $true "not built yet: the simulator-vm stage builds it first ($TemplateBuilder, about 90 min)" -Warning
    }

    # Repo + setup files
    $missing = @()
    foreach ($d in $RepoFolders) { if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot $d) -PathType Container)) { $missing += "$RepoRoot\$d" } }
    foreach ($f in @('autounattend.xml', 'setup\FirstLogon.ps1', 'guest\Guest-PromoteDC.ps1', 'guest\Guest-Prereqs.ps1', 'guest\Guest-InstallHMailServer.ps1', 'guest\Guest-Probe.ps1', 'guest\Guest-LabNetwork.ps1', 'LabNetwork.ps1',
                     'guest\Guest-SimulatorDcPrep.ps1', 'guest\Guest-SimulatorVerify.ps1', 'guest\Guest-BlackTeamLabels.ps1', 'guest\Guest-Finalize.ps1', 'LabSwitch.ps1',
                     'simulator-vm\Guest-SimulatorVm.ps1', 'simulator-vm\Start-SimulatorLoop.ps1',
                     'desktop\Build-SbfDesktopTemplate.ps1', 'desktop\unattend-clone-template.xml')) {
        if (-not (Test-Path -LiteralPath (Join-Path $ScriptDir $f) -PathType Leaf)) { $missing += "$ScriptDir\$f" }
    }
    foreach ($f in @($SimGenerators | ForEach-Object { "$_.ps1" }) + @('Rules_of_Engagement.txt')) {
        if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot "Simulator\$f") -PathType Leaf)) { $missing += "$RepoRoot\Simulator\$f" }
    }
    Add-PreflightResult 'Repo and setup files' ($missing.Count -eq 0) $(if ($missing.Count -eq 0) { "repo root $RepoRoot ($($RepoFolders -join ', '))" } else { New-SetupError -Attempted 'Checking the repo layout' -Failed "Missing: $($missing -join '; ')" -Fix 'Use a complete checkout of the BadderBlood repo.' })

    # Password
    $pwProblems = @(Test-AdminPasswordComplexity $AdminPassword)
    Add-PreflightResult 'Admin password complexity' ($pwProblems.Count -eq 0) $(if ($pwProblems.Count -eq 0) { 'meets Windows complexity rules' } else { New-SetupError -Attempted 'Validating -AdminPassword' -Failed ($pwProblems -join '; ') -Fix 'Windows Setup silently fails on a non-complex password. Pass a stronger -AdminPassword.' })

    # CPU topology
    $cpu = Get-CpuTopology
    $script:CpuInfo = $cpu
    if ($cpu.Hybrid) {
        $cpuDetail = "HYBRID CPU: efficiency classes $($cpu.Classes -join ','); P-core logical processors $($cpu.PCoreLPs -join ',') -> QEMU affinity mask 0x$('{0:X}' -f $cpu.Mask)"
    } else {
        $cpuDetail = "non-hybrid CPU ($($cpu.LogicalCount) logical processors, single efficiency class): no pinning"
    }
    $cpus = $VmCpus
    if ($cpus -eq 0) { $cpus = [Math]::Min(4, $cpu.PCount) }
    $script:VmCpuCount = $cpus
    $cpuOk = $cpus -ge 1 -and $cpus -le $cpu.PCount
    if ($cpuOk) { $cpuDetail += "; VM vCPUs: $cpus" } else { $cpuDetail = New-SetupError -Attempted 'Choosing the VM vCPU count' -Failed "-VmCpus $VmCpus exceeds the $($cpu.PCount) usable (P-core) logical processors." -Fix "Pass -VmCpus $([Math]::Min(4, $cpu.PCount)) or less (0 = auto)." }
    Add-PreflightResult 'CPU topology' $cpuOk $cpuDetail

    # Optional user-supplied hMailServer installer
    if ($HMailServerInstaller) {
        $hp = Get-HMailInstallerPath
        if (-not (Test-Path -LiteralPath $hp -PathType Leaf)) {
            Add-PreflightResult 'hMailServer installer' $false (New-SetupError -Attempted "Checking -HMailServerInstaller '$hp'" -Failed 'File not found.' -Fix 'Pass the path of the downloaded hMailServer 5.6.8 .exe.')
        } elseif (-not (Test-PeFile $hp)) {
            Add-PreflightResult 'hMailServer installer' $false (New-SetupError -Attempted "Checking -HMailServerInstaller '$hp'" -Failed "The file does not start with 'MZ' - not a Windows executable (hmailserver.com's Cloudflare challenge saves an HTML page under the .exe name)." -Fix "Download hMailServer 5.6.8 in a real browser from $HMailBrowserUrl and pass that file.")
        } else {
            Add-PreflightResult 'hMailServer installer' $true "$hp (SHA256 $(Get-Sha256Hex $hp))"
        }
    }

    $fails = @($script:PreflightResults | Where-Object { $_.Status -eq 'FAIL' })
    return ($fails.Count -eq 0)
}

# =====================================================================================
# STAGES
# =====================================================================================
function Invoke-StageDownload {
    New-Item -ItemType Directory -Path $DownloadsDir -Force | Out-Null
    $info = Get-RemoteFileInfo -Url $ServerIsoUrl
    Write-Log "Windows Server 2022 evaluation ISO: $($info.Length) bytes at $($info.FinalUrl)"
    $need = $true
    if (Test-Path -LiteralPath $ServerIsoPath -PathType Leaf) {
        $have = (Get-Item -LiteralPath $ServerIsoPath).Length
        if ($have -eq $info.Length) { Write-Log "$ServerIsoPath already present with the expected size ($have bytes) - not downloading" 'OK'; $need = $false }
        else { Write-Log "$ServerIsoPath is $have bytes, server says $($info.Length) - deleting and downloading again" 'WARN'; Remove-Item -LiteralPath $ServerIsoPath -Force }
    }
    if ($need) { Invoke-BitsDownload -Url $info.FinalUrl -Destination $ServerIsoPath -ExpectedBytes $info.Length -Name 'Windows Server 2022 evaluation ISO' }

    if ($HMailServerInstaller) {
        Write-Log "hMailServer: using -HMailServerInstaller $(Get-HMailInstallerPath) (validated in preflight); not downloading"
    } else {
        $hm = Join-Path $DownloadsDir $HMailFileName
        if ((Test-Path -LiteralPath $hm -PathType Leaf) -and (Get-Sha256Hex $hm) -eq $HMailSha256) {
            Write-Log "$hm already present with the expected SHA256 - not downloading" 'OK'
        } else {
            if (Test-Path -LiteralPath $hm) { Write-Log "$hm exists but does not match - deleting and downloading again" 'WARN'; Remove-Item -LiteralPath $hm -Force }
            Write-Log "Downloading hMailServer 5.6.8 (build 2574) from $HMailUrl"
            [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
            $oldPp = $ProgressPreference
            $ProgressPreference = 'SilentlyContinue'   # IWR progress rendering is extremely slow on PS 5.1; errors still throw
            try { Invoke-WebRequest -Uri $HMailUrl -OutFile "$hm.partial" -UseBasicParsing } finally { $ProgressPreference = $oldPp }
            $size = (Get-Item -LiteralPath "$hm.partial").Length
            $sha = Get-Sha256Hex "$hm.partial"
            if ($size -ne $HMailSize -or $sha -ne $HMailSha256) {
                throw (New-SetupError -Attempted "Downloading $HMailUrl" -Failed "Got $size bytes / SHA256 $sha, expected $HMailSize bytes / $HMailSha256." -Fix "Download hMailServer 5.6.8 in a browser from $HMailBrowserUrl and re-run with -HMailServerInstaller <path>.")
            }
            Move-Item -LiteralPath "$hm.partial" -Destination $hm
            Assert-PeFile -Path $hm -What 'downloaded hMailServer installer'
            Write-Log "hMailServer installer downloaded and verified (size + SHA256)" 'OK'
        }
    }
}

function Invoke-StageSshKey {
    foreach ($f in @($KeyPath, $PubKeyPath)) {
        if (Test-Path -LiteralPath $f) { Write-Log "Removing key file from an earlier incomplete attempt: $f" 'WARN'; Remove-Item -LiteralPath $f -Force }
    }
    [void](Invoke-Native -FilePath $SshKeygenExe -Arguments @('-q', '-t', 'ed25519', '-N', '', '-C', 'BLACKTEAM-lab-management-key', '-f', $KeyPath) -Description 'Generate lab SSH key (ed25519, no passphrase)')
    foreach ($f in @($KeyPath, $PubKeyPath)) {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw (New-SetupError -Attempted 'ssh-keygen' -Failed "$f was not created." -Fix 'Check the ssh-keygen output in the log.') }
    }
    # OpenSSH refuses private keys readable by other users: owner + SYSTEM + Administrators only.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    [void](Invoke-Native -FilePath (Join-Path $env:SystemRoot 'System32\icacls.exe') -Arguments @($KeyPath, '/inheritance:r', '/grant:r', "${me}:F", '/grant:r', '*S-1-5-18:F', '/grant:r', '*S-1-5-32-544:F') -Description 'Restrict private key ACL')
    if (Test-Path -LiteralPath $KnownHostsPath) { Remove-Item -LiteralPath $KnownHostsPath -Force; Write-Log "Removed old $KnownHostsPath" }
    Write-Log "SSH key generated: $KeyPath (+ .pub). It never leaves WorkDir except the public half on the config ISO." 'OK'
}

function Invoke-StageConfigIso {
    if (-not (Test-Path -LiteralPath $PubKeyPath -PathType Leaf)) { throw (New-SetupError -Attempted 'Building the config ISO' -Failed "$PubKeyPath is missing." -Fix 'Re-run with -FromStage sshkey.') }
    if (Test-Path -LiteralPath $ConfigStaging) { Remove-Item -LiteralPath $ConfigStaging -Recurse -Force }
    if (Test-Path -LiteralPath $ConfigIsoPath) { Remove-Item -LiteralPath $ConfigIsoPath -Force }
    New-Item -ItemType Directory -Path (Join-Path $ConfigStaging 'setup') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $ConfigStaging 'repo') -Force | Out-Null

    # autounattend.xml with the password templated in
    $token = '@@ADMIN_PASSWORD@@'
    $xmlText = [System.IO.File]::ReadAllText((Join-Path $ScriptDir 'autounattend.xml'))
    $count = ([regex]::Matches($xmlText, [regex]::Escape($token))).Count
    if ($count -ne 2) { throw (New-SetupError -Attempted 'Templating autounattend.xml' -Failed "Expected 2 occurrences of $token (AdministratorPassword + AutoLogon), found $count." -Fix 'Restore VM_setup\autounattend.xml from git.') }
    $xmlText = $xmlText.Replace($token, [System.Security.SecurityElement]::Escape($AdminPassword))
    # Guest time zone = host time zone: QEMU runs with -rtc base=localtime, so the guest clock is
    # only right when the guest interprets the RTC in the same zone as the host.
    $tzToken = '@@TIMEZONE@@'
    $tzCount = ([regex]::Matches($xmlText, [regex]::Escape($tzToken))).Count
    if ($tzCount -ne 1) { throw (New-SetupError -Attempted 'Templating autounattend.xml' -Failed "Expected 1 occurrence of $tzToken (specialize/TimeZone), found $tzCount." -Fix 'Restore VM_setuputounattend.xml from git.') }
    $hostTz = [System.TimeZoneInfo]::Local.Id
    $xmlText = $xmlText.Replace($tzToken, [System.Security.SecurityElement]::Escape($hostTz))
    Write-Log "autounattend.xml: guest time zone set to the host's ('$hostTz')"
    $doc = New-Object System.Xml.XmlDocument
    $doc.LoadXml($xmlText)
    $ns = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
    $ns.AddNamespace('u', 'urn:schemas-microsoft-com:unattend')
    $vals = @($doc.SelectNodes('//u:AdministratorPassword/u:Value | //u:AutoLogon/u:Password/u:Value', $ns))
    if ($vals.Count -ne 2 -or @($vals | Where-Object { $_.InnerText -ne $AdminPassword }).Count -ne 0) {
        throw (New-SetupError -Attempted 'Verifying the templated autounattend.xml' -Failed "Password nodes found: $($vals.Count); values do not all equal -AdminPassword." -Fix 'Restore VM_setup\autounattend.xml from git.')
    }
    [System.IO.File]::WriteAllText((Join-Path $ConfigStaging 'autounattend.xml'), $xmlText, $script:Utf8NoBom)
    Copy-Item -LiteralPath (Join-Path $ScriptDir 'setup\FirstLogon.ps1') -Destination (Join-Path $ConfigStaging 'setup\FirstLogon.ps1')
    Copy-Item -LiteralPath $PubKeyPath -Destination (Join-Path $ConfigStaging 'setup\lab_key.pub')
    Copy-RepoTo -Destination (Join-Path $ConfigStaging 'repo')

    $staged = @(Get-ChildItem -LiteralPath $ConfigStaging -Recurse -File)
    Write-Log "Config ISO staging: $($staged.Count) files in $ConfigStaging"
    $iso = New-IsoFromFolder -SourceDir $ConfigStaging -IsoPath $ConfigIsoPath -VolumeName 'BBCONFIG'
    if ($iso.FileCount -ne $staged.Count) {
        throw (New-SetupError -Attempted "Building $ConfigIsoPath with IMAPI2" -Failed "ISO has $($iso.FileCount) files, staging has $($staged.Count)." -Fix 'Check for file names IMAPI2 cannot represent (Joliet: 64 chars).')
    }
    Remove-Item -LiteralPath $ConfigStaging -Recurse -Force   # contains the plaintext password
    Set-StateValue -Name 'AdminPasswordSha256' -Value (Get-StringSha256 $AdminPassword)
    Write-Log "Config ISO built: $ConfigIsoPath ($($iso.Bytes) bytes, $($iso.FileCount) files, $($iso.DirectoryCount) dirs)" 'OK'
}

function Get-StringSha256 {
    param([string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return (-join ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text)) | ForEach-Object { $_.ToString('x2') })) } finally { $sha.Dispose() }
}

$ProbeFirstLogon = 'if (Test-Path C:\FirstLogon.failed) { Get-Content C:\FirstLogon.failed; exit 77 }; if (Test-Path C:\FirstLogon.done) { hostname; exit 0 }; exit 1'
$ProbeHostname   = 'hostname; exit 0'
# Inline (no file in the guest): the finalize stage deletes C:\BBSetup, and -StartVm boots that lab.
# AD Web Services can take minutes after boot; an error means "not ready yet" (exit 1).
$ProbeDomain     = ('try { Import-Module ActiveDirectory -ErrorAction Stop; $d = Get-ADDomain -ErrorAction Stop } catch { ''Get-ADDomain not ready: '' + $_.Exception.Message; exit 1 }; ' +
                    'if ($d.DNSRoot -ne ''@@DOMAIN@@'') { ''Get-ADDomain DNSRoot is '' + $d.DNSRoot + '', expected @@DOMAIN@@''; exit 77 }; ''DNSRoot='' + $d.DNSRoot + '' PDC='' + $d.PDCEmulator; exit 0').Replace('@@DOMAIN@@', $DomainName)

function Invoke-StageInstallOs {
    Assert-QemuStopped
    if (Test-Path -LiteralPath $DiskPath) { Write-Log "Deleting $DiskPath from an earlier incomplete install" 'WARN'; Remove-Item -LiteralPath $DiskPath -Force }
    if (Test-Path -LiteralPath $KnownHostsPath) { Remove-Item -LiteralPath $KnownHostsPath -Force; Write-Log "Removed $KnownHostsPath (new disk = new guest host key)" }
    [void](Invoke-Native -FilePath $QemuImgExe -Arguments @('create', '-f', 'qcow2', $DiskPath, "${DiskSizeGB}G") -Description "Create ${DiskSizeGB}G qcow2 disk")
    Start-LabVm -InstallBoot
    Write-Log "Unattended Windows Server 2022 install running (several guest reboots -> cold restarts are expected)" 'STEP'
    [void](Wait-ForGuest -Probe $ProbeFirstLogon -TimeoutMinutes $InstallTimeoutMinutes -Purpose 'Windows install + FirstLogon.ps1 (OpenSSH, repo copy)')
    Stop-LabVm
    New-DiskSnapshot -Name $StageSnapshot['install-os']
}

function Invoke-StagePromoteDc {
    Copy-GuestScripts
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($AdminPassword))
    Invoke-GuestScript -GuestPath "$GuestScriptDir\Guest-PromoteDC.ps1" -Arguments "-DomainName $DomainName -SafeModePasswordB64 $b64" -Description 'Install AD DS + Install-ADDSForest' -Redact @($b64)
    Stop-LabVm
    Start-LabVm
    [void](Wait-ForGuest -Probe $ProbeDomain -TimeoutMinutes $BootTimeoutMinutes -Purpose "first boot as domain controller ((Get-ADDomain).DNSRoot = $DomainName)")
}

function Invoke-StagePrereqs {
    Invoke-GuestScript -GuestPath "$GuestScriptDir\Guest-Prereqs.ps1" -Description 'Defender RT off, Enterprise Root CA, NuGet + DSInternals, .NET 3.5'
}

function Invoke-StageBadderBlood {
    Invoke-GuestScript -GuestPath 'C:\BadderBlood\Invoke-BadderBlood.ps1' -Arguments '-NonInteractive' -Description 'Invoke-BadderBlood.ps1 -NonInteractive (~40 min, includes the answer key)'
    $r = Invoke-Guest -Command "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $GuestScriptDir\Guest-Probe.ps1 -Check AnswerKey; exit `$LASTEXITCODE" -TimeoutSeconds 120
    if ($r.ExitCode -ne 0) {
        throw (New-SetupError -Attempted 'Locating the answer key in the guest' -Failed "Invoke-BadderBlood exited 0 but: $($r.StdOut.Trim()) $($r.StdErr.Trim())" -Fix 'Check the BadderBlood output in the log.')
    }
    Set-StateValue -Name 'AnswerKeyPath' -Value $r.StdOut.Trim()
    Write-Log "Answer key generated in the guest: $($r.StdOut.Trim())" 'OK'
}

function Invoke-StageServices {
    # Order matters: BadSQL reads what BadFS and BadIIS created, so it must be last.
    Invoke-GuestScript -GuestPath 'C:\ADServices\BadFS.ps1' -Description 'BadFS.ps1 (file share)'
    Invoke-GuestScript -GuestPath 'C:\ADServices\BadIIS.ps1' -Description 'BadIIS.ps1 (web site)'
    Invoke-GuestScript -GuestPath 'C:\ADServices\BadSQL.ps1' -Arguments '-NonInteractive' -Description 'BadSQL.ps1 -NonInteractive (SQL Server Express)'
}

function Invoke-StageMail {
    $inst = Get-HMailInstallerPath
    if (-not (Test-Path -LiteralPath $inst -PathType Leaf)) {
        throw (New-SetupError -Attempted 'Locating the hMailServer installer' -Failed "$inst does not exist." -Fix "Re-run with -FromStage download, or download hMailServer 5.6.8 in a browser from $HMailBrowserUrl and pass -HMailServerInstaller <path>.")
    }
    Assert-PeFile -Path $inst -What 'hMailServer installer'
    Copy-ToGuest -LocalPath $inst -RemoteName 'hMailServer-setup.exe'
    Invoke-GuestScript -GuestPath "$GuestScriptDir\Guest-InstallHMailServer.ps1" -Arguments "-InstallerPath $GuestScriptDir\hMailServer-setup.exe" -Description 'hMailServer silent install + admin password + COM verify'
}

function Invoke-StageSimulator {
    Invoke-GuestScript -GuestPath 'C:\Simulator\Invoke-ContinuousActivitySimulator.ps1' -Arguments "-NonInteractive -LabSubnet $LabSubnet" -Description "Invoke-ContinuousActivitySimulator.ps1 -NonInteractive -LabSubnet $LabSubnet"
}

function Invoke-StageLabNet {
    $ip = Get-LabIp $LabNet.DcSlot
    $mac = (Get-LabMac $LabNet.DcSlot) -replace ':', '-'
    Invoke-GuestScript -GuestPath "$GuestScriptDir\Guest-LabNetwork.ps1" -Arguments "-LabIp $ip -PrefixLength $($LabNet.PrefixLength) -LabMac $mac -DomainName $DomainName" -Description "Lab network: DC01 = $ip on the shared lab segment, the only address it publishes in DNS"
}

# ---- Simulator VM (stage simulator-vm) -------------------------------------------------------------
# Random per lab and kept only in WorkDir on this PC: students never get credentials for the simulator.
function Get-SimAdminPassword {
    if (Test-Path -LiteralPath $SimPasswordPath -PathType Leaf) {
        $pw = (Get-Content -LiteralPath $SimPasswordPath -TotalCount 1).Trim()
        if (@(Test-AdminPasswordComplexity $pw).Count -eq 0) { return $pw }
        throw (New-SetupError -Attempted "Reading $SimPasswordPath" -Failed 'The saved simulator VM password does not meet the Windows complexity rules.' -Fix "Delete $SimPasswordPath (a new one is generated) and re-run with -FromStage simulator-vm.")
    }
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $pick = { param([string]$Set) $b = New-Object byte[] 4; $rng.GetBytes($b); $Set[[int]([BitConverter]::ToUInt32($b, 0) % [uint32]$Set.Length)] }
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#%+-=?@^_')
    $all = -join $sets
    $chars = @(foreach ($s in $sets) { & $pick $s }) + @(1..16 | ForEach-Object { & $pick $all })
    $pw = -join ($chars | Sort-Object { & $pick '0123456789abcdef' })
    [IO.File]::WriteAllText($SimPasswordPath, $pw + "`r`n", (New-Object System.Text.ASCIIEncoding))
    Write-Log "Generated the simulator VM's Administrator password: $SimPasswordPath (instructor only)" 'OK'
    return $pw
}

# The simulator VM is a clone of the SBF Desktop template; build the template first if it is missing.
function Assert-DesktopTemplate {
    if (Test-Path -LiteralPath $TemplatePath -PathType Leaf) {
        Write-Log ('SBF Desktop template: {0} ({1:N2} GB)' -f $TemplatePath, ((Get-Item -LiteralPath $TemplatePath).Length / 1GB))
        return
    }
    Write-Log "The SBF Desktop template ($TemplatePath) does not exist yet: building it now with $TemplateBuilder (about 90 minutes; its own log is $(Join-Path (Split-Path $TemplatePath) 'build.log'))" 'STEP'
    $r = Invoke-Native -FilePath (Join-Path $PSHOME 'powershell.exe') -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $TemplateBuilder, '-WorkDir', $WorkDir) `
        -Description 'Build the SBF Desktop template' -TimeoutSeconds (300 * 60) -Stream -StreamPrefix '[template] ' -NoThrow
    if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $TemplatePath -PathType Leaf)) {
        throw (New-SetupError -Attempted "Building the SBF Desktop template ($TemplateBuilder)" -Failed "Exit code $($r.ExitCode); $TemplatePath $(if (Test-Path -LiteralPath $TemplatePath) { 'exists' } else { 'was not created' }). Last output:`r`n$(Get-TextTail ($r.StdOut + "`r`n" + $r.StdErr) 30)" -Fix "See $(Join-Path (Split-Path $TemplatePath) 'build.log'); fix the cause and re-run (the builder resumes with -FromStep, see VM_setup\desktop\README.md).")
    }
}

function Copy-FromGuest {
    param([Parameter(Mandatory = $true)][string]$RemotePath, [Parameter(Mandatory = $true)][string]$LocalPath)
    if ($RemotePath -match '[\s"'']') { throw "Internal error: remote path must not contain spaces or quotes: $RemotePath" }
    $scpArgs = (Get-SshOptions) + @('-P', [string]$SshPort, "$GuestUser@127.0.0.1:$($RemotePath -replace '\\', '/')", $LocalPath)
    [void](Invoke-Native -FilePath $ScpExe -Arguments $scpArgs -Description "scp $RemotePath from guest" -TimeoutSeconds 900)
    if (-not (Test-Path -LiteralPath $LocalPath -PathType Leaf)) {
        throw (New-SetupError -Attempted "scp guest $RemotePath -> $LocalPath" -Failed 'scp exited 0 but the file is not there.' -Fix "Check that $RemotePath exists in the guest.")
    }
    Write-Log "Copied guest $RemotePath -> $LocalPath ($((Get-Item -LiteralPath $LocalPath).Length) bytes)"
}

# C:\Simulator for the simulator VM: runtime scripts from the repo, generated data from DC01 (active VM).
# The zip holds every lab user's password: it is deleted as soon as it is in the simulator VM.
function New-SimulatorBundle {
    $dir = Join-Path $TmpDir 'simulator-bundle'
    $zip = Join-Path $TmpDir 'simulator-bundle.zip'
    foreach ($p in $dir, $zip) { if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force } }
    New-Item -ItemType Directory -Path $dir | Out-Null
    foreach ($f in @($SimGenerators | ForEach-Object { "$_.ps1" }) + @('Rules_of_Engagement.txt')) {
        Copy-Item -LiteralPath (Join-Path $RepoRoot "Simulator\$f") -Destination $dir
    }
    Copy-Item -LiteralPath (Join-Path $ScriptDir 'simulator-vm\Start-SimulatorLoop.ps1') -Destination $dir
    foreach ($f in 'credentials.json', 'all_user_passwords.csv') { Copy-FromGuest -RemotePath "C:\Simulator\$f" -LocalPath (Join-Path $dir $f) }

    # The answer key leaves DC01 (the finalize stage deletes it there): it goes to the simulator VM
    # (C:\BLACKTEAM\AnswerKey) and stays in WorkDir\answer-key on this PC for the instructor.
    $st = Read-State
    if (-not $st.Values.ContainsKey('AnswerKeyPath')) { throw (New-SetupError -Attempted 'Collecting the answer key for the simulator VM' -Failed 'state.txt has no AnswerKeyPath (the badderblood stage records it).' -Fix 'Re-run from the badderblood stage.') }
    $ak = $st.Values['AnswerKeyPath']
    $akName = Split-Path -Leaf $ak
    $r = Invoke-Guest -Command "Compress-Archive -Path $ak -DestinationPath $GuestScriptDir\answerkey.zip -Force; exit 0" -TimeoutSeconds 300
    if ($r.ExitCode -ne 0) { throw (New-SetupError -Attempted "Zipping the answer key $ak on DC01" -Failed "ssh exit $($r.ExitCode): $($r.StdOut) $($r.StdErr)" -Fix 'Check that the folder exists on DC01.') }
    $hostAk = Join-Path $WorkDir 'answer-key'
    New-Item -ItemType Directory -Force -Path $hostAk | Out-Null
    $akZip = Join-Path $hostAk "$akName.zip"
    Copy-FromGuest -RemotePath "$GuestScriptDir\answerkey.zip" -LocalPath $akZip
    Expand-Archive -LiteralPath $akZip -DestinationPath (Join-Path $dir 'AnswerKey')
    Write-Log "Answer key $akName -> $akZip (instructor copy) and into the simulator VM bundle" 'OK'
    Compress-Archive -Path (Join-Path $dir '*') -DestinationPath $zip
    Remove-Item -LiteralPath $dir -Recurse -Force
    return $zip
}

function New-SimConfigIso {
    param([Parameter(Mandatory = $true)][string]$Password)
    $stage = Join-Path $TmpDir 'sim-config'
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    if (Test-Path -LiteralPath $SimConfigIsoPath) { Remove-Item -LiteralPath $SimConfigIsoPath -Force }
    New-Item -ItemType Directory -Path $stage | Out-Null
    $xml = [IO.File]::ReadAllText((Join-Path $ScriptDir 'desktop\unattend-clone-template.xml'))
    $xml = $xml.Replace('@@COMPUTERNAME@@', $SimComputerName).Replace('@@ADMIN_PASSWORD@@', [Security.SecurityElement]::Escape($Password)).Replace('@@TIMEZONE@@', [Security.SecurityElement]::Escape([TimeZoneInfo]::Local.Id)).Replace('@@AUTOLOGON@@', '')
    if ($xml -match '@@\w+@@') { throw (New-SetupError -Attempted 'Templating desktop\unattend-clone-template.xml' -Failed "Unreplaced placeholder $($Matches[0])." -Fix 'Restore the file from git.') }
    # unattend.xml, NOT autounattend.xml: see the header of unattend-clone-template.xml
    [IO.File]::WriteAllText((Join-Path $stage 'unattend.xml'), $xml, $script:Utf8NoBom)
    [void](New-IsoFromFolder -SourceDir $stage -IsoPath $SimConfigIsoPath -VolumeName 'SBFSIM')
    Remove-Item -LiteralPath $stage -Recurse -Force
}

# Last line of each generator's own log in the simulator VM (active VM), for the live log.
$SimStatusCommand = "foreach (`$g in '" + (($SimGenerators | ForEach-Object { $_ -replace '^Invoke-', '' }) -join "','") + "') { `$f = Get-ChildItem C:\Simulator\Logs -Filter (`$g + '*.log') -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1; if (`$f) { `$g + ': ' + (Get-Content -LiteralPath `$f.FullName -Tail 1) } else { `$g + ': (no log yet)' } }"
$SimProbeRunning  = "`$t = @(Get-ScheduledTask -TaskPath '\BLACKTEAM\' -ErrorAction SilentlyContinue | Where-Object { `$_.State -eq 'Running' }); if (`$t.Count -eq $($SimGenerators.Count)) { 'generator tasks running: ' + `$t.Count; exit 0 }; exit 1"

function Invoke-StageSimulatorVm {
    # DC01 is up (Invoke-GuestStage reverted it to lab-network and booted it).
    $dcIp = Get-LabIp $LabNet.DcSlot
    $simIp = Get-LabIp $LabNet.SimSlot
    Invoke-GuestScript -GuestPath "$GuestScriptDir\Guest-SimulatorDcPrep.ps1" -Arguments "-DcLabIp $dcIp -LabSubnet $LabSubnet" -Description "Simulator VM, DC01 side: credentials.json hosts -> $dcIp, hMailServer relay range $LabSubnet, SMTP firewall rule, unlock delegation, home folder owners"
    Invoke-GuestScript -GuestPath "$GuestScriptDir\Guest-BlackTeamLabels.ps1" -Description 'BLACKTEAM labels on DC01 (management NIC, OpenSSH, lab key, simulation tasks)'
    $zip = New-SimulatorBundle

    Use-Vm sim
    if (@(Get-OurQemuProcesses).Count -gt 0) { Stop-QemuProcess -Why 'simulator VM left over from an earlier attempt' }
    if (Test-Path -LiteralPath $SimDiskPath) { Remove-Item -LiteralPath $SimDiskPath -Force }
    [void](Invoke-Native -FilePath $QemuImgExe -Arguments @('convert', '-O', 'qcow2', $TemplatePath, $SimDiskPath) -Description "Simulator VM disk: standalone copy of the SBF Desktop template" -TimeoutSeconds 1800)
    New-SimConfigIso -Password (Get-SimAdminPassword)
    if (Test-Path -LiteralPath $KnownHostsPath) { Remove-Item -LiteralPath $KnownHostsPath -Force }
    $script:Vms.sim.Cdroms = @($SimConfigIsoPath)
    Start-LabVm
    $probe = "`$n = hostname; if (`$n -eq '$SimComputerName') { `$n; exit 0 }; if (Select-String -Path C:\Windows\Panther\setupact.log -Pattern 'No unattend file was present' -SimpleMatch -Quiet) { 'the answer file on the config ISO was NOT applied; host name is ' + `$n; exit 77 }; exit 1"
    [void](Wait-ForGuest -Probe $probe -TimeoutMinutes $BootTimeoutMinutes -Purpose "simulator VM first boot as $SimComputerName (specialize + OOBE of the template clone)")
    Copy-ToGuest -LocalPath (Join-Path $ScriptDir 'simulator-vm\Guest-SimulatorVm.ps1') -RemoteName 'Guest-SimulatorVm.ps1'
    Copy-ToGuest -LocalPath (Join-Path $ScriptDir 'guest\Guest-BlackTeamLabels.ps1') -RemoteName 'Guest-BlackTeamLabels.ps1'
    Copy-ToGuest -LocalPath $zip -RemoteName 'simulator-bundle.zip'
    Remove-Item -LiteralPath $zip -Force

    # Baseline on DC01 right before the generators start, so the check counts only their effects
    Use-Vm dc
    Invoke-GuestScript -GuestPath "$GuestScriptDir\Guest-SimulatorVerify.ps1" -Arguments '-Mode Baseline' -Description 'Simulator check: baseline counts on DC01'
    Use-Vm sim
    $mac = (Get-LabMac $LabNet.SimSlot) -replace ':', '-'
    Invoke-GuestScript -GuestPath "$GuestScriptDir\Guest-SimulatorVm.ps1" -Arguments "-LabIp $simIp -PrefixLength $($LabNet.PrefixLength) -LabMac $mac -DcIp $dcIp" -Description "Simulator VM: $simIp on the lab network, inbound from the lab blocked, generators installed and started"
    Invoke-GuestScript -GuestPath "$GuestScriptDir\Guest-BlackTeamLabels.ps1" -Description 'BLACKTEAM labels on the simulator VM (management NIC, OpenSSH, lab key)'

    # Verify by effect: every generator must leave its trace on DC01
    Write-Log "Verifying the simulator by its effects on DC01: checking every 60 s for up to $SimVerifyMinutes min" 'STEP'
    $deadline = (Get-Date).AddMinutes($SimVerifyMinutes)
    while ($true) {
        Start-Sleep -Seconds 60
        Use-Vm sim
        $s = Invoke-Guest -Command $SimStatusCommand -TimeoutSeconds 120 -Quiet -TimeoutIsResult
        foreach ($l in @($s.StdOut -split "`r?`n" | Where-Object { $_.Trim() })) { Write-Log "  [sim] $($l.Trim().Substring(0, [Math]::Min(220, $l.Trim().Length)))" }
        Use-Vm dc
        $r = Invoke-Guest -Command "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $GuestScriptDir\Guest-SimulatorVerify.ps1 -Mode Check -SimIp $simIp; exit `$LASTEXITCODE" -TimeoutSeconds 300 -Quiet -TimeoutIsResult
        foreach ($l in @($r.StdOut -split "`r?`n" | Where-Object { $_.Trim() })) { Write-Log "  $($l.Trim())" }
        if ($r.ExitCode -eq 0) { Write-Log 'Simulator verified: every generator left evidence on DC01' 'OK'; break }
        if ($r.ExitCode -eq 2) { throw (New-SetupError -Attempted 'Checking the simulator effects on DC01 (Guest-SimulatorVerify.ps1)' -Failed (Get-TextTail ($r.StdOut + $r.StdErr) 10) -Fix 'Fix the check error shown, then re-run (-FromStage simulator-vm).') }
        if ((Get-Date) -gt $deadline) {
            Use-Vm sim
            $logs = Invoke-Guest -Command 'Get-ChildItem C:\Simulator\Logs -Filter *.log | ForEach-Object { ''=== '' + $_.Name; Get-Content -LiteralPath $_.FullName -Tail 8 }' -TimeoutSeconds 120 -Quiet -TimeoutIsResult
            throw (New-SetupError -Attempted "Verifying the simulator VM's generators by their effects on DC01" -Failed "After $SimVerifyMinutes min:`r`n$(Get-TextTail $r.StdOut 6)`r`nSimulator logs:`r`n$(Get-TextTail $logs.StdOut 60)" -Fix "Both VMs are left running: read C:\Simulator\Logs in the simulator VM (ssh -p $SimSshPort) for the failing generator, fix it, then re-run (-FromStage simulator-vm).")
        }
    }

    Use-Vm sim
    Stop-LabVm
    $script:Vms.sim.Cdroms = @()
    New-DiskSnapshot -Name $StageSnapshot['simulator-vm']
    Use-Vm dc
}

# Last stage: removes what the build left on DC01 that students (Domain Admins) could read - the answer
# key, the scripts that create every weakness, the user password list, C:\BBSetup itself - and fixes
# what must survive a reboot (SQL on TCP 1433, the lab NIC's firewall profile). See Guest-Finalize.ps1.
function Invoke-StageFinalize {
    # The student-visible IT docs (BadIIS /about and /it_docs/network) were written during the services
    # stage, before the lab network existed, with DC01's management address. Republish their network
    # facts from the lab segment only (ADServices\Publish-ITDocs.ps1; re-run whenever student-visible
    # infrastructure changes).
    Copy-ToGuest -LocalPath (Join-Path $RepoRoot 'ADServices\Publish-ITDocs.ps1') -RemoteName 'Publish-ITDocs.ps1'
    Invoke-GuestScript -GuestPath "$GuestScriptDir\Publish-ITDocs.ps1" -Arguments "-Subnets $LabSubnet" -Description "IT docs: network facts from the lab segment $LabSubnet only"
    Invoke-GuestScript -GuestPath "$GuestScriptDir\Guest-Finalize.ps1" -Description 'Finalize DC01 for students: remove build leftovers and answer-key material, SQL on TCP 1433, NLA after AD DS'
}

# Boots the simulator VM (after DC01: its generators need the DC) and waits until every generator task
# runs. Does nothing before the simulator-vm stage has built it.
function Start-SimulatorVm {
    if (-not (Read-State).Complete.ContainsKey('simulator-vm') -or -not (Test-Path -LiteralPath $SimDiskPath -PathType Leaf)) { return }
    Use-Vm sim
    try {
        $running = @(Get-OurQemuProcesses)
        if ($running.Count -gt 0) {
            $script:QemuProc = Get-Process -Id ([int]$running[0].ProcessId)
            Write-Log "The simulator VM is already running (QEMU PID $($running[0].ProcessId))." 'OK'
            return
        }
        Start-LabVm
        [void](Wait-ForGuest -Probe $SimProbeRunning -TimeoutMinutes $BootTimeoutMinutes -Purpose 'simulator VM boot (all generator tasks running)')
    } finally { Use-Vm dc }
}

function Sync-RepoToGuest {
    $tmp = Join-Path $TmpDir 'repo-sync'
    $zip = Join-Path $TmpDir 'repo-sync.zip'
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    New-Item -ItemType Directory -Path $tmp | Out-Null
    Copy-RepoTo -Destination $tmp
    foreach ($g in $GuestWrittenRepoFiles) {
        $p = Join-Path $tmp $g
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            Remove-Item -LiteralPath $p -Force
            Write-Log "-SyncRepo: $g not synced (the guest's copy is written by the deployment and is kept)" 'INFO'
        }
    }
    Compress-Archive -Path (Join-Path $tmp '*') -DestinationPath $zip
    Copy-ToGuest -LocalPath $zip -RemoteName 'repo-sync.zip'
    $r = Invoke-Guest -Command "Expand-Archive -LiteralPath $GuestScriptDir\repo-sync.zip -DestinationPath C:\ -Force; Get-ChildItem -LiteralPath C:\BadderBlood,C:\content,C:\ADServices,C:\Simulator,C:\tests -Recurse -File | Unblock-File; exit 0" -TimeoutSeconds 600
    if ($r.ExitCode -ne 0) { throw (New-SetupError -Attempted '-SyncRepo: expanding the repo zip in the guest' -Failed "ssh exit $($r.ExitCode): $($r.StdOut) $($r.StdErr)" -Fix 'Check the guest; re-run.') }
    Remove-Item -LiteralPath $tmp -Recurse -Force
    Remove-Item -LiteralPath $zip -Force
    Write-Log "-SyncRepo: current repo folders copied over the guest's C:\ copies" 'OK'
    $script:RepoSynced = $true
}

# Common frame for guest stages after install-os: revert, boot, run, power off, snapshot.
function Invoke-GuestStage {
    param([string]$Stage, [scriptblock]$Body)
    $idx = [array]::IndexOf($AllStages, $Stage)
    $prevSnap = $StageSnapshot[$AllStages[$idx - 1]]
    Restore-DiskSnapshot -Name $prevSnap
    Start-LabVm
    if ($Stage -eq 'promote-dc') {
        [void](Wait-ForGuest -Probe $ProbeHostname -TimeoutMinutes $BootTimeoutMinutes -Purpose 'boot (SSH reachable)')
    } else {
        [void](Wait-ForGuest -Probe $ProbeDomain -TimeoutMinutes $BootTimeoutMinutes -Purpose "boot as domain controller ((Get-ADDomain).DNSRoot = $DomainName)")
        Copy-GuestScripts
    }
    if ($SyncRepo -and -not $script:RepoSynced) { Sync-RepoToGuest }
    & $Body
    Stop-LabVm
    New-DiskSnapshot -Name $StageSnapshot[$Stage]
}

function Invoke-Stage {
    param([string]$Stage)
    $script:CurrentStage = $Stage
    $t0 = Get-Date
    Write-Log ('=' * 78) 'STEP'
    Write-Log "STAGE $([array]::IndexOf($AllStages, $Stage) + 1)/$($AllStages.Count): $Stage" 'STEP'
    Write-Log ('=' * 78) 'STEP'
    switch ($Stage) {
        'download'    { Invoke-StageDownload }
        'sshkey'      { Invoke-StageSshKey }
        'configiso'   { Invoke-StageConfigIso }
        'install-os'  { Invoke-StageInstallOs }
        'promote-dc'  { Invoke-GuestStage -Stage $Stage -Body { Invoke-StagePromoteDc } }
        'prereqs'     { Invoke-GuestStage -Stage $Stage -Body { Invoke-StagePrereqs } }
        'badderblood' { Invoke-GuestStage -Stage $Stage -Body { Invoke-StageBadderBlood } }
        'services'    { Invoke-GuestStage -Stage $Stage -Body { Invoke-StageServices } }
        'mail'        { Invoke-GuestStage -Stage $Stage -Body { Invoke-StageMail } }
        'simulator'   { Invoke-GuestStage -Stage $Stage -Body { Invoke-StageSimulator } }
        'labnet'      { Invoke-GuestStage -Stage $Stage -Body { Invoke-StageLabNet } }
        'simulator-vm' {
            Assert-DesktopTemplate     # before DC01 boots: building the template takes ~90 min
            Invoke-GuestStage -Stage $Stage -Body { Invoke-StageSimulatorVm }
        }
        'finalize'    { Invoke-GuestStage -Stage $Stage -Body { Invoke-StageFinalize } }
    }
    Set-StageComplete -Stage $Stage
    Write-Log ("Stage '{0}' took {1:N1} min" -f $Stage, ((Get-Date) - $t0).TotalMinutes) 'OK'
}

# =====================================================================================
# MAIN
# =====================================================================================
function Write-Summary {
    param([string[]]$Snapshots)
    $st = Read-State
    $total = 0
    if ($st.Values.ContainsKey('TotalColdRestarts')) { $total = $st.Values['TotalColdRestarts'] }
    $ak = '(unknown)'
    if ($st.Values.ContainsKey('AnswerKeyPath')) { $ak = $st.Values['AnswerKeyPath'] }
    $mins = [Math]::Round(((Get-Date) - $script:RunStart).TotalMinutes, 1)
    $lines = @(
        '',
        '==============================================================================',
        '  BADDERBLOOD LAB READY - Springfield Box Factory (spboxfactory.com) on DC01',
        '==============================================================================',
        "  SSH:   `"$SshExe`" -i `"$KeyPath`" -p $SshPort -o UserKnownHostsFile=`"$KnownHostsPath`" $GuestUser@127.0.0.1",
        "  RDP:   mstsc /v:localhost:$RdpPort    user: SPBOXFACTORY\$GuestUser   password: $AdminPassword",
        "  hMailServer admin password: MyP@ssw0rd123!",
        $(if ($st.Complete.ContainsKey('finalize')) { "  Answer key: $(Join-Path $WorkDir 'answer-key')\$(Split-Path -Leaf $ak).zip and on the simulator VM in C:\BLACKTEAM\AnswerKey (removed from DC01)" } else { "  Answer key (in the guest): $ak   (C:\content\AnswerKey_*)" }),
        "  Snapshots in $DiskPath :",
        "      $($Snapshots -join ', ')",
        "  Lab network: $($LabNet.Prefix).0/$($LabNet.PrefixLength) (switch '$($LabNet.SwitchName)' on 127.0.0.1, $LogsDir\labswitch.log); DC01 = $(Get-LabIp $LabNet.DcSlot)"
    )
    $resetTo = 'lab-network'
    if ($st.Complete.ContainsKey('simulator-vm') -and (Test-Path -LiteralPath $SimDiskPath -PathType Leaf)) {
        $resetTo = 'simulator-vm'
        $lines += @(
            "  Simulator VM: $SimComputerName = $(Get-LabIp $LabNet.SimSlot), workgroup, OUT OF SCOPE (all inbound from the lab network blocked)",
            "      instructor SSH: `"$SshExe`" -i `"$KeyPath`" -p $SimSshPort -o UserKnownHostsFile=`"$($script:Vms.sim.KnownHosts)`" $GuestUser@127.0.0.1",
            "      instructor RDP: mstsc /v:localhost:$SimRdpPort  user: $GuestUser  password: in $SimPasswordPath (never give it to students)",
            "      generators: tasks \BLACKTEAM\*, logs C:\Simulator\Logs, credentials C:\Simulator\credentials.json"
        )
    }
    if ($st.Complete.ContainsKey('finalize')) { $resetTo = $StageSnapshot['finalize'] }
    $lines += @(
        "  Reset:  Setup-BadderBloodLab.ps1 -StopVm ; Setup-BadderBloodLab.ps1 -RevertToSnapshot $resetTo ; Setup-BadderBloodLab.ps1 -StartVm",
        "  This run: $mins min, cold restarts this run: $($script:ColdRestarts), all runs: $total",
        "  Log: $LogFile   Screenshots: $ScreensDir",
        '=============================================================================='
    )
    foreach ($l in $lines) { Write-Log $l 'OK' }
}

function Main {
    if ($PreflightOnly) {
        $ok = Invoke-Preflight
        Write-Host ''
        $script:PreflightResults | Format-Table -AutoSize -Wrap Check, Status, @{ n = 'Detail'; e = { ($_.Detail -split "`r?`n" | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() }) -join ' ' } } | Out-String -Width 220 | Write-Host
        if ($ok) { Write-Host 'PREFLIGHT: all checks passed.' -ForegroundColor Green; return 0 }
        Write-Host 'PREFLIGHT: one or more checks FAILED (see above).' -ForegroundColor Red
        return 1
    }

    $modes = @(@([bool]$StartVm, [bool]$StopVm, [bool]$RevertToSnapshot, [bool]$FromStage) | Where-Object { $_ })
    if ($modes.Count -gt 1) { throw (New-SetupError -Attempted 'Parsing parameters' -Failed '-StartVm, -StopVm, -RevertToSnapshot and -FromStage are mutually exclusive.' -Fix 'Pass only one of them.') }

    foreach ($d in @($WorkDir, $LogsDir, $ScreensDir, $TmpDir)) { if (-not (Test-Path -LiteralPath $d -PathType Container)) { New-Item -ItemType Directory -Path $d -Force | Out-Null } }
    $script:LogReady = $true
    Write-Log ('#' * 78) 'STEP'
    Write-Log "BadderBlood lab setup started by $([Security.Principal.WindowsIdentity]::GetCurrent().Name) on $env:COMPUTERNAME" 'STEP'
    Write-Log "Repo: $RepoRoot   WorkDir: $WorkDir   Log: $LogFile"
    Write-Log "Parameters: VmMemoryGB=$VmMemoryGB VmCpus=$VmCpus DiskSizeGB=$DiskSizeGB SshPort=$SshPort RdpPort=$RdpPort MonitorPort=$MonitorPort FromStage=$FromStage SyncRepo=$SyncRepo AllowNonElevated=$AllowNonElevated StartVm=$StartVm StopVm=$StopVm RevertToSnapshot=$RevertToSnapshot HMailServerInstaller=$HMailServerInstaller AdminPassword=<$($AdminPassword.Length) chars>"

    [void](Invoke-Preflight)

    if ($StopVm) {
        $script:CurrentStage = 'stop-vm'
        foreach ($vm in 'sim', 'dc') {      # simulator first: its generators fail once DC01 is gone
            Use-Vm $vm
            $running = @(Get-OurQemuProcesses)
            if ($running.Count -eq 0) { Write-Log "$($script:Vms[$vm].Name) is not running." 'OK'; continue }
            $script:QemuProc = Get-Process -Id ([int]$running[0].ProcessId)
            Stop-LabVm
        }
        Use-Vm dc
        return 0
    }
    if ($RevertToSnapshot) {
        $script:CurrentStage = 'revert'
        $simDisk = Test-Path -LiteralPath $SimDiskPath -PathType Leaf
        if ($simDisk) { Use-Vm sim; Assert-QemuStopped; Use-Vm dc }
        Restore-DiskSnapshot -Name $RevertToSnapshot
        if ($simDisk) {
            # The simulator VM has one snapshot, taken by the simulator-vm stage; it matches DC01 from
            # that stage on (finalize only changes DC01).
            if ($RevertToSnapshot -in $StageSnapshot['simulator-vm'], $StageSnapshot['finalize']) {
                Use-Vm sim; Restore-DiskSnapshot -Name $StageSnapshot['simulator-vm']; Use-Vm dc
            } else {
                Write-Log "The simulator VM's disk ($SimDiskPath) was left as it is. DC01 is now at '$RevertToSnapshot', from before the simulator-vm stage: its settings for the simulator (credentials.json hosts, SMTP relay and firewall) are gone and the generators will fail. -FromStage simulator-vm rebuilds both." 'WARN'
            }
        }
        return 0
    }
    if ($StartVm) {
        $script:CurrentStage = 'start-vm'
        $running = @(Get-OurQemuProcesses)
        if ($running.Count -gt 0) {
            $script:QemuProc = Get-Process -Id ([int]$running[0].ProcessId)
            Write-Log "DC01 is already running (QEMU PID $($running[0].ProcessId)). Use -StopVm to shut the lab down." 'OK'
        } else {
            Start-LabVm
            $st = Read-State
            $probe = $ProbeHostname
            if ($st.Complete.ContainsKey('promote-dc')) { $probe = $ProbeDomain }
            [void](Wait-ForGuest -Probe $probe -TimeoutMinutes $BootTimeoutMinutes -Purpose 'boot (-StartVm)')
        }
        Start-SimulatorVm
        Write-Summary -Snapshots @('(run -StopVm before listing snapshots)')
        return 0
    }

    # Password consistency with the already-built config ISO / guest
    $st = Read-State
    $configDone = $st.Complete.ContainsKey('configiso') -and -not ($FromStage -and [array]::IndexOf($AllStages, $FromStage) -le [array]::IndexOf($AllStages, 'configiso'))
    if ($configDone -and $st.Values.ContainsKey('AdminPasswordSha256') -and $st.Values['AdminPasswordSha256'] -ne (Get-StringSha256 $AdminPassword)) {
        throw (New-SetupError -Attempted 'Resuming an existing build' -Failed 'The -AdminPassword given now differs from the one the guest was built with.' -Fix 'Pass the original -AdminPassword, or rebuild from scratch with -FromStage configiso.')
    }

    if ($FromStage) {
        $from = [array]::IndexOf($AllStages, $FromStage)
        Write-Log "-FromStage $FromStage : marking '$FromStage' and every later stage incomplete" 'WARN'
        if ($GuestStages -contains $FromStage -and $FromStage -ne 'install-os') {
            Assert-QemuStopped
            $prev = $StageSnapshot[$AllStages[$from - 1]]
            if (-not (Test-Path -LiteralPath $DiskPath -PathType Leaf)) { throw (New-SetupError -Attempted "-FromStage $FromStage" -Failed "$DiskPath does not exist." -Fix 'Run without -FromStage (or -FromStage install-os).') }
            if ((Get-DiskSnapshots) -notcontains $prev) { throw (New-SetupError -Attempted "-FromStage $FromStage" -Failed "It needs snapshot '$prev', which is not in $DiskPath." -Fix 'Use an earlier -FromStage.') }
        }
        for ($i = $from; $i -lt $AllStages.Count; $i++) { [void]$st.Complete.Remove($AllStages[$i]) }
        Write-State $st
    }

    $firstTodo = @($AllStages | Where-Object { -not (Read-State).Complete.ContainsKey($_) })
    if ($firstTodo.Count -gt 0) {
        foreach ($vm in 'sim', 'dc') {
            Use-Vm $vm
            $left = @(Get-OurQemuProcesses)
            if ($left.Count -gt 0) {
                Write-Log "$($script:Vms[$vm].Name) is running from an earlier run (PID $($left[0].ProcessId)); stopping it - the next stage reverts to its snapshot anyway." 'WARN'
                Stop-QemuProcess -Why 'earlier run; pipeline continuing from a snapshot'
            }
        }
        Use-Vm dc
    }

    foreach ($s in $AllStages) {
        $st = Read-State
        if ($st.Complete.ContainsKey($s)) { Write-Log "Stage '$s' already complete ($($st.Complete[$s])) - skipping"; continue }
        Invoke-Stage -Stage $s
    }

    $script:CurrentStage = 'final'
    $running = @(Get-OurQemuProcesses)
    $snaps = @()
    if ($running.Count -eq 0) {
        $snaps = @(Get-DiskSnapshots)
        Write-Log 'All stages complete. Booting the finished lab.' 'STEP'
        Start-LabVm
        [void](Wait-ForGuest -Probe $ProbeDomain -TimeoutMinutes $BootTimeoutMinutes -Purpose 'final boot of the finished lab')
    } else {
        $script:QemuProc = Get-Process -Id ([int]$running[0].ProcessId)
        $snaps = @('(VM running - stop it to list snapshots)')
        Write-Log "All stages complete; the lab VM is already running (PID $($running[0].ProcessId))." 'OK'
    }
    Start-SimulatorVm
    Write-Summary -Snapshots $snaps
    return 0
}

try {
    $rc = @(Main)[-1]    # Main returns only an exit code; [-1] guards against stray pipeline output
    exit ([int]$rc)
} catch {
    $msg = $_.Exception.Message
    Write-Log '' 'ERROR'
    Write-Log ('!' * 78) 'ERROR'
    Write-Log "SETUP FAILED in stage '$($script:CurrentStage)'" 'ERROR'
    foreach ($l in ($msg -split "`r?`n")) { Write-Log $l 'ERROR' }
    Write-Log "Script position: $($_.InvocationInfo.PositionMessage -replace "`r?`n", ' ')" 'ERROR'
    Write-Log "Stack: $($_.ScriptStackTrace -replace "`r?`n", ' <- ')" 'ERROR'
    if ($script:QemuProc -and -not $script:QemuProc.HasExited) {
        Write-Log "The VM is LEFT RUNNING for inspection (QEMU PID $($script:QemuProc.Id); RDP localhost:$RdpPort). The next run stops it and retries '$($script:CurrentStage)' from its last snapshot." 'ERROR'
    }
    if ($script:LogReady) { Write-Log "Full log: $LogFile" 'ERROR' }
    Write-Log "Re-run Start-BadderBloodLab.cmd to resume (completed stages are skipped)." 'ERROR'
    Write-Log ('!' * 78) 'ERROR'
    exit 1
}
