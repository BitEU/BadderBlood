<#
.SYNOPSIS
    Builds the "SBF Desktop" golden image: Windows Server 2022 Core + Server Core App Compatibility
    FOD + Explorer as the logon shell + Open-Shell Start menu, sysprep-generalized, written as a
    standalone compressed qcow2 that QEMU on this PC and Proxmox can both use.

.DESCRIPTION
    Steps: preflight, config ISO, unattended Server Core install, App Compatibility FOD (installed as
    SYSTEM, one retry after a reboot), template prep (Guest-TemplatePrep.ps1), sysprep /generalize
    /oobe /shutdown, qemu-img convert -c, and a clone test that boots a copy with
    unattend-clone-template.xml and checks that Explorer + Open-Shell come up under the new name.

    Needs no administrator rights: QEMU with WHPX runs as a normal user once the Windows Hypervisor
    Platform is usable (Setup-BadderBloodLab.ps1 checks and enables it).

    Policy, as in Setup-BadderBloodLab.ps1: NO FALLBACKS. Every failure stops the build with what was
    attempted, what failed and what to do. Everything is logged to <WorkDir>\templates\build.log.

.PARAMETER WorkDir
    The lab work folder (default %USERPROFILE%\BadderBloodLab). The Server 2022 ISO and the lab SSH
    key are taken from it, and the template is written to <WorkDir>\templates.
.PARAMETER Force
    Overwrite an existing template at -OutputPath.
.PARAMETER FromStep
    'prep' reverts the kept build disk to its 'fod-installed' checkpoint (taken after the OS install
    and the App Compatibility FOD, the slow ~30 minutes) and redoes only template prep, sysprep, the
    qcow2 and the clone test. The build disk is kept whenever a build fails. 'clonetest' only re-runs
    the clone test against the existing template at -OutputPath.
#>
[CmdletBinding()]
param(
    [string]$WorkDir = (Join-Path $env:USERPROFILE 'BadderBloodLab'),
    [string]$IsoPath,                                   # default <WorkDir>\ws2022-eval.iso
    [string]$KeyPath,                                   # default <WorkDir>\lab_key (its .pub is authorized)
    [string]$OutputPath,                                # default <WorkDir>\templates\sbf-desktop-template.qcow2
    [string]$BuildPassword = 'SbfT3mplate!Build',       # local Administrator during the build and clone test only
    [ValidateRange(1, 65535)][int]$SshPort = 2230,
    [ValidateRange(1, 65535)][int]$MonitorPort = 4430,
    [ValidateRange(40, 2048)][int]$DiskSizeGB = 60,
    [switch]$SkipCloneTest,
    [switch]$KeepBuildDisk,
    [switch]$Force,
    [ValidateSet('all', 'prep', 'clonetest')][string]$FromStep = 'all'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$ScriptDir   = $PSScriptRoot
$SetupScript = Join-Path (Split-Path $ScriptDir -Parent) 'Setup-BadderBloodLab.ps1'
$WorkDir     = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkDir)
if (-not $IsoPath)    { $IsoPath = Join-Path $WorkDir 'ws2022-eval.iso' }
if (-not $KeyPath)    { $KeyPath = Join-Path $WorkDir 'lab_key' }
$TplDir = Join-Path $WorkDir 'templates'
if (-not $OutputPath) { $OutputPath = Join-Path $TplDir 'sbf-desktop-template.qcow2' }
$BuildDisk  = Join-Path $TplDir 'sbf-desktop-build.qcow2'
$CfgIso     = Join-Path $TplDir 'sbf-desktop-build-config.iso'
$CloneDisk  = Join-Path $TplDir 'sbf-desktop-clonetest.qcow2'
$CloneIso   = Join-Path $TplDir 'sbf-desktop-clonetest-config.iso'
$KnownHosts = Join-Path $TplDir 'known_hosts'
$LogFile    = Join-Path $TplDir 'build.log'
$Screens    = Join-Path $TplDir 'screens'

$QemuExe    = Join-Path $env:ProgramFiles 'qemu\qemu-system-x86_64.exe'
$QemuImg    = Join-Path $env:ProgramFiles 'qemu\qemu-img.exe'
$SshExe     = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
$ScpExe     = Join-Path $env:SystemRoot 'System32\OpenSSH\scp.exe'
$CloneName  = 'SBF-CLONETEST'

$script:Vm = $null
$script:VmCdroms = @()
$script:Accel = 'whpx'
$script:Step = 'init'

# =====================================================================================
# LOGGING / ERRORS
# =====================================================================================
function Write-Log {
    param([AllowEmptyString()][string]$Message, [ValidateSet('INFO', 'OK', 'WARN', 'ERROR', 'STEP', 'GUEST')][string]$Level = 'INFO')
    $line = '{0} [{1,-5}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    $color = switch ($Level) { 'OK' { 'Green' } 'WARN' { 'Yellow' } 'ERROR' { 'Red' } 'STEP' { 'Cyan' } 'GUEST' { 'Gray' } default { 'White' } }
    Write-Host $line -ForegroundColor $color
    if (Test-Path -LiteralPath $TplDir) { [System.IO.File]::AppendAllText($LogFile, $line + "`r`n", (New-Object System.Text.UTF8Encoding($false))) }
}

# The ISO builder (IMAPI2) and the error text format come from the lab setup script, so there is one
# copy of that code. Importing them by name fails loudly if they are ever renamed.
$ast = [System.Management.Automation.Language.Parser]::ParseFile($SetupScript, [ref]$null, [ref]$null)
foreach ($fnName in 'New-SetupError', 'Initialize-NativeHelpers', 'New-IsoFromFolder') {
    $fn = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fnName }, $true))
    if ($fn.Count -ne 1) { throw "Function $fnName not found in $SetupScript (needed for the ISO builder)." }
    . ([scriptblock]::Create($fn[0].Extent.Text))
}

# =====================================================================================
# QEMU / GUEST HELPERS
# =====================================================================================
function Invoke-Mon {
    param([string]$Command)
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $c.Connect('127.0.0.1', $MonitorPort)
        $s = $c.GetStream(); $buf = New-Object byte[] 65536
        Start-Sleep -Milliseconds 300; [void]$s.Read($buf, 0, $buf.Length)
        $w = [Text.Encoding]::ASCII.GetBytes("$Command`r`n"); $s.Write($w, 0, $w.Length)
        Start-Sleep -Milliseconds 800; $o = ''
        while ($s.DataAvailable) { $n = $s.Read($buf, 0, $buf.Length); $o += [Text.Encoding]::ASCII.GetString($buf, 0, $n) }
        return $o
    } finally { $c.Close() }
}

function Save-Screen([string]$Tag) {
    New-Item -ItemType Directory -Force -Path $Screens | Out-Null
    $f = Join-Path $Screens ('{0:yyyyMMdd-HHmmss}-{1}.png' -f (Get-Date), $Tag)
    try { [void](Invoke-Mon ('screendump "{0}" -f png' -f ($f -replace '\\', '/'))); Start-Sleep -Seconds 2 } catch { return $null }
    return $f
}

function Invoke-Guest {
    # PS 5.1 strips embedded double quotes from native-exe arguments, so the command travels as
    # -EncodedCommand and the guest's exit code is passed back.
    # Hard timeout: QEMU's user-mode port forward accepts the TCP connection on the host at once, and
    # while the guest is still booting ssh can then wait forever for the server banner (ConnectTimeout
    # does not cover that), which once froze a whole Wait-Guest loop. A timeout returns ExitCode -1.
    param([string]$Command, [switch]$Quiet, [int]$TimeoutSec = 900)
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("`$ProgressPreference = 'SilentlyContinue'`r`n" + $Command))
    $remote = "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $enc; exit `$LASTEXITCODE"
    $a = @('-i', $KeyPath, '-p', "$SshPort", '-o', "UserKnownHostsFile=$KnownHosts", '-o', 'StrictHostKeyChecking=no',
           '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', 'Administrator@127.0.0.1', $remote)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $SshExe
    $psi.Arguments = ($a | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $so = $p.StandardOutput.ReadToEndAsync(); $se = $p.StandardError.ReadToEndAsync()
    if ($p.WaitForExit($TimeoutSec * 1000)) {
        $p.WaitForExit()      # flushes the async readers
        $code = $p.ExitCode
    } else {
        try { $p.Kill() } catch { }
        [void]$p.WaitForExit(5000)
        $code = -1
    }
    $out = @(($so.Result + "`n" + $se.Result) -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^#< CLIXML|^<Objs |^Warning: Permanently added' })
    if ($code -eq -1) { $out += "(ssh gave no answer within $TimeoutSec s; killed)" }
    $r = [pscustomobject]@{ ExitCode = $code; Output = ($out -join "`n") }
    if (-not $Quiet) { foreach ($l in $out) { if ("$l".Trim()) { Write-Log "  $l" 'GUEST' } } }
    return $r
}

function Copy-ToGuest([string]$Local, [string]$Remote) {
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $o = & $ScpExe -i $KeyPath -P $SshPort -o "UserKnownHostsFile=$KnownHosts" -o StrictHostKeyChecking=no -o BatchMode=yes $Local "Administrator@127.0.0.1:$Remote" 2>&1
    $code = $LASTEXITCODE; $ErrorActionPreference = $eap
    if ($code -ne 0) { throw (New-SetupError -Attempted "scp $Local -> guest $Remote" -Failed "exit $code : $o" -Fix 'Check that the guest is up and sshd is running (see the log).') }
}

function Start-BuildVm {
    param([string]$Disk, [string[]]$Cdroms = @(), [switch]$InstallBoot)
    $script:VmDisk = $Disk; $script:VmCdroms = $Cdroms
    $a = @('-name', 'sbf-desktop-template', '-accel', $script:Accel, '-machine', 'q35',
           '-cpu', 'Haswell-v4,vendor=GenuineIntel,-xsave', '-m', '4G', '-smp', '4,sockets=1,cores=4,threads=1',
           '-drive', "file=$Disk,format=qcow2,if=ide,index=0")
    $i = 1
    foreach ($c in $Cdroms) { $a += @('-drive', "file=$c,if=ide,index=$i,media=cdrom"); $i++ }
    $a += @('-netdev', "user,id=n0,hostfwd=tcp:127.0.0.1:$SshPort-:22", '-device', 'e1000,netdev=n0',
            '-vga', 'std', '-display', 'none', '-monitor', "tcp:127.0.0.1:$MonitorPort,server,nowait",
            '-no-shutdown', '-rtc', 'base=localtime')
    if ($InstallBoot) { $a += @('-boot', 'once=d') }
    $line = ($a | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    $p = Start-Process -FilePath $QemuExe -ArgumentList $line -PassThru -WindowStyle Hidden `
        -RedirectStandardError (Join-Path $TplDir 'qemu-stderr.log') -RedirectStandardOutput (Join-Path $TplDir 'qemu-stdout.log')
    Start-Sleep -Seconds 2
    if ($p.HasExited) { throw (New-SetupError -Attempted "Starting QEMU for $Disk" -Failed "QEMU exited at once: $(Get-Content (Join-Path $TplDir 'qemu-stderr.log') -Raw)" -Fix 'Read the QEMU error above.') }
    $script:Vm = $p
    Write-Log "QEMU started (PID $($p.Id), $([IO.Path]::GetFileName($Disk)))"
}

function Stop-BuildVm {
    # Graceful power-off: Stop-Computer in the guest, wait until QEMU reports 'paused (shutdown)'
    # (it runs with -no-shutdown), then quit QEMU.
    param([int]$TimeoutMinutes = 5, [switch]$AlreadyShuttingDown)
    if (-not $AlreadyShuttingDown) { [void](Invoke-Guest -Command 'Stop-Computer -Force' -Quiet -TimeoutSec 60) }
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    while ((Get-Date) -lt $deadline) {
        $st = try { Invoke-Mon 'info status' } catch { '' }
        if ($st -match 'paused \(shutdown\)') {
            try { [void](Invoke-Mon 'quit') } catch { }
            [void]$script:Vm.WaitForExit(30000)
            Write-Log 'guest powered off'
            return $true
        }
        Start-Sleep -Seconds 5
    }
    return $false
}

function Test-GuestRebooted {
    if ($script:Vm.HasExited) { return $true }
    $err = Join-Path $TplDir 'qemu-stderr.log'
    if ((Test-Path $err) -and (Select-String -Path $err -Pattern 'Unexpected VP exit code' -SimpleMatch -Quiet)) { return $true }
    $st = try { Invoke-Mon 'info status' } catch { '' }
    return ($st -match 'paused \(shutdown\)')
}

function Wait-Guest {
    # Polls a probe over SSH until it exits 0 (77 = the guest reported a failure). WHPX cannot
    # warm-reboot Windows: when the guest reboots (setup, specialize) QEMU is cold-restarted.
    param([string]$Probe, [int]$TimeoutMinutes, [string]$Purpose)
    Write-Log "Waiting for: $Purpose (timeout $TimeoutMinutes min)" 'STEP'
    $t0 = Get-Date; $restarts = 0; $lastShot = Get-Date
    while ($true) {
        if (((Get-Date) - $t0).TotalMinutes -gt $TimeoutMinutes) {
            $shot = Save-Screen 'timeout'
            throw (New-SetupError -Attempted $Purpose -Failed "Not reached within $TimeoutMinutes minutes ($restarts cold restarts). Screenshot: $shot" -Fix "Look at the screenshot and $LogFile; re-run the build.")
        }
        Start-Sleep -Seconds 10
        if (Test-GuestRebooted) {
            $restarts++
            if ($restarts -gt 10) { throw (New-SetupError -Attempted $Purpose -Failed 'More than 10 guest reboots.' -Fix "Check $Screens and $LogFile.") }
            Write-Log "guest rebooted -> cold restart #$restarts"
            if (-not $script:Vm.HasExited) { Stop-Process -Id $script:Vm.Id -Force; [void]$script:Vm.WaitForExit(15000) }
            Start-Sleep -Seconds 2
            Start-BuildVm -Disk $script:VmDisk -Cdroms $script:VmCdroms
            continue
        }
        if (((Get-Date) - $lastShot).TotalMinutes -ge 5) { [void](Save-Screen 'progress'); $lastShot = Get-Date }
        $r = Invoke-Guest -Command $Probe -Quiet -TimeoutSec 60
        if ($r.ExitCode -eq 77) { throw (New-SetupError -Attempted $Purpose -Failed "The guest reported: $($r.Output)" -Fix "See $LogFile.") }
        if ($r.ExitCode -eq 0) { Write-Log ("{0}: done after {1:N1} min ({2} cold restarts)" -f $Purpose, ((Get-Date) - $t0).TotalMinutes, $restarts) 'OK'; return $r.Output }
    }
}

function Restart-BuildVm([string]$Why) {
    Write-Log "Restarting the guest ($Why)" 'STEP'
    if (-not (Stop-BuildVm)) { throw (New-SetupError -Attempted "Shutting the guest down ($Why)" -Failed 'QEMU never reported paused (shutdown) within 5 minutes.' -Fix "Check $Screens; re-run the build.") }
    Start-BuildVm -Disk $script:VmDisk -Cdroms $script:VmCdroms
    [void](Wait-Guest -Probe 'hostname; exit 0' -TimeoutMinutes 15 -Purpose "guest back after restart ($Why)")
}

# =====================================================================================
# STEPS
# =====================================================================================
function Invoke-Preflight {
    $script:Step = 'preflight'
    foreach ($f in $QemuExe, $QemuImg, $SshExe, $ScpExe) {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw (New-SetupError -Attempted 'Preflight' -Failed "$f is missing." -Fix 'Run VM_setup\Start-BadderBloodLab.cmd once; it installs QEMU and the OpenSSH client.') }
    }
    if (-not (Test-Path -LiteralPath $IsoPath -PathType Leaf) -or (Get-Item -LiteralPath $IsoPath).Length -lt 4GB) {
        throw (New-SetupError -Attempted 'Preflight' -Failed "Windows Server 2022 ISO not found (or too small) at $IsoPath." -Fix 'Run Setup-BadderBloodLab.ps1 (its download stage fetches it) or pass -IsoPath.')
    }
    foreach ($k in $KeyPath, "$KeyPath.pub") {
        if (-not (Test-Path -LiteralPath $k -PathType Leaf)) { throw (New-SetupError -Attempted 'Preflight' -Failed "SSH key file $k not found." -Fix 'Run Setup-BadderBloodLab.ps1 (its sshkey stage creates the lab key) or pass -KeyPath.') }
    }
    foreach ($port in $SshPort, $MonitorPort) {
        if (@(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue).Count -gt 0) {
            throw (New-SetupError -Attempted 'Preflight' -Failed "TCP port $port is already in use." -Fix 'Free it or pass -SshPort / -MonitorPort.')
        }
    }
    if ($FromStep -eq 'clonetest') {
        if (-not (Test-Path -LiteralPath $OutputPath -PathType Leaf)) { throw (New-SetupError -Attempted '-FromStep clonetest' -Failed "$OutputPath does not exist." -Fix 'Build the template first (no -FromStep).') }
    } elseif ((Test-Path -LiteralPath $OutputPath) -and -not $Force) {
        throw (New-SetupError -Attempted 'Preflight' -Failed "$OutputPath already exists." -Fix 'Pass -Force to rebuild it, or -OutputPath for a new file.')
    }
    $free = (New-Object System.IO.DriveInfo([IO.Path]::GetPathRoot($TplDir))).AvailableFreeSpace / 1GB
    if ($free -lt 30) { throw (New-SetupError -Attempted 'Preflight' -Failed ('{0:N1} GB free on the work folder drive; the build needs about 30 GB.' -f $free) -Fix 'Free disk space or pass -WorkDir on another drive.') }
    # Same check as the lab setup: newer QEMU builds expose Hyper-V enlightenments, and Windows guests
    # then stall under WHPX unless hyperv=off is given.
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $o = & $QemuExe -object whpx-accel,help 2>&1 | Out-String
    $ErrorActionPreference = $eap
    if ($o -match '(?m)^\s*hyperv=') { $script:Accel = 'whpx,hyperv=off' }
    Write-Log "Preflight OK: ISO $IsoPath, key $KeyPath, accel $($script:Accel), $([math]::Round($free)) GB free" 'OK'
}

function New-BuildConfigIso {
    $script:Step = 'config-iso'
    $stage = Join-Path $TplDir 'config-staging'
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Path (Join-Path $stage 'setup') | Out-Null
    $xml = [IO.File]::ReadAllText((Join-Path $ScriptDir 'autounattend-template.xml'))
    foreach ($t in @(@('@@ADMIN_PASSWORD@@', 2), @('@@TIMEZONE@@', 1))) {
        $n = ([regex]::Matches($xml, [regex]::Escape($t[0]))).Count
        if ($n -ne $t[1]) { throw (New-SetupError -Attempted 'Templating autounattend-template.xml' -Failed "Expected $($t[1]) x $($t[0]), found $n." -Fix 'Restore VM_setup\desktop\autounattend-template.xml from git.') }
    }
    $xml = $xml.Replace('@@ADMIN_PASSWORD@@', [Security.SecurityElement]::Escape($BuildPassword)).Replace('@@TIMEZONE@@', [Security.SecurityElement]::Escape([TimeZoneInfo]::Local.Id))
    [IO.File]::WriteAllText((Join-Path $stage 'autounattend.xml'), $xml, (New-Object System.Text.UTF8Encoding($false)))
    Copy-Item (Join-Path $ScriptDir 'FirstLogon-Template.ps1') (Join-Path $stage 'setup\FirstLogon.ps1')
    Copy-Item "$KeyPath.pub" (Join-Path $stage 'setup\lab_key.pub')
    if (Test-Path $CfgIso) { Remove-Item $CfgIso -Force }
    $iso = New-IsoFromFolder -SourceDir $stage -IsoPath $CfgIso -VolumeName 'SBFTPL'
    Remove-Item $stage -Recurse -Force    # held the build password in plain text
    Write-Log "Config ISO built ($($iso.FileCount) files)" 'OK'
}

function Install-Os {
    $script:Step = 'install-os'
    if (Test-Path $BuildDisk) { Remove-Item $BuildDisk -Force }
    if (Test-Path $KnownHosts) { Remove-Item $KnownHosts -Force }
    & $QemuImg create -f qcow2 $BuildDisk "${DiskSizeGB}G" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw (New-SetupError -Attempted "qemu-img create $BuildDisk" -Failed "exit $LASTEXITCODE" -Fix 'Check disk space and the path.') }
    Start-BuildVm -Disk $BuildDisk -Cdroms @($IsoPath, $CfgIso) -InstallBoot
    $out = Wait-Guest -Probe 'if (Test-Path C:\FirstLogon.failed) { Get-Content C:\FirstLogon.failed; exit 77 }; if (Test-Path C:\FirstLogon.done) { hostname; exit 0 }; exit 1' `
        -TimeoutMinutes 60 -Purpose 'unattended Server Core install + FirstLogon (OpenSSH)'
    $v = Invoke-Guest -Command '$v = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"; "{0} build {1}.{2} ({3})" -f $v.ProductName, $v.CurrentBuild, $v.UBR, $v.InstallationType' -Quiet
    $script:OsVersion = $v.Output.Trim()
    Write-Log "Installed: $($script:OsVersion), host name $($out.Trim())" 'OK'
}

function Install-AppCompatFod {
    $script:Step = 'app-compat-fod'
    # The Windows Update API refuses network logon sessions such as SSH ("Access is denied"), so the
    # capability is added by a SYSTEM scheduled task that writes its result to a file.
    $setupTask = @'
New-Item -ItemType Directory -Force -Path C:\SbfTemplate | Out-Null
Set-Content -Path C:\SbfTemplate\fod.ps1 -Encoding ASCII -Value @"
Remove-Item C:\SbfTemplate\fod.done, C:\SbfTemplate\fod.log -ErrorAction SilentlyContinue
try { Add-WindowsCapability -Online -Name ServerCore.AppCompatibility~~~~0.0.1.0 -ErrorAction Stop | Out-Null; 'Result=OK' | Out-File C:\SbfTemplate\fod.log }
catch { 'Result=' + `$_.Exception.Message | Out-File C:\SbfTemplate\fod.log }
'State=' + (Get-WindowsCapability -Online -Name ServerCore.AppCompatibility*).State | Out-File C:\SbfTemplate\fod.log -Append
'done' | Out-File C:\SbfTemplate\fod.done
"@
$a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\SbfTemplate\fod.ps1'
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName SbfAppCompatFod -Action $a -Principal $p -Force | Out-Null
'task registered'
'@
    [void](Invoke-Guest -Command $setupTask)
    foreach ($attempt in 1, 2) {
        Write-Log "Adding ServerCore.AppCompatibility~~~~0.0.1.0 from Windows Update (attempt $attempt, as SYSTEM)" 'STEP'
        [void](Invoke-Guest -Command 'Remove-Item C:\SbfTemplate\fod.done -ErrorAction SilentlyContinue; Start-ScheduledTask -TaskName SbfAppCompatFod' -Quiet)
        $t0 = Get-Date
        while ($true) {
            if (((Get-Date) - $t0).TotalMinutes -gt 45) { throw (New-SetupError -Attempted 'Installing the App Compatibility FOD' -Failed 'The SYSTEM task did not finish within 45 minutes.' -Fix 'Check the guest has internet access (Windows Update); re-run the build.') }
            Start-Sleep -Seconds 20
            $r = Invoke-Guest -Command 'if (Test-Path C:\SbfTemplate\fod.done) { Get-Content C:\SbfTemplate\fod.log; exit 0 } else { exit 1 }' -Quiet
            if ($r.ExitCode -eq 0) { break }
        }
        $result = ($r.Output -split "`n" | Where-Object { $_.Trim() }) -join ' | '
        Write-Log ("FOD attempt {0} after {1:N1} min: {2}" -f $attempt, ((Get-Date) - $t0).TotalMinutes, $result)
        if ($r.Output -match 'State=Installed') { break }
        if ($attempt -eq 2) { throw (New-SetupError -Attempted 'Installing the App Compatibility FOD' -Failed "Two attempts, last result: $result" -Fix 'Check Windows Update access from the guest; re-run the build.') }
        # On the 20348.587 eval build the first attempt typically stops at State=Staged with
        # 0x80070002; after a reboot the second one installs.
        Restart-BuildVm 'FOD retry'
        Start-Sleep -Seconds 60
    }
    Restart-BuildVm 'FOD installed'
    # Let servicing finish (the boot after the FOD shows "Working on updates")
    $t0 = Get-Date
    while ($true) {
        $r = Invoke-Guest -Command 'if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") { exit 1 }; if (Get-Process TiWorker -ErrorAction SilentlyContinue) { exit 2 }; exit 0' -Quiet
        if ($r.ExitCode -eq 0) { break }
        if ($r.ExitCode -eq 1 -and ((Get-Date) - $t0).TotalMinutes -gt 3) { Restart-BuildVm 'servicing still wants a reboot'; $t0 = Get-Date; continue }
        if (((Get-Date) - $t0).TotalMinutes -gt 20) { throw (New-SetupError -Attempted 'Waiting for servicing to finish after the FOD' -Failed 'TiWorker still busy / reboot still pending after 20 minutes.' -Fix 'Re-run the build.') }
        Start-Sleep -Seconds 15
    }
    $r = Invoke-Guest -Command 'if (Test-Path C:\Windows\explorer.exe) { "explorer.exe present"; exit 0 } else { exit 1 }' -Quiet
    if ($r.ExitCode -ne 0) { throw (New-SetupError -Attempted 'Verifying the App Compatibility FOD' -Failed 'C:\Windows\explorer.exe does not exist after the FOD reported Installed.' -Fix 'Re-run the build.') }
    Write-Log 'App Compatibility FOD installed, explorer.exe present' 'OK'
    # Checkpoint: everything up to here is the slow part (~30 min); -FromStep prep reverts to it.
    if (-not (Stop-BuildVm)) { throw (New-SetupError -Attempted 'Shutting down for the fod-installed checkpoint' -Failed 'No power-off within 5 minutes.' -Fix 'Re-run the build.') }
    & $QemuImg snapshot -c fod-installed $BuildDisk
    if ($LASTEXITCODE -ne 0) { throw (New-SetupError -Attempted "qemu-img snapshot -c fod-installed $BuildDisk" -Failed "exit $LASTEXITCODE" -Fix 'Check disk space; re-run the build.') }
    Write-Log "Checkpoint 'fod-installed' saved in the build disk" 'OK'
    Start-BuildVm -Disk $BuildDisk -Cdroms $script:VmCdroms
    [void](Wait-Guest -Probe 'hostname; exit 0' -TimeoutMinutes 15 -Purpose 'guest back after the checkpoint')
}

function Resume-FromCheckpoint {
    $script:Step = 'resume'
    if (-not (Test-Path -LiteralPath $BuildDisk)) {
        throw (New-SetupError -Attempted '-FromStep prep' -Failed "$BuildDisk does not exist." -Fix 'Run without -FromStep (a full build keeps the build disk if it fails).')
    }
    $snaps = & $QemuImg snapshot -l $BuildDisk | Out-String
    if ($snaps -notmatch '\bfod-installed\b') {
        throw (New-SetupError -Attempted '-FromStep prep' -Failed "$BuildDisk has no 'fod-installed' checkpoint." -Fix 'Run without -FromStep.')
    }
    & $QemuImg snapshot -a fod-installed $BuildDisk
    if ($LASTEXITCODE -ne 0) { throw (New-SetupError -Attempted "qemu-img snapshot -a fod-installed $BuildDisk" -Failed "exit $LASTEXITCODE" -Fix 'Run without -FromStep.') }
    Write-Log "Build disk reverted to checkpoint 'fod-installed'" 'OK'
    Start-BuildVm -Disk $BuildDisk
    [void](Wait-Guest -Probe 'hostname; exit 0' -TimeoutMinutes 15 -Purpose 'build VM up from the checkpoint')
    $v = Invoke-Guest -Command '$v = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"; "{0} build {1}.{2} ({3})" -f $v.ProductName, $v.CurrentBuild, $v.UBR, $v.InstallationType' -Quiet
    $script:OsVersion = $v.Output.Trim()
}

function Invoke-TemplatePrep {
    $script:Step = 'template-prep'
    Write-Log 'Template prep: Explorer shell, Open-Shell, first-run dialog, cleanup' 'STEP'
    Copy-ToGuest -Local (Join-Path $ScriptDir 'Guest-TemplatePrep.ps1') -Remote 'C:/Windows/Temp/Guest-TemplatePrep.ps1'
    $r = Invoke-Guest -Command 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\Guest-TemplatePrep.ps1; $c = $LASTEXITCODE; Remove-Item C:\Windows\Temp\Guest-TemplatePrep.ps1 -Force; exit $c'
    if ($r.ExitCode -ne 0) { throw (New-SetupError -Attempted 'Guest-TemplatePrep.ps1 in the guest' -Failed "exit $($r.ExitCode)" -Fix "Read the [template] lines in $LogFile.") }
    $script:OpenShellVersion = ([regex]::Match($r.Output, 'Open-Shell (\S+) installed')).Groups[1].Value
    Write-Log 'Template prep done' 'OK'
}

function Invoke-Sysprep {
    $script:Step = 'sysprep'
    Restart-BuildVm 'clean boot before sysprep'
    Write-Log 'sysprep /generalize /oobe /shutdown (as SYSTEM)' 'STEP'
    $cmd = @'
Remove-Item C:\SbfTemplate -Recurse -Force -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName SbfAppCompatFod -Confirm:$false -ErrorAction SilentlyContinue
$a = New-ScheduledTaskAction -Execute C:\Windows\System32\Sysprep\sysprep.exe -Argument '/generalize /oobe /shutdown /quiet'
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName SbfSysprep -Action $a -Principal $p -Force | Out-Null
Start-ScheduledTask -TaskName SbfSysprep
'sysprep started'
'@
    [void](Invoke-Guest -Command $cmd)
    if (-not (Stop-BuildVm -TimeoutMinutes 20 -AlreadyShuttingDown)) {
        $log = Invoke-Guest -Command 'Get-Content C:\Windows\System32\Sysprep\Panther\setuperr.log -Tail 20 -ErrorAction SilentlyContinue' -Quiet
        $shot = Save-Screen 'sysprep-timeout'
        throw (New-SetupError -Attempted 'sysprep /generalize /oobe /shutdown' -Failed "The guest did not power off within 20 minutes. setuperr.log tail: $($log.Output) Screenshot: $shot" -Fix 'Fix the cause shown in setuperr.log and re-run the build.')
    }
    Write-Log 'sysprep finished, guest powered off generalized' 'OK'
}

function Write-Template {
    $script:Step = 'write-template'
    New-Item -ItemType Directory -Force -Path (Split-Path $OutputPath -Parent) | Out-Null
    $partial = "$OutputPath.partial"
    if (Test-Path $partial) { Remove-Item $partial -Force }
    Write-Log "qemu-img convert -O qcow2 -c (standalone, compressed) -> $OutputPath" 'STEP'
    & $QemuImg convert -O qcow2 -c $BuildDisk $partial
    if ($LASTEXITCODE -ne 0) { throw (New-SetupError -Attempted "qemu-img convert $BuildDisk" -Failed "exit $LASTEXITCODE" -Fix 'Check disk space; re-run.') }
    if (Test-Path $OutputPath) { Remove-Item $OutputPath -Force }
    Move-Item $partial $OutputPath
    $sha = (Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256).Hash
    $manifest = [ordered]@{
        name = 'SBF Desktop'; built = (Get-Date -Format o); file = [IO.Path]::GetFileName($OutputPath)
        sha256 = $sha; bytes = (Get-Item $OutputPath).Length; virtualDiskGB = $DiskSizeGB
        os = $script:OsVersion; image = 'Windows Server 2022 Standard Evaluation, Server Core (index 1)'
        components = @('ServerCore.AppCompatibility~~~~0.0.1.0', "Open-Shell $($script:OpenShellVersion) (StartMenu)", 'OpenSSH Server (lab key authorized)')
        shell = 'C:\Windows\explorer.exe'; generalized = 'sysprep /generalize /oobe'
        hardware = 'q35, SATA (if=ide) disk, e1000 NIC; no virtio drivers'
        cloneAnswerFile = 'VM_setup\desktop\unattend-clone-template.xml'
    }
    $manifest | ConvertTo-Json -Depth 4 | Set-Content -Path ([IO.Path]::ChangeExtension($OutputPath, '.json')) -Encoding UTF8
    Write-Log ("Template written: {0} ({1:N2} GB, SHA256 {2})" -f $OutputPath, ((Get-Item $OutputPath).Length / 1GB), $sha) 'OK'
}

function Test-Clone {
    $script:Step = 'clone-test'
    Write-Log "Clone test: booting a copy as $CloneName" 'STEP'
    if (Test-Path $CloneDisk) { Remove-Item $CloneDisk -Force }
    & $QemuImg create -f qcow2 -b $OutputPath -F qcow2 $CloneDisk | Out-Null
    $stage = Join-Path $TplDir 'clone-staging'
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Path $stage | Out-Null
    $pw = [Security.SecurityElement]::Escape($BuildPassword)
    $autologon = "<AutoLogon><Enabled>true</Enabled><Username>Administrator</Username><Password><Value>$pw</Value><PlainText>true</PlainText></Password><LogonCount>1</LogonCount></AutoLogon>"
    $xml = [IO.File]::ReadAllText((Join-Path $ScriptDir 'unattend-clone-template.xml'))
    $xml = $xml.Replace('@@COMPUTERNAME@@', $CloneName).Replace('@@ADMIN_PASSWORD@@', $pw).Replace('@@TIMEZONE@@', [Security.SecurityElement]::Escape([TimeZoneInfo]::Local.Id)).Replace('@@AUTOLOGON@@', $autologon)
    if ($xml -match '@@\w+@@') { throw (New-SetupError -Attempted 'Templating unattend-clone-template.xml' -Failed "Unreplaced placeholder: $($Matches[0])" -Fix 'Restore the file from git.') }
    # unattend.xml, NOT autounattend.xml: on removable media Setup only looks for Autounattend.xml in
    # the windowsPE/offlineServicing passes; for specialize and oobeSystem the name must be Unattend.xml.
    [IO.File]::WriteAllText((Join-Path $stage 'unattend.xml'), $xml, (New-Object System.Text.UTF8Encoding($false)))
    if (Test-Path $CloneIso) { Remove-Item $CloneIso -Force }
    [void](New-IsoFromFolder -SourceDir $stage -IsoPath $CloneIso -VolumeName 'SBFCLONE')
    Remove-Item $stage -Recurse -Force
    if (Test-Path $KnownHosts) { Remove-Item $KnownHosts -Force }

    Start-BuildVm -Disk $CloneDisk -Cdroms @($CloneIso)
    # Fails fast if Setup skipped the clone's answer file (it then logs "No unattend file was present")
    $nameProbe = "`$n = hostname; if (`$n -eq '$CloneName') { `$n; exit 0 }; if (Select-String -Path C:\Windows\Panther\setupact.log -Pattern 'No unattend file was present' -SimpleMatch -Quiet) { 'the clone answer file was NOT applied (setupact.log: No unattend file was present); host name is ' + `$n; exit 77 }; exit 1"
    $name = Wait-Guest -Probe $nameProbe -TimeoutMinutes 30 -Purpose "clone boots through specialize/OOBE as $CloneName"
    $probe = @'
$s = @(Get-Process | Where-Object { $_.SessionId -ge 1 -and $_.ProcessName -in 'explorer', 'StartMenu' } | ForEach-Object { $_.ProcessName } | Sort-Object -Unique)
if ($s.Count -eq 2) { 'console session: ' + ($s -join ', '); exit 0 }; exit 1
'@
    $up = Wait-Guest -Probe $probe -TimeoutMinutes 10 -Purpose 'Explorer + Open-Shell running in the console session'
    $check = Invoke-Guest -Command @'
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
'Shell=' + $wl.Shell
& reg.exe load HKU\SbfCheck C:\Users\Default\NTUSER.DAT | Out-Null
$v = (& reg.exe query 'HKU\SbfCheck\Software\OpenShell\StartMenu' /v ShowedStyle2 2>$null) -join ' '
[GC]::Collect(); & reg.exe unload HKU\SbfCheck | Out-Null
'DefaultProfile ShowedStyle2: ' + $(if ($v -match '0x1') { 'set' } else { 'MISSING' })
'@ -Quiet
    $shot = Save-Screen 'clone-test-desktop'
    Write-Log "Clone test: $($name.Trim()); $($up.Trim()); $(($check.Output -split "`n" | Where-Object { $_.Trim() }) -join '; '); screenshot $shot"
    if ($check.Output -notmatch 'Shell=C:\\Windows\\explorer\.exe' -or $check.Output -notmatch 'ShowedStyle2: set') {
        throw (New-SetupError -Attempted 'Clone test checks' -Failed $check.Output -Fix 'The template is missing a setting; re-run the build.')
    }
    if (-not (Stop-BuildVm)) { throw (New-SetupError -Attempted 'Shutting the clone test VM down' -Failed 'No power-off within 5 minutes.' -Fix "Stop QEMU PID $($script:Vm.Id) by hand.") }
    Remove-Item $CloneDisk, $CloneIso -Force
    Write-Log 'Clone test passed: new name, Explorer shell, Open-Shell up, first-run dialog pre-dismissed for new profiles' 'OK'
}

# =====================================================================================
# MAIN
# =====================================================================================
try {
    New-Item -ItemType Directory -Force -Path $TplDir | Out-Null
    $t0 = Get-Date
    Write-Log ('#' * 70) 'STEP'
    Write-Log "SBF Desktop template build -> $OutputPath" 'STEP'
    Invoke-Preflight
    if ($FromStep -eq 'clonetest') {
        Test-Clone
        Write-Log ('SBF Desktop template clone test PASSED in {0:N1} min: {1}' -f ((Get-Date) - $t0).TotalMinutes, $OutputPath) 'OK'
        exit 0
    }
    if ($FromStep -eq 'prep') {
        Resume-FromCheckpoint
    } else {
        New-BuildConfigIso
        Install-Os
        Install-AppCompatFod
    }
    Invoke-TemplatePrep
    Invoke-Sysprep
    Write-Template
    if (-not $SkipCloneTest) { Test-Clone } else { Write-Log 'Clone test skipped (-SkipCloneTest)' 'WARN' }
    if (-not $KeepBuildDisk) { Remove-Item $BuildDisk -Force; if (Test-Path $CfgIso) { Remove-Item $CfgIso -Force }; Write-Log 'Build disk and config ISO removed' }
    Write-Log ('SBF Desktop template READY in {0:N1} min: {1}' -f ((Get-Date) - $t0).TotalMinutes, $OutputPath) 'OK'
    exit 0
} catch {
    Write-Log "BUILD FAILED in step '$($script:Step)'" 'ERROR'
    foreach ($l in ($_.Exception.Message -split "`r?`n")) { if ($l.Trim()) { Write-Log $l 'ERROR' } }
    Write-Log "Script position: $($_.InvocationInfo.PositionMessage -replace "`r?`n", ' ')" 'ERROR'
    if ($script:Vm -and -not $script:Vm.HasExited) { Write-Log "The VM is LEFT RUNNING for inspection (QEMU PID $($script:Vm.Id); SSH 127.0.0.1:$SshPort with the lab key)." 'ERROR' }
    exit 1
}
