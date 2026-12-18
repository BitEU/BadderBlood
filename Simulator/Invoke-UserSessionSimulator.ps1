<#
.SYNOPSIS
    Phase 4 - User Session & File Operations Simulator. Runs continuously on the simulator VM.

.DESCRIPTION
    Generates realistic interactive logon events (Event ID 4624 Logon Type 2/3) and
    SMB file operations using real AD user identities loaded from all_user_passwords.csv.

    Session lifecycle per user:
        1. LogonUser() API call  -> token for the user (-LogonType)
        2. Map \\HOST\CorpData   -> SMB session visible via Get-SmbSession; Event ID 4624
                                    (Type 3) on the file server
        3. Impersonate token     -> all file ops appear as that user in Security log
        4. 2-8 file operations   -> realistic mix (create, modify, rename, delete, copy)
                                    in \\HOST\CorpData\Users\<sam>
        5. Dwell 2-5 minutes     -> simulates user working at desk
        6. Disconnect + token close -> Event ID 4634

    Concurrency: 3-8 sessions run in parallel as PowerShell Jobs.
    Sessions stagger by 30-90 seconds to avoid all starting simultaneously.

    Failure handling (no fallbacks):
        - Bad password (Win32 1326 - e.g. Blue Team rotated it), whether reported by
          LogonUser() or by the share mapping: the user is marked "stale" and LOGGED,
          and is not retried until all_user_passwords.csv is re-read (every 30 minutes).
        - Any other LogonUser() / share / impersonation failure is logged as ERROR for
          that session. There is no local-path or non-impersonated substitute: an
          unreachable share is an error.
        - If -MaxConsecutiveFailures waves in a row complete without a single
          successful session, the script exits 1.
        - Startup exits 1 if credentials.json / all_user_passwords.csv cannot be read,
          the share host is not given/known, SMB (445) on it is unreachable, or the
          LogonUser wrapper fails to compile.

.PARAMETER UserPasswordFile
    Path to all_user_passwords.csv (written by CreateUsers.ps1, copied here by orchestrator Phase 4).

.PARAMETER CorpShareHost
    IP or FQDN of the file server hosting \\HOST\CorpData. If blank, hosts.smb.ip
    from credentials.json is used. If neither is present the script exits 1.

.PARAMETER CredentialFile
    credentials.json written by Phase 1 (read for the hosts block). Default: C:\Simulator\credentials.json

.PARAMETER LogonType
    LogonUser() logon type, used exactly as given (no retry with another type):
      NewCredentials (default) - LOGON32_LOGON_NEW_CREDENTIALS + WINNT50 provider.
          The credentials are used only for network access, so the DC/file server sees
          a Type 3 logon when the share is accessed. Required on the workgroup
          (non-domain-joined) simulator VM. A bad password surfaces at share mapping.
      Interactive - LOGON32_LOGON_INTERACTIVE + default provider (Event 4624 Type 2).
          Only works on a domain-joined machine; on a workgroup VM it fails with
          Win32 1311/1355, which is logged as an error.

.PARAMETER MaxConsecutiveFailures
    Number of consecutive waves with zero successful sessions after which the
    script exits 1. Default 3.

.PARAMETER ConnectTimeoutMs
    Timeout for the startup SMB (445) reachability check. Default 5000.

.PARAMETER MinSessions / MaxSessions
    Concurrent session range. Default: 3-8 (matches plan spec).

.PARAMETER MinDwellSec / MaxDwellSec
    How long each session idles after file ops. Default: 120-300 sec (2-5 min).

.PARAMETER StaggerSec
    Max seconds to wait between starting successive sessions. Default: 90.

.NOTES
    Runs on simulator VM (WORKGROUP - NOT domain-joined).
    Requires LogonUser P/Invoke - must run on Windows (not PowerShell Core on Linux).
    Requires network access to DC/file server on SMB (445) and LDAP (389).

    Context: Educational / CTF / Active Directory Lab Environment
#>

param(
    [string]$UserPasswordFile  = "C:\Simulator\all_user_passwords.csv",
    [string]$CorpShareHost     = "",
    [string]$CredentialFile    = "C:\Simulator\credentials.json",
    [int]$MinSessions          = 3,
    [int]$MaxSessions          = 8,
    [int]$MinDwellSec          = 120,
    [int]$MaxDwellSec          = 300,
    [int]$StaggerSec           = 90,
    [ValidateSet('NewCredentials','Interactive')]
    [string]$LogonType         = 'NewCredentials',
    [int]$MaxConsecutiveFailures = 3,
    [int]$ConnectTimeoutMs     = 5000,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

# ==============================================================================
# LOGGING
# ==============================================================================

$LogFile = "C:\Simulator\Logs\UserSessionSimulator_$(Get-Date -Format 'yyyyMMdd').log"
$LogDir  = Split-Path $LogFile
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $ts   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$ts] [$Level] $Message"
    switch ($Level) {
        "INFO"    { Write-Host $line -ForegroundColor Cyan }
        "SUCCESS" { Write-Host $line -ForegroundColor Green }
        "WARNING" { Write-Host $line -ForegroundColor Yellow }
        "ERROR"   { Write-Host $line -ForegroundColor Red }
        default   { Write-Host $line }
    }
    # Session jobs append to the same file: serialize the writes (same mutex as SessionLog).
    $m = New-Object System.Threading.Mutex($false, 'Local\BadderBlood_UserSessionLog')
    try {
        try { [void]$m.WaitOne() } catch [System.Threading.AbandonedMutexException] {
            Write-Host "log mutex was abandoned by a stopped session job - acquired it." -ForegroundColor Yellow
        }
        $line | Out-File -FilePath $LogFile -Append -Encoding UTF8
    } finally {
        $m.ReleaseMutex()
        $m.Dispose()
    }
}

Write-Log "=================================================================" "INFO"
Write-Log "  BadderBlood User Session Simulator" "INFO"
Write-Log "  Phase 4 - Runs on Simulator VM" "INFO"
Write-Log "$(if ($DryRun) { '  DRY RUN MODE - no actual file ops or logons' })" "WARNING"
Write-Log "=================================================================" "INFO"

# ==============================================================================
# WIN32 LOGONUSER + IMPERSONATION WRAPPER
# ==============================================================================

$csharpSource = @"
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public class SimLogon {
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool LogonUser(
        string lpszUsername,
        string lpszDomain,
        string lpszPassword,
        int    dwLogonType,
        int    dwLogonProvider,
        out    SafeAccessTokenHandle phToken);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr hObject);

    // dwLogonType values
    public const int LOGON32_LOGON_INTERACTIVE     = 2;   // generates Event 4624 Type 2
    public const int LOGON32_LOGON_NETWORK         = 3;   // generates Event 4624 Type 3
    public const int LOGON32_LOGON_NEW_CREDENTIALS = 9;   // creds used only on the network (DC sees Type 3)

    // dwLogonProvider
    public const int LOGON32_PROVIDER_DEFAULT  = 0;
    public const int LOGON32_PROVIDER_WINNT50  = 3;       // required for NEW_CREDENTIALS
}
"@

# The wrapper is required: without it there are no user logons at all, which is the
# whole point of this simulator.
try {
    Add-Type -TypeDefinition $csharpSource -ErrorAction Stop
    Write-Log "Win32 LogonUser wrapper compiled." "SUCCESS"
} catch {
    Write-Log "Failed to compile the Win32 LogonUser wrapper (Add-Type): $($_.Exception.Message). This script needs Windows PowerShell 5.1 on Windows with the C# compiler available." "ERROR"
    exit 1
}

# ==============================================================================
# RESOLVE SHARE HOST (explicit -CorpShareHost, else credentials.json hosts.smb.ip)
# ==============================================================================

if (-not $CorpShareHost) {
    if (-not (Test-Path -LiteralPath $CredentialFile -PathType Leaf)) {
        Write-Log "-CorpShareHost was not given and credentials.json was not found at '$CredentialFile'. Run Phase 1 (Deploy-BlackTeamAccounts.ps1) and copy the Simulator folder to this VM, or pass -CorpShareHost / -CredentialFile." "ERROR"
        exit 1
    }
    try {
        $credJson = Get-Content -LiteralPath $CredentialFile -Raw -ErrorAction Stop | ConvertFrom-Json
    } catch {
        Write-Log "Failed to read/parse '$CredentialFile' as JSON: $($_.Exception.Message)" "ERROR"
        exit 1
    }
    if (-not $credJson.hosts -or -not $credJson.hosts.smb -or -not $credJson.hosts.smb.ip) {
        Write-Log "No file share host: -CorpShareHost was not given and '$CredentialFile' has no hosts.smb.ip. Re-run Phase 1 (Deploy-BlackTeamAccounts.ps1) so credentials.json has a 'hosts' block, or pass -CorpShareHost." "ERROR"
        exit 1
    }
    $CorpShareHost = [string]$credJson.hosts.smb.ip
}
Write-Log "Share host: $CorpShareHost (\\$CorpShareHost\CorpData) | LogonType: $LogonType" "INFO"

# Startup reachability check on SMB - fail now rather than in every session.
$tcp = New-Object System.Net.Sockets.TcpClient
try {
    $ar = $tcp.BeginConnect($CorpShareHost, 445, $null, $null)
    if (-not $ar.AsyncWaitHandle.WaitOne($ConnectTimeoutMs)) { throw "no TCP connection within $ConnectTimeoutMs ms" }
    $tcp.EndConnect($ar)
} catch {
    Write-Log "Cannot reach SMB on ${CorpShareHost}:445 - $($_.Exception.Message). Check the address, the Server service on the file server, and the firewall between this VM and the host." "ERROR"
    exit 1
} finally {
    $tcp.Close()
}
Write-Log "Reachable: SMB at ${CorpShareHost}:445" "SUCCESS"

# ==============================================================================
# LOAD USER PASSWORD FILE
# ==============================================================================

# Exits 1 if the file cannot be read or has no usable rows.
function Import-UserPasswordFile {
    param([string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        Write-Log "User password file not found at '$FilePath'. Run orchestrator Phase 4 (Invoke-ContinuousActivitySimulator.ps1) and copy the Simulator folder to this VM, or pass -UserPasswordFile." "ERROR"
        exit 1
    }
    try {
        $csv = @(Import-Csv -LiteralPath $FilePath -ErrorAction Stop)
    } catch {
        Write-Log "Cannot read '$FilePath' as CSV: $($_.Exception.Message)" "ERROR"
        exit 1
    }
    if ($csv.Count -eq 0) {
        Write-Log "'$FilePath' contains no user rows." "ERROR"
        exit 1
    }
    foreach ($col in 'SamAccountName','Password','Domain') {
        if (-not ($csv[0].PSObject.Properties.Name -contains $col)) {
            Write-Log "'$FilePath' has no '$col' column (expected the CreateUsers.ps1 export: SamAccountName,DisplayName,Department,Password,Domain,HomeDirectory,ShareHost)." "ERROR"
            exit 1
        }
    }
    $users = @()
    $row = 1
    foreach ($u in $csv) {
        $row++
        foreach ($col in 'SamAccountName','Password','Domain') {
            if (-not $u.$col) {
                Write-Log "'$FilePath' line ${row}: empty $col - fix or regenerate the file." "ERROR"
                exit 1
            }
        }
        $users += @{
            Sam        = $u.SamAccountName
            Name       = $u.DisplayName
            Dept       = $u.Department
            Password   = $u.Password
            Domain     = $u.Domain
        }
    }
    Write-Log "Loaded $($users.Count) users from $FilePath" "SUCCESS"
    return ,$users
}

# ==============================================================================
# SINGLE SESSION SCRIPTBLOCK (runs as a background job)
# Each job: logon -> map share -> file ops -> dwell -> logoff
# ==============================================================================

$sessionBlock = {
    param(
        [hashtable]$User,
        [string]$ShareHost,
        [int]$MinDwell,
        [int]$MaxDwell,
        [bool]$DryRun,
        [string]$LogFile,
        [string]$CSharpSource,
        [string]$LogonType
    )

    # Jobs start with the default preference (Continue); fail loudly here too.
    $ErrorActionPreference = "Stop"

    function SessionLog {
        param([string]$Msg, [string]$Lvl = "INFO")
        $ts   = Get-Date -Format "HH:mm:ss"
        $line = "[$ts] [$Lvl] [SESSION:$($User.Sam)] $Msg"
        switch ($Lvl) {
            "SUCCESS" { Write-Host $line -ForegroundColor Green }
            "WARNING" { Write-Host $line -ForegroundColor Yellow }
            "ERROR"   { Write-Host $line -ForegroundColor Red }
            default   { Write-Host $line -ForegroundColor Cyan }
        }
        # Several session jobs and the parent append to the same file: serialize the writes.
        $m = New-Object System.Threading.Mutex($false, 'Local\BadderBlood_UserSessionLog')
        try {
            try { [void]$m.WaitOne() } catch [System.Threading.AbandonedMutexException] {
                Write-Host "[SESSION:$($User.Sam)] log mutex was abandoned by a stopped session job - acquired it." -ForegroundColor Yellow
            }
            $line | Out-File -FilePath $LogFile -Append -Encoding UTF8
        } finally {
            $m.ReleaseMutex()
            $m.Dispose()
        }
    }

    # Result shapes returned to the parent:
    #   Result = "OK"          - session ran
    #   Result = "LogonFailed" - Win32 1326 (bad password, e.g. rotated by Blue Team) -> user marked stale
    #   Result = "Error"       - anything else; Error holds the reason (logged as ERROR by the parent too)
    function New-ErrorResult { param([string]$Reason) @{ Sam = $User.Sam; Result = "Error"; Error = $Reason } }

    if ($DryRun) {
        SessionLog "[DRY RUN] Would LogonUser($LogonType) as $($User.Domain)\$($User.Sam), map \\$ShareHost\CorpData and run file ops in \\$ShareHost\CorpData\Users\$($User.Sam)." "WARNING"
        return @{ Sam = $User.Sam; Result = "OK"; OpsPerformed = 0 }
    }

    # Each session is a separate PowerShell job process, so the type compiled in the
    # parent script doesn't exist here - compile it in the job.
    if (-not ('SimLogon' -as [type])) {
        try {
            Add-Type -TypeDefinition $CSharpSource -ErrorAction Stop
        } catch {
            SessionLog "Failed to compile the LogonUser wrapper in the session job: $($_.Exception.Message)" "ERROR"
            return (New-ErrorResult "Add-Type of the LogonUser wrapper failed in the job: $($_.Exception.Message)")
        }
    }

    # ---- Step 1: LogonUser (type from -LogonType, used as-is - no retry with another type) ----
    $token = $null
    if ($LogonType -eq 'Interactive') {
        $lType = [SimLogon]::LOGON32_LOGON_INTERACTIVE
        $lProv = [SimLogon]::LOGON32_PROVIDER_DEFAULT
    } else {
        $lType = [SimLogon]::LOGON32_LOGON_NEW_CREDENTIALS
        $lProv = [SimLogon]::LOGON32_PROVIDER_WINNT50
    }
    $loggedOn = [SimLogon]::LogonUser($User.Sam, $User.Domain, $User.Password, $lType, $lProv, [ref]$token)
    if (-not $loggedOn) {
        $err    = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        $errMsg = (New-Object System.ComponentModel.Win32Exception($err)).Message
        if ($err -eq 1326) {
            SessionLog "LogonUser($LogonType) rejected the password for $($User.Domain)\$($User.Sam) (Win32 1326: $errMsg) - password likely rotated by Blue Team; user will be marked stale." "WARNING"
            return @{ Sam = $User.Sam; Result = "LogonFailed"; Error = "Win32 1326: $errMsg" }
        }
        SessionLog "LogonUser($LogonType) failed for $($User.Domain)\$($User.Sam): Win32 ${err}: $errMsg" "ERROR"
        return (New-ErrorResult "LogonUser($LogonType) failed: Win32 ${err}: $errMsg")
    }
    SessionLog "LogonUser($LogonType) succeeded." "SUCCESS"

    # ---- Step 2: Map share and perform file ops ----
    # Target is always the user's home folder on the resolved share host. (all_user_passwords.csv
    # has a HomeDirectory column, but it names the DC by short name, which a workgroup VM can't
    # resolve - it is the same folder as below, so it is not used.)
    $sharePath = "\\$ShareHost\CorpData"
    $driveName = "SimU_$($User.Sam.Substring(0, [Math]::Min(4, $User.Sam.Length)))"
    $opCount   = Get-Random -Minimum 2 -Maximum 9

    # Shared state for the nested scriptblocks (a hashtable is a reference, so writes made
    # inside the impersonated delegate are visible here).
    $state = @{
        TargetRoot   = "$sharePath\Users\$($User.Sam)"
        DeptFolder   = $null
        OpsPerformed = 0
        OpErrors     = 0
        Outcome      = $null   # $null = ok, else a result hashtable to return
    }

    $performOps = {
        $targetRoot = $state.TargetRoot
        $deptFolder = $state.DeptFolder
        # Weighted operation selection: Create 25%, Modify 30%, Rename 10%, Delete 10%, Copy 25%
        function Pick-Op { $r = Get-Random -Min 1 -Max 101; if ($r -le 25) {"Create"} elseif ($r -le 55) {"Modify"} elseif ($r -le 65) {"Rename"} elseif ($r -le 75) {"Delete"} else {"Copy"} }

        function Get-SbfContent {
            $lines = @(
                "Updated project timeline - see attached for revised milestones.",
                "Per our discussion, the Q4 targets have been adjusted accordingly.",
                "Please review the attached draft before the Friday deadline.",
                "Reminder: team sync moved to 3pm. Conference room B.",
                "FYI: the supplier delivery schedule has been updated in the system.",
                "Actioned: inventory count reconciled with warehouse scan.",
                "Approved - budget allocation submitted to finance for processing.",
                "Note: Legacy timesheet entries require sign-off by EOD.",
                "See below - escalated from helpdesk (ticket HD-$(Get-Random -Minimum 10000 -Maximum 99999)).",
                "Draft report attached. Please review sections 3 and 4.",
                "Nail spec updated: gauge tolerance +/-0.05mm per QA request.",
                "Box order confirmed: 2,500 units, delivery ETA next Wednesday."
            )
            return $lines | Get-Random
        }

        # An op that finds nothing to act on (e.g. no file to modify yet, or Copy with no
        # department folder) is skipped by design and logged; an op that FAILS is an ERROR.
        for ($op = 0; $op -lt $opCount; $op++) {
            $action = Pick-Op
            try {
                switch ($action) {
                    "Create" {
                        $ext  = @(".txt",".md",".csv") | Get-Random
                        $name = "work_$(Get-Random -Min 1000 -Max 9999)_$(Get-Date -Format 'yyyyMMddHHmm')$ext"
                        $path = Join-Path $targetRoot $name
                        Get-SbfContent | Out-File $path -Encoding UTF8 -Force -ErrorAction Stop
                        SessionLog "Created: $path" "SUCCESS"
                        $state.OpsPerformed++
                    }
                    "Modify" {
                        $existing = Get-ChildItem $targetRoot -File -ErrorAction Stop |
                                    Where-Object { $_.Extension -in ".txt",".md",".csv",".html" } |
                                    Get-Random
                        if ($existing) {
                            "`n$(Get-SbfContent)" | Add-Content $existing.FullName -Encoding UTF8 -ErrorAction Stop
                            SessionLog "Modified: $($existing.Name)" "SUCCESS"
                            $state.OpsPerformed++
                        } else {
                            SessionLog "Modify: no text file in $targetRoot yet - nothing to modify." "INFO"
                        }
                    }
                    "Rename" {
                        $existing = Get-ChildItem $targetRoot -File -ErrorAction Stop |
                                    Where-Object { $_.Name -notmatch "_v\d+|_FINAL" } |
                                    Get-Random
                        if ($existing) {
                            $suffix  = @("_v2","_FINAL","_revised","_updated") | Get-Random
                            $newName = [System.IO.Path]::GetFileNameWithoutExtension($existing.Name) + $suffix + $existing.Extension
                            Rename-Item -Path $existing.FullName -NewName $newName -ErrorAction Stop
                            SessionLog "Renamed: $($existing.Name) -> $newName" "SUCCESS"
                            $state.OpsPerformed++
                        } else {
                            SessionLog "Rename: no un-renamed file in $targetRoot - nothing to rename." "INFO"
                        }
                    }
                    "Delete" {
                        $candidates = Get-ChildItem $targetRoot -File -ErrorAction Stop |
                                      Where-Object { $_.Name -match "^work_" } |
                                      Sort-Object LastWriteTime | Select-Object -First 5
                        if ($candidates) {
                            $victim = $candidates | Get-Random
                            Remove-Item $victim.FullName -Force -ErrorAction Stop
                            SessionLog "Deleted: $($victim.Name)" "SUCCESS"
                            $state.OpsPerformed++
                        } else {
                            SessionLog "Delete: no work_* file in $targetRoot - nothing to delete." "INFO"
                        }
                    }
                    "Copy" {
                        if ($deptFolder) {
                            $src = Get-ChildItem $deptFolder -File -Recurse -ErrorAction Stop |
                                   Where-Object { $_.Length -lt 512KB } | Get-Random
                            if ($src) {
                                $dest = Join-Path $targetRoot $src.Name
                                Copy-Item $src.FullName $dest -Force -ErrorAction Stop
                                SessionLog "Copied: $($src.Name) -> home dir" "SUCCESS"
                                $state.OpsPerformed++
                            } else {
                                SessionLog "Copy: no file under 512KB in $deptFolder - nothing to copy." "INFO"
                            }
                        } else {
                            SessionLog "Copy: no department folder for this user - nothing to copy." "INFO"
                        }
                    }
                }
            } catch {
                $state.OpErrors++
                SessionLog "Op $action in $targetRoot failed: $($_.Exception.Message)" "ERROR"
            }
            Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 3000)
        }
    }

    # Runs under the user's token: map the share as the user, then do the file ops.
    # (Mapping inside the impersonated logon session also keeps concurrent sessions for
    # different users from colliding on one SMB connection - Win32 1219.)
    $runOps = {
        $shareCred = [PSCredential]::new("$($User.Domain)\$($User.Sam)", (ConvertTo-SecureString $User.Password -AsPlainText -Force))
        try {
            $null = New-PSDrive -Name $driveName -PSProvider FileSystem `
                -Root $sharePath -Credential $shareCred -ErrorAction Stop
        } catch {
            $ex = $_.Exception
            while ($ex.InnerException) { $ex = $ex.InnerException }
            $code = $null
            if ($ex -is [System.ComponentModel.Win32Exception]) { $code = $ex.NativeErrorCode }
            if ($code -eq 1326 -or $ex.Message -match 'user name or password is incorrect') {
                SessionLog "Share $sharePath rejected the password for $($User.Domain)\$($User.Sam) (Win32 1326: $($ex.Message)) - password likely rotated by Blue Team; user will be marked stale." "WARNING"
                $state.Outcome = @{ Sam = $User.Sam; Result = "LogonFailed"; Error = "Share mapping Win32 1326: $($ex.Message)" }
            } else {
                SessionLog "Cannot map $sharePath as $($User.Domain)\$($User.Sam): $($_.Exception.Message)" "ERROR"
                $state.Outcome = New-ErrorResult "Cannot map ${sharePath}: $($_.Exception.Message)"
            }
            return
        }
        SessionLog "Mapped share: $sharePath" "SUCCESS"

        try {
            $userShareHome = $state.TargetRoot
            if (Test-Path -LiteralPath $userShareHome -PathType Container) {
                SessionLog "Using share home dir: $userShareHome" "INFO"
            } else {
                # Create it on the fly (design: first session for this user)
                New-Item -ItemType Directory -Path $userShareHome -Force -ErrorAction Stop | Out-Null
                SessionLog "Created and using share home: $userShareHome" "INFO"
            }

            # Dept folder for Copy operations. A user with no department, or a department
            # with no folder on the share, simply has no Copy source - logged, not hidden.
            if ($User.Dept) {
                $deptPath = "$sharePath\Departments\$($User.Dept)"
                if (Test-Path -LiteralPath $deptPath -PathType Container) {
                    $state.DeptFolder = $deptPath
                } else {
                    SessionLog "Department folder $deptPath does not exist - Copy ops have no source this session." "WARNING"
                }
            }

            & $performOps
        } finally {
            Remove-PSDrive -Name $driveName -Force -ErrorAction Stop
        }
    }

    # Run everything under the user's token. No non-impersonated substitute: if this
    # fails, the session failed.
    try {
        try {
            [System.Security.Principal.WindowsIdentity]::RunImpersonated($token, [Action]{
                & $runOps
            })
        } catch {
            SessionLog "Impersonated share/file ops failed: $($_.Exception.Message)" "ERROR"
            return (New-ErrorResult "Impersonated share/file ops failed: $($_.Exception.Message)")
        }
        if ($state.Outcome) { return $state.Outcome }

        # ---- Step 3: Dwell ----
        $dwellSec = Get-Random -Minimum $MinDwell -Maximum $MaxDwell
        SessionLog "Dwell: $dwellSec seconds (simulating user working)..." "INFO"
        Start-Sleep -Seconds $dwellSec
    } finally {
        # ---- Step 4: Cleanup (token close generates Event 4634) ----
        $token.Dispose()
    }

    if ($state.OpErrors -gt 0) {
        SessionLog "Session complete with $($state.OpErrors) failed op(s). Ops performed: $($state.OpsPerformed)" "ERROR"
        return (New-ErrorResult "$($state.OpErrors) of $opCount file op(s) failed in $($state.TargetRoot) (see ERROR lines for this session)")
    }
    SessionLog "Session complete. Ops performed: $($state.OpsPerformed)" "SUCCESS"
    return @{ Sam = $User.Sam; Result = "OK"; OpsPerformed = $state.OpsPerformed }
}

# ==============================================================================
# MAIN LOOP
# ==============================================================================

$enrolledUsers  = @()
$staleUsers     = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$lastFileReload = [datetime]::MinValue
$waveCount      = 0
$consecutiveFailedWaves = 0

Write-Log "Starting user session simulation loop..." "INFO"
Write-Log "Concurrent sessions: $MinSessions-$MaxSessions | Stagger: 0-$StaggerSec sec" "INFO"

while ($true) {
    # Reload all_user_passwords.csv every 30 minutes (picks up an updated copy of the file)
    if (([datetime]::Now - $lastFileReload).TotalMinutes -gt 30 -or $enrolledUsers.Count -eq 0) {
        # Import-UserPasswordFile exits 1 if the file is missing, unreadable or empty.
        # The share host was fixed at startup (-CorpShareHost or hosts.smb.ip).
        $enrolledUsers = Import-UserPasswordFile -FilePath $UserPasswordFile
        # Clear stale set on reload so newly re-exported users get a fresh chance
        $staleUsers.Clear()
        $lastFileReload = [datetime]::Now
    }

    # Filter out known-stale (bad password) users. This is a reported state (Blue Team
    # rotated every password), not a failure: wait for the next file reload.
    $activeUsers = @($enrolledUsers | Where-Object { -not $staleUsers.Contains($_.Sam) })
    if ($activeUsers.Count -eq 0) {
        Write-Log "All users are stale (passwords rotated by Blue Team). Waiting for file reload..." "WARNING"
        Start-Sleep -Seconds 60
        continue
    }

    $waveCount++
    $sessionCount = Get-Random -Minimum $MinSessions -Maximum ($MaxSessions + 1)
    $sessionCount = [Math]::Min($sessionCount, $activeUsers.Count)
    $sessionUsers = @($activeUsers | Get-Random -Count $sessionCount)

    Write-Log "=== Wave $waveCount | Launching $sessionCount sessions ===" "INFO"

    $jobs = @()
    foreach ($u in $sessionUsers) {
        $stagger = Get-Random -Minimum 0 -Maximum ($StaggerSec + 1)
        if ($stagger -gt 0 -and -not $DryRun) { Start-Sleep -Seconds $stagger }

        Write-Log "Starting session: $($u.Sam) ($($u.Name))" "INFO"
        $job = Start-Job -ScriptBlock $sessionBlock -ArgumentList @(
            $u, $CorpShareHost, $MinDwellSec, $MaxDwellSec, $DryRun.IsPresent, $LogFile, $csharpSource, $LogonType
        )
        $jobs += [pscustomobject]@{ Job = $job; Sam = $u.Sam }
    }

    Write-Log "All $($jobs.Count) session jobs launched. Waiting for completion..." "INFO"

    # Wait for all sessions to finish, with a hard timeout of MaxDwell + buffer
    $timeoutSec = $MaxDwellSec + 120
    $deadline   = [datetime]::Now.AddSeconds($timeoutSec)
    $timedOut   = [System.Collections.Generic.HashSet[int]]::new()
    while ($jobs | Where-Object { $_.Job.State -eq 'Running' }) {
        if ([datetime]::Now -gt $deadline) {
            foreach ($j in @($jobs | Where-Object { $_.Job.State -eq 'Running' })) {
                Write-Log "Session $($j.Sam) still running after $timeoutSec s - stopping it (counted as a failed session)." "ERROR"
                $null = $timedOut.Add($j.Job.Id)
                Stop-Job -Job $j.Job -ErrorAction Stop
            }
            break
        }
        Start-Sleep -Seconds 5
    }

    # Collect results: OK, LogonFailed (1326 -> stale, reported) or Error (logged as ERROR)
    $waveOk = 0
    $waveErrors = 0
    foreach ($j in $jobs) {
        $job = $j.Job
        if ($timedOut.Contains($job.Id)) {
            $waveErrors++
        } elseif ($job.State -eq 'Failed') {
            $reason = $job.ChildJobs[0].JobStateInfo.Reason
            Write-Log "Session job for $($j.Sam) failed: $(if ($reason) { $reason.Message } else { 'no reason recorded' })" "ERROR"
            $waveErrors++
        } else {
            try {
                $output = @(Receive-Job -Job $job -ErrorAction Stop)
            } catch {
                $output = @()
                Write-Log "Session job for $($j.Sam) wrote an error: $($_.Exception.Message)" "ERROR"
            }
            $result = if ($output.Count -gt 0) { $output[-1] } else { $null }
            if (-not $result -or -not $result.Result) {
                Write-Log "Session job for $($j.Sam) returned no result (state $($job.State))." "ERROR"
                $waveErrors++
            } elseif ($result.Result -eq "OK") {
                $waveOk++
            } elseif ($result.Result -eq "LogonFailed") {
                Write-Log "Marking $($result.Sam) as stale (bad password - $($result.Error))." "WARNING"
                $null = $staleUsers.Add($result.Sam)
            } else {
                Write-Log "Session for $($result.Sam) failed: $($result.Error)" "ERROR"
                $waveErrors++
            }
        }
        Remove-Job -Job $job -Force -ErrorAction Stop
    }

    Write-Log "Wave $waveCount complete. OK: $waveOk | Errors: $waveErrors | Active users: $($enrolledUsers.Count - $staleUsers.Count)." "SUCCESS"

    # Repeated failure must not be absorbed: a wave where sessions ran but none succeeded
    # counts against MaxConsecutiveFailures. (Waves made up only of stale-password users
    # are reported above and are not failures of the simulator.)
    if ($waveErrors -gt 0 -and $waveOk -eq 0) {
        $consecutiveFailedWaves++
        Write-Log "Wave $waveCount had no successful session ($consecutiveFailedWaves/$MaxConsecutiveFailures consecutive failed waves)." "ERROR"
        if ($consecutiveFailedWaves -ge $MaxConsecutiveFailures) {
            Write-Log "$consecutiveFailedWaves consecutive waves with no successful session - exiting. See the ERROR lines above and $LogFile; check SMB access to \\$CorpShareHost\CorpData and -LogonType ($LogonType)." "ERROR"
            exit 1
        }
    } elseif ($waveOk -gt 0) {
        $consecutiveFailedWaves = 0
    }

    # Brief rest between waves (30-60 s) before starting the next set of sessions
    $restSec = Get-Random -Minimum 30 -Maximum 61
    Write-Log "Resting $restSec s before next wave..." "INFO"
    Start-Sleep -Seconds $restSec
}
