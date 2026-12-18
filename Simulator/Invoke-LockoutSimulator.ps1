<#
.SYNOPSIS
    Phase 3 - Lockout Generator. Runs continuously on the simulator VM.

.DESCRIPTION
    Every 5-10 minutes, picks 1-3 random enabled AD users and generates
    enough bad authentication attempts to trigger AD account lockouts.
    After locking a user it immediately submits a helpdesk ticket to the
    IIS /apps/helpdesk/api/submit.aspx endpoint.

    Authentication method: DirectoryEntry LDAP bind against the DC.
    This produces AUTHENTIC Event ID 4625 (failed logon) and 4740 (lockout)
    entries in the DC's Security log - real noise for SIEM exercises.

    The script:
      - Reads the current domain lockout policy so it always trips the
        threshold regardless of what Blue Team sets it to.
      - Uses DirectoryEntry (not Test-ADAuthentication) to get 4625 events.
      - POSTs a JSON ticket to the helpdesk API authenticating as the scorebot
        account (-Credential), since a workgroup VM has no domain identity.
      - Reads credentials from C:\Simulator\credentials.json (scorebot account).
        The scorebot credential is REQUIRED; the script exits 1 without it.
      - Skips privileged accounts (Domain Admins, etc.) to avoid catastrophic lockouts.

    No fallbacks: hosts are never discovered or guessed. Startup validates that
    the DC (LDAP 389) and the helpdesk host (HTTP) accept TCP connections and
    exits 1 if not. An LDAP failure (user list, lockout policy, unexpected bind
    error) exits 1. A failed helpdesk POST is logged as ERROR; after
    -MaxConsecutiveFailures failed POSTs in a row the script exits 1.

.PARAMETER DCHostname
    IP or FQDN of the domain controller. If blank, hosts.dc.ip from
    credentials.json is used. If neither is present the script exits 1.

.PARAMETER HelpdeskUrl
    Full URL to the helpdesk submit endpoint.
    Default: http://<hosts.iis.ip from credentials.json>/apps/helpdesk/api/submit.aspx
    (exits 1 if blank and credentials.json has no hosts.iis.ip).

.PARAMETER CredentialFile
    Path to credentials.json on the simulator VM.

.PARAMETER MinIntervalSec / MaxIntervalSec
    Sleep range between lockout waves. Default: 300-600 (5-10 min).

.PARAMETER MaxTargetsPerWave
    Max users to lock out per wave. Default 3 (matches plan spec).

.PARAMETER MaxConsecutiveFailures
    Number of consecutive failed helpdesk ticket POSTs after which the script
    exits 1. Default 3.

.PARAMETER ConnectTimeoutMs
    Timeout for the startup TCP reachability checks. Default 5000.

.NOTES
    Runs on the simulator VM (WORKGROUP - NOT domain-joined).
    Requires network connectivity to DC on LDAP (389) and HTTP (80).

    Context: Educational / CTF / Active Directory Lab Environment
#>

param(
    [string]$DCHostname      = "",
    [string]$HelpdeskUrl     = "",
    [string]$CredentialFile  = "C:\Simulator\credentials.json",
    [int]$MinIntervalSec     = 300,
    [int]$MaxIntervalSec     = 600,
    [int]$MaxTargetsPerWave  = 3,
    [int]$MaxConsecutiveFailures = 3,
    [int]$ConnectTimeoutMs   = 5000,
    [switch]$DryRun           # Simulate without actually sending bad passwords
)

$ErrorActionPreference = "Stop"

# ==============================================================================
# LOGGING
# ==============================================================================

$LogFile = "C:\Simulator\Logs\LockoutSimulator_$(Get-Date -Format 'yyyyMMdd').log"
$LogDir  = Split-Path $LogFile
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $ts  = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$ts] [$Level] $Message"
    switch ($Level) {
        "INFO"    { Write-Host $line -ForegroundColor Cyan }
        "SUCCESS" { Write-Host $line -ForegroundColor Green }
        "WARNING" { Write-Host $line -ForegroundColor Yellow }
        "ERROR"   { Write-Host $line -ForegroundColor Red }
        default   { Write-Host $line }
    }
    $line | Out-File -FilePath $LogFile -Append -Encoding UTF8
}

Write-Log "=================================================================" "INFO"
Write-Log "  BadderBlood Lockout Simulator" "INFO"
Write-Log "  Phase 3 - Runs on Simulator VM" "INFO"
Write-Log "$(if ($DryRun) { '  DRY RUN MODE - no bad passwords sent' })" "WARNING"
Write-Log "=================================================================" "INFO"

# ==============================================================================
# LOAD CREDENTIALS
# ==============================================================================

# credentials.json is required: it holds the scorebot credential and the "hosts"
# block written by Phase 1 (Deploy-BlackTeamAccounts.ps1).
function Read-CredentialFile {
    if (-not (Test-Path -LiteralPath $CredentialFile -PathType Leaf)) {
        Write-Log "credentials.json not found at '$CredentialFile'. Run Phase 1 (Deploy-BlackTeamAccounts.ps1) on the DC and copy the Simulator folder to this VM, or pass -CredentialFile." "ERROR"
        exit 1
    }
    try {
        return (Get-Content -LiteralPath $CredentialFile -Raw -ErrorAction Stop | ConvertFrom-Json)
    } catch {
        Write-Log "Failed to read/parse '$CredentialFile' as JSON: $($_.Exception.Message)" "ERROR"
        exit 1
    }
}

function Get-SimCredential {
    param([string]$Key)
    $json  = Read-CredentialFile
    $entry = $json.$Key
    if (-not $entry) {
        Write-Log "credentials.json ('$CredentialFile') has no '$Key' entry. Re-run Phase 1 (Deploy-BlackTeamAccounts.ps1)." "ERROR"
        exit 1
    }
    foreach ($field in 'username','domain','password') {
        if (-not $entry.$field) {
            Write-Log "credentials.json ('$CredentialFile') entry '$Key' has no '$field' value. Re-run Phase 1 (Deploy-BlackTeamAccounts.ps1)." "ERROR"
            exit 1
        }
    }
    $secPass = ConvertTo-SecureString $entry.password -AsPlainText -Force
    return [PSCredential]::new("$($entry.domain)\$($entry.username)", $secPass)
}

# Address for a role: the explicit parameter if given, otherwise hosts.<role>.ip from
# credentials.json (an IP is what a workgroup VM can always reach). Nothing else.
function Get-SimHostAddress {
    param([string]$Explicit, [string]$Role, [string]$ParamName)
    if ($Explicit) { return $Explicit }
    $h = (Read-CredentialFile).hosts
    if (-not $h -or -not $h.$Role -or -not $h.$Role.ip) {
        Write-Log "No $Role host: -$ParamName was not given and '$CredentialFile' has no hosts.$Role.ip. Re-run Phase 1 (Deploy-BlackTeamAccounts.ps1) so credentials.json has a 'hosts' block, or pass -$ParamName." "ERROR"
        exit 1
    }
    return [string]$h.$Role.ip
}

# Startup reachability check - fail now rather than discovering it mid-loop.
function Assert-TcpReachable {
    param([string]$Address, [int]$Port, [string]$What)
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $tcp.BeginConnect($Address, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($ConnectTimeoutMs)) {
            throw "no TCP connection within $ConnectTimeoutMs ms"
        }
        $tcp.EndConnect($ar)
    } catch {
        Write-Log "Cannot reach $What at ${Address}:$Port - $($_.Exception.Message). Check the address, that the service is running, and the firewall between this VM and the host." "ERROR"
        exit 1
    } finally {
        $tcp.Close()
    }
    Write-Log "Reachable: $What at ${Address}:$Port" "SUCCESS"
}

# ==============================================================================
# RESOLVE DC + HELPDESK URL (explicit parameter, else credentials.json hosts.<role>.ip)
# ==============================================================================

$DCHostname = Get-SimHostAddress -Explicit $DCHostname -Role "dc" -ParamName "DCHostname"

if (-not $HelpdeskUrl) {
    $iisHost = Get-SimHostAddress -Explicit "" -Role "iis" -ParamName "HelpdeskUrl"
    $HelpdeskUrl = "http://$iisHost/apps/helpdesk/api/submit.aspx"
}
try {
    $helpdeskUri = [Uri]$HelpdeskUrl
} catch {
    Write-Log "-HelpdeskUrl '$HelpdeskUrl' is not a valid URL: $($_.Exception.Message)" "ERROR"
    exit 1
}

Write-Log "DC: $DCHostname" "INFO"
Write-Log "Helpdesk API: $HelpdeskUrl" "INFO"

Assert-TcpReachable -Address $DCHostname -Port 389 -What "DC LDAP"
Assert-TcpReachable -Address $helpdeskUri.Host -Port $helpdeskUri.Port -What "helpdesk API (IIS)"

# ==============================================================================
# LOAD SCOREBOT CREDENTIALS (required - AD queries and helpdesk auth from a workgroup VM)
# ==============================================================================

$scorebotCred = Get-SimCredential -Key "scorebot"
Write-Log "Scorebot credential loaded: $($scorebotCred.UserName)" "INFO"

# ==============================================================================
# FETCH AD USERS (done once at startup, refreshed every hour)
# ==============================================================================

function Get-SimUsers {
    Write-Log "Fetching AD user list from $DCHostname..." "INFO"
    try {
        $ldapPath = "LDAP://$DCHostname"
        $de = New-Object System.DirectoryServices.DirectoryEntry($ldapPath,
            $scorebotCred.UserName, $scorebotCred.GetNetworkCredential().Password)
        $searcher = New-Object System.DirectoryServices.DirectorySearcher($de)

        $searcher.Filter   = "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
        $searcher.PageSize = 1000
        $searcher.PropertiesToLoad.AddRange([string[]]@("sAMAccountName","displayName","department","memberOf"))

        $results = $searcher.FindAll()
        $users   = @()

        # Fetch privileged group DNs to exclude them
        $privGroups = @("Domain Admins","Enterprise Admins","Schema Admins","Administrators","Protected Users")
        $privDNs    = @()
        foreach ($grpName in $privGroups) {
            $gde = New-Object System.DirectoryServices.DirectoryEntry($ldapPath,
                $scorebotCred.UserName, $scorebotCred.GetNetworkCredential().Password)
            $gSearcher = New-Object System.DirectoryServices.DirectorySearcher($gde)
            $gSearcher.Filter = "(&(objectClass=group)(name=$grpName))"
            $gSearcher.PropertiesToLoad.Add("distinguishedName") | Out-Null
            $gResult = $gSearcher.FindOne()
            # A missing privileged group means the exclusion list would be incomplete and
            # privileged accounts could be locked out - refuse rather than carry on.
            if (-not $gResult) {
                throw "privileged group '$grpName' was not found via $ldapPath, so its members cannot be excluded from lockouts"
            }
            $privDNs += $gResult.Properties["distinguishedname"][0]
        }

        foreach ($result in $results) {
            $sam     = $result.Properties["samaccountname"][0]
            $name    = if ($result.Properties["displayname"].Count   -gt 0) { $result.Properties["displayname"][0]  } else { $sam }
            $dept    = if ($result.Properties["department"].Count     -gt 0) { $result.Properties["department"][0]   } else { "" }
            $memberOf = @($result.Properties["memberof"])

            # Skip BlackTeam accounts, service accounts, and privileged users
            if ($sam -match "BlackTeam_|Administrator|Guest|krbtgt") { continue }
            if ($sam -match "^svc_|^svc-|SA$")                       { continue }

            # Skip if in any privileged group
            $isPriv = $false
            foreach ($dn in $privDNs) {
                if ($memberOf -contains $dn) { $isPriv = $true; break }
            }
            if ($isPriv) { continue }

            $users += @{ Sam = $sam; Name = $name; Dept = $dept }
        }

        $results.Dispose()
    } catch {
        Write-Log "Failed to fetch AD users from LDAP://$DCHostname as $($scorebotCred.UserName): $($_.Exception.Message)" "ERROR"
        exit 1
    }
    if ($users.Count -eq 0) {
        Write-Log "LDAP://$DCHostname returned no eligible users (enabled, non-privileged, non-service, non-BlackTeam). Nothing to lock out - check the domain has been populated by Invoke-BadderBlood.ps1." "ERROR"
        exit 1
    }
    Write-Log "Loaded $($users.Count) eligible users for lockout simulation." "SUCCESS"
    return $users
}

# ==============================================================================
# GET LOCKOUT THRESHOLD
# ==============================================================================

function Get-LockoutThreshold {
    try {
        $ldapPath = "LDAP://$DCHostname"
        $de = New-Object System.DirectoryServices.DirectoryEntry($ldapPath,
            $scorebotCred.UserName, $scorebotCred.GetNetworkCredential().Password)

        # lockoutThreshold is an attribute of the domain root
        $raw = $de.Properties["lockoutThreshold"].Value
        $de.Dispose()
    } catch {
        Write-Log "Could not read lockoutThreshold from the domain root at LDAP://$DCHostname as $($scorebotCred.UserName): $($_.Exception.Message)" "ERROR"
        exit 1
    }
    if ($null -eq $raw) {
        Write-Log "LDAP://$DCHostname returned no lockoutThreshold attribute on the domain root - cannot size the lockout wave." "ERROR"
        exit 1
    }
    $threshold = [int]$raw
    Write-Log "Current domain lockout threshold: $threshold" "INFO"
    return $threshold
}

# ==============================================================================
# GENERATE BAD AUTH ATTEMPTS (produces Event ID 4625, then 4740)
# ==============================================================================

function Invoke-BadAuthAttempts {
    param(
        [string]$Sam,
        [string]$DCHost,
        [int]$Count,
        [PSCredential]$ValidCred   # Optional - used for context if available
    )

    if ($DryRun) {
        Write-Log "[DRY RUN] Would send $Count bad auth attempts for $Sam" "WARNING"
        return $true
    }

    $ldapPath = "LDAP://$DCHost"
    $locked   = $false

    for ($i = 1; $i -le $Count; $i++) {
        try {
            # Use a deterministically bad password that won't accidentally match
            $badPass = "WrongPass_Simulator_$(Get-Date -Format 'HHmmss')_Attempt${i}!"
            $entry   = New-Object System.DirectoryServices.DirectoryEntry(
                $ldapPath, "$Sam", $badPass,
                [System.DirectoryServices.AuthenticationTypes]::Secure
            )
            # Force the bind - this generates Event ID 4625 on the DC
            $null = $entry.NativeObject
            $entry.Dispose()
        } catch {
            # The bind is MEANT to fail. Only two failures are expected:
            #   0x8007052E "The user name or password is incorrect"         = 4625 generated
            #   0x80070775 "The referenced account is currently locked out" = 4740 already fired
            # Anything else (server not operational, timeout, ...) means no auth event reached
            # the DC, so it is an error, not noise.
            $ex = $_.Exception
            while ($ex.InnerException) { $ex = $ex.InnerException }
            if ($ex.HResult -eq -2147023243 -or $ex.Message -match "locked out") {
                $locked = $true
                break
            }
            if (-not ($ex.HResult -eq -2147023570 -or $ex.Message -match "user name or password is incorrect")) {
                Write-Log "Bad-auth attempt $i/$Count for $Sam against $ldapPath failed unexpectedly (HResult 0x$('{0:X8}' -f $ex.HResult)): $($ex.Message). Expected only 'user name or password is incorrect' or 'locked out'." "ERROR"
                exit 1
            }
        }
        Start-Sleep -Milliseconds (Get-Random -Minimum 200 -Maximum 800)
    }

    if ($locked) {
        Write-Log "DC reported $Sam as locked out." "INFO"
    } else {
        Write-Log "DC did not report $Sam as locked out after $Count bad attempts (lockout policy may be disabled or higher than read)." "WARNING"
    }
    return $locked
}

# ==============================================================================
# SUBMIT HELPDESK TICKET
# ==============================================================================

function Submit-HelpdeskTicket {
    param(
        [string]$UserSam,
        [string]$DisplayName,
        [string]$Department,
        [int]$AttemptCount
    )

    $issues = @(
        "Account locked out after $AttemptCount failed login attempts. User cannot access workstation.",
        "Locked out of domain. User reports $AttemptCount incorrect password attempts detected.",
        "Account lockout triggered - $AttemptCount bad auth events recorded. Possible stale cached credentials.",
        "User locked out. Automated monitoring detected $AttemptCount failed authentications.",
        "Cannot log in - account appears locked after $AttemptCount failed attempts."
    )

    $body = @{
        userSam     = $UserSam
        displayName = $DisplayName
        department  = $Department
        issue       = ($issues | Get-Random)
        priority    = if ($AttemptCount -ge 8) { "High" } elseif ($AttemptCount -ge 5) { "Medium" } else { "Low" }
        source      = "Automated Monitoring"
    } | ConvertTo-Json -Compress

    # A workgroup simulator VM has no domain identity of its own, so authenticate to the
    # Windows-auth helpdesk API as the scorebot account. -UseBasicParsing: PS 5.1 otherwise
    # needs the IE engine, which isn't there on Server Core or under SYSTEM.
    try {
        $response = Invoke-WebRequest -Uri $HelpdeskUrl `
            -Method POST `
            -Body $body `
            -ContentType "application/json" `
            -UseBasicParsing `
            -TimeoutSec 15 `
            -Credential $scorebotCred `
            -ErrorAction Stop
    } catch {
        Write-Log "Helpdesk POST to $HelpdeskUrl failed for $UserSam (as $($scorebotCred.UserName)): $($_.Exception.Message)" "ERROR"
        return $null
    }

    if ($response.StatusCode -ne 200) {
        Write-Log "Helpdesk POST to $HelpdeskUrl for $UserSam returned HTTP $($response.StatusCode) (expected 200). Body: $($response.Content)" "ERROR"
        return $null
    }
    try {
        $json = $response.Content | ConvertFrom-Json
    } catch {
        Write-Log "Helpdesk POST to $HelpdeskUrl for $UserSam returned a non-JSON body: $($response.Content)" "ERROR"
        return $null
    }
    if (-not $json.ticketNumber) {
        Write-Log "Helpdesk POST to $HelpdeskUrl for $UserSam returned no ticketNumber. Body: $($response.Content)" "ERROR"
        return $null
    }
    Write-Log "Ticket submitted for $UserSam - $($json.ticketNumber)" "SUCCESS"
    return $json.ticketNumber
}

# ==============================================================================
# MAIN LOOP
# ==============================================================================

$simUsers       = @()
$lastUserRefresh = [datetime]::MinValue
$waveCount      = 0
$consecutiveTicketFailures = 0

Write-Log "Starting lockout simulation loop..." "INFO"
Write-Log "Interval: $MinIntervalSec-$MaxIntervalSec seconds | Max targets/wave: $MaxTargetsPerWave" "INFO"

while ($true) {
    # Refresh user list every 60 minutes (Get-SimUsers exits 1 on failure or an empty list)
    if (([datetime]::Now - $lastUserRefresh).TotalMinutes -gt 60 -or $simUsers.Count -eq 0) {
        $simUsers        = Get-SimUsers
        $lastUserRefresh = [datetime]::Now
    }

    # Get current lockout threshold (re-read every wave so hardening is respected)
    $threshold = Get-LockoutThreshold
    if ($threshold -eq 0) {
        Write-Log "Lockout policy is disabled (threshold=0) - no lockouts will occur. Still generating noise..." "WARNING"
        $threshold = 5   # Generate some noise events even if lockouts are off
    }

    # Pick 1-MaxTargetsPerWave random users
    $targetCount = Get-Random -Minimum 1 -Maximum ($MaxTargetsPerWave + 1)
    $targets     = $simUsers | Get-Random -Count ([Math]::Min($targetCount, $simUsers.Count))
    $waveCount++

    Write-Log "--- Wave $waveCount | Targets: $($targets.Count) | Threshold: $threshold ---" "INFO"

    foreach ($target in @($targets)) {
        $sam  = $target.Sam
        $name = $target.Name
        $dept = $target.Dept

        # Send threshold + 1..3 extra attempts to ensure lockout fires
        $attempts = $threshold + (Get-Random -Minimum 1 -Maximum 4)
        Write-Log "Sending $attempts bad auth attempts for $sam ($name)..." "INFO"

        $null = Invoke-BadAuthAttempts -Sam $sam -DCHost $DCHostname -Count $attempts

        Write-Log "Bad auth complete for $sam - submitting helpdesk ticket..." "INFO"
        $ticketNum = Submit-HelpdeskTicket -UserSam $sam -DisplayName $name `
            -Department $dept -AttemptCount $attempts

        if ($ticketNum) {
            Write-Log "Lockout wave for $sam complete. Ticket: $ticketNum" "SUCCESS"
            $consecutiveTicketFailures = 0
        } else {
            $consecutiveTicketFailures++
            Write-Log "Lockout wave for $sam complete but ticket submission FAILED (consecutive failures: $consecutiveTicketFailures/$MaxConsecutiveFailures)." "ERROR"
            if ($consecutiveTicketFailures -ge $MaxConsecutiveFailures) {
                Write-Log "$consecutiveTicketFailures consecutive helpdesk ticket POSTs to $HelpdeskUrl failed - exiting. See the ERROR lines above for each failure; check the helpdesk app (Phase 3, Deploy-HelpdeskSystem.ps1) on the IIS host and the scorebot account's access." "ERROR"
                exit 1
            }
        }

        # Small delay between targets in the same wave
        Start-Sleep -Seconds (Get-Random -Minimum 5 -Maximum 20)
    }

    $sleepSec = Get-Random -Minimum $MinIntervalSec -Maximum $MaxIntervalSec
    Write-Log "Wave $waveCount complete. Next wave in $sleepSec seconds." "INFO"
    Start-Sleep -Seconds $sleepSec
}
