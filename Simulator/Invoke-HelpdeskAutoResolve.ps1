<#
.SYNOPSIS
    Phase 3 - Helpdesk Auto-Resolution Engine. Runs continuously on the simulator VM.

.DESCRIPTION
    Plays the company's helpdesk staff working the ticket queue: every 2-5 minutes one
    technician is "on shift", unlocks 80% of the open lockout tickets and assigns the other
    20% to the L1 queue for Blue Team students to work by hand in the helpdesk UI.

    The technician is a real member of the helpdesk team, found by permission: whoever holds
    the account-unlock delegation (WriteProperty on lockoutTime) on OU=People - BadderBlood's
    helpdesk group. The script works AS that person, with their password from
    all_user_passwords.csv, so the ticket's "resolved by", the IIS log and the DC's 4767
    (account unlocked) event all name the same technician. No Black Team account unlocks
    anything; BlackTeam_Scorebot only READS the delegation and the group membership.

    Workflow per cycle:
      1. Find the team (scorebot, read-only): principals with the unlock delegation on
         OU=People -> group members (nested), enabled users only
      2. Pick the technician on shift: a team member with a known, working password
      3. As the technician:
           GET  /apps/helpdesk/api/tickets.aspx?status=Open
           per ticket, 80%: unlock (lockoutTime = 0 over LDAP), then
                POST resolve.aspx { status: "Resolved" }   (the app credits the logged-on user)
           per ticket, 20%: POST resolve.aspx { status: "Assigned", assignTo: "L1_HelpDesk" }

    Blue Team changes show up the way they would in a company:
      - rotated a technician's password: that technician is marked stale and skipped until
        all_user_passwords.csv is re-read (every 30 min); others take the shift
      - removed or re-scoped the delegation: the team follows the new delegation; with no one
        able to unlock, tickets stay Open and the script reports why

    No fallbacks: credentials.json (hosts + scorebot) and all_user_passwords.csv are required;
    hosts are never discovered or guessed; startup validates that the DC (LDAP 389) and the
    helpdesk host (HTTP) accept TCP connections and exits 1 if not. Failed operations are
    logged as ERROR; after -MaxConsecutiveFailures in a row the script exits 1 (the
    simulator VM's supervisor restarts it).

.PARAMETER DCHostname
    IP or FQDN of the DC. If blank, hosts.dc.ip from credentials.json is used.
.PARAMETER HelpdeskBaseUrl
    Base URL for helpdesk API endpoints.
    Default: http://<hosts.iis.ip from credentials.json>/apps/helpdesk/api
.PARAMETER CredentialFile
    Path to credentials.json (hosts block + scorebot, used read-only).
.PARAMETER UserPasswordFile
    all_user_passwords.csv (written by CreateUsers.ps1): the technicians' passwords.
.PARAMETER UnlockOU
    The OU whose account-unlock delegation defines the helpdesk team, relative to the domain.
    Default OU=People (where BadderBlood puts every employee).
.PARAMETER AutoResolvePercent
    Percentage of open tickets to auto-resolve per cycle (default: 80).
.PARAMETER MinIntervalSec / MaxIntervalSec
    Sleep range between polling cycles (default: 120-300 seconds = 2-5 minutes).
.PARAMETER MaxTicketsPerCycle
    Maximum open tickets fetched per cycle (default: 20).
.PARAMETER MaxConsecutiveFailures
    Consecutive failed operations after which the script exits 1. Default 3.
.PARAMETER ConnectTimeoutMs
    Timeout for the startup TCP reachability checks. Default 5000.

.NOTES
    Runs on the simulator VM (WORKGROUP - NOT domain-joined).
    Must have network access to DC on LDAP (389) and IIS on HTTP (80).

    Context: Educational / CTF / Active Directory Lab Environment
#>

param(
    [string]$DCHostname         = "",
    [string]$HelpdeskBaseUrl    = "",
    [string]$CredentialFile     = "C:\Simulator\credentials.json",
    [string]$UserPasswordFile   = "C:\Simulator\all_user_passwords.csv",
    [string]$UnlockOU           = "OU=People",
    [int]$AutoResolvePercent    = 80,
    [int]$MinIntervalSec        = 120,
    [int]$MaxIntervalSec        = 300,
    [int]$MaxTicketsPerCycle    = 20,
    [int]$MaxConsecutiveFailures = 3,
    [int]$ConnectTimeoutMs      = 5000,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

# ==============================================================================
# LOGGING
# ==============================================================================

$LogFile = "C:\Simulator\Logs\HelpdeskAutoResolve_$(Get-Date -Format 'yyyyMMdd').log"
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
    $line | Out-File -FilePath $LogFile -Append -Encoding UTF8
}

Write-Log "=================================================================" "INFO"
Write-Log "  BadderBlood Helpdesk Auto-Resolve Engine" "INFO"
Write-Log "  Phase 3 - Runs on Simulator VM" "INFO"
Write-Log "$(if ($DryRun) { '  DRY RUN MODE - no actual changes made' })" "WARNING"
Write-Log "=================================================================" "INFO"

# ==============================================================================
# CREDENTIAL HELPERS
# ==============================================================================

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
    $sec = ConvertTo-SecureString $entry.password -AsPlainText -Force
    return [PSCredential]::new("$($entry.domain)\$($entry.username)", $sec)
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

# The technicians' passwords (sam -> password). Exits 1 if the file cannot be read.
function Import-StaffPasswords {
    if (-not (Test-Path -LiteralPath $UserPasswordFile -PathType Leaf)) {
        Write-Log "User password file not found at '$UserPasswordFile'. Run orchestrator Phase 4 (Invoke-ContinuousActivitySimulator.ps1) and copy the Simulator folder to this VM, or pass -UserPasswordFile." "ERROR"
        exit 1
    }
    try { $rows = @(Import-Csv -LiteralPath $UserPasswordFile -Encoding UTF8 -ErrorAction Stop) } catch {
        Write-Log "Cannot read '$UserPasswordFile' as CSV: $($_.Exception.Message)" "ERROR"
        exit 1
    }
    $map = @{}
    foreach ($r in $rows) { if ($r.SamAccountName -and $r.Password) { $map[$r.SamAccountName.ToLower()] = $r.Password } }
    if ($map.Count -eq 0) { Write-Log "'$UserPasswordFile' has no SamAccountName/Password rows." "ERROR"; exit 1 }
    return $map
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

if (-not $HelpdeskBaseUrl) {
    $iisHost = Get-SimHostAddress -Explicit "" -Role "iis" -ParamName "HelpdeskBaseUrl"
    $HelpdeskBaseUrl = "http://$iisHost/apps/helpdesk/api"
}
try {
    $helpdeskUri = [Uri]$HelpdeskBaseUrl
} catch {
    Write-Log "-HelpdeskBaseUrl '$HelpdeskBaseUrl' is not a valid URL: $($_.Exception.Message)" "ERROR"
    exit 1
}

$ticketsUrl = "$HelpdeskBaseUrl/tickets.aspx"
$resolveUrl = "$HelpdeskBaseUrl/resolve.aspx"

Write-Log "DC: $DCHostname" "INFO"
Write-Log "Helpdesk tickets: $ticketsUrl" "INFO"
Write-Log "Helpdesk resolve: $resolveUrl" "INFO"
Write-Log "Auto-resolve rate: $AutoResolvePercent% | Cycle: $MinIntervalSec-$MaxIntervalSec sec | team: account-unlock delegation on $UnlockOU" "INFO"

Assert-TcpReachable -Address $DCHostname -Port 389 -What "DC LDAP"
Assert-TcpReachable -Address $helpdeskUri.Host -Port $helpdeskUri.Port -What "helpdesk API (IIS)"

# Scorebot: read-only AD access to find the team. Get-SimCredential exits 1 if missing.
$scorebotCred    = Get-SimCredential -Key "scorebot"
$NetBiosDomain   = ($scorebotCred.UserName -split '\\')[0]
$lastCredRefresh = [datetime]::Now
$StaffPasswords  = Import-StaffPasswords
$lastCsvRefresh  = [datetime]::Now
$Stale           = @{}    # technicians whose password no longer works (Blue Team rotated it)
Write-Log "Scorebot (read-only) loaded: $($scorebotCred.UserName); $($StaffPasswords.Count) user passwords loaded" "INFO"

# ==============================================================================
# THE HELPDESK TEAM: whoever holds the account-unlock delegation on $UnlockOU
# ==============================================================================

function ConvertTo-LdapFilterValue([string]$s) { return ($s -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29') }

# Returns @{ sam(lowercase) = group name } for the enabled users in groups that hold WriteProperty
# on lockoutTime for $UnlockOU (explicit or inherited), read as the scorebot.
function Get-UnlockTeam {
    $u = $scorebotCred.UserName; $p = $scorebotCred.GetNetworkCredential().Password
    $rootDse  = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$DCHostname/RootDSE", $u, $p)
    $domainDn = [string]$rootDse.Properties['defaultNamingContext'][0]
    if (-not $script:LockoutGuid) {
        $schema = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$DCHostname/$([string]$rootDse.Properties['schemaNamingContext'][0])", $u, $p)
        $hit = (New-Object System.DirectoryServices.DirectorySearcher($schema, '(lDAPDisplayName=lockoutTime)', [string[]]@('schemaIDGUID'))).FindOne()
        if (-not $hit) { throw "lockoutTime is not in the schema at $DCHostname." }
        $script:LockoutGuid = New-Object Guid (,[byte[]]$hit.Properties['schemaidguid'][0])
    }
    $ou = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$DCHostname/$UnlockOU,$domainDn", $u, $p)
    $ou.psbase.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
    $sids = @($ou.psbase.ObjectSecurity.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.ObjectType -eq $script:LockoutGuid -and
        ($_.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty) } |
        ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique)
    $base = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$DCHostname/$domainDn", $u, $p)
    $team = @{}
    foreach ($sid in $sids) {
        $g = (New-Object System.DirectoryServices.DirectorySearcher($base, "(&(objectClass=group)(objectSid=$sid))", [string[]]@('distinguishedName', 'name'))).FindOne()
        if (-not $g) { continue }                                  # not a group (a user or a well-known SID)
        $gName = [string]$g.Properties['name'][0]
        if ($gName -like 'BlackTeam*') { continue }                # competition infrastructure is not the helpdesk
        $gDn = ConvertTo-LdapFilterValue ([string]$g.Properties['distinguishedname'][0])
        $ms = New-Object System.DirectoryServices.DirectorySearcher($base,
            "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=$gDn)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
            [string[]]@('sAMAccountName'))
        $ms.PageSize = 500
        foreach ($m in $ms.FindAll()) { $team[([string]$m.Properties['samaccountname'][0]).ToLower()] = $gName }
    }
    return $team
}

# Technician on shift: a team member with a known password that has not been found stale.
function Select-Technician {
    param([hashtable]$Team)
    $ready = @($Team.Keys | Where-Object { $StaffPasswords.ContainsKey($_) -and -not $Stale.ContainsKey($_) })
    if ($ready.Count -eq 0) { return $null }
    $sam = $ready | Get-Random
    $sec = ConvertTo-SecureString $StaffPasswords[$sam] -AsPlainText -Force
    return [pscustomobject]@{ Sam = $sam; Group = $Team[$sam]; Cred = [PSCredential]::new("$NetBiosDomain\$sam", $sec) }
}

function Set-TechnicianStale {
    param([string]$Sam, [string]$Why)
    $script:Stale[$Sam] = $true
    Write-Log "Technician $Sam marked stale ($Why) - skipped until $UserPasswordFile is re-read." "WARNING"
}

# ==============================================================================
# AD UNLOCK (via DirectoryServices - no AD module needed), AS THE TECHNICIAN
# ==============================================================================

# Returns "Unlocked", "NotFound" (the ticket names a user that is not in AD - a reported outcome,
# e.g. Blue Team deleted the account), "BadCredential" (the technician's password no longer works),
# "Denied" (the technician lacks the unlock permission on that user) or "Error".
function Invoke-UnlockAccount {
    param([string]$Sam, $Tech)

    if ($DryRun) {
        Write-Log "[DRY RUN] Would unlock $Sam as $($Tech.Sam)" "WARNING"
        return "Unlocked"
    }
    $u = $Tech.Cred.UserName; $p = $Tech.Cred.GetNetworkCredential().Password
    try {
        $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$DCHostname", $u, $p)
        $searcher = New-Object System.DirectoryServices.DirectorySearcher($de)
        $searcher.Filter = "(&(objectClass=user)(sAMAccountName=$(ConvertTo-LdapFilterValue $Sam)))"
        $searcher.PropertiesToLoad.Add("distinguishedName") | Out-Null
        $result = $searcher.FindOne()
        if (-not $result) {
            Write-Log "User '$Sam' from the ticket was not found in AD - nothing to unlock." "WARNING"
            return "NotFound"
        }
        $userDN = $result.Properties["distinguishedname"][0]
        $userDE = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$DCHostname/$userDN", $u, $p)
        $userDE.Properties["lockoutTime"].Value = 0
        $userDE.CommitChanges()
        $userDE.Dispose()
        Write-Log "Unlocked: $Sam (as $($Tech.Sam))" "SUCCESS"
        return "Unlocked"
    } catch {
        $hr = 0
        $ex = $_.Exception
        while ($ex) { if ($ex -is [System.Runtime.InteropServices.COMException]) { $hr = $ex.ErrorCode; break }; $ex = $ex.InnerException }
        if ($hr -eq -2147023570) {        # 0x8007052E: unknown user name or bad password
            Set-TechnicianStale -Sam $Tech.Sam -Why 'LDAP bind rejected the password'
            return "BadCredential"
        }
        if ($hr -eq -2147024891) {        # 0x80070005: access denied
            Write-Log "$($Tech.Sam) may not unlock $Sam (access denied): the account-unlock delegation no longer covers this user." "ERROR"
            return "Denied"
        }
        Write-Log "Failed to unlock $Sam via LDAP://$DCHostname as $($Tech.Sam): $($_.Exception.Message)" "ERROR"
        return "Error"
    }
}

# ==============================================================================
# HELPDESK API, AS THE TECHNICIAN
# ==============================================================================

# Windows-auth helpdesk API. -UseBasicParsing: PS 5.1 otherwise needs the IE engine, which isn't
# there on Server Core or under SYSTEM. A 401 means the technician's password no longer works.
function Test-Unauthorized($ErrorRecord) {
    $r = $ErrorRecord.Exception.Response
    return ($r -and [int]$r.StatusCode -eq 401)
}

# Returns the ticket array (possibly empty) on success, or $null on failure (logged as ERROR).
function Get-OpenTickets {
    param($Tech)
    # ${...}: a bare $ticketsUrl?status would parse as one variable named "ticketsUrl?status"
    $url = "${ticketsUrl}?status=Open&max=$MaxTicketsPerCycle"
    try {
        $response = Invoke-WebRequest -Uri $url -Method GET -UseBasicParsing -TimeoutSec 15 -Credential $Tech.Cred -ErrorAction Stop
    } catch {
        if (Test-Unauthorized $_) { Set-TechnicianStale -Sam $Tech.Sam -Why 'the helpdesk app returned 401' }
        Write-Log "Could not fetch open tickets from $url (as $($Tech.Sam)): $($_.Exception.Message)" "ERROR"
        return $null
    }
    try {
        $json = $response.Content | ConvertFrom-Json
    } catch {
        Write-Log "Ticket list from $url is not JSON: $($response.Content)" "ERROR"
        return $null
    }
    if (-not ($json.PSObject.Properties.Name -contains 'tickets')) {
        Write-Log "Ticket list from $url has no 'tickets' field. Body: $($response.Content)" "ERROR"
        return $null
    }
    # Leading comma: keep an empty/single-element array an array through the return.
    return ,@($json.tickets)
}

# Resolved: the app credits the authenticated technician. Assigned: -AssignTo names the queue.
function Resolve-Ticket {
    param([int]$TicketId, $Tech, [string]$Resolution, [string]$Status = "Resolved", [string]$AssignTo = "")

    if ($DryRun) {
        Write-Log "[DRY RUN] Would set ticket $TicketId -> $Status as $($Tech.Sam)" "WARNING"
        return $true
    }
    $fields = @{ ticketId = $TicketId; resolution = $Resolution; status = $Status }
    if ($AssignTo) { $fields.assignTo = $AssignTo }
    $body = $fields | ConvertTo-Json -Compress
    try {
        $response = Invoke-WebRequest -Uri $resolveUrl -Method POST -Body $body -ContentType "application/json" `
            -UseBasicParsing -TimeoutSec 15 -Credential $Tech.Cred -ErrorAction Stop
    } catch {
        if (Test-Unauthorized $_) { Set-TechnicianStale -Sam $Tech.Sam -Why 'the helpdesk app returned 401' }
        Write-Log "Resolve POST to $resolveUrl failed for ticket $TicketId (status $Status, as $($Tech.Sam)): $($_.Exception.Message)" "ERROR"
        return $false
    }
    try {
        $json = $response.Content | ConvertFrom-Json
    } catch {
        Write-Log "Resolve POST to $resolveUrl for ticket $TicketId returned a non-JSON body: $($response.Content)" "ERROR"
        return $false
    }
    if ($json.success -ne $true) {
        Write-Log "Resolve POST to $resolveUrl for ticket $TicketId was not accepted (success != true). Body: $($response.Content)" "ERROR"
        return $false
    }
    return $true
}

# ==============================================================================
# RESOLUTIONS TEXT POOL
# ==============================================================================

$AutoResolutions = @(
    "Account unlocked. User notified to clear stale cached credentials."
    "Unlock-ADAccount executed. Root cause: cached credentials on mobile device."
    "Account restored. User advised to update saved passwords in browser and mobile mail client."
    "Lockout cleared. Probable cause: old password stored in Windows Credential Manager."
    "Account unlocked. User confirmed: was using old password after recent rotation."
    "Unlock complete. Recommended: enroll in SSPR to reduce future helpdesk calls."
    "Account lockout resolved. No malicious activity seen in the lockout source logs."
    "Unlock complete. Monitoring for recurrence over next 24 hours."
)

$L1Assignments = @(
    "Escalated to L1 IT staff for manual verification. Possible credential stuffing - review Event ID 4625 sources."
    "Assigned for manual follow-up. Pattern suggests compromised credentials - verify with user before unlocking."
    "Flagged for manual review. Multiple lockout events from different source IPs detected."
    "Assigned to L1 team. User reported they did not attempt login - possible account takeover."
)

# ==============================================================================
# MAIN LOOP
# ==============================================================================

$cycleCount          = 0
$consecutiveFailures = 0

# Counts a failed operation; exits 1 once MaxConsecutiveFailures is reached.
function Register-Failure {
    param([string]$What)
    $script:consecutiveFailures++
    Write-Log "$What (consecutive failures: $($script:consecutiveFailures)/$MaxConsecutiveFailures)" "ERROR"
    if ($script:consecutiveFailures -ge $MaxConsecutiveFailures) {
        Write-Log "$($script:consecutiveFailures) consecutive helpdesk/AD operations failed - exiting. See the ERROR lines above; check the helpdesk app (Phase 3, Deploy-HelpdeskSystem.ps1) at $HelpdeskBaseUrl, LDAP on $DCHostname, the account-unlock delegation on $UnlockOU, and the passwords in $UserPasswordFile." "ERROR"
        exit 1
    }
}

Write-Log "Starting auto-resolve loop..." "INFO"

while ($true) {
    # Refresh the scorebot every 5 minutes and the password list every 30 (honours updates;
    # both exit 1 if their file has gone). Re-reading the list clears the stale technicians.
    if (([datetime]::Now - $lastCredRefresh).TotalMinutes -gt 5) {
        $scorebotCred    = Get-SimCredential -Key "scorebot"
        $lastCredRefresh = [datetime]::Now
    }
    if (([datetime]::Now - $lastCsvRefresh).TotalMinutes -gt 30) {
        $StaffPasswords = Import-StaffPasswords
        $Stale          = @{}
        $lastCsvRefresh = [datetime]::Now
        Write-Log "Re-read $UserPasswordFile ($($StaffPasswords.Count) passwords); stale technicians cleared" "INFO"
    }

    $cycleCount++
    Write-Log "--- Cycle $cycleCount | $(Get-Date -Format 'HH:mm:ss') ---" "INFO"

    $tech = $null
    try {
        $team = Get-UnlockTeam
        $tech = Select-Technician -Team $team
        if (-not $tech) {
            Register-Failure "Nobody to work the queue: $($team.Count) user(s) hold the account-unlock delegation on $UnlockOU, none with a known, working password. Tickets stay open."
        }
    } catch {
        Register-Failure "Could not read the helpdesk team from AD as $($scorebotCred.UserName): $($_.Exception.Message)"
    }

    if ($tech) {
        Write-Log "On shift: $($tech.Sam) ($($tech.Group), $($team.Count) on the team)" "INFO"
        $openTickets = Get-OpenTickets -Tech $tech
        if ($null -eq $openTickets) {
            Register-Failure "Ticket fetch failed in cycle $cycleCount."
        } elseif ($openTickets.Count -eq 0) {
            $consecutiveFailures = 0
            Write-Log "No open tickets found. Sleeping..." "INFO"
        } else {
            $consecutiveFailures = 0
            Write-Log "Found $($openTickets.Count) open ticket(s)." "INFO"
            $autoResolved = 0; $assigned = 0; $failed = 0

            foreach ($ticket in $openTickets) {
                if ($Stale.ContainsKey($tech.Sam)) { break }   # password rotated mid-shift: next cycle, next technician
                $tid  = $ticket.ticketId
                $tnum = $ticket.ticketNumber
                $sam  = $ticket.userSam

                $roll = Get-Random -Minimum 1 -Maximum 101
                if ($roll -le $AutoResolvePercent) {
                    Write-Log "Auto-resolving $tnum ($sam) as $($tech.Sam)..." "INFO"
                    $unlock = Invoke-UnlockAccount -Sam $sam -Tech $tech
                    if ($unlock -in 'Error', 'Denied', 'BadCredential') {
                        # Do NOT mark the ticket resolved when the unlock itself failed - leave it Open.
                        $failed++
                        Register-Failure "Unlock of $sam as $($tech.Sam) failed ($unlock); ticket $tnum left Open."
                    } else {
                        $resolution = ($AutoResolutions | Get-Random)
                        if ($unlock -eq "NotFound") { $resolution = "Unlock not performed: user not found in AD. " + $resolution }
                        if (Resolve-Ticket -TicketId $tid -Tech $tech -Resolution $resolution -Status "Resolved") {
                            Write-Log "Resolved: $tnum - $sam (by $($tech.Sam))" "SUCCESS"
                            $autoResolved++
                            $consecutiveFailures = 0
                        } else {
                            $failed++
                            Register-Failure "API update (Resolved) failed for $tnum."
                        }
                    }
                } else {
                    Write-Log "Assigning $tnum ($sam) to the L1 queue (triaged by $($tech.Sam))..." "INFO"
                    if (Resolve-Ticket -TicketId $tid -Tech $tech -Resolution ($L1Assignments | Get-Random) -Status "Assigned" -AssignTo "L1_HelpDesk") {
                        Write-Log "Assigned: $tnum - $sam" "SUCCESS"
                        $assigned++
                        $consecutiveFailures = 0
                    } else {
                        $failed++
                        Register-Failure "API update (Assigned) failed for $tnum."
                    }
                }
                # Brief pause between tickets to avoid hammering the API
                Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 2000)
            }
            Write-Log "Cycle $cycleCount summary ($($tech.Sam)): AutoResolved=$autoResolved, Assigned=$assigned, Failed=$failed" "SUCCESS"
        }
    }

    $sleepSec = Get-Random -Minimum $MinIntervalSec -Maximum $MaxIntervalSec
    Write-Log "Next cycle in $sleepSec seconds." "INFO"
    Start-Sleep -Seconds $sleepSec
}
