<#
.SYNOPSIS
    Phase 3 - Helpdesk Auto-Resolution Engine. Runs continuously on the simulator VM.

.DESCRIPTION
    Polls ITDeskDB.Tickets every 2-5 minutes for Open tickets and automatically
    resolves 80% of them by running Unlock-ADAccount against the DC.

    The remaining 20% are set to 'Assigned' status, leaving them as manual
    work items for Blue Team students to complete via the helpdesk UI.

    Workflow per cycle:
      1. GET /apps/helpdesk/api/tickets.aspx?status=Open - fetch open tickets
      2. For each open ticket, randomly decide: auto-resolve (80%) or assign (20%)
      3. Auto-resolve path:
           a. Run Unlock-ADAccount via LDAP (using BlackTeam_Scorebot creds)
           b. POST /apps/helpdesk/api/resolve.aspx  { status: "Resolved" }
           c. Log success/failure
      4. Assign path:
           POST /apps/helpdesk/api/resolve.aspx  { status: "Assigned", resolvedBy: "L1_HelpDesk" }

    This design means:
      - Blue Team always has some non-zero manual tickets to work (realism)
      - The auto-resolve loop proves Unlock-ADAccount connectivity (AD health scoring)
      - Ticket volume grows over time but never explodes (80% drainage rate)

    No fallbacks: the scorebot credential in credentials.json is REQUIRED (used for
    LDAP unlocks and for Windows auth to the helpdesk API); hosts are never
    discovered or guessed; startup validates that the DC (LDAP 389) and helpdesk
    host (HTTP) accept TCP connections and exits 1 if not. Failed API calls and
    failed unlocks are logged as ERROR; after -MaxConsecutiveFailures failed
    operations in a row the script exits 1.

.PARAMETER DCHostname
    IP or FQDN of the DC. If blank, hosts.dc.ip from credentials.json is used.
    If neither is present the script exits 1.

.PARAMETER HelpdeskBaseUrl
    Base URL for helpdesk API endpoints.
    Default: http://<hosts.iis.ip from credentials.json>/apps/helpdesk/api
    (exits 1 if blank and credentials.json has no hosts.iis.ip).

.PARAMETER CredentialFile
    Path to credentials.json.

.PARAMETER AutoResolvePercent
    Percentage of open tickets to auto-resolve per cycle (default: 80).

.PARAMETER MinIntervalSec / MaxIntervalSec
    Sleep range between polling cycles (default: 120-300 seconds = 2-5 minutes).

.PARAMETER MaxTicketsPerCycle
    Maximum open tickets fetched per cycle (default: 20).

.PARAMETER MaxConsecutiveFailures
    Number of consecutive failed operations (ticket fetch, unlock, or resolve
    POST) after which the script exits 1. Default 3.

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
# CREDENTIAL HELPER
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
Write-Log "Auto-resolve rate: $AutoResolvePercent% | Cycle: $MinIntervalSec-$MaxIntervalSec sec" "INFO"

Assert-TcpReachable -Address $DCHostname -Port 389 -What "DC LDAP"
Assert-TcpReachable -Address $helpdeskUri.Host -Port $helpdeskUri.Port -What "helpdesk API (IIS)"

# Scorebot credential is required (LDAP unlocks + helpdesk Windows auth). Get-SimCredential exits 1 if missing.
$scorebotCred    = Get-SimCredential -Key "scorebot"
$lastCredRefresh = [datetime]::Now
Write-Log "Scorebot credentials loaded: $($scorebotCred.UserName)" "INFO"

# ==============================================================================
# AD UNLOCK FUNCTION (via DirectoryServices - no AD module needed)
# ==============================================================================

# Returns "Unlocked", "NotFound" (the ticket names a user that is not in AD - a reported
# outcome, e.g. Blue Team deleted the account) or "Error" (LDAP failure, logged as ERROR).
function Invoke-UnlockAccount {
    param([string]$Sam, [PSCredential]$Cred)

    if ($DryRun) {
        Write-Log "[DRY RUN] Would unlock: $Sam" "WARNING"
        return "Unlocked"
    }

    try {
        $ldapPath = "LDAP://$DCHostname"
        $de = New-Object System.DirectoryServices.DirectoryEntry(
            $ldapPath, $Cred.UserName, $Cred.GetNetworkCredential().Password)
        $searcher = New-Object System.DirectoryServices.DirectorySearcher($de)

        $searcher.Filter = "(&(objectClass=user)(sAMAccountName=$Sam))"
        $searcher.PropertiesToLoad.Add("distinguishedName") | Out-Null
        $result = $searcher.FindOne()
        if (-not $result) {
            Write-Log "User '$Sam' from the ticket was not found in AD via $ldapPath - nothing to unlock." "WARNING"
            return "NotFound"
        }

        $userDN = $result.Properties["distinguishedname"][0]
        $userDE = New-Object System.DirectoryServices.DirectoryEntry(
            "LDAP://$DCHostname/$userDN",
            $Cred.UserName,
            $Cred.GetNetworkCredential().Password)

        # Clear lockout: set lockoutTime to 0
        $userDE.Properties["lockoutTime"].Value = 0
        $userDE.CommitChanges()
        $userDE.Dispose()
        Write-Log "Unlocked: $Sam" "SUCCESS"
        return "Unlocked"
    } catch {
        Write-Log "Failed to unlock $Sam via LDAP://$DCHostname as $($Cred.UserName): $($_.Exception.Message)" "ERROR"
        return "Error"
    }
}

# ==============================================================================
# FETCH OPEN TICKETS
# ==============================================================================

# A workgroup simulator VM has no domain identity of its own, so authenticate to the
# Windows-auth helpdesk API as the scorebot account (required). -UseBasicParsing: PS 5.1
# otherwise needs the IE engine, which isn't there on Server Core or under SYSTEM.

# Returns the ticket array (possibly empty) on success, or $null on failure (logged as ERROR).
function Get-OpenTickets {
    # ${...}: a bare $ticketsUrl?status would parse as one variable named "ticketsUrl?status"
    $url = "${ticketsUrl}?status=Open&max=$MaxTicketsPerCycle"
    try {
        $response = Invoke-WebRequest -Uri $url `
            -Method GET `
            -UseBasicParsing `
            -TimeoutSec 15 `
            -Credential $script:scorebotCred `
            -ErrorAction Stop
    } catch {
        Write-Log "Could not fetch open tickets from $url (as $($script:scorebotCred.UserName)): $($_.Exception.Message)" "ERROR"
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

# ==============================================================================
# POST RESOLVE
# ==============================================================================

function Resolve-Ticket {
    param(
        [int]$TicketId,
        [string]$ResolvedBy,
        [string]$Resolution,
        [string]$Status = "Resolved"
    )

    if ($DryRun) {
        Write-Log "[DRY RUN] Would set ticket $TicketId -> $Status by $ResolvedBy" "WARNING"
        return $true
    }

    $body = @{
        ticketId   = $TicketId
        resolvedBy = $ResolvedBy
        resolution = $Resolution
        status     = $Status
    } | ConvertTo-Json -Compress

    try {
        $response = Invoke-WebRequest -Uri $resolveUrl `
            -Method POST `
            -Body $body `
            -ContentType "application/json" `
            -UseBasicParsing `
            -TimeoutSec 15 `
            -Credential $script:scorebotCred `
            -ErrorAction Stop
    } catch {
        Write-Log "Resolve POST to $resolveUrl failed for ticket $TicketId (status $Status, as $($script:scorebotCred.UserName)): $($_.Exception.Message)" "ERROR"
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
    "Account unlocked via automated monitoring. User notified to clear stale cached credentials."
    "Unlock-ADAccount executed successfully. Root cause: cached credentials on mobile device."
    "Account restored. User advised to update saved passwords in browser and mobile mail client."
    "Lockout cleared. Probable cause: old password stored in Windows Credential Manager."
    "Account unlocked. User confirmed: was using old password after recent rotation."
    "Automated unlock complete. Recommended: enroll in SSPR to reduce future helpdesk calls."
    "Account lockout resolved. No malicious activity detected in lockout source logs."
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
        Write-Log "$($script:consecutiveFailures) consecutive helpdesk/AD operations failed - exiting. See the ERROR lines above; check the helpdesk app (Phase 3, Deploy-HelpdeskSystem.ps1) at $HelpdeskBaseUrl, LDAP on $DCHostname, and the scorebot account in $CredentialFile." "ERROR"
        exit 1
    }
}

Write-Log "Starting auto-resolve loop..." "INFO"

while ($true) {
    # Refresh credentials every 5 minutes (honours credentials.json updates).
    # Get-SimCredential exits 1 if the file or the scorebot entry has gone.
    if (([datetime]::Now - $lastCredRefresh).TotalMinutes -gt 5) {
        $scorebotCred    = Get-SimCredential -Key "scorebot"
        $lastCredRefresh = [datetime]::Now
        Write-Log "Scorebot credentials loaded: $($scorebotCred.UserName)" "INFO"
    }

    $cycleCount++
    Write-Log "--- Cycle $cycleCount | $(Get-Date -Format 'HH:mm:ss') ---" "INFO"

    # Fetch open tickets ($null = fetch failed, already logged)
    $openTickets = Get-OpenTickets
    if ($null -eq $openTickets) {
        Register-Failure "Ticket fetch failed in cycle $cycleCount."
    } elseif ($openTickets.Count -eq 0) {
        $consecutiveFailures = 0
        Write-Log "No open tickets found. Sleeping..." "INFO"
    } else {
        $consecutiveFailures = 0
        Write-Log "Found $($openTickets.Count) open ticket(s)." "INFO"

        $autoResolved = 0
        $assigned     = 0
        $failed       = 0

        foreach ($ticket in $openTickets) {
            $tid  = $ticket.ticketId
            $tnum = $ticket.ticketNumber
            $sam  = $ticket.userSam
            $name = $ticket.displayName

            # Randomly decide: auto-resolve or assign (80/20 split)
            $roll = Get-Random -Minimum 1 -Maximum 101
            if ($roll -le $AutoResolvePercent) {
                # Auto-resolve path
                Write-Log "Auto-resolving $tnum ($sam)..." "INFO"

                $unlock     = Invoke-UnlockAccount -Sam $sam -Cred $scorebotCred
                if ($unlock -eq "Error") {
                    # Do NOT mark the ticket resolved when the unlock itself failed - leave it Open.
                    $failed++
                    Register-Failure "Unlock of $sam failed; ticket $tnum left Open."
                } else {
                    $resolution = ($AutoResolutions | Get-Random)
                    if ($unlock -eq "NotFound") {
                        $resolution = "Unlock not performed: user not found in AD. " + $resolution
                    }

                    if (Resolve-Ticket -TicketId $tid -ResolvedBy "AutoResolve_Bot" `
                            -Resolution $resolution -Status "Resolved") {
                        Write-Log "Resolved: $tnum - $sam" "SUCCESS"
                        $autoResolved++
                        $consecutiveFailures = 0
                    } else {
                        $failed++
                        Register-Failure "API update (Resolved) failed for $tnum."
                    }
                }
            } else {
                # Assign to L1 for manual work
                Write-Log "Assigning $tnum ($sam) to L1 staff..." "INFO"
                $note = ($L1Assignments | Get-Random)

                if (Resolve-Ticket -TicketId $tid -ResolvedBy "L1_HelpDesk" `
                        -Resolution $note -Status "Assigned") {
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

        Write-Log "Cycle $cycleCount summary: AutoResolved=$autoResolved, Assigned=$assigned, Failed=$failed" "SUCCESS"
    }

    $sleepSec = Get-Random -Minimum $MinIntervalSec -Maximum $MaxIntervalSec
    Write-Log "Next cycle in $sleepSec seconds." "INFO"
    Start-Sleep -Seconds $sleepSec
}
