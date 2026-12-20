<#
.SYNOPSIS
    Phase 6: Installs and configures hMailServer as the Springfield Box Factory mail server.

.DESCRIPTION
    Deployment script that runs once on the DC / mail server host as Domain Admin.
    Performs the following setup steps:

    1.  Verifies hMailServer is installed (hMailServer.Application COM object); aborts with
        instructions if not.
    2.  Connects to the hMailServer COM API and authenticates.
    3.  Creates the mail domain matching the AD DNS root (e.g. springfield.local).
    4.  Provisions hMailServer accounts for enabled AD users (all of them unless -MaxMailboxes caps it).
    5.  Configures SMTP relay (hMailServer 5.6+ SecurityRanges) from 127.0.0.1, ::1 and $LabSubnet.
    6.  Verifies SMTP is accepting TCP connections on 127.0.0.1:25.
    7.  Creates the BlackTeam_MailBot relay account in hMailServer.
    8.  Updates the smtp section of C:\Simulator\credentials.json with the SMTP host.
    9.  Adds a DNS MX record for the mail domain (required; needs the DNS Server role and a
        DNS zone named after the mail domain on this host).
    10. Prints a summary log.

    There are no fallbacks or best-effort steps: every step above is required, and any
    failure logs an ERROR naming what failed and exits 1.


.PARAMETER SharedPassword
    Password applied to all provisioned mailboxes and the BlackTeam_MailBot account.
    Defaults to the standard BadderBlood shared password if omitted.

.PARAMETER SimulatorPath
    Local path to the simulator credential store directory.
    Default: C:\Simulator

.PARAMETER MailDomain
    Override the mail domain name. Auto-detected from AD DNSRoot if blank.

.PARAMETER LabSubnet
    IPv4 CIDR subnet allowed to relay through hMailServer (a.b.c.d/N, N = 1-32).
    Default: 192.168.0.0/16. An unparseable value fails the script.

.PARAMETER MaxMailboxes
    Optional cap on provisioned user mailboxes. Default: 0 = every enabled user, which is
    what the email simulator expects (it mails anyone in all_user_passwords.csv).

.PARAMETER SkipMailboxProvisioning
    Skip bulk AD user mailbox creation (re-run without reprovisioning mailboxes).

.PARAMETER NonInteractive
    Suppresses all interactive prompts. Params must be fully supplied.

.NOTES
    Run AFTER:
        - Invoke-BadderBlood.ps1
        - Deploy-BlackTeamAccounts.ps1  (Phase 1)

    Must be run as Domain Admin on the DC or a machine with RSAT + DNS Server access.
    hMailServer must be installed manually before running this script:
        https://www.hmailserver.com/download

    Context: Educational / CTF / Active Directory Lab Environment
#>

#Requires -RunAsAdministrator

param(
    [string]$SqlInstance                  = "localhost\BADSQL",
    [SecureString]$SharedPassword         = $null,
    [string]$SimulatorPath                = "C:\Simulator",
    [string]$LabSubnet                    = "192.168.0.0/16",
    [string]$MailDomain                   = "",
    [int]$MaxMailboxes                    = 0,
    [switch]$SkipMailboxProvisioning,
    [switch]$NonInteractive
)

# Resolve default shared password when not supplied
if (-not $SharedPassword) {
    $SharedPassword = ConvertTo-SecureString "B!ackT3am_Sc0reb0t_2025#" -AsPlainText -Force
}

# Helper: extract plaintext from SecureString
function ConvertFrom-SecureStringPlain {
    param([SecureString]$s)
    [System.Net.NetworkCredential]::new('', $s).Password
}

$ErrorActionPreference = "Stop"

# ==============================================================================
# LOGGING
# ==============================================================================

$LogFile = "$SimulatorPath\Logs\DeployMailServer_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$LogDir  = Split-Path $LogFile
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    switch ($Level) {
        "INFO"    { Write-Host "[$ts] [INFO]    $Message" -ForegroundColor Cyan }
        "SUCCESS" { Write-Host "[$ts] [SUCCESS] $Message" -ForegroundColor Green }
        "WARNING" { Write-Host "[$ts] [WARNING] $Message" -ForegroundColor Yellow }
        "ERROR"   { Write-Host "[$ts] [ERROR]   $Message" -ForegroundColor Red }
        "VULN"    { Write-Host "[$ts] [VULN]    >>> [INTENTIONAL MISCONFIG] $Message" -ForegroundColor Magenta }
        "STEP"    { Write-Host "" ; Write-Host "[$ts] >>> $Message" -ForegroundColor White }
        default   { Write-Host "[$ts] $Message" }
    }
    "[$ts] [$Level] $Message" | Out-File -FilePath $LogFile -Append -Encoding UTF8
}

Write-Log "=================================================================" "INFO"
Write-Log "  BadderBlood Continuous Activity Simulator" "INFO"
Write-Log "  Phase 6: Mail Server Deployment (hMailServer)" "INFO"
Write-Log "  Educational / CTF / Lab Use Only" "WARNING"
Write-Log "=================================================================" "INFO"

# ==============================================================================
# 1. VERIFY hMAILSERVER IS INSTALLED
# ==============================================================================

Write-Log "Checking for hMailServer installation..." "STEP"

# Single check: the COM API this script drives. (No registry-then-COM two-way detection.)
$hmsInstalled = $false
$hmsComError  = $null
try {
    $testCom = New-Object -ComObject hMailServer.Application -ErrorAction Stop
    [System.Runtime.InteropServices.Marshal]::ReleaseComObject($testCom) | Out-Null
    Write-Log "hMailServer COM object (hMailServer.Application) found." "SUCCESS"
    $hmsInstalled = $true
} catch {
    $hmsComError = $_.Exception.Message
}

if (-not $hmsInstalled) {
    Write-Log "hMailServer is NOT installed on this machine (or its COM server is not registered): New-Object -ComObject hMailServer.Application failed: $hmsComError" "ERROR"
    Write-Log "" "INFO"
    Write-Log "  Please install hMailServer before running this script:" "ERROR"
    Write-Log "    1. Download from https://www.hmailserver.com/download" "ERROR"
    Write-Log "    2. Run the installer and use the default installation options." "ERROR"
    Write-Log "    3. When the wizard asks for the administrator password, enter MyP@ssw0rd123! (hardcoded in this script)." "ERROR"
    Write-Log "    4. Re-run this script." "ERROR"
    Write-Log "" "INFO"
    exit 1
}

# ==============================================================================
# 2. RESOLVE HMAILADMINPASSWORD
# ==============================================================================

Write-Log "Resolving hMailServer admin credential..." "STEP"

# Fixed lab-wide hMailServer administrator password. Set it to exactly this during
# the hMailServer install (README step 13); a mismatch fails loudly at Authenticate below.
$hmsAdminPlain = 'MyP@ssw0rd123!'
$sharedPlain   = ConvertFrom-SecureStringPlain $SharedPassword

# ==============================================================================
# 3. RESOLVE ACTIVE DIRECTORY DOMAIN
# ==============================================================================

Write-Log "Resolving Active Directory domain..." "STEP"

try {
    Import-Module ActiveDirectory -ErrorAction Stop
    $Domain       = Get-ADDomain
    $DomainDNS    = $Domain.DNSRoot
    $DomainNB     = $Domain.NetBIOSName
    $DCHostname   = $env:COMPUTERNAME
    Write-Log "AD domain: $DomainDNS | NetBIOS: $DomainNB | DC: $DCHostname" "SUCCESS"
} catch {
    Write-Log "Cannot reach Active Directory: $_ " "ERROR"
    Write-Log "Ensure RSAT is installed: Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0" "ERROR"
    exit 1
}

if (-not $MailDomain) {
    $MailDomain = $DomainDNS
}

Write-Log "Mail domain: $MailDomain" "INFO"

# ==============================================================================
# 4. CONNECT TO HMAILSERVER COM API
# ==============================================================================

Write-Log "Connecting to hMailServer COM API..." "STEP"

try {
    $hms = New-Object -ComObject hMailServer.Application -ErrorAction Stop
    # Authenticate returns an Account object on success and $null on failure.
    # Piping it to Out-Null threw the answer away and reported success either
    # way, so a wrong password only surfaced later as a confusing COM error.
    $hmsAuth = $hms.Authenticate("Administrator", $hmsAdminPlain)
    if (-not $hmsAuth) {
        throw "hMailServer rejected the Administrator credentials. The script uses the hardcoded lab password MyP@ssw0rd123!; set hMailServer's Administrator password to exactly that (hMailServer Administrator > Settings, or reinstall)."
    }
    Write-Log "Authenticated to hMailServer COM API." "SUCCESS"
} catch {
    Write-Log "Failed to connect or authenticate to hMailServer COM API: $_" "ERROR"
    Write-Log "Verify hMailServer service is running: Get-Service hMailServer" "ERROR"
    exit 1
}

# ==============================================================================
# 5. CREATE MAIL DOMAIN
# ==============================================================================

Write-Log "Configuring mail domain '$MailDomain'..." "STEP"

try {
    $domains    = $hms.Domains
    $existingDomain = $null

    for ($i = 0; $i -lt $domains.Count; $i++) {
        if ($domains.Item($i).Name -ieq $MailDomain) {
            $existingDomain = $domains.Item($i)
            break
        }
    }

    if ($existingDomain) {
        Write-Log "Mail domain '$MailDomain' already exists - skipping creation." "INFO"
        $hmsDomain = $existingDomain
    } else {
        $hmsDomain        = $domains.Add()
        $hmsDomain.Name   = $MailDomain
        $hmsDomain.Active = $true
        $hmsDomain.Save()
        Write-Log "Mail domain '$MailDomain' created." "SUCCESS"
    }
} catch {
    Write-Log "Error configuring mail domain: $_" "ERROR"
    exit 1
}

# ==============================================================================
# 6. PROVISION USER MAILBOXES FROM AD
# ==============================================================================

$mailboxesCreated = 0
$mailboxesSkipped = 0
$mailboxCollisions = 0

# Explicit, non-erroring existence test for hMailServer accounts. Accounts.ItemByAddress
# signals "not found" by throwing, so swallowing its error would also swallow real COM
# failures. Instead enumerate the domain's accounts once into a case-insensitive set.
function Get-HmsAddressSet {
    param($Accounts)
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    try {
        for ($i = 0; $i -lt $Accounts.Count; $i++) {
            [void]$set.Add($Accounts.Item($i).Address)
        }
    } catch {
        Write-Log "Failed to enumerate existing hMailServer accounts in domain '$MailDomain': $($_.Exception.Message)" "ERROR"
        exit 1
    }
    return , $set
}

if ($SkipMailboxProvisioning) {
    Write-Log "Skipping mailbox provisioning (-SkipMailboxProvisioning set)." "INFO"
} else {
    Write-Log "Provisioning user mailboxes from Active Directory..." "STEP"

    try {
        $adUsers = Get-ADUser -Filter { Enabled -eq $true } `
                              -Properties EmailAddress, GivenName, Surname, Department `
                              -ErrorAction Stop |
                  Sort-Object SamAccountName
        if ($MaxMailboxes -gt 0) { $adUsers = $adUsers | Select-Object -First $MaxMailboxes }

        Write-Log "Found $(@($adUsers).Count) enabled AD users$(if ($MaxMailboxes -gt 0) { " (capped at $MaxMailboxes)" })." "INFO"
    } catch {
        Write-Log "Failed to query AD users: $_" "ERROR"
        exit 1
    }

    $accounts = $hmsDomain.Accounts
    $existingAddresses = Get-HmsAddressSet -Accounts $accounts
    $createdAddresses  = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($user in $adUsers) {
        # Determine email address
        $email = ""
        if ($user.EmailAddress -and $user.EmailAddress -match "@") {
            $email = $user.EmailAddress.ToLower()
        } elseif ($user.GivenName -and $user.Surname) {
            $email = "$($user.GivenName.ToLower()).$($user.Surname.ToLower())@$MailDomain"
        } else {
            $email = "$($user.SamAccountName.ToLower())@$MailDomain"
        }

        # Check if account already exists (from a previous run)
        if ($existingAddresses.Contains($email)) {
            $mailboxesSkipped++
            continue
        }
        # Two AD users in this run mapping to the same address share one mailbox - say so
        if ($createdAddresses.Contains($email)) {
            $mailboxCollisions++
            Write-Log "Address collision: AD user '$($user.SamAccountName)' maps to '$email', which was already created for another user in this run - no separate mailbox." "WARNING"
            continue
        }

        try {
            $acct           = $accounts.Add()
            $acct.Address   = $email
            $acct.Password  = $sharedPlain
            $acct.Active    = $true
            $acct.MaxSize   = 256   # MB - enough for lab traffic
            $acct.Save()
            $mailboxesCreated++
            [void]$createdAddresses.Add($email)
        } catch {
            Write-Log "Failed to create hMailServer mailbox '$email' for AD user '$($user.SamAccountName)' (after $mailboxesCreated created): $($_.Exception.Message)" "ERROR"
            exit 1
        }
    }

    Write-Log "Mailbox provisioning complete. Created: $mailboxesCreated | Skipped (already existed): $mailboxesSkipped | Address collisions: $mailboxCollisions" "SUCCESS"
}

# ==============================================================================
# 7. CONFIGURE SMTP RELAY IP RANGES
# ==============================================================================

Write-Log "Configuring SMTP relay IP ranges..." "STEP"

# Cache the Security ranges COM object once. This script targets hMailServer 5.6+
# (SecurityRanges, with the 5.6.8 relay property names below); the pre-5.6 IPRanges API is
# not supported and is not tried.
$hmsIPRanges = $null
try {
    $hmsIPRanges = $hms.Settings.SecurityRanges
} catch {
    Write-Log "Failed to read hMailServer Settings.SecurityRanges via COM: $($_.Exception.Message). hMailServer 5.6 or later is required." "ERROR"
    exit 1
}
if ($null -eq $hmsIPRanges) {
    Write-Log "hMailServer Settings.SecurityRanges returned null - cannot configure SMTP relay ranges. hMailServer 5.6 or later is required." "ERROR"
    exit 1
}

# Adds a relay range; any failure (COM error, unknown property) is fatal.
function Add-HmsRelayRange {
    param(
        [string]$RangeName,
        [string]$LowerIP,
        [string]$UpperIP
    )
    try {
        # Check if range already exists
        for ($i = 0; $i -lt $hmsIPRanges.Count; $i++) {
            if ($hmsIPRanges.Item($i).Name -ieq $RangeName) {
                Write-Log "IP range '$RangeName' already exists - skipping." "INFO"
                return
            }
        }

        $range             = $hmsIPRanges.Add()
        $range.Name        = $RangeName
        $range.LowerIP     = $LowerIP
        $range.UpperIP     = $UpperIP
        # hMailServer applies the matching range with the HIGHEST priority. New ranges default to 0,
        # below the built-in "Internet" range (10, 0.0.0.0-255.255.255.255, SMTP auth required), which
        # would then win for every lab address and the relay below would never take effect.
        $range.Priority    = 20

        # Enable relay/delivery on this range.
        # hMailServer 5.6.8 SecurityRanges use these property names (confirmed via probe).
        # AllowRelay and AllowSMTPRelaying do NOT exist on this version.
        $relayProps = @{
            AllowDeliveryFromLocalToLocal    = $true
            AllowDeliveryFromLocalToRemote   = $true
            AllowDeliveryFromRemoteToLocal   = $true
            AllowDeliveryFromRemoteToRemote  = $false
            RequireSMTPAuthLocalToExternal   = $false
            RequireSMTPAuthLocalToLocal      = $false
            RequireSMTPAuthExternalToLocal   = $false
            AllowSMTPConnections             = $true
        }
        foreach ($kv in $relayProps.GetEnumerator()) {
            try   { $range."$($kv.Key)" = $kv.Value }
            catch {
                throw "could not set SecurityRange property '$($kv.Key)' = $($kv.Value) (unsaved; is this hMailServer 5.6.8+?): $($_.Exception.Message)"
            }
        }

        $range.Save()
        Write-Log "Added relay IP range '$RangeName': $LowerIP - $UpperIP" "SUCCESS"
    } catch {
        Write-Log "Failed to add SMTP relay range '$RangeName' ($LowerIP - $UpperIP): $($_.Exception.Message)" "ERROR"
        exit 1
    }
}

# Always allow localhost
Add-HmsRelayRange -RangeName "Loopback"      -LowerIP "127.0.0.1"   -UpperIP "127.0.0.1"
Add-HmsRelayRange -RangeName "Loopback_IPv6" -LowerIP "::1"         -UpperIP "::1"

# Parse the lab subnet CIDR and expand to network/broadcast address. The value must be a
# well-formed IPv4 CIDR - a missing or malformed prefix is an error, not "/0".
if ($LabSubnet -notmatch '^(\d{1,3}(\.\d{1,3}){3})/(\d{1,2})$' -or [int]$Matches[3] -lt 1 -or [int]$Matches[3] -gt 32) {
    Write-Log "-LabSubnet '$LabSubnet' is not a valid IPv4 CIDR (expected a.b.c.d/N with N 1-32, e.g. 192.168.0.0/16). SMTP relay for the lab subnet cannot be configured." "ERROR"
    exit 1
}
try {
    $cidrParts  = $LabSubnet -split "/"
    $baseIP     = $cidrParts[0]
    $prefixLen  = [int]$cidrParts[1]

    $ipBytes    = ([System.Net.IPAddress]::Parse($baseIP)).GetAddressBytes()
    [Array]::Reverse($ipBytes)
    $ipInt      = [System.BitConverter]::ToUInt32($ipBytes, 0)

    # PowerShell 5.1 parses 0xFFFFFFFF as Int32 (-1), causing overflow in shift/cast.
    # Build the mask safely from host bits using XOR with UInt32.MaxValue (UInt64 shift so
    # short prefixes such as /1 do not overflow Int32).
    $hostBits   = 32 - $prefixLen
    $hostMask   = [uint32](([uint64]1 -shl $hostBits) - 1)      # e.g. /24 -> 0x000000FF (255)
    $mask       = [uint32]::MaxValue -bxor $hostMask             # e.g. /24 -> 0xFFFFFF00
    $networkInt = $ipInt -band $mask
    $broadInt   = $networkInt -bor $hostMask

    $networkBytes = [System.BitConverter]::GetBytes([uint32]$networkInt)
    [Array]::Reverse($networkBytes)
    $broadBytes   = [System.BitConverter]::GetBytes([uint32]$broadInt)
    [Array]::Reverse($broadBytes)

    $lowerIP = [System.Net.IPAddress]::new($networkBytes).ToString()
    $upperIP = [System.Net.IPAddress]::new($broadBytes).ToString()
} catch {
    Write-Log "Could not parse -LabSubnet '$LabSubnet' into an address range: $($_.Exception.Message)" "ERROR"
    exit 1
}
Add-HmsRelayRange -RangeName "LabSubnet" -LowerIP $lowerIP -UpperIP $upperIP
Write-Log "VULN: Relay is open to $LabSubnet - no authentication required for internal relay." "VULN"

# Windows Firewall has no rule for hMailServer's listeners; without one the simulator VM and lab
# clients cannot reach SMTP at all.
foreach ($smtpPort in 25, 587) {
    $ruleName = "hMailServer-SMTP-$smtpPort"
    try {
        if (-not (Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -Name $ruleName -DisplayName "hMailServer SMTP (TCP $smtpPort-In)" -Direction Inbound -Protocol TCP -LocalPort $smtpPort -Action Allow -Profile Any -ErrorAction Stop | Out-Null
        }
        Write-Log "Firewall: inbound TCP $smtpPort allowed (rule $ruleName)." "SUCCESS"
    } catch {
        Write-Log "Failed to create firewall rule $ruleName for SMTP port ${smtpPort}: $($_.Exception.Message)" "ERROR"
        exit 1
    }
}

# ==============================================================================
# 8. VERIFY SMTP PORT 25 IS LISTENING
# ==============================================================================

Write-Log "Verifying SMTP port 25 is listening..." "STEP"

# Direct TCP connect so the real socket error is reported (Test-NetConnection only says False)
$tcpClient = New-Object System.Net.Sockets.TcpClient
try {
    $tcpClient.Connect("127.0.0.1", 25)
    Write-Log "SMTP port 25 is listening on 127.0.0.1." "SUCCESS"
} catch {
    Write-Log "SMTP is not accepting connections on 127.0.0.1:25: $($_.Exception.Message). Check the hMailServer service (Get-Service hMailServer) and its SMTP TCP/IP port binding in hMailServer Administrator." "ERROR"
    exit 1
} finally {
    $tcpClient.Close()
}

# ==============================================================================
# 9. PROVISION BLACKTEAM_MAILBOT HMAILSERVER ACCOUNT
# ==============================================================================

Write-Log "Provisioning BlackTeam_MailBot hMailServer account..." "STEP"

$mailbotAddress = "blackteam_mailbot@$MailDomain"

try {
    $accounts        = $hmsDomain.Accounts
    $existingMailbot = $null
    # Explicit existence test (see Get-HmsAddressSet) - ItemByAddress is only called for an
    # address known to exist, so any error it raises is real.
    if ((Get-HmsAddressSet -Accounts $accounts).Contains($mailbotAddress)) {
        $existingMailbot = $accounts.ItemByAddress($mailbotAddress)
    }

    if ($existingMailbot) {
        Write-Log "hMailServer account '$mailbotAddress' already exists - updating password." "INFO"
        $existingMailbot.Password = $sharedPlain
        $existingMailbot.Save()
        Write-Log "BlackTeam_MailBot password refreshed." "SUCCESS"
    } else {
        $mailbotAcct           = $accounts.Add()
        $mailbotAcct.Address   = $mailbotAddress
        $mailbotAcct.Password  = $sharedPlain
        $mailbotAcct.Active    = $true
        $mailbotAcct.MaxSize   = 512
        $mailbotAcct.Save()
        Write-Log "hMailServer account '$mailbotAddress' created." "SUCCESS"
    }
} catch {
    Write-Log "Failed to provision BlackTeam_MailBot account: $_" "ERROR"
    exit 1
}

# ==============================================================================
# 10. UPDATE credentials.json - smtp.smtpHost
# ==============================================================================

Write-Log "Updating credentials.json with SMTP host..." "STEP"

$credFile = Join-Path $SimulatorPath "credentials.json"

try {
    if (-not (Test-Path $credFile)) {
        Write-Log "credentials.json not found at '$credFile'." "ERROR"
        Write-Log "Run Deploy-BlackTeamAccounts.ps1 first to initialise the credential store." "ERROR"
        exit 1
    }

    $creds = Get-Content $credFile -Raw -Encoding UTF8 | ConvertFrom-Json

    # The smtp node is written by Deploy-BlackTeamAccounts.ps1; do not invent an empty one
    if (-not $creds.smtp) {
        Write-Log "credentials.json at '$credFile' has no 'smtp' section (it should contain BlackTeam_MailBot's credentials). Re-run Deploy-BlackTeamAccounts.ps1 (Phase 1) to regenerate it." "ERROR"
        exit 1
    }

    $creds.smtp | Add-Member -NotePropertyName smtpHost    -NotePropertyValue $DCHostname  -Force
    $creds.smtp | Add-Member -NotePropertyName smtpPort    -NotePropertyValue 25            -Force
    $creds.smtp | Add-Member -NotePropertyName mailDomain  -NotePropertyValue $MailDomain   -Force
    $creds.smtp | Add-Member -NotePropertyName lastUpdated -NotePropertyValue (Get-Date -Format "o") -Force

    $creds | ConvertTo-Json -Depth 10 | Set-Content $credFile -Encoding UTF8
    Write-Log "credentials.json updated: smtp.smtpHost = $DCHostname" "SUCCESS"
} catch {
    Write-Log "Failed to update credentials.json: $_" "ERROR"
    exit 1
}

# ==============================================================================
# 11. ADD DNS MX RECORD
# ==============================================================================

Write-Log "Adding DNS MX record for '$MailDomain'..." "STEP"

# Required step (no "best-effort"): the DNS Server role and a zone named $MailDomain must
# exist on this host. Zone lookup is done explicitly first so a missing zone gets a clear
# message; listing MX records of an existing zone returns nothing (not an error) when none exist.
try {
    Import-Module DnsServer -ErrorAction Stop
} catch {
    Write-Log "Import-Module DnsServer failed: $($_.Exception.Message). Phase 6 must run on the DC with the DNS Server role (RSAT-DNS-Server tools)." "ERROR"
    exit 1
}
try {
    $mxZone = Get-DnsServerZone -ErrorAction Stop | Where-Object { $_.ZoneName -ieq $MailDomain }
} catch {
    Write-Log "Get-DnsServerZone failed: $($_.Exception.Message). Is the DNS Server service running on this host?" "ERROR"
    exit 1
}
if (-not $mxZone) {
    Write-Log "No DNS zone named '$MailDomain' on this DNS server - cannot add the MX record. Create the zone or pass a -MailDomain that matches an existing zone." "ERROR"
    exit 1
}

try {
    $mxExists = Get-DnsServerResourceRecord -ZoneName $MailDomain -RRType MX `
                    -ErrorAction Stop |
                Where-Object { $_.RecordData.MailExchange -like "$DCHostname*" }

    if ($mxExists) {
        Write-Log "MX record for '$MailDomain' pointing to '$DCHostname' already exists." "INFO"
    } else {
        Add-DnsServerResourceRecord -ZoneName $MailDomain `
                                    -MX `
                                    -Name "@" `
                                    -MailExchange "$DCHostname.$MailDomain" `
                                    -Preference 10 `
                                    -ErrorAction Stop
        Write-Log "DNS MX record added: $MailDomain -> $DCHostname.$MailDomain (priority 10)" "SUCCESS"
    }
} catch {
    Write-Log "DNS MX record step failed for zone '$MailDomain': $($_.Exception.Message)" "ERROR"
    Write-Log "  Equivalent manual command: Add-DnsServerResourceRecord -ZoneName $MailDomain -MX -Name '@' -MailExchange '$DCHostname.$MailDomain' -Preference 10" "ERROR"
    exit 1
}

# ==============================================================================
# 12. SUMMARY
# ==============================================================================

Write-Log "" "INFO"
Write-Log "=================================================================" "INFO"
Write-Log "  Deploy-MailServer.ps1 Complete" "INFO"
Write-Log "=================================================================" "INFO"
Write-Log "  Mail domain       : $MailDomain" "INFO"
Write-Log "  SMTP host         : $DCHostname (port 25)" "INFO"
Write-Log "  Relay account     : $mailbotAddress" "INFO"
Write-Log "  Mailboxes created : $mailboxesCreated" "INFO"
Write-Log "  Mailboxes skipped : $mailboxesSkipped" "INFO"
Write-Log "  credentials.json  : $credFile (smtp section updated)" "INFO"
Write-Log "" "INFO"
Write-Log "  Next step: Run Invoke-EmailSimulator.ps1 on the simulator VM" "INFO"
Write-Log "=================================================================" "INFO"
