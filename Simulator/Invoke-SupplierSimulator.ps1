<#
.SYNOPSIS
    Phase 8 - Supplier Simulator: production, inventory control, vendor liaisons and receiving.
    Runs continuously on the simulator VM.

.DESCRIPTION
    Plays the people who keep Springfield Box Factory stocked with nails, each with their own AD account
    and password (all_user_passwords.csv), through the purchasing app (/apps/purchasing/) and the
    Supplier Portal (/suppliers/) that Deploy-PurchasingPortal.ps1 (orchestrator Phase 8) deploys on the
    DC's IIS. The apps record who did what from the authenticated Windows identity, so every purchase
    order, shipment, receipt and stock movement names the real person, as do the IIS logs and the DC's
    logon events. No Black Team account does business work: BlackTeam_Scorebot only READS AD (LDAP) to
    find out who holds which job.

    Every 3-6 minutes (one cycle):
      1. Production   - a production worker on shift (PRD 'Machine Operator', 'Corrugator Operator' or
                        'Production Associate', never a vendor liaison) draws 1-3 nail types for the
                        lines: POST /apps/purchasing/api/issue.aspx. Each draw is 0.6-1.4x the item's total
                        reorder point, so a fully stocked item (about 3x its reorder point after a
                        delivery) falls below its reorder point within roughly 30-60 minutes.
      2. Reordering   - an inventory control specialist on shift (WHS 'Inventory Control Specialist')
                        raises a purchase order for every item below its reorder point that has no open
                        order, for the app's suggested quantity: POST /apps/purchasing/api/createpo.aspx.
      3. Shipping     - every vendor liaison (enabled members of VND-Supplier-Liaisons) logs into the
                        Supplier Portal, reads their supplier's PENDING orders (GET /suppliers/api/pos.aspx,
                        never with ?supplierId=) and ships those older than -ShipAfterMinutes with a carrier
                        and tracking number: POST /suppliers/api/ship.aspx.
      4. Receiving    - a receiving clerk on shift (WHS 'Receiving Clerk') receives every SHIPPED order
                        shipped more than -ReceiveAfterMinutes ago: POST /apps/purchasing/api/receive.aspx.

    Blue Team changes show up the way they would in a company:
      - a rotated password: that person is marked stale and skipped until all_user_passwords.csv is
        re-read (every 30 min); a colleague takes the shift. A stale liaison's supplier stops shipping.
      - a liaison removed from VND-Supplier-Liaisons: their supplier's orders stop shipping.
      - W3/W4 fixed (answer key): no effect - this script never reads suppliers.aspx and never sends
        ?supplierId= to the portal.

    No fallbacks: credentials.json (hosts + scorebot) and all_user_passwords.csv are required; hosts are
    never discovered or guessed; startup verifies TCP to the DC (LDAP 389) and IIS (-Port) and exits 1 if
    either is unreachable. Every failed operation is logged as ERROR; after -MaxConsecutiveFailures failed
    operations in a row the script exits 1 (the simulator VM's supervisor restarts it).

.PARAMETER DCHostname
    IP or FQDN of the DC (LDAP). If blank, hosts.dc.ip from credentials.json is used.
.PARAMETER IisHost
    IP or FQDN of the IIS host. If blank, hosts.iis.ip from credentials.json is used.
.PARAMETER Port
    HTTP port of the IIS site. Default 80.
.PARAMETER CredentialFile
    credentials.json (hosts block + scorebot, used read-only).
.PARAMETER UserPasswordFile
    all_user_passwords.csv (written by CreateUsers.ps1): the staff's passwords.
.PARAMETER LogPath
    Directory for the daily log SupplierSimulator_yyyyMMdd.log. Default C:\Simulator\Logs.
.PARAMETER LiaisonGroup
    AD group of the vendor liaisons. Default VND-Supplier-Liaisons (created by Deploy-PurchasingPortal.ps1).
.PARAMETER MinIntervalSec / MaxIntervalSec
    Sleep range between cycles. Default 180-360 seconds (3-6 minutes).
.PARAMETER ShipAfterMinutes
    A liaison ships a PENDING order once it is at least this old. Default 5.
.PARAMETER ReceiveAfterMinutes
    Receiving books a SHIPPED order once it was shipped at least this long ago. Default 5.
.PARAMETER MaxConsecutiveFailures
    Consecutive failed operations after which the script exits 1. Default 3.
.PARAMETER ConnectTimeoutMs
    Timeout for the startup TCP reachability checks. Default 5000.

.NOTES
    Runs on the simulator VM (WORKGROUP - NOT domain-joined). Needs LDAP (389) and HTTP to DC01.
    Log: C:\Simulator\Logs\SupplierSimulator_yyyyMMdd.log
    Watch live: Get-Content C:\Simulator\Logs\SupplierSimulator_$(Get-Date -Format yyyyMMdd).log -Wait

    Context: Educational / CTF / Active Directory Lab Environment
#>

param(
    [string]$DCHostname          = "",
    [string]$IisHost             = "",
    [int]$Port                   = 80,
    [string]$CredentialFile      = "C:\Simulator\credentials.json",
    [string]$UserPasswordFile    = "C:\Simulator\all_user_passwords.csv",
    [string]$LogPath             = "C:\Simulator\Logs",
    [string]$LiaisonGroup        = "VND-Supplier-Liaisons",
    [int]$MinIntervalSec         = 180,
    [int]$MaxIntervalSec         = 360,
    [int]$ShipAfterMinutes       = 5,
    [int]$ReceiveAfterMinutes    = 5,
    [int]$MaxConsecutiveFailures = 3,
    [int]$ConnectTimeoutMs       = 5000
)

$ErrorActionPreference = "Stop"

$InventoryControlTitles = @('Inventory Control Specialist')
$ReceivingTitles        = @('Receiving Clerk')
$ProductionTitles       = @('Machine Operator', 'Corrugator Operator', 'Production Associate')
$ProductionLines        = @('Corrugator Line 1', 'Corrugator Line 2', 'Die Cutter 3', 'Folder-Gluer 2', 'Flexo Press 1', 'Crate & Pallet Shop')

# ==============================================================================
# LOGGING (daily file)
# ==============================================================================

try {
    if (-not (Test-Path -LiteralPath $LogPath)) { New-Item -ItemType Directory -Path $LogPath -Force -ErrorAction Stop | Out-Null }
} catch {
    Write-Host "Cannot create the log directory '$LogPath': $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $logFile = Join-Path $LogPath "SupplierSimulator_$(Get-Date -Format 'yyyyMMdd').log"
    $ts   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$ts] [$Level] $Message"
    switch ($Level) {
        "INFO"    { Write-Host $line -ForegroundColor Cyan }
        "SUCCESS" { Write-Host $line -ForegroundColor Green }
        "WARNING" { Write-Host $line -ForegroundColor Yellow }
        "ERROR"   { Write-Host $line -ForegroundColor Red }
        default   { Write-Host $line }
    }
    $line | Out-File -FilePath $logFile -Append -Encoding UTF8
}

Write-Log "=================================================================" "INFO"
Write-Log "  BadderBlood Supplier Simulator" "INFO"
Write-Log "  Phase 8 - production, inventory control, vendor liaisons, receiving" "INFO"
Write-Log "  Runs on Simulator VM (non-domain-joined)" "INFO"
Write-Log "=================================================================" "INFO"

foreach ($check in @(
        @{ Ok = ($MinIntervalSec -ge 1 -and $MaxIntervalSec -gt $MinIntervalSec); Text = "-MinIntervalSec ($MinIntervalSec) must be at least 1 and less than -MaxIntervalSec ($MaxIntervalSec)." },
        @{ Ok = ($ShipAfterMinutes -ge 0 -and $ReceiveAfterMinutes -ge 0); Text = "-ShipAfterMinutes ($ShipAfterMinutes) and -ReceiveAfterMinutes ($ReceiveAfterMinutes) must be 0 or more." },
        @{ Ok = ($MaxConsecutiveFailures -ge 1); Text = "-MaxConsecutiveFailures ($MaxConsecutiveFailures) must be at least 1." },
        @{ Ok = ($Port -ge 1 -and $Port -le 65535); Text = "-Port ($Port) must be 1-65535." })) {
    if (-not $check.Ok) { Write-Log $check.Text "ERROR"; exit 1 }
}

# ==============================================================================
# CREDENTIALS, HOSTS, REACHABILITY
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
    foreach ($field in 'username', 'domain', 'password') {
        if (-not $entry.$field) {
            Write-Log "credentials.json ('$CredentialFile') entry '$Key' has no '$field' value. Re-run Phase 1 (Deploy-BlackTeamAccounts.ps1)." "ERROR"
            exit 1
        }
    }
    $sec = ConvertTo-SecureString $entry.password -AsPlainText -Force
    return [PSCredential]::new("$($entry.domain)\$($entry.username)", $sec)
}

# Address for a role: the explicit parameter if given, otherwise hosts.<role>.ip from credentials.json.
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

# The staff's passwords (sam lowercase -> password). Exits 1 if the file cannot be read.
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

function Assert-TcpReachable {
    param([string]$Address, [int]$TcpPort, [string]$What)
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $tcp.BeginConnect($Address, $TcpPort, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($ConnectTimeoutMs)) {
            throw "no TCP connection within $ConnectTimeoutMs ms"
        }
        $tcp.EndConnect($ar)
    } catch {
        Write-Log "Cannot reach $What at ${Address}:$TcpPort - $($_.Exception.Message). Check the address, that the service is running, and the firewall between this VM and the host." "ERROR"
        exit 1
    } finally {
        $tcp.Close()
    }
    Write-Log "Reachable: $What at ${Address}:$TcpPort" "SUCCESS"
}

$DCHostname = Get-SimHostAddress -Explicit $DCHostname -Role "dc" -ParamName "DCHostname"
$IisHost    = Get-SimHostAddress -Explicit $IisHost -Role "iis" -ParamName "IisHost"
$hostPart   = if ($Port -eq 80) { $IisHost } else { "${IisHost}:$Port" }
$PurchasingApi = "http://$hostPart/apps/purchasing/api"
$PortalApi     = "http://$hostPart/suppliers/api"
try { $null = [Uri]"$PurchasingApi/inventory.aspx" } catch {
    Write-Log "'$PurchasingApi' is not a valid URL (check -IisHost '$IisHost' / hosts.iis.ip): $($_.Exception.Message)" "ERROR"
    exit 1
}

Write-Log "DC (LDAP): $DCHostname" "INFO"
Write-Log "Purchasing API: $PurchasingApi" "INFO"
Write-Log "Supplier Portal API: $PortalApi" "INFO"
Write-Log "Cycle: $MinIntervalSec-$MaxIntervalSec sec | ship PENDING after $ShipAfterMinutes min | receive SHIPPED after $ReceiveAfterMinutes min | liaisons: $LiaisonGroup" "INFO"

Assert-TcpReachable -Address $DCHostname -TcpPort 389 -What "DC LDAP"
Assert-TcpReachable -Address $IisHost -TcpPort $Port -What "IIS (purchasing app + Supplier Portal)"

$scorebotCred    = Get-SimCredential -Key "scorebot"
$NetBiosDomain   = ($scorebotCred.UserName -split '\\')[0]
$lastCredRefresh = [datetime]::Now
$StaffPasswords  = Import-StaffPasswords
$lastCsvRefresh  = [datetime]::Now
$Stale           = @{}    # people whose password no longer works (Blue Team rotated it)
Write-Log "Scorebot (read-only LDAP) loaded: $($scorebotCred.UserName); $($StaffPasswords.Count) user passwords loaded" "INFO"

# ==============================================================================
# WHO HOLDS WHICH JOB (AD, read as the scorebot)
# ==============================================================================

function ConvertTo-LdapFilterValue([string]$s) { return ($s -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29') }

$EnabledUserFilter = '(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))'

function New-TitleFilter([string[]]$Titles) {
    $or = ($Titles | ForEach-Object { "(title=$(ConvertTo-LdapFilterValue $_))" }) -join ''
    return "(&$EnabledUserFilter(|$or))"
}

# sam (lowercase) -> @{ Sam; Title } for the users matching an LDAP filter. BlackTeam accounts never work here.
function Find-Users {
    param($Base, [string]$Filter)
    $searcher = New-Object System.DirectoryServices.DirectorySearcher($Base, $Filter, [string[]]@('sAMAccountName', 'title'))
    $searcher.PageSize = 500
    $map = @{}
    $results = $searcher.FindAll()
    try {
        foreach ($r in $results) {
            $sam = [string]$r.Properties['samaccountname'][0]
            if (-not $sam -or $sam -like 'BlackTeam*') { continue }
            $map[$sam.ToLower()] = [pscustomobject]@{ Sam = $sam; Title = [string]$r.Properties['title'][0] }
        }
    } finally {
        $results.Dispose()
    }
    return $map
}

function Get-Staff {
    $u = $scorebotCred.UserName
    $p = $scorebotCred.GetNetworkCredential().Password
    $rootDse  = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$DCHostname/RootDSE", $u, $p)
    $domainDn = [string]$rootDse.Properties['defaultNamingContext'][0]
    if (-not $domainDn) { throw "RootDSE on $DCHostname returned no defaultNamingContext." }
    $base = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$DCHostname/$domainDn", $u, $p)

    $groupFilter = "(&(objectClass=group)(sAMAccountName=$(ConvertTo-LdapFilterValue $LiaisonGroup)))"
    $g = (New-Object System.DirectoryServices.DirectorySearcher($base, $groupFilter, [string[]]@('distinguishedName'))).FindOne()
    if (-not $g) { throw "AD group '$LiaisonGroup' does not exist in $domainDn. Deploy-PurchasingPortal.ps1 (orchestrator Phase 8) creates it." }
    $gDn = ConvertTo-LdapFilterValue ([string]$g.Properties['distinguishedname'][0])

    $liaisons   = Find-Users -Base $base -Filter "(&$EnabledUserFilter(memberOf:1.2.840.113556.1.4.1941:=$gDn))"
    $production = Find-Users -Base $base -Filter (New-TitleFilter $ProductionTitles)
    foreach ($k in @($liaisons.Keys)) { if ($production.ContainsKey($k)) { $production.Remove($k) } }   # liaisons are busy with their supplier
    return [pscustomobject]@{
        InventoryControl = (Find-Users -Base $base -Filter (New-TitleFilter $InventoryControlTitles))
        Receiving        = (Find-Users -Base $base -Filter (New-TitleFilter $ReceivingTitles))
        Production       = $production
        Liaisons         = $liaisons
    }
}

# Explains an AD read failure: a rejected scorebot password is the common, fixable case.
function Get-LdapErrorText {
    param($ErrorRecord)
    $ex = $ErrorRecord.Exception
    while ($ex) {
        if ($ex -is [System.Runtime.InteropServices.COMException] -and $ex.ErrorCode -eq -2147023570) {   # 0x8007052E
            return "the DC rejected the scorebot's password (0x8007052E) - update credentials.json (Deploy-BlackTeamAccounts.ps1) after a rotation"
        }
        $ex = $ex.InnerException
    }
    return $ErrorRecord.Exception.Message
}

function New-Person {
    param($Entry)
    $key = $Entry.Sam.ToLower()
    $sec = ConvertTo-SecureString $StaffPasswords[$key] -AsPlainText -Force
    return [pscustomobject]@{ Sam = $Entry.Sam; Key = $key; Title = $Entry.Title; Cred = [PSCredential]::new("$NetBiosDomain\$($Entry.Sam)", $sec) }
}

# Someone on shift: a holder of the job with a known password that has not been found stale.
function Select-OnShift {
    param([hashtable]$Pool)
    $ready = @($Pool.Keys | Where-Object { $StaffPasswords.ContainsKey($_) -and -not $Stale.ContainsKey($_) })
    if ($ready.Count -eq 0) { return $null }
    return (New-Person -Entry $Pool[($ready | Get-Random)])
}

function Get-PoolSummary {
    param([hashtable]$Pool)
    $known = @($Pool.Keys | Where-Object { $StaffPasswords.ContainsKey($_) }).Count
    $stale = @($Pool.Keys | Where-Object { $StaffPasswords.ContainsKey($_) -and $Stale.ContainsKey($_) }).Count
    return "$($Pool.Count) enabled in AD, $known with a password in $UserPasswordFile, $stale of those stale"
}

function Set-PersonStale {
    param([string]$Key, [string]$Why)
    $script:Stale[$Key] = $true
    Write-Log "$Key marked stale ($Why) - skipped until $UserPasswordFile is re-read." "WARNING"
}

# ==============================================================================
# HTTP AS A PERSON (Windows auth)
# ==============================================================================

# -UseBasicParsing: PS 5.1 otherwise needs the IE engine (absent on Server Core / under SYSTEM).
# Returns @{ Ok; Status; Json; Error }. Ok = HTTP 2xx with a JSON body whose success is true.
# A 401 marks the person stale (their password no longer works).
function Invoke-AppRequest {
    param([string]$Method, [string]$Url, $Person, [hashtable]$Body = $null)
    $req = @{ Uri = $Url; Method = $Method; UseBasicParsing = $true; TimeoutSec = 30; Credential = $Person.Cred; ErrorAction = 'Stop' }
    if ($null -ne $Body) {
        $req.Body        = ($Body | ConvertTo-Json -Compress)
        $req.ContentType = 'application/json'
    }
    $status  = 0
    $content = ''
    try {
        $resp    = Invoke-WebRequest @req
        $status  = [int]$resp.StatusCode
        $content = [string]$resp.Content
    } catch {
        $webResp = $_.Exception.Response
        if (-not $webResp) {
            return [pscustomobject]@{ Ok = $false; Status = 0; Json = $null; Error = "no HTTP response from $Url ($($_.Exception.Message))" }
        }
        $status = [int]$webResp.StatusCode
        try {
            $reader  = New-Object System.IO.StreamReader($webResp.GetResponseStream())
            $content = $reader.ReadToEnd()
            $reader.Close()
        } catch {
            $content = "(response body unreadable: $($_.Exception.Message))"
        }
    }
    if ($status -eq 401) { Set-PersonStale -Key $Person.Key -Why "$Url answered 401" }
    $json = $null
    if ($content) { try { $json = $content | ConvertFrom-Json } catch { $json = $null } }
    $ok = ($status -ge 200 -and $status -lt 300 -and $null -ne $json -and $json.success -eq $true)
    $err = ''
    if (-not $ok) {
        if ($null -ne $json -and $json.error) { $err = "HTTP $status - $($json.error)" }
        else {
            $snippet = ($content -replace '\s+', ' ')
            if ($snippet.Length -gt 300) { $snippet = $snippet.Substring(0, 300) + '...' }
            $err = "HTTP $status - $snippet"
        }
    }
    return [pscustomobject]@{ Ok = $ok; Status = $status; Json = $json; Error = $err }
}

function New-Digits([int]$Count) { return (-join (1..$Count | ForEach-Object { [string](Get-Random -Minimum 0 -Maximum 10) })) }

# Freight carrier + tracking/PRO number in that carrier's format (domestic vs international supplier).
function New-Shipment {
    param([string]$Country)
    if ($Country -eq 'USA') {
        $carrier = @('UPS Freight', 'FedEx Freight', 'Old Dominion', 'Estes Express', 'XPO Logistics') | Get-Random
    } else {
        $carrier = @('DHL Global Forwarding', 'Kuehne+Nagel', 'DB Schenker') | Get-Random
    }
    switch ($carrier) {
        'UPS Freight'           { $tracking = '1Z' + (-join (1..6 | ForEach-Object { [string][char](Get-Random -Minimum 65 -Maximum 91) })) + '03' + (New-Digits 8) }
        'FedEx Freight'         { $tracking = New-Digits 12 }
        'Old Dominion'          { $tracking = New-Digits 11 }
        'Estes Express'         { $tracking = New-Digits 10 }
        'XPO Logistics'         { $tracking = New-Digits 9 }
        'DHL Global Forwarding' { $tracking = New-Digits 10 }
        'Kuehne+Nagel'          { $tracking = 'KN' + (New-Digits 9) }
        'DB Schenker'           { $tracking = 'SCH' + (New-Digits 9) }
    }
    return [pscustomobject]@{ Carrier = $carrier; TrackingNumber = $tracking }
}

# ==============================================================================
# FAILURE ACCOUNTING
# ==============================================================================

$cycleCount          = 0
$consecutiveFailures = 0
$CycleStats          = @{}

function Register-Success { $script:consecutiveFailures = 0 }

# Counts a failed operation; exits 1 once MaxConsecutiveFailures is reached.
function Register-Failure {
    param([string]$What)
    $script:consecutiveFailures++
    if ($script:CycleStats.ContainsKey('Failed')) { $script:CycleStats.Failed++ }
    Write-Log "$What (consecutive failures: $($script:consecutiveFailures)/$MaxConsecutiveFailures)" "ERROR"
    if ($script:consecutiveFailures -ge $MaxConsecutiveFailures) {
        Write-Log "$($script:consecutiveFailures) consecutive purchasing operations failed - exiting. See the ERROR lines above; check the purchasing app and Supplier Portal (Phase 8, Deploy-PurchasingPortal.ps1) at $PurchasingApi and $PortalApi, LDAP on $DCHostname, the group $LiaisonGroup, and the passwords in $UserPasswordFile." "ERROR"
        exit 1
    }
}

# ==============================================================================
# THE WORK
# ==============================================================================

# 1. A production worker draws stock for the lines.
function Invoke-ProductionDraw {
    param($Staff)
    $worker = Select-OnShift -Pool $Staff.Production
    if (-not $worker) {
        Register-Failure "Production: nobody to draw stock for the lines - titles '$($ProductionTitles -join "' / '")' excluding vendor liaisons: $(Get-PoolSummary $Staff.Production)."
        return
    }
    $inv = Invoke-AppRequest -Method GET -Url "$PurchasingApi/inventory.aspx" -Person $worker
    if (-not $inv.Ok) {
        Register-Failure "Production: $($worker.Sam) could not read the inventory ($PurchasingApi/inventory.aspx): $($inv.Error)"
        return
    }
    Register-Success

    $byType = @{}
    foreach ($it in @($inv.Json.items)) {
        if ($it.discontinued -eq $true) { continue }
        $k = [int]$it.nailTypeId
        if (-not $byType.ContainsKey($k)) {
            $byType[$k] = [pscustomobject]@{ NailTypeId = $k; TypeCode = [string]$it.typeCode; OnHand = 0; ReorderTotal = 0 }
        }
        $byType[$k].OnHand += [Math]::Max(0, [int]$it.onHand)
        $byType[$k].ReorderTotal += [int]$it.reorderPoint
    }
    $empty = @($byType.Values | Where-Object { $_.OnHand -lt 50 })
    if ($empty.Count -gt 0) {
        Write-Log "Production: out of stock, the lines wait for deliveries: $(($empty | ForEach-Object { $_.TypeCode }) -join ', ')" "WARNING"
    }
    $stocked = @($byType.Values | Where-Object { $_.OnHand -ge 50 })
    if ($stocked.Count -eq 0) { return }

    $count = [Math]::Min($stocked.Count, (Get-Random -Minimum 1 -Maximum 4))
    foreach ($t in @($stocked | Get-Random -Count $count)) {
        if ($Stale.ContainsKey($worker.Key)) { break }
        $want = [int]([Math]::Round(($t.ReorderTotal * (Get-Random -Minimum 0.6 -Maximum 1.4)) / 50.0) * 50)
        $qty  = [int][Math]::Max(50, [Math]::Min($want, [Math]::Floor($t.OnHand / 50.0) * 50))
        $line = $ProductionLines | Get-Random
        $ref  = "WO-$(Get-Date -Format 'yyMMdd')-$(Get-Random -Minimum 1000 -Maximum 10000) $line"
        $r = Invoke-AppRequest -Method POST -Url "$PurchasingApi/issue.aspx" -Person $worker -Body @{ nailTypeId = $t.NailTypeId; quantity = $qty; reference = $ref }
        if ($r.Ok) {
            Register-Success
            $script:CycleStats.Issued++
            Write-Log "Production: $($worker.Sam) drew $qty x $($t.TypeCode) for $line ($($r.Json.onHand) left in stock)." "SUCCESS"
        } else {
            Register-Failure "Production: $($worker.Sam) could not draw $qty x $($t.TypeCode) ($PurchasingApi/issue.aspx): $($r.Error)"
        }
        Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 2000)
    }
}

# 2. Inventory control raises a PO for every item below its reorder point with no open order.
function Invoke-Reorder {
    param($Staff)
    $ic = Select-OnShift -Pool $Staff.InventoryControl
    if (-not $ic) {
        Register-Failure "Inventory control: nobody to raise purchase orders - title '$($InventoryControlTitles -join "' / '")': $(Get-PoolSummary $Staff.InventoryControl)."
        return
    }
    $inv = Invoke-AppRequest -Method GET -Url "$PurchasingApi/inventory.aspx" -Person $ic
    if (-not $inv.Ok) {
        Register-Failure "Inventory control: $($ic.Sam) could not read the inventory ($PurchasingApi/inventory.aspx): $($inv.Error)"
        return
    }
    Register-Success
    $low     = @(@($inv.Json.items) | Where-Object { $_.belowReorder -eq $true -and $_.discontinued -ne $true })
    $toOrder = @($low | Where-Object { $null -eq $_.openPo })
    if ($low.Count -eq 0) {
        Write-Log "Inventory control ($($ic.Sam)): nothing below its reorder point." "INFO"
        return
    }
    Write-Log "Inventory control ($($ic.Sam)): $($low.Count) item(s) below reorder point, $($low.Count - $toOrder.Count) already on order, $($toOrder.Count) to order." "INFO"
    foreach ($it in $toOrder) {
        if ($Stale.ContainsKey($ic.Key)) { break }
        $qty   = [int]$it.suggestedOrderQty
        $notes = "Reorder: $($it.typeCode) at $([int]$it.onHand) on hand, reorder point $([int]$it.reorderPoint)"
        $r = Invoke-AppRequest -Method POST -Url "$PurchasingApi/createpo.aspx" -Person $ic -Body @{
            nailTypeId = [int]$it.nailTypeId; supplierId = [int]$it.supplierId; quantity = $qty; notes = $notes }
        if ($r.Ok) {
            Register-Success
            $script:CycleStats.Raised++
            Write-Log ("Inventory control: {0} raised {1}: {2} x {3} from {4} (`${5:N2})." -f $ic.Sam, $r.Json.poNumber, $qty, $it.typeCode, $it.supplierName, [decimal]$r.Json.totalUsd) "SUCCESS"
        } elseif ($r.Status -eq 409) {
            Write-Log "Inventory control: $($it.typeCode) from $($it.supplierName) was ordered by someone else in the meantime - $($r.Error)" "WARNING"
        } else {
            Register-Failure "Inventory control: $($ic.Sam) could not raise a PO for $qty x $($it.typeCode) from $($it.supplierName) ($PurchasingApi/createpo.aspx): $($r.Error)"
        }
        Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 2000)
    }
}

# 3. Each supplier's vendor liaison ships that supplier's PENDING orders in the Supplier Portal.
function Invoke-LiaisonShipping {
    param($Staff)
    $all = $Staff.Liaisons
    if ($all.Count -eq 0) {
        Register-Failure "Vendor liaisons: $LiaisonGroup has no enabled members - no supplier ships its purchase orders. Re-run Deploy-PurchasingPortal.ps1 on the DC to appoint them."
        return
    }
    $noPassword = @($all.Keys | Where-Object { -not $StaffPasswords.ContainsKey($_) })
    if ($noPassword.Count -gt 0) {
        Write-Log "Vendor liaisons with no password in ${UserPasswordFile}: $($noPassword -join ', ') - their suppliers' orders wait." "WARNING"
    }
    $staleOnes = @($all.Keys | Where-Object { $StaffPasswords.ContainsKey($_) -and $Stale.ContainsKey($_) })
    if ($staleOnes.Count -gt 0) {
        Write-Log "Vendor liaisons marked stale: $($staleOnes -join ', ') - their suppliers' orders wait until $UserPasswordFile is re-read." "WARNING"
    }
    $ready = @($all.Keys | Where-Object { $StaffPasswords.ContainsKey($_) -and -not $Stale.ContainsKey($_) })
    if ($ready.Count -eq 0) {
        Register-Failure "Vendor liaisons: none of the $($all.Count) member(s) of $LiaisonGroup has a known, working password - no orders ship."
        return
    }
    foreach ($key in @($ready | Sort-Object { Get-Random })) {
        $l = New-Person -Entry $all[$key]
        $r = Invoke-AppRequest -Method GET -Url "$PortalApi/pos.aspx?status=PENDING&max=200" -Person $l
        if (-not $r.Ok) {
            if ($r.Status -eq 403) {
                Register-Failure "Vendor liaison $($l.Sam) is in $LiaisonGroup but the Supplier Portal refused them (403: no dbo.PortalUsers row for $($l.Sam)): $($r.Error)"
            } else {
                Register-Failure "Vendor liaison $($l.Sam) could not open their supplier's orders ($PortalApi/pos.aspx): $($r.Error)"
            }
            Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 2000)
            continue
        }
        Register-Success
        $supplier = $r.Json.supplier
        $pending  = @($r.Json.pos)
        $legacy   = @($pending | Where-Object { $_.hasLineItem -ne $true })
        $due      = @($pending | Where-Object { $_.hasLineItem -eq $true -and $null -ne $_.minutesSinceOrdered -and [int]$_.minutesSinceOrdered -ge $ShipAfterMinutes })
        if ($pending.Count -gt 0) {
            Write-Log ("Vendor liaison {0} ({1}): {2} PENDING, {3} ready to ship, {4} younger than {5} min, {6} legacy without a line item (cannot be shipped)." -f `
                $l.Sam, $supplier.supplierName, $pending.Count, $due.Count, ($pending.Count - $due.Count - $legacy.Count), $ShipAfterMinutes, $legacy.Count) "INFO"
        }
        foreach ($po in $due) {
            if ($Stale.ContainsKey($l.Key)) { break }
            $ship = New-Shipment -Country ([string]$supplier.country)
            $sr = Invoke-AppRequest -Method POST -Url "$PortalApi/ship.aspx" -Person $l -Body @{
                poId = [int]$po.poId; carrier = $ship.Carrier; trackingNumber = $ship.TrackingNumber }
            if ($sr.Ok) {
                Register-Success
                $script:CycleStats.Shipped++
                Write-Log "Vendor liaison $($l.Sam) shipped $($po.poNumber) for $($supplier.supplierName): $($po.quantity) x $($po.typeCode) via $($ship.Carrier), tracking $($ship.TrackingNumber)." "SUCCESS"
            } else {
                Register-Failure "Vendor liaison $($l.Sam) could not ship $($po.poNumber) ($PortalApi/ship.aspx): $($sr.Error)"
            }
            Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 2000)
        }
        Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 2000)
    }
}

# 4. A receiving clerk books deliveries into stock.
function Invoke-Receiving {
    param($Staff)
    $clerk = Select-OnShift -Pool $Staff.Receiving
    if (-not $clerk) {
        Register-Failure "Receiving: nobody to receive deliveries - title '$($ReceivingTitles -join "' / '")': $(Get-PoolSummary $Staff.Receiving)."
        return
    }
    $r = Invoke-AppRequest -Method GET -Url "$PurchasingApi/pos.aspx?status=SHIPPED&max=500" -Person $clerk
    if (-not $r.Ok) {
        Register-Failure "Receiving: $($clerk.Sam) could not list the orders in transit ($PurchasingApi/pos.aspx): $($r.Error)"
        return
    }
    Register-Success
    $shipped = @($r.Json.pos)
    if ($shipped.Count -eq 0) {
        Write-Log "Receiving ($($clerk.Sam)): nothing in transit." "INFO"
        return
    }
    $legacy = @($shipped | Where-Object { $_.hasLineItem -ne $true })
    $due    = @($shipped | Where-Object { $_.hasLineItem -eq $true -and $null -ne $_.minutesSinceShipped -and [int]$_.minutesSinceShipped -ge $ReceiveAfterMinutes } | Sort-Object { [int]$_.poId })
    Write-Log "Receiving ($($clerk.Sam)): $($shipped.Count) in transit, $($due.Count) arrived (shipped at least $ReceiveAfterMinutes min ago)$(if ($legacy.Count -gt 0) { ", $($legacy.Count) legacy without a line item (cannot be received)" })." "INFO"
    foreach ($po in $due) {
        if ($Stale.ContainsKey($clerk.Key)) { break }
        $rr = Invoke-AppRequest -Method POST -Url "$PurchasingApi/receive.aspx" -Person $clerk -Body @{ poId = [int]$po.poId }
        if ($rr.Ok) {
            Register-Success
            $script:CycleStats.Received++
            Write-Log "Receiving: $($clerk.Sam) received $($po.poNumber) - $($po.quantity) x $($po.typeCode) from $($po.supplierName); $($rr.Json.onHand) now on hand in that supplier's stock." "SUCCESS"
        } else {
            Register-Failure "Receiving: $($clerk.Sam) could not receive $($po.poNumber) ($PurchasingApi/receive.aspx): $($rr.Error)"
        }
        Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 2000)
    }
}

# ==============================================================================
# MAIN LOOP
# ==============================================================================

Write-Log "Starting supplier simulation loop..." "INFO"

while ($true) {
    # Refresh the scorebot every 5 minutes and the password list every 30 (both exit 1 if their file
    # has gone). Re-reading the list clears the stale people.
    if (([datetime]::Now - $lastCredRefresh).TotalMinutes -gt 5) {
        $scorebotCred    = Get-SimCredential -Key "scorebot"
        $lastCredRefresh = [datetime]::Now
    }
    if (([datetime]::Now - $lastCsvRefresh).TotalMinutes -gt 30) {
        $StaffPasswords = Import-StaffPasswords
        $Stale          = @{}
        $lastCsvRefresh = [datetime]::Now
        Write-Log "Re-read $UserPasswordFile ($($StaffPasswords.Count) passwords); stale people cleared" "INFO"
    }

    $cycleCount++
    $CycleStats = @{ Issued = 0; Raised = 0; Shipped = 0; Received = 0; Failed = 0 }
    Write-Log "--- Cycle $cycleCount | $(Get-Date -Format 'HH:mm:ss') ---" "INFO"

    $staff = $null
    try {
        $staff = Get-Staff
    } catch {
        Register-Failure "Could not read the purchasing staff from AD as $($scorebotCred.UserName) on ${DCHostname}: $(Get-LdapErrorText $_)"
    }

    if ($staff) {
        Write-Log ("Staff in AD: {0} inventory control, {1} receiving, {2} production (excl. liaisons), {3} vendor liaisons." -f `
            $staff.InventoryControl.Count, $staff.Receiving.Count, $staff.Production.Count, $staff.Liaisons.Count) "INFO"
        Invoke-ProductionDraw  -Staff $staff
        Invoke-Reorder         -Staff $staff
        Invoke-LiaisonShipping -Staff $staff
        Invoke-Receiving       -Staff $staff
        $level = if ($CycleStats.Failed -gt 0) { "WARNING" } else { "SUCCESS" }
        Write-Log ("Cycle {0} summary: issued {1}, POs raised {2}, shipped {3}, received {4}, failed {5}." -f `
            $cycleCount, $CycleStats.Issued, $CycleStats.Raised, $CycleStats.Shipped, $CycleStats.Received, $CycleStats.Failed) $level
    }

    $sleepSec = Get-Random -Minimum $MinIntervalSec -Maximum $MaxIntervalSec
    Write-Log "Next cycle in $sleepSec seconds." "INFO"
    Start-Sleep -Seconds $sleepSec
}
