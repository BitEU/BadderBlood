<#
.SYNOPSIS
    Phase 7 runtime - Customer order activity in BoxTracker 4. Runs continuously on the simulator VM.

.DESCRIPTION
    Plays the company's sales and shipping staff working BoxTracker 4, the live order system
    (/apps/boxtracker/, deployed by Deploy-BoxTracker.ps1). Every 2-5 minutes:

      1. A sales rep is on shift - an enabled AD user titled Account Executive, Senior Account
         Executive or Business Development Representative, with a known password. As that person:
           GET  api/customers.aspx, api/products.aspx
           1-3 x POST api/submit.aspx { customerId, customerPO, region, lines:[{sku, quantity}] }
         70% of the orders are for customers the rep manages (Customers.AccountManager), the rest
         for other accounts; each has 1-4 lines of active products.

      2. A shipping clerk is on shift - an enabled AD user titled Shipping Clerk or Logistics
         Coordinator, with a known password. As that person, oldest first:
           Shipped -> Delivered  for shipments older than -DeliverAfterMinutes (default 10)
           Picking -> Shipped    (carrier + tracking number) after -ShipAfterMinutes in Picking
           New     -> Picking    after -PickAfterMinutes in New
         via GET api/orders.aspx?status=...&sort=oldest and POST api/advance.aspx. Each order
         moves at most one step per cycle.

    The app records the authenticated Windows user, so Orders.SalesRep, Shipments.ShippedBy,
    OrderHistory.PerformedBy, the IIS log and the DC's logon events all name the same person.
    No Black Team account enters or ships anything: BlackTeam_Scorebot only READS who holds
    the sales and shipping titles (LDAP, read-only).

    Blue Team changes show up the way they would in a company:
      - rotated a rep's or clerk's password (or the account is locked out): that person gets a
        401, is marked stale and skipped until all_user_passwords.csv is re-read (every 30
        min); a colleague takes the shift
      - disabled an account or changed a title: the staff list is re-read from AD every cycle

    The pre-2020 archive API (/apps/orders/api, Deploy-OrderEndpoint.ps1) is no longer used.

    No fallbacks: credentials.json (hosts + scorebot) and all_user_passwords.csv are required;
    hosts are never discovered or guessed; startup checks that the DC (LDAP 389) and IIS accept
    TCP connections and exits 1 if not. Every failed operation is logged as ERROR; after
    -MaxConsecutiveFailures failures in a row (no order entered or advanced in between) the
    script exits 1 and the simulator VM's supervisor restarts it.

.PARAMETER IisHost
    IP or FQDN of the IIS host. If blank, hosts.iis.ip from credentials.json is used.
.PARAMETER DCHostname
    IP or FQDN of the DC (LDAP). If blank, hosts.dc.ip from credentials.json is used.
.PARAMETER CredentialFile
    credentials.json (hosts block + scorebot, used read-only). Default C:\Simulator\credentials.json.
.PARAMETER UserPasswordFile
    all_user_passwords.csv (written by CreateUsers.ps1): the staff's passwords.
.PARAMETER LogPath
    Directory for the daily log OrderSimulator_yyyyMMdd.log. Default C:\Simulator\Logs.
.PARAMETER Port
    HTTP port of the IIS site. Default 80.
.PARAMETER MinIntervalSec / MaxIntervalSec
    Sleep range between cycles (default 120-300 seconds = 2-5 minutes).
.PARAMETER OwnAccountPercent
    Share of a rep's orders that go to customers they manage (default 70).
.PARAMETER PickAfterMinutes / ShipAfterMinutes / DeliverAfterMinutes
    How long an order sits in New / Picking / Shipped before the clerk moves it on (2 / 5 / 10).
.PARAMETER MaxAdvancePerStage
    At most this many orders are moved per stage per cycle (default 10).
.PARAMETER MaxConsecutiveFailures
    Consecutive failed operations after which the script exits 1. Default 3.
.PARAMETER ConnectTimeoutMs
    Timeout for the startup TCP reachability checks. Default 5000.
.PARAMETER DryRun
    Read-only: reads staff, customers, products and queues, logs what it would submit/advance.

.NOTES
    Runs on the simulator VM (WORKGROUP - NOT domain-joined). Does not need administrator rights.
    Needs LDAP (389) to the DC and HTTP to IIS.

    Context: Educational / CTF / Active Directory Lab Environment
#>

param(
    [string]$IisHost                = "",
    [string]$DCHostname             = "",
    [string]$CredentialFile         = "C:\Simulator\credentials.json",
    [string]$UserPasswordFile       = "C:\Simulator\all_user_passwords.csv",
    [string]$LogPath                = "C:\Simulator\Logs",
    [int]$Port                      = 80,
    [int]$MinIntervalSec            = 120,
    [int]$MaxIntervalSec            = 300,
    [int]$OwnAccountPercent         = 70,
    [int]$PickAfterMinutes          = 2,
    [int]$ShipAfterMinutes          = 5,
    [int]$DeliverAfterMinutes       = 10,
    [int]$MaxAdvancePerStage        = 10,
    [int]$MaxConsecutiveFailures    = 3,
    [int]$ConnectTimeoutMs          = 5000,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

# ==============================================================================
# LOGGING (daily file OrderSimulator_yyyyMMdd.log)
# ==============================================================================

if (-not (Test-Path -LiteralPath $LogPath)) { New-Item -ItemType Directory -Path $LogPath -Force | Out-Null }

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $logFile = Join-Path $LogPath "OrderSimulator_$(Get-Date -Format 'yyyyMMdd').log"
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$Level] $Message"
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
Write-Log "  BadderBlood Order Simulator - BoxTracker 4" "INFO"
Write-Log "  Sales reps enter orders, shipping staff pick / ship / deliver" "INFO"
if ($DryRun) { Write-Log "  DRY RUN - reads only, nothing is submitted or advanced" "WARNING" }
Write-Log "=================================================================" "INFO"

if ($MinIntervalSec -lt 1 -or $MaxIntervalSec -lt $MinIntervalSec -or $OwnAccountPercent -lt 0 -or $OwnAccountPercent -gt 100 -or
    $MaxAdvancePerStage -lt 1 -or $MaxConsecutiveFailures -lt 1 -or $PickAfterMinutes -lt 0 -or $ShipAfterMinutes -lt 0 -or $DeliverAfterMinutes -lt 0) {
    Write-Log "Invalid parameters: need 1 <= MinIntervalSec ($MinIntervalSec) <= MaxIntervalSec ($MaxIntervalSec), OwnAccountPercent 0-100 ($OwnAccountPercent), MaxAdvancePerStage >= 1 ($MaxAdvancePerStage), MaxConsecutiveFailures >= 1 ($MaxConsecutiveFailures), and non-negative Pick/Ship/DeliverAfterMinutes." "ERROR"
    exit 1
}

# ==============================================================================
# WHO DOES THE WORK, AND WITH WHAT
# ==============================================================================

# Roles by AD Title (BadderBlood\AD_Data\jobtitles.csv) - the same people Deploy-BoxTracker.ps1 seeds.
$SalesTitles    = @('Account Executive', 'Senior Account Executive', 'Business Development Representative')
$ShippingTitles = @('Shipping Clerk', 'Logistics Coordinator')

# Freight carriers (ADServices\BadFS.ps1 $global:Carriers) and their tracking-number prefixes -
# the same table Deploy-BoxTracker.ps1 seeded the shipment history with.
$Carriers = [ordered]@{
    'Boxed N Kisses Freight'     = 'BNK'
    'American Shipping Services' = 'AMS'
    'USPS Ground Advantage'      = '9400'
    'Shelbyville Trucking'       = 'SHT'
    'Ogdenville Logistics'       = 'OGL'
    'Capital City Carriers'      = 'CCC'
    'Gorgeous Grampa Transport'  = 'GGT'
}
# Sales regions, used only for a customer that has no order on file yet (normally a customer's
# orders go to the region of its previous order, defaultRegion from api/customers.aspx).
$SalesRegions = @('Midwest', 'Northeast', 'Southeast', 'Southwest', 'West Coast', 'International')
$OrderNotes = @(
    'Deliver to receiving dock 2', 'Call receiving 30 min before arrival', 'Palletize and shrink-wrap, max 48 in high',
    'Rush - customer promotion starts Monday', 'Split shipment OK', 'Liftgate required at delivery',
    'Repeat of last month''s order', 'Receiving closes at 3 PM'
)

# ==============================================================================
# CREDENTIAL AND HOST HELPERS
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
    $entry = (Read-CredentialFile).$Key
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

# The staff's passwords (sam -> password). Exits 1 if the file cannot be read.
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

# ==============================================================================
# RESOLVE HOSTS (explicit parameter, else credentials.json hosts.<role>.ip)
# ==============================================================================

$DCHostname = Get-SimHostAddress -Explicit $DCHostname -Role "dc" -ParamName "DCHostname"
$IisHost    = Get-SimHostAddress -Explicit $IisHost -Role "iis" -ParamName "IisHost"
$ApiBase    = if ($Port -eq 80) { "http://$IisHost/apps/boxtracker/api" } else { "http://${IisHost}:$Port/apps/boxtracker/api" }

Write-Log "DC (LDAP): $DCHostname" "INFO"
Write-Log "BoxTracker 4 API: $ApiBase" "INFO"
Write-Log "Cycle: $MinIntervalSec-$MaxIntervalSec s | own accounts: $OwnAccountPercent% | pick/ship/deliver after $PickAfterMinutes/$ShipAfterMinutes/$DeliverAfterMinutes min | max $MaxAdvancePerStage per stage" "INFO"

Assert-TcpReachable -Address $DCHostname -TcpPort 389 -What "DC LDAP"
Assert-TcpReachable -Address $IisHost -TcpPort $Port -What "BoxTracker 4 (IIS)"

# Scorebot: read-only AD access to find the staff. Get-SimCredential exits 1 if missing.
$scorebotCred    = Get-SimCredential -Key "scorebot"
$NetBiosDomain   = ($scorebotCred.UserName -split '\\')[0]
$lastCredRefresh = [datetime]::Now
$StaffPasswords  = Import-StaffPasswords
$lastCsvRefresh  = [datetime]::Now
$Stale           = @{}    # staff whose password no longer works (Blue Team rotated it, or locked out)
Write-Log "Scorebot (read-only) loaded: $($scorebotCred.UserName); $($StaffPasswords.Count) user passwords loaded" "INFO"

# ==============================================================================
# THE STAFF: enabled AD users holding the sales / shipping titles (read as the scorebot)
# ==============================================================================

function ConvertTo-LdapFilterValue([string]$s) { return ($s -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29') }

# Returns @{ sam(lowercase) = [pscustomobject]@{ Sam; Title } } for enabled users with one of $Titles.
function Get-StaffByTitle {
    param([string[]]$Titles)
    $u = $scorebotCred.UserName; $p = $scorebotCred.GetNetworkCredential().Password
    if (-not $script:DomainDn) {
        $rootDse = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$DCHostname/RootDSE", $u, $p)
        $script:DomainDn = [string]$rootDse.Properties['defaultNamingContext'][0]
        if (-not $script:DomainDn) { throw "RootDSE on $DCHostname returned no defaultNamingContext." }
    }
    $base = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$DCHostname/$script:DomainDn", $u, $p)
    $titleClauses = ($Titles | ForEach-Object { "(title=$(ConvertTo-LdapFilterValue $_))" }) -join ''
    $searcher = New-Object System.DirectoryServices.DirectorySearcher($base,
        "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|$titleClauses))",
        [string[]]@('sAMAccountName', 'title'))
    $searcher.PageSize = 500
    $staff = @{}
    $results = $searcher.FindAll()
    try {
        foreach ($r in $results) {
            $sam = [string]$r.Properties['samaccountname'][0]
            if (-not $sam -or $sam -like 'BlackTeam*') { continue }
            $staff[$sam.ToLower()] = [pscustomobject]@{ Sam = $sam; Title = [string]$r.Properties['title'][0] }
        }
    } finally {
        $results.Dispose()
    }
    return $staff
}

# The person on shift: a holder of the role with a known password that has not been found stale.
function Select-StaffMember {
    param([hashtable]$Staff)
    $ready = @($Staff.Keys | Where-Object { $StaffPasswords.ContainsKey($_) -and -not $Stale.ContainsKey($_) })
    if ($ready.Count -eq 0) { return $null }
    $key = $ready | Get-Random
    $sec = ConvertTo-SecureString $StaffPasswords[$key] -AsPlainText -Force
    return [pscustomobject]@{
        Key   = $key
        Sam   = $Staff[$key].Sam
        Title = $Staff[$key].Title
        Cred  = [PSCredential]::new("$NetBiosDomain\$($Staff[$key].Sam)", $sec)
    }
}

function Set-StaffStale {
    param($Who, [string]$Why)
    $script:Stale[$Who.Key] = $true
    Write-Log "$($Who.Sam) ($($Who.Title)) marked stale ($Why) - skipped until $UserPasswordFile is re-read." "WARNING"
}

# ==============================================================================
# BOXTRACKER 4 API, AS THE PERSON ON SHIFT
# ==============================================================================

# Windows-auth JSON API. -UseBasicParsing: PS 5.1 otherwise needs the IE engine, which isn't there
# on Server Core or under SYSTEM. Returns @{ Ok; Status; Json; Error }; a 401 marks the person stale.
function Invoke-BoxTrackerApi {
    param([string]$Method, [string]$Page, [string]$Query = "", $Body = $null, $Who)
    $url = "$ApiBase/$Page"
    if ($Query) { $url = "${url}?$Query" }
    $req = @{ Uri = $url; Method = $Method; UseBasicParsing = $true; TimeoutSec = 30; Credential = $Who.Cred; ErrorAction = 'Stop' }
    if ($null -ne $Body) {
        $req.Body        = [System.Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 6 -Compress))
        $req.ContentType = 'application/json; charset=utf-8'
    }
    try {
        $resp = Invoke-WebRequest @req
    } catch {
        $code = 0
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        $detail = if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { $_.Exception.Message }
        if ($code -eq 401) { Set-StaffStale -Who $Who -Why "BoxTracker returned 401 for $Page" }
        $shown = if ($code) { "HTTP $code" } else { "no HTTP response" }
        return [pscustomobject]@{ Ok = $false; Status = $code; Json = $null; Error = "$Method $url as $($Who.Sam) failed ($shown): $detail" }
    }
    try {
        $json = $resp.Content | ConvertFrom-Json
    } catch {
        return [pscustomobject]@{ Ok = $false; Status = [int]$resp.StatusCode; Json = $null; Error = "$Method $url as $($Who.Sam) returned a non-JSON body: $($resp.Content)" }
    }
    if ($json.success -ne $true) {
        return [pscustomobject]@{ Ok = $false; Status = [int]$resp.StatusCode; Json = $json; Error = "$Method $url as $($Who.Sam) did not report success. Body: $($resp.Content)" }
    }
    return [pscustomobject]@{ Ok = $true; Status = [int]$resp.StatusCode; Json = $json; Error = $null }
}

function Get-CustomerPO([string]$CustomerName) {
    $initials = (($CustomerName -split '[^A-Za-z]+' | Where-Object { $_ } | Select-Object -First 3 | ForEach-Object { $_.Substring(0, 1) }) -join '').ToUpper()
    if (-not $initials) { $initials = 'PO' }
    return "$initials-$(Get-Random -Minimum 10000 -Maximum 100000)"
}

function New-TrackingNumber([string]$Carrier) {
    $prefix = $Carriers[$Carrier]
    $digits = if ($prefix -eq '9400') { 18 } else { 10 }
    return $prefix + ((1..$digits | ForEach-Object { Get-Random -Minimum 0 -Maximum 10 }) -join '')
}

function Get-OrderQuantity([decimal]$UnitPrice) {
    if ($UnitPrice -ge 5)     { return (@(25, 40, 50, 75, 100, 150, 200) | Get-Random) }
    elseif ($UnitPrice -ge 2) { return (@(100, 150, 200, 250, 400, 500, 750, 1000) | Get-Random) }
    else                      { return (@(250, 500, 750, 1000, 1500, 2000, 2500, 5000) | Get-Random) }
}

# ==============================================================================
# FAILURE ACCOUNTING
# ==============================================================================

$consecutiveFailures = 0

# Counts a failed operation; exits 1 once MaxConsecutiveFailures is reached.
function Register-Failure {
    param([string]$What)
    $script:consecutiveFailures++
    Write-Log "$What (consecutive failures: $($script:consecutiveFailures)/$MaxConsecutiveFailures)" "ERROR"
    if ($script:consecutiveFailures -ge $MaxConsecutiveFailures) {
        Write-Log "$($script:consecutiveFailures) consecutive order operations failed - exiting. See the ERROR lines above; check BoxTracker 4 (Phase 7, Deploy-BoxTracker.ps1) at $ApiBase, LDAP on $DCHostname, the sales/shipping titles in AD, and the passwords in $UserPasswordFile." "ERROR"
        exit 1
    }
}

function Register-Success { $script:consecutiveFailures = 0 }

# ==============================================================================
# THE SALES SHIFT: enter 1-3 orders
# ==============================================================================

function Invoke-SalesShift {
    param([hashtable]$Team)
    $rep = Select-StaffMember -Staff $Team
    if (-not $rep) {
        Register-Failure "Nobody to enter orders: $($Team.Count) enabled user(s) titled $($SalesTitles -join ' / '), none with a known, working password in $UserPasswordFile."
        return 0
    }
    Write-Log "Sales on shift: $($rep.Sam) ($($rep.Title), $($Team.Count) on the sales team)" "INFO"

    $c = Invoke-BoxTrackerApi -Method GET -Page 'customers.aspx' -Who $rep
    if (-not $c.Ok) { Register-Failure "Customer list: $($c.Error)"; return 0 }
    $customers = @($c.Json.customers)
    $p = Invoke-BoxTrackerApi -Method GET -Page 'products.aspx' -Who $rep
    if (-not $p.Ok) { Register-Failure "Product list: $($p.Error)"; return 0 }
    $products = @($p.Json.products | Where-Object { $_.active -eq $true })
    if ($customers.Count -eq 0 -or $products.Count -eq 0) {
        Register-Failure "BoxTracker 4 has $($customers.Count) customer(s) and $($products.Count) active product(s) - nothing to order. Re-run Deploy-BoxTracker.ps1 (Phase 7) on the DC."
        return 0
    }
    $own    = @($customers | Where-Object { $_.accountManager -and $_.accountManager.ToLower() -eq $rep.Key })
    $others = @($customers | Where-Object { -not ($_.accountManager -and $_.accountManager.ToLower() -eq $rep.Key) })

    $entered = 0
    $count = Get-Random -Minimum 1 -Maximum 4
    for ($i = 1; $i -le $count; $i++) {
        if ($Stale.ContainsKey($rep.Key)) { break }   # password rotated mid-shift: next cycle, next rep
        $useOwn = ($own.Count -gt 0) -and (($others.Count -eq 0) -or ((Get-Random -Minimum 0 -Maximum 100) -lt $OwnAccountPercent))
        $cust   = if ($useOwn) { $own | Get-Random } else { $others | Get-Random }
        $region = if ($cust.defaultRegion) { [string]$cust.defaultRegion } else { $SalesRegions | Get-Random }
        $picked = @($products | Get-Random -Count ([Math]::Min($products.Count, (Get-Random -Minimum 1 -Maximum 5))))
        $lines  = @($picked | ForEach-Object { [ordered]@{ sku = [string]$_.sku; quantity = [int](Get-OrderQuantity ([decimal]$_.unitPriceUsd)) } })
        $order  = [ordered]@{
            customerId = [int]$cust.customerId
            customerPO = (Get-CustomerPO ([string]$cust.customerName))
            region     = $region
            lines      = $lines
        }
        if ((Get-Random -Minimum 0 -Maximum 100) -lt 20) { $order.notes = $OrderNotes | Get-Random }
        $account = if ($useOwn) { "own account" } else { "account of $($cust.accountManager)" }
        $summary = "$($cust.customerName) [$account], $($lines.Count) line(s) ($(($lines | ForEach-Object { "$($_.quantity) x $($_.sku)" }) -join ', ')), PO $($order.customerPO), $region"

        if ($DryRun) {
            Write-Log "[DRY RUN] $($rep.Sam) would enter: $summary" "WARNING"
            continue
        }
        $r = Invoke-BoxTrackerApi -Method POST -Page 'submit.aspx' -Body $order -Who $rep
        if ($r.Ok -and $r.Json.orderId -and $r.Json.orderNumber) {
            Write-Log "Order $($r.Json.orderNumber) entered by $($rep.Sam): $summary, total `$$('{0:N2}' -f [decimal]$r.Json.totalUsd)" "SUCCESS"
            Register-Success
            $entered++
        } elseif ($r.Ok) {
            Register-Failure "submit.aspx accepted the order but returned no orderId/orderNumber. Body: $($r.Json | ConvertTo-Json -Compress)"
        } else {
            Register-Failure "Order entry failed ($summary): $($r.Error)"
        }
        Start-Sleep -Milliseconds (Get-Random -Minimum 800 -Maximum 3000)
    }
    return $entered
}

# ==============================================================================
# THE SHIPPING SHIFT: deliver, ship, pick (downstream first: one step per order per cycle)
# ==============================================================================

function Invoke-ShippingShift {
    param([hashtable]$Team)
    $moved = @{ Delivered = 0; Shipped = 0; Picking = 0 }
    $clerk = Select-StaffMember -Staff $Team
    if (-not $clerk) {
        Register-Failure "Nobody to ship orders: $($Team.Count) enabled user(s) titled $($ShippingTitles -join ' / '), none with a known, working password in $UserPasswordFile."
        return $moved
    }
    Write-Log "Shipping on shift: $($clerk.Sam) ($($clerk.Title), $($Team.Count) on the shipping team)" "INFO"

    $stages = @(
        @{ From = 'Shipped'; To = 'Delivered'; Wait = $DeliverAfterMinutes; Clock = 'minutesSinceShipped' },
        @{ From = 'Picking'; To = 'Shipped';   Wait = $ShipAfterMinutes;    Clock = 'minutesInStatus' },
        @{ From = 'New';     To = 'Picking';   Wait = $PickAfterMinutes;    Clock = 'minutesInStatus' }
    )
    foreach ($stage in $stages) {
        if ($Stale.ContainsKey($clerk.Key)) { break }
        $q = Invoke-BoxTrackerApi -Method GET -Page 'orders.aspx' -Query "status=$($stage.From)&sort=oldest&max=100" -Who $clerk
        if (-not $q.Ok) { Register-Failure "Reading the $($stage.From) queue: $($q.Error)"; continue }
        $ready = @($q.Json.orders | Where-Object { $null -ne $_.($stage.Clock) -and [int]$_.($stage.Clock) -ge $stage.Wait } | Select-Object -First $MaxAdvancePerStage)
        $waiting = @($q.Json.orders).Count - $ready.Count
        if ($ready.Count -eq 0) {
            Write-Log "$($stage.From): nothing ready to move to $($stage.To) ($waiting waiting less than $($stage.Wait) min)." "INFO"
            continue
        }
        foreach ($o in $ready) {
            if ($Stale.ContainsKey($clerk.Key)) { break }
            $body = [ordered]@{ orderId = [int]$o.orderId; status = $stage.To }
            $detail = ""
            if ($stage.To -eq 'Shipped') {
                $carrier = @($Carriers.Keys) | Get-Random
                $body.carrier        = $carrier
                $body.trackingNumber = New-TrackingNumber $carrier
                $detail = " via $carrier, tracking $($body.trackingNumber)"
            }
            if ($DryRun) {
                Write-Log "[DRY RUN] $($clerk.Sam) would move $($o.orderNumber) ($($o.customerName)) $($stage.From) -> $($stage.To)$detail" "WARNING"
                continue
            }
            $r = Invoke-BoxTrackerApi -Method POST -Page 'advance.aspx' -Body $body -Who $clerk
            if ($r.Ok) {
                Write-Log "$($o.orderNumber) ($($o.customerName)) $($stage.From) -> $($stage.To) by $($clerk.Sam)$detail" "SUCCESS"
                Register-Success
                $moved[$stage.To]++
            } else {
                Register-Failure "Moving $($o.orderNumber) $($stage.From) -> $($stage.To) failed: $($r.Error)"
            }
            Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 2000)
        }
    }
    return $moved
}

# ==============================================================================
# MAIN LOOP
# ==============================================================================

$cycleCount = 0
Write-Log "Starting the order loop..." "INFO"

while ($true) {
    # Refresh the scorebot every 5 minutes and the password list every 30 (honours updates;
    # both exit 1 if their file has gone). Re-reading the list clears the stale staff.
    if (([datetime]::Now - $lastCredRefresh).TotalMinutes -gt 5) {
        $scorebotCred    = Get-SimCredential -Key "scorebot"
        $lastCredRefresh = [datetime]::Now
    }
    if (([datetime]::Now - $lastCsvRefresh).TotalMinutes -gt 30) {
        $StaffPasswords = Import-StaffPasswords
        $Stale          = @{}
        $lastCsvRefresh = [datetime]::Now
        Write-Log "Re-read $UserPasswordFile ($($StaffPasswords.Count) passwords); stale staff cleared" "INFO"
    }

    $cycleCount++
    Write-Log "--- Cycle $cycleCount | $(Get-Date -Format 'HH:mm:ss') ---" "INFO"

    $sales = $null; $shipping = $null
    try {
        $sales    = Get-StaffByTitle -Titles $SalesTitles
        $shipping = Get-StaffByTitle -Titles $ShippingTitles
    } catch {
        $hr = 0; $ex = $_.Exception
        while ($ex) { if ($ex -is [System.Runtime.InteropServices.COMException]) { $hr = $ex.ErrorCode; break }; $ex = $ex.InnerException }
        $hint = if ($hr -eq -2147023570) { " (0x8007052E: the scorebot password in $CredentialFile is wrong - update it after a rotation)" } else { "" }
        Register-Failure "Could not read the sales/shipping staff from AD (LDAP://$DCHostname) as $($scorebotCred.UserName): $($_.Exception.Message)$hint"
    }

    $entered = 0
    $moved = @{ Delivered = 0; Shipped = 0; Picking = 0 }
    if ($null -ne $sales)    { $entered = Invoke-SalesShift -Team $sales }
    if ($null -ne $shipping) { $moved   = Invoke-ShippingShift -Team $shipping }
    Write-Log "Cycle $cycleCount summary: entered $entered order(s); picked $($moved.Picking), shipped $($moved.Shipped), delivered $($moved.Delivered)" "INFO"

    $sleepSec = Get-Random -Minimum $MinIntervalSec -Maximum ($MaxIntervalSec + 1)
    Write-Log "Next cycle in $sleepSec seconds." "INFO"
    Start-Sleep -Seconds $sleepSec
}
