<#
.SYNOPSIS
    Phase 7: Deploys BoxTracker 4, Springfield Box Factory's live customer order system.

.DESCRIPTION
    The pre-2020 order system (BoxTracker 3.0) was archived into BoxArchive2019, which BadSQL.ps1
    publishes read-only at /apps/orders/ (LEGACY - this script does not touch it). BoxTracker 4 is
    the order system the company has run since 2020. This script builds it:

    1. Database BoxTracker on the lab SQL instance: Customers, Products, Orders (OrderNumber
       SO-000123), OrderLines, Shipments, OrderHistory.

    2. Seed data (only into empty tables, so a re-run never duplicates it):
         Customers - the customers BadFS.ps1 writes about plus every customer name in
                     BoxArchive2019.dbo.ArchivedOrders (long-time customers carried over at the
                     2020 migration), each with an account manager = a real AD sales rep.
         Products  - every box type in the archive plus the box types the order simulator used
                     before BoxTracker 4, priced from the catalog below ($0.85 - $9.50 a box).
         Orders    - ~150 orders over the last 120 days entered by the account managers, older
                     ones Delivered, recent ones Shipped / Picking / New, shipped by real AD
                     shipping staff, with full order history.

    3. Web application /apps/boxtracker/ (pool BoxTrackerAppPool, ApplicationPoolIdentity,
       Windows authentication only):
         index.aspx        live order board (latest 100, status counters, status filter, search)
         order.aspx?id=N   order detail (lines, shipment, history)
         customers.aspx    customers and their account managers
         api/submit.aspx   POST  {customerId, customerPO, region, lines:[{sku, quantity}]}
         api/advance.aspx  POST  {orderId, status, carrier?, trackingNumber?}
         api/orders.aspx   GET   ?status=&max=&sort=newest|oldest
         api/customers.aspx, api/products.aspx  GET
       Every action is recorded against the authenticated Windows user (Context.User), never a
       name from the request. Invoke-OrderSimulator.ps1 (simulator VM) works this API as the
       company's sales reps and shipping clerks.

    4. SQL access for the pool: login [IIS APPPOOL\BoxTrackerAppPool], db_datareader +
       db_datawriter on BoxTracker. No Black Team account runs or touches the app.

    5. A "BoxTracker 4 - Orders" card on /apps/index.html.

    6. Two deliberate, fixable weaknesses, written to the answer key
       (C:\content\AnswerKey_<newest>\BusinessApps_BoxTracker.md/.json):
         W1  index.aspx builds its search (?q=) by string concatenation - SQL injection.
         W2  web.config: customErrors Off + compilation debug + detailed IIS errors, so a bad
             id or query shows remote users the stack trace, source lines and SQL text.
       Neither is on the generators' path (they only call api/*.aspx), so fixing them never
       breaks the simulated business.

    There are no fallbacks: AD, SQL, BoxArchive2019, the IIS features, the app pool, the
    application, the SQL grants, the /apps/ index (created by BadSQL.ps1) and the answer-key
    folder (created by Invoke-BadderBlood.ps1) are all required. Any failure logs an ERROR
    naming what failed and how to fix it, and exits 1.

.PARAMETER SqlInstance
    SQL Server instance hosting the BoxTracker database. Default localhost\BADSQL.
.PARAMETER SqlSaPassword
    sa password; when omitted the script connects with Windows authentication (SSPI).
.PARAMETER IisBasePath
    Physical root of the SpringfieldBoxFactory IIS site (BadIIS.ps1).
.PARAMETER AnswerKeyRoot
    Folder holding the AnswerKey_yyyyMMdd_HHmmss folders Invoke-BadderBlood.ps1 writes. The
    newest one receives BusinessApps_BoxTracker.md and .json. Default C:\content.
.PARAMETER SeedOrderCount
    Historical orders to seed into an empty Orders table. Default 150.
.PARAMETER SeedHistoryDays
    How far back the seeded order history goes. Default 120.
.PARAMETER Force
    Drop and recreate the BoxTracker database (all orders, including simulated ones, are lost).
    IIS configuration is (re)applied on every run regardless.
.PARAMETER NonInteractive
    Accepted for orchestrator parity; the script never prompts.

.NOTES
    Run AFTER:
        - Invoke-BadderBlood.ps1        (AD users with titles; C:\content\AnswerKey_* folder)
        - BadIIS.ps1                    (SpringfieldBoxFactory IIS site)
        - BadSQL.ps1                    (SQL instance, BoxArchive2019, /apps/index.html)
        - Deploy-HelpdeskSystem.ps1     (Phase 3 - installs ASP.NET 4.5 + Windows Auth)
    Must be run as local admin / Domain Admin on the IIS + SQL host (DC01).

    Context: Educational / CTF / Active Directory Lab Environment
#>

#Requires -RunAsAdministrator

param(
    [string]$SqlInstance         = "localhost\BADSQL",
    [SecureString]$SqlSaPassword = $null,
    [string]$IisBasePath         = "C:\inetpub\SpringfieldBoxFactory",
    [string]$AnswerKeyRoot       = "C:\content",
    [int]$SeedOrderCount         = 150,
    [int]$SeedHistoryDays        = 120,
    [switch]$Force,
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"

# ==============================================================================
# LOGGING
# ==============================================================================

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
}

Write-Log "=================================================================" "INFO"
Write-Log "  BadderBlood Continuous Activity Simulator" "INFO"
Write-Log "  Phase 7: BoxTracker 4 (live order system) Deployment" "INFO"
Write-Log "  Educational / CTF / Lab Use Only" "WARNING"
Write-Log "=================================================================" "INFO"

if ($SeedOrderCount -lt 1 -or $SeedHistoryDays -lt 14) {
    Write-Log "-SeedOrderCount must be at least 1 (got $SeedOrderCount) and -SeedHistoryDays at least 14 (got $SeedHistoryDays)." "ERROR"
    exit 1
}

# ==============================================================================
# CONSTANTS
# ==============================================================================

$DatabaseName = "BoxTracker"
$PoolName     = "BoxTrackerAppPool"
$PoolLogin    = "IIS APPPOOL\$PoolName"
$SiteName     = "SpringfieldBoxFactory"
$AppVirtPath  = "apps/boxtracker"
$AppBase      = Join-Path $IisBasePath "apps\boxtracker"
$AppApi       = Join-Path $AppBase "api"

# Roles, by AD Title (BadderBlood\AD_Data\jobtitles.csv). The simulator finds the same people.
$SalesTitles    = @('Account Executive', 'Senior Account Executive', 'Business Development Representative')   # BDE
$ShippingTitles = @('Shipping Clerk', 'Logistics Coordinator')                                                # WHS

# Freight carriers (same names as ADServices\BadFS.ps1 $global:Carriers) and their tracking-number
# prefixes. Invoke-OrderSimulator.ps1 carries the same table for the shipping clerks.
$Carriers = [ordered]@{
    'Boxed N Kisses Freight'     = 'BNK'
    'American Shipping Services' = 'AMS'
    'USPS Ground Advantage'      = '9400'
    'Shelbyville Trucking'       = 'SHT'
    'Ogdenville Logistics'       = 'OGL'
    'Capital City Carriers'      = 'CCC'
    'Gorgeous Grampa Transport'  = 'GGT'
}

# Customers the plant sells boxes to - MUST match ADServices\BadFS.ps1 $global:Customers, so the
# file shares, mail and BoxTracker 4 all talk about the same accounts.
$BadFSCustomers = @(
    "Kwik-E-Mart", "Krusty Burger", "Lard Lad Donuts", "Duff Brewery", "Try-N-Save",
    "Springfield Nuclear Power Plant", "Moes Tavern", "Luigis Pizza", "Buzz Cola",
    "Costingtons", "Sprawl-Mart", "Monstromart", "Ogdenville Dairy", "Shelbyville Foods",
    "Capital City Goofball Supply", "Bort License Plates", "Southern Cracker"
)

# Product catalog: one entry per box type BoxTracker 4 can sell, keyed by the archive's BoxType
# text. Seeded products = every BoxType in BoxArchive2019.dbo.ArchivedOrders + $SimulatorBoxTypes;
# a box type with no entry here stops the script (no invented SKUs or prices).
$ProductCatalog = [ordered]@{
    # BoxTracker 3.0 box types (BadSQL.ps1 seeds these into BoxArchive2019)
    'Finisher Box'            = @{ Sku = 'SBF-FB-1004';    Price = 2.60d; Active = $true;  Description = 'Finisher box, 44 ECT B-flute, one-colour print' }
    'Standard Corrugated'     = @{ Sku = 'SBF-SC-1003';    Price = 1.95d; Active = $true;  Description = 'Regular slotted carton, 32 ECT C-flute, 18x12x12' }
    'Heavy Duty Double Wall'  = @{ Sku = 'SBF-HD-1006';    Price = 6.75d; Active = $true;  Description = 'Double-wall carton, 51 ECT BC-flute, 24x18x18' }
    'Mailer Box'              = @{ Sku = 'SBF-MB-1002';    Price = 1.35d; Active = $true;  Description = 'Roll-end tuck-front mailer, 32 ECT E-flute, 12x9x4' }
    'The Mistake (QC Reject)' = @{ Sku = 'SBF-TM-0007-QC'; Price = 0.85d; Active = $false; Description = 'QC reject stock carried over from BoxTracker 3.0 - discontinued' }
    # Box types the order simulator entered before BoxTracker 4
    'The Mistake'             = @{ Sku = 'SBF-TM-1007';    Price = 0.95d; Active = $true;  Description = 'Factory seconds - misprinted or off-spec cartons, sold as-is' }
    'Economy Flat'            = @{ Sku = 'SBF-EF-1001';    Price = 0.85d; Active = $true;  Description = 'Economy flat-pack carton, 23 ECT single wall, 12x10x8' }
    'Telescoping Box'         = @{ Sku = 'SBF-TB-1005';    Price = 4.25d; Active = $true;  Description = 'Two-piece full telescope design box, 44 ECT B-flute' }
    # Size names the BoxTracker 3.0 order API priced (Deploy-OrderEndpoint.ps1) - present in the
    # archive only if such orders were ever posted there
    'Small'                   = @{ Sku = 'SBF-SM-1101';    Price = 0.95d; Active = $true;  Description = 'Small RSC, 32 ECT C-flute, 10x8x6' }
    'Medium'                  = @{ Sku = 'SBF-MD-1102';    Price = 1.45d; Active = $true;  Description = 'Medium RSC, 32 ECT C-flute, 16x12x10' }
    'Large'                   = @{ Sku = 'SBF-LG-1103';    Price = 2.25d; Active = $true;  Description = 'Large RSC, 44 ECT C-flute, 20x16x14' }
    'Extra Large'             = @{ Sku = 'SBF-XL-1104';    Price = 3.40d; Active = $true;  Description = 'Extra large RSC, 48 ECT B-flute, 24x20x18' }
    'XL'                      = @{ Sku = 'SBF-XL-1105';    Price = 3.40d; Active = $true;  Description = 'XL RSC (BoxTracker 3.0 code), 48 ECT B-flute, 24x20x18' }
    'Bulk Pallet'             = @{ Sku = 'SBF-BP-1106';    Price = 9.50d; Active = $true;  Description = 'Bulk pallet bin (gaylord), 5-wall, 48x40x36' }
    'Custom'                  = @{ Sku = 'SBF-CU-1107';    Price = 5.50d; Active = $true;  Description = 'Custom die-cut box to customer drawing' }
}
$SimulatorBoxTypes = @('Finisher Box', 'Standard Corrugated', 'Heavy Duty Double Wall', 'Mailer Box', 'The Mistake', 'Economy Flat', 'Telescoping Box')

# Where customers are (seed only). Region is the sales region on the customer's orders.
$TownProfiles = [ordered]@{
    'North Haverbrook' = @{ City = 'North Haverbrook'; State = 'PA'; Region = 'Northeast';  AreaCode = '814' }
    'Capital City'     = @{ City = 'Capital City';     State = 'IL'; Region = 'Midwest';    AreaCode = '217' }
    'Shelbyville'      = @{ City = 'Shelbyville';      State = 'IL'; Region = 'Midwest';    AreaCode = '217' }
    'Ogdenville'       = @{ City = 'Ogdenville';       State = 'MN'; Region = 'Midwest';    AreaCode = '507' }
    'Brockway'         = @{ City = 'Brockway';         State = 'PA'; Region = 'Northeast';  AreaCode = '814' }
    'Cypress Creek'    = @{ City = 'Cypress Creek';    State = 'OR'; Region = 'West Coast'; AreaCode = '541' }
    'Springfield'      = @{ City = 'Springfield';      State = 'IL'; Region = 'Midwest';    AreaCode = '217' }
}
$CustomerLocations = @{   # customers whose name does not say where they are
    'Acme Roadrunner Supplies' = @{ City = 'Mesa';          State = 'AZ'; Region = 'Southwest';     AreaCode = '480' }
    'Globex Export LLC'        = @{ City = 'Cypress Creek'; State = 'OR'; Region = 'International'; AreaCode = '541' }
    'Southern Cracker'         = @{ City = 'Macon';         State = 'GA'; Region = 'Southeast';     AreaCode = '478' }
    'Sprawl-Mart'              = @{ City = 'Fort Smith';    State = 'AR'; Region = 'Southeast';     AreaCode = '479' }
    'Buzz Cola'                = $TownProfiles['Capital City']
    'Costingtons'              = $TownProfiles['Capital City']
    'Monstromart'              = $TownProfiles['Shelbyville']
}
$ContactFirstNames = @('Dana', 'Marcus', 'Priya', 'Tom', 'Elena', 'Grace', 'Victor', 'Nadia', 'Owen', 'Rosa', 'Hector', 'Janet', 'Curtis', 'Mei', 'Aaron', 'Lucia', 'Frank', 'Ines')
$ContactLastNames  = @('Brennan', 'Okafor', 'Lindqvist', 'Duarte', 'Kowalski', 'Haddad', 'Fitzgerald', 'Moreau', 'Tanaka', 'Castillo', 'Whitaker', 'Novak', 'Reyes', 'Abernathy', 'Sato', 'Gallagher')
$OrderNotes = @(
    'Deliver to receiving dock 2', 'Call receiving 30 min before arrival', 'Palletize and shrink-wrap, max 48 in high',
    'Blind ship - no SBF branding on the packing slip', 'Rush - customer promotion starts Monday', 'Split shipment OK',
    'Liftgate required at delivery', 'Repeat of last month''s order', 'Receiving closes at 3 PM'
)

# ==============================================================================
# 1. RESOLVE DOMAIN
# ==============================================================================

Write-Log "Resolving domain..." "STEP"

try {
    Import-Module ActiveDirectory -ErrorAction Stop
    $Domain = Get-ADDomain -ErrorAction Stop
} catch {
    Write-Log "Cannot query Active Directory (Import-Module ActiveDirectory / Get-ADDomain): $($_.Exception.Message). Phase 7 reads the sales and shipping staff from AD; run it on the DC or a host with RSAT and domain connectivity." "ERROR"
    exit 1
}
$DomainDNS = $Domain.DNSRoot
$DomainNB  = $Domain.NetBIOSName
if (-not $DomainDNS -or -not $DomainNB) {
    Write-Log "Get-ADDomain returned an empty DNSRoot ('$DomainDNS') or NetBIOSName ('$DomainNB')." "ERROR"
    exit 1
}
$WebHost = "$env:COMPUTERNAME.$DomainDNS".ToLower()   # how the answer key addresses the app
Write-Log "Domain: $DomainDNS | NetBIOS: $DomainNB | app host: $WebHost" "SUCCESS"

# ==============================================================================
# 2. SQL HELPERS
# ==============================================================================

function New-SqlConnection {
    param([string]$Database)
    $conn = New-Object System.Data.SqlClient.SqlConnection
    if ($SqlSaPassword) {
        $saPlain = [System.Net.NetworkCredential]::new('', $SqlSaPassword).Password
        $conn.ConnectionString = "Server=$SqlInstance;Database=$Database;User Id=sa;Password=$saPlain;Connection Timeout=15;Application Name=Deploy-BoxTracker"
    } else {
        $conn.ConnectionString = "Server=$SqlInstance;Database=$Database;Integrated Security=SSPI;Connection Timeout=15;Application Name=Deploy-BoxTracker"
    }
    $conn.Open()
    return $conn
}

# Runs one parameterized command on an open connection (optionally inside a transaction).
# -Parameters keys are parameter names without '@'; $null becomes DBNull.
function Invoke-SqlCommand {
    param(
        [System.Data.SqlClient.SqlConnection]$Connection,
        [System.Data.SqlClient.SqlTransaction]$Transaction = $null,
        [string]$Query,
        [hashtable]$Parameters = @{},
        [ValidateSet('NonQuery', 'Scalar', 'Table')][string]$Mode = 'NonQuery'
    )
    $cmd = $Connection.CreateCommand()
    if ($Transaction) { $cmd.Transaction = $Transaction }
    $cmd.CommandText    = $Query
    $cmd.CommandTimeout = 120
    foreach ($key in $Parameters.Keys) {
        $value = $Parameters[$key]
        # SqlClient cannot map PSObject. Pipeline output (e.g. '$list | Get-Random') arrives wrapped,
        # and only .psobject reaches the wrapper: $value.BaseObject looks for a property on the
        # wrapped string itself, finds none and gives $null, which would be sent as NULL.
        if ($value -is [System.Management.Automation.PSObject]) { $value = $value.psobject.BaseObject }
        if ($null -eq $value) { $value = [DBNull]::Value }
        [void]$cmd.Parameters.AddWithValue("@$key", $value)
    }
    switch ($Mode) {
        'Scalar'   { return $cmd.ExecuteScalar() }
        'Table'    {
            $table = New-Object System.Data.DataTable
            $adapter = New-Object System.Data.SqlClient.SqlDataAdapter $cmd
            [void]$adapter.Fill($table)
            return , $table
        }
        default    { [void]$cmd.ExecuteNonQuery() }
    }
}

# Any SQL failure is fatal: logs ERROR (instance, DB, auth mode, step, SQL message) and exits 1.
function Invoke-Sql {
    param(
        [string]$Query,
        [string]$Database = "master",
        [hashtable]$Parameters = @{},
        [ValidateSet('NonQuery', 'Scalar', 'Table')][string]$Mode = 'NonQuery',
        [string]$StepName = "SQL query"
    )
    $authMode = if ($SqlSaPassword) { "SQL auth (sa)" } else { "Windows auth (SSPI) as $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)" }
    $conn = $null
    try {
        $conn = New-SqlConnection -Database $Database
        $result = Invoke-SqlCommand -Connection $conn -Query $Query -Parameters $Parameters -Mode $Mode
        return , $result
    } catch {
        Write-Log "SQL step '$StepName' failed on '$SqlInstance' (DB=$Database, $authMode): $($_.Exception.Message)" "ERROR"
        exit 1
    } finally {
        if ($conn) { $conn.Close() }
    }
}

# Escapes a value for an LDAP filter (RFC 4515).
function ConvertTo-LdapFilterValue([string]$s) {
    return ($s -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29' -replace "`0", '\00')
}

# ==============================================================================
# 3. VERIFY PREREQUISITES
# ==============================================================================

Write-Log "Verifying prerequisites..." "STEP"

$null = Invoke-Sql -Query "SELECT 1" -Mode Scalar -StepName "connectivity check (is the instance running? are the credentials right?)"
Write-Log "SQL connectivity to $SqlInstance confirmed." "SUCCESS"

$archiveCheck = Invoke-Sql -Mode Scalar -Query "SELECT CASE WHEN DB_ID(N'BoxArchive2019') IS NULL THEN 0 ELSE 1 END" -StepName "check whether BoxArchive2019 exists"
if ($archiveCheck -ne 1) {
    Write-Log "BoxArchive2019 database not found on $SqlInstance. BoxTracker 4's customers and products are carried over from it - run BadSQL.ps1 first." "ERROR"
    exit 1
}
$archiveTable = Invoke-Sql -Mode Scalar -Database "BoxArchive2019" -Query "SELECT CASE WHEN OBJECT_ID(N'dbo.ArchivedOrders', N'U') IS NULL THEN 0 ELSE 1 END" -StepName "check BoxArchive2019.dbo.ArchivedOrders"
if ($archiveTable -ne 1) {
    Write-Log "BoxArchive2019 exists but has no dbo.ArchivedOrders table. BadSQL.ps1 (section 14) creates and fills it - re-run BadSQL.ps1." "ERROR"
    exit 1
}
Write-Log "BoxArchive2019.dbo.ArchivedOrders confirmed." "SUCCESS"

if (-not (Test-Path -LiteralPath $IisBasePath -PathType Container)) {
    Write-Log "IIS base path '$IisBasePath' not found. Run BadIIS.ps1 first (or pass -IisBasePath)." "ERROR"
    exit 1
}
$appsIndexPath = Join-Path $IisBasePath "apps\index.html"
if (-not (Test-Path -LiteralPath $appsIndexPath -PathType Leaf)) {
    Write-Log "Apps index not found at '$appsIndexPath'. BadSQL.ps1 creates it (section 18C) only when the IIS base path already exists - run BadIIS.ps1, then BadSQL.ps1, then this phase." "ERROR"
    exit 1
}
Write-Log "SpringfieldBoxFactory IIS path and /apps/ index confirmed." "SUCCESS"

foreach ($feat in @('Web-Asp-Net45', 'Web-Windows-Auth')) {
    try {
        $f = Get-WindowsFeature -Name $feat -ErrorAction Stop
    } catch {
        Write-Log "Get-WindowsFeature failed for '$feat': $($_.Exception.Message) (ServerManager module required - run on Windows Server)." "ERROR"
        exit 1
    }
    if (-not $f -or -not $f.Installed) {
        Write-Log "IIS feature '$feat' is not installed. Phase 3 (Deploy-HelpdeskSystem.ps1) installs ASP.NET 4.5 and Windows Authentication - run it first." "ERROR"
        exit 1
    }
}
try {
    Import-Module WebAdministration -ErrorAction Stop
} catch {
    Write-Log "Import-Module WebAdministration failed: $($_.Exception.Message) (install the IIS management scripting tools: Install-WindowsFeature Web-Scripting-Tools)." "ERROR"
    exit 1
}
if (-not (Test-Path "IIS:\Sites\$SiteName")) {
    Write-Log "IIS site '$SiteName' does not exist. Run BadIIS.ps1 first." "ERROR"
    exit 1
}
Write-Log "IIS (ASP.NET 4.5, Windows Authentication, site $SiteName) confirmed." "SUCCESS"

# The answer key folder must exist before anything is planted.
if (-not (Test-Path -LiteralPath $AnswerKeyRoot -PathType Container)) {
    Write-Log "Answer key root '$AnswerKeyRoot' does not exist. Invoke-BadderBlood.ps1 creates $AnswerKeyRoot\AnswerKey_yyyyMMdd_HHmmss - run it first (or pass -AnswerKeyRoot)." "ERROR"
    exit 1
}
$AnswerKeyDir = Get-ChildItem -LiteralPath $AnswerKeyRoot -Directory -ErrorAction Stop |
    Where-Object { $_.Name -match '^AnswerKey_\d{8}_\d{6}$' } | Sort-Object Name | Select-Object -Last 1
if (-not $AnswerKeyDir) {
    Write-Log "No AnswerKey_yyyyMMdd_HHmmss folder in '$AnswerKeyRoot'. Invoke-BadderBlood.ps1 creates it when it generates the answer key - run it first; the BoxTracker weaknesses are not planted without somewhere to record them." "ERROR"
    exit 1
}
Write-Log "Answer key folder: $($AnswerKeyDir.FullName)" "SUCCESS"

# ==============================================================================
# 4. STAFF FROM AD (who sells, who ships)
# ==============================================================================

Write-Log "Reading the sales and shipping staff from AD..." "STEP"

function Get-StaffByTitle {
    param([string[]]$Titles, [string]$Role)
    $titleClauses = ($Titles | ForEach-Object { "(title=$(ConvertTo-LdapFilterValue $_))" }) -join ''
    $filter = "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|$titleClauses))"
    try {
        $users = @(Get-ADUser -LDAPFilter $filter -Properties Title -ErrorAction Stop |
                   Where-Object { $_.SamAccountName -notlike 'BlackTeam*' })
    } catch {
        Write-Log "AD query for the $Role (enabled users titled $($Titles -join ' / ')) failed: $($_.Exception.Message)" "ERROR"
        exit 1
    }
    if ($users.Count -eq 0) {
        Write-Log "No enabled AD users titled $($Titles -join ' / ') - BoxTracker 4 has no $Role to credit orders to. Invoke-BadderBlood.ps1 (CreateUsers, titles from AD_Data\jobtitles.csv) creates them; run it first." "ERROR"
        exit 1
    }
    return , @($users | ForEach-Object { [string]$_.SamAccountName } | Sort-Object)
}

$SalesReps     = Get-StaffByTitle -Titles $SalesTitles    -Role "sales reps"
$ShippingStaff = Get-StaffByTitle -Titles $ShippingTitles -Role "shipping staff"
Write-Log "Sales reps ($($SalesTitles -join ' / ')): $($SalesReps.Count)" "SUCCESS"
Write-Log "Shipping staff ($($ShippingTitles -join ' / ')): $($ShippingStaff.Count)" "SUCCESS"

# ==============================================================================
# 5. DATABASE
# ==============================================================================

Write-Log "Creating the $DatabaseName database..." "STEP"

$dbExists = (Invoke-Sql -Mode Scalar -Query "SELECT CASE WHEN DB_ID(N'$DatabaseName') IS NULL THEN 0 ELSE 1 END" -StepName "check whether $DatabaseName exists") -eq 1
if ($dbExists -and $Force) {
    Write-Log "-Force: dropping $DatabaseName (open connections, e.g. from $PoolName, are rolled back)." "WARNING"
    $null = Invoke-Sql -StepName "drop $DatabaseName (-Force)" -Query @"
ALTER DATABASE [$DatabaseName] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
DROP DATABASE [$DatabaseName];
"@
    $dbExists = $false
}
if ($dbExists) {
    Write-Log "$DatabaseName already exists - keeping it (-Force to recreate). Missing tables and seed data are added below." "INFO"
} else {
    $null = Invoke-Sql -Query "CREATE DATABASE [$DatabaseName];" -StepName "CREATE DATABASE $DatabaseName"
    Write-Log "$DatabaseName created." "SUCCESS"
}

# Bounded wait until the database accepts connections and this login can own the schema.
$lastError = $null
for ($i = 1; $i -le 5; $i++) {
    $probe = $null
    try {
        $probe = New-SqlConnection -Database $DatabaseName
        $isOwner = Invoke-SqlCommand -Connection $probe -Query "SELECT IS_MEMBER('db_owner')" -Mode Scalar
        $lastError = $null
        break
    } catch {
        $lastError = $_.Exception.Message
        Write-Log "Waiting for $DatabaseName to accept connections (attempt $i/5): $lastError" "WARNING"
        Start-Sleep -Seconds 3
    } finally {
        if ($probe) { $probe.Close() }
    }
}
if ($lastError) {
    Write-Log "Cannot connect to $DatabaseName on '$SqlInstance' after 5 attempts. Last error: $lastError" "ERROR"
    exit 1
}
if ($isOwner -ne 1) {
    Write-Log "Connected to $DatabaseName but IS_MEMBER('db_owner') = '$isOwner'. Creating the schema and granting access needs db_owner - run as a sysadmin or pass -SqlSaPassword." "ERROR"
    exit 1
}

# ==============================================================================
# 6. SCHEMA
# ==============================================================================

Write-Log "Creating BoxTracker tables..." "STEP"

$schemaSql = @"
IF OBJECT_ID(N'dbo.Customers', N'U') IS NULL
CREATE TABLE dbo.Customers (
    CustomerID     INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_Customers PRIMARY KEY,
    CustomerName   NVARCHAR(100) NOT NULL CONSTRAINT UQ_Customers_CustomerName UNIQUE,
    ContactName    NVARCHAR(100) NULL,
    ContactEmail   NVARCHAR(150) NULL,
    Phone          NVARCHAR(30)  NULL,
    City           NVARCHAR(60)  NULL,
    State          NVARCHAR(30)  NULL,
    AccountManager NVARCHAR(50)  NOT NULL,
    CreatedDate    DATETIME      NOT NULL CONSTRAINT DF_Customers_CreatedDate DEFAULT (GETDATE())
);

IF OBJECT_ID(N'dbo.Products', N'U') IS NULL
CREATE TABLE dbo.Products (
    ProductID    INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_Products PRIMARY KEY,
    Sku          NVARCHAR(30)  NOT NULL CONSTRAINT UQ_Products_Sku UNIQUE,
    BoxType      NVARCHAR(50)  NOT NULL,
    Description  NVARCHAR(200) NULL,
    UnitPriceUSD DECIMAL(10,2) NOT NULL CONSTRAINT CK_Products_UnitPrice CHECK (UnitPriceUSD > 0),
    Active       BIT           NOT NULL CONSTRAINT DF_Products_Active DEFAULT (1)
);

IF OBJECT_ID(N'dbo.Orders', N'U') IS NULL
CREATE TABLE dbo.Orders (
    OrderID     INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_Orders PRIMARY KEY,
    OrderNumber AS ('SO-' + RIGHT('000000' + CAST(OrderID AS VARCHAR(10)), 6)) PERSISTED,
    CustomerID  INT           NOT NULL CONSTRAINT FK_Orders_Customers REFERENCES dbo.Customers (CustomerID),
    SalesRep    NVARCHAR(50)  NOT NULL,
    OrderDate   DATETIME      NOT NULL CONSTRAINT DF_Orders_OrderDate DEFAULT (GETDATE()),
    Status      NVARCHAR(20)  NOT NULL CONSTRAINT DF_Orders_Status DEFAULT ('New')
                              CONSTRAINT CK_Orders_Status CHECK (Status IN ('New', 'Picking', 'Shipped', 'Delivered', 'Cancelled')),
    Region      NVARCHAR(30)  NULL,
    CustomerPO  NVARCHAR(30)  NULL,
    TotalUSD    DECIMAL(12,2) NOT NULL CONSTRAINT DF_Orders_TotalUSD DEFAULT (0),
    Notes       NVARCHAR(500) NULL
);

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Orders_Status' AND object_id = OBJECT_ID(N'dbo.Orders'))
    CREATE INDEX IX_Orders_Status ON dbo.Orders (Status, OrderID);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Orders_CustomerID' AND object_id = OBJECT_ID(N'dbo.Orders'))
    CREATE INDEX IX_Orders_CustomerID ON dbo.Orders (CustomerID);

IF OBJECT_ID(N'dbo.OrderLines', N'U') IS NULL
CREATE TABLE dbo.OrderLines (
    OrderLineID  INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_OrderLines PRIMARY KEY,
    OrderID      INT           NOT NULL CONSTRAINT FK_OrderLines_Orders REFERENCES dbo.Orders (OrderID),
    ProductID    INT           NOT NULL CONSTRAINT FK_OrderLines_Products REFERENCES dbo.Products (ProductID),
    Quantity     INT           NOT NULL CONSTRAINT CK_OrderLines_Quantity CHECK (Quantity > 0),
    UnitPriceUSD DECIMAL(10,2) NOT NULL,
    LineTotalUSD DECIMAL(12,2) NOT NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_OrderLines_OrderID' AND object_id = OBJECT_ID(N'dbo.OrderLines'))
    CREATE INDEX IX_OrderLines_OrderID ON dbo.OrderLines (OrderID);

IF OBJECT_ID(N'dbo.Shipments', N'U') IS NULL
CREATE TABLE dbo.Shipments (
    ShipmentID     INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_Shipments PRIMARY KEY,
    OrderID        INT          NOT NULL CONSTRAINT FK_Shipments_Orders REFERENCES dbo.Orders (OrderID)
                                         CONSTRAINT UQ_Shipments_OrderID UNIQUE,
    Carrier        NVARCHAR(60) NOT NULL,
    TrackingNumber NVARCHAR(40) NOT NULL,
    ShippedDate    DATETIME     NOT NULL CONSTRAINT DF_Shipments_ShippedDate DEFAULT (GETDATE()),
    ShippedBy      NVARCHAR(50) NOT NULL,
    DeliveredDate  DATETIME     NULL
);

IF OBJECT_ID(N'dbo.OrderHistory', N'U') IS NULL
CREATE TABLE dbo.OrderHistory (
    HistoryID   INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_OrderHistory PRIMARY KEY,
    OrderID     INT           NOT NULL CONSTRAINT FK_OrderHistory_Orders REFERENCES dbo.Orders (OrderID),
    [Action]    NVARCHAR(30)  NOT NULL,
    PerformedBy NVARCHAR(50)  NOT NULL,
    [Timestamp] DATETIME      NOT NULL CONSTRAINT DF_OrderHistory_Timestamp DEFAULT (GETDATE()),
    Details     NVARCHAR(500) NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_OrderHistory_OrderID' AND object_id = OBJECT_ID(N'dbo.OrderHistory'))
    CREATE INDEX IX_OrderHistory_OrderID ON dbo.OrderHistory (OrderID, [Timestamp]);
"@
$null = Invoke-Sql -Database $DatabaseName -Query $schemaSql -StepName "create BoxTracker tables"
Write-Log "Tables ready: Customers, Products, Orders, OrderLines, Shipments, OrderHistory." "SUCCESS"

# ==============================================================================
# 7. SEED: PRODUCTS (archive box types + the simulator's box types)
# ==============================================================================

Write-Log "Seeding the product catalog..." "STEP"

$archiveTypes = Invoke-Sql -Mode Table -Database "BoxArchive2019" -StepName "read distinct BoxType values from ArchivedOrders" -Query @"
SELECT DISTINCT LTRIM(RTRIM(BoxType)) AS BoxType
FROM dbo.ArchivedOrders
WHERE BoxType IS NOT NULL AND LTRIM(RTRIM(BoxType)) <> N''
"@
$boxTypes = New-Object System.Collections.Generic.List[string]
foreach ($t in @(@($archiveTypes.Rows | ForEach-Object { [string]$_.BoxType }) + $SimulatorBoxTypes)) {
    if (-not ($boxTypes | Where-Object { $_ -eq $t })) { $boxTypes.Add($t) }   # -eq is case-insensitive
}
$unknownTypes = @($boxTypes | Where-Object { $null -eq $ProductCatalog[$_] })
if ($unknownTypes.Count -gt 0) {
    Write-Log "BoxArchive2019.dbo.ArchivedOrders has box type(s) with no BoxTracker 4 catalog entry: '$($unknownTypes -join "', '")'. Add a SKU, price and description for each to `$ProductCatalog in Deploy-BoxTracker.ps1 (or remove the stray archive rows) and re-run." "ERROR"
    exit 1
}

$productsAdded = 0
foreach ($type in $boxTypes) {
    $p = $ProductCatalog[$type]
    $added = Invoke-Sql -Mode Scalar -Database $DatabaseName -StepName "insert product $($p.Sku) ($type)" -Parameters @{
        Sku = $p.Sku; BoxType = $type; Description = $p.Description; Price = [decimal]$p.Price; Active = [bool]$p.Active
    } -Query @"
IF NOT EXISTS (SELECT 1 FROM dbo.Products WHERE Sku = @Sku)
BEGIN
    INSERT INTO dbo.Products (Sku, BoxType, Description, UnitPriceUSD, Active) VALUES (@Sku, @BoxType, @Description, @Price, @Active);
    SELECT 1;
END
ELSE SELECT 0;
"@
    if ($added -eq 1) { $productsAdded++ }
}
$productCount = Invoke-Sql -Mode Scalar -Database $DatabaseName -Query "SELECT COUNT(*) FROM dbo.Products WHERE Active = 1" -StepName "count active products"
Write-Log "Products: $productsAdded added ($($boxTypes.Count) box types: $($archiveTypes.Rows.Count) from the archive + the simulator's), $productCount active." "SUCCESS"

# ==============================================================================
# 8. SEED: CUSTOMERS (BadFS customers + long-time customers from the archive)
# ==============================================================================

Write-Log "Seeding customers and account managers..." "STEP"

function Get-CustomerLocation([string]$Name) {
    if ($CustomerLocations.ContainsKey($Name)) { return $CustomerLocations[$Name] }
    foreach ($town in $TownProfiles.Keys) { if ($Name -like "*$town*") { return $TownProfiles[$town] } }
    return $TownProfiles['Springfield']
}

$archiveCustomers = Invoke-Sql -Mode Table -Database "BoxArchive2019" -StepName "read distinct CustomerName values from ArchivedOrders" -Query @"
SELECT DISTINCT LTRIM(RTRIM(CustomerName)) AS CustomerName
FROM dbo.ArchivedOrders
WHERE CustomerName IS NOT NULL AND LTRIM(RTRIM(CustomerName)) <> N''
"@
$archiveNames = @($archiveCustomers.Rows | ForEach-Object { [string]$_.CustomerName })
$tooLong = @($archiveNames | Where-Object { $_.Length -gt 100 })
if ($tooLong.Count -gt 0) {
    Write-Log "BoxArchive2019.dbo.ArchivedOrders has customer name(s) longer than 100 characters, which BoxTracker 4 cannot hold: '$($tooLong -join "', '")'. Clean up those archive rows and re-run." "ERROR"
    exit 1
}

$customerPlan = New-Object System.Collections.Generic.List[object]
foreach ($name in $BadFSCustomers) { $customerPlan.Add([pscustomobject]@{ Name = $name; FromArchive = $false }) }
foreach ($name in $archiveNames) {
    $existing = $customerPlan | Where-Object { $_.Name -eq $name }
    if ($existing) { $existing.FromArchive = $true } else { $customerPlan.Add([pscustomobject]@{ Name = $name; FromArchive = $true }) }
}

$now = Get-Date
# Long-time customers came over from BoxTracker 3.0 at the 2020 migration; the others were won
# between then and the start of the seeded order history.
$migrationDate = [datetime]::new(2020, 1, 15, 9, 0, 0)
$wonFrom       = [datetime]::new(2020, 3, 1, 9, 0, 0)
$wonDays       = [Math]::Max(1, [int]($now.Date.AddDays(-($SeedHistoryDays + 30)) - $wonFrom.Date).TotalDays)
$customersAdded = 0
foreach ($c in $customerPlan) {
    $loc   = Get-CustomerLocation $c.Name
    $first = $ContactFirstNames | Get-Random
    $last  = $ContactLastNames | Get-Random
    $slug  = ($c.Name.ToLower() -replace '[^a-z0-9]', '')
    if ($slug.Length -gt 40) { $slug = $slug.Substring(0, 40) }
    $created = if ($c.FromArchive) { $migrationDate } else { $wonFrom.AddDays((Get-Random -Minimum 0 -Maximum $wonDays)) }
    $added = Invoke-Sql -Mode Scalar -Database $DatabaseName -StepName "insert customer '$($c.Name)'" -Parameters @{
        Name    = $c.Name
        Contact = "$first $last"
        Email   = "$($first.ToLower()).$($last.ToLower())@$slug.com"
        Phone   = "($($loc.AreaCode)) 555-01{0:D2}" -f (Get-Random -Minimum 0 -Maximum 100)
        City    = $loc.City
        State   = $loc.State
        Manager = ($SalesReps | Get-Random)
        Created = $created
    } -Query @"
IF NOT EXISTS (SELECT 1 FROM dbo.Customers WHERE CustomerName = @Name)
BEGIN
    INSERT INTO dbo.Customers (CustomerName, ContactName, ContactEmail, Phone, City, State, AccountManager, CreatedDate)
    VALUES (@Name, @Contact, @Email, @Phone, @City, @State, @Manager, @Created);
    SELECT 1;
END
ELSE SELECT 0;
"@
    if ($added -eq 1) { $customersAdded++ }
}
$customerRows = Invoke-Sql -Mode Table -Database $DatabaseName -Query "SELECT CustomerID, CustomerName, AccountManager FROM dbo.Customers ORDER BY CustomerID" -StepName "read customers"
Write-Log "Customers: $customersAdded added, $($customerRows.Rows.Count) total ($($BadFSCustomers.Count) from BadFS, $($archiveNames.Count) carried over from BoxArchive2019, overlaps merged)." "SUCCESS"

# ==============================================================================
# 9. SEED: ORDER HISTORY (only into an empty Orders table)
# ==============================================================================

Write-Log "Seeding order history..." "STEP"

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
function Get-SeedQuantity([decimal]$UnitPrice) {
    if ($UnitPrice -ge 5)     { return (@(25, 40, 50, 75, 100, 150, 200) | Get-Random) }
    elseif ($UnitPrice -ge 2) { return (@(100, 150, 200, 250, 400, 500, 750, 1000) | Get-Random) }
    else                      { return (@(250, 500, 750, 1000, 1500, 2000, 2500, 5000) | Get-Random) }
}
# A business-hours timestamp $MinDays..$MaxDays ago (weekdays only), never in the future.
function New-SeedOrderDate([int]$MinDays, [int]$MaxDays) {
    $day = $now.Date.AddDays(-(Get-Random -Minimum $MinDays -Maximum ($MaxDays + 1)))
    if ($day.DayOfWeek -eq [DayOfWeek]::Saturday) { $day = $day.AddDays(-1) }
    elseif ($day.DayOfWeek -eq [DayOfWeek]::Sunday) { $day = $day.AddDays(-2) }
    $t = $day.AddMinutes((Get-Random -Minimum 450 -Maximum 1050))   # 07:30 - 17:30
    if ($t -gt $now.AddMinutes(-30)) { $t = $now.AddMinutes(-(Get-Random -Minimum 30 -Maximum 240)) }
    return $t
}

$existingOrders = Invoke-Sql -Mode Scalar -Database $DatabaseName -Query "SELECT COUNT(*) FROM dbo.Orders" -StepName "count orders"
if ($existingOrders -gt 0) {
    Write-Log "Orders already holds $existingOrders order(s) - history not re-seeded (-Force recreates the database)." "INFO"
} else {
    $products = @((Invoke-Sql -Mode Table -Database $DatabaseName -Query "SELECT ProductID, Sku, UnitPriceUSD FROM dbo.Products WHERE Active = 1" -StepName "read active products").Rows)
    $customers = @($customerRows.Rows | ForEach-Object {
        [pscustomobject]@{ Id = [int]$_.CustomerID; Name = [string]$_.CustomerName; Manager = [string]$_.AccountManager; Region = (Get-CustomerLocation ([string]$_.CustomerName)).Region }
    })
    if ($products.Count -eq 0 -or $customers.Count -eq 0) {
        Write-Log "Cannot seed orders: $($products.Count) active product(s), $($customers.Count) customer(s)." "ERROR"
        exit 1
    }

    # Every customer gets at least one order (so each has a region on file), the rest at random.
    $orderCustomers = @($customers | Get-Random -Count ([Math]::Min($customers.Count, $SeedOrderCount)))
    while ($orderCustomers.Count -lt $SeedOrderCount) { $orderCustomers += ($customers | Get-Random) }
    $recentCount = [Math]::Max(1, [int][Math]::Round($SeedOrderCount * 0.1))

    $plan = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $SeedOrderCount; $i++) {
        $cust      = $orderCustomers[$i]
        # ~10% entered in the last two days (still New / Picking / Shipped), the rest weekdays further back.
        $orderDate = if ($i -lt $recentCount) { $now.AddMinutes(-(Get-Random -Minimum 20 -Maximum 2880)) } else { New-SeedOrderDate 4 $SeedHistoryDays }
        $lineCount = [Math]::Min($products.Count, (Get-Random -Minimum 1 -Maximum 5))
        $lines = @($products | Get-Random -Count $lineCount | ForEach-Object {
            $price = [decimal]$_.UnitPriceUSD
            $qty   = Get-SeedQuantity $price
            [pscustomobject]@{ ProductId = [int]$_.ProductID; Quantity = [int]$qty; Price = $price; LineTotal = [decimal]($price * $qty) }
        })
        $total = [decimal]0
        foreach ($l in $lines) { $total += $l.LineTotal }

        # Timeline: picked 1-20 h after entry, shipped 2-30 h after picking, delivered 18-96 h after
        # shipping. The status is the last step that has already happened; ~3% of older orders were
        # cancelled by the customer before picking.
        $pickAt    = $orderDate.AddMinutes((Get-Random -Minimum 60 -Maximum 1200))
        $shipAt    = $pickAt.AddMinutes((Get-Random -Minimum 120 -Maximum 1800))
        $deliverAt = $shipAt.AddMinutes((Get-Random -Minimum 1080 -Maximum 5760))
        $cancelAt  = $null
        if ($orderDate -lt $now.AddDays(-3) -and (Get-Random -Minimum 0 -Maximum 100) -lt 3) {
            $cancelAt = $orderDate.AddMinutes((Get-Random -Minimum 30 -Maximum 600))
            if ($cancelAt -ge $pickAt) { $cancelAt = $pickAt.AddMinutes(-5) }
        }
        $status = if ($cancelAt) { 'Cancelled' } elseif ($deliverAt -le $now) { 'Delivered' } elseif ($shipAt -le $now) { 'Shipped' } elseif ($pickAt -le $now) { 'Picking' } else { 'New' }
        $carrier = @($Carriers.Keys) | Get-Random

        $plan.Add([pscustomobject]@{
            Customer  = $cust
            OrderDate = $orderDate
            Status    = $status
            PO        = $(if ((Get-Random -Minimum 0 -Maximum 100) -lt 90) { Get-CustomerPO $cust.Name } else { $null })
            Notes     = $(if ((Get-Random -Minimum 0 -Maximum 100) -lt 25) { $OrderNotes | Get-Random } else { $null })
            Lines     = $lines
            Total     = $total
            PickAt    = $pickAt
            ShipAt    = $shipAt
            DeliverAt = $deliverAt
            CancelAt  = $cancelAt
            Picker    = ($ShippingStaff | Get-Random)
            Shipper   = ($ShippingStaff | Get-Random)
            Receiver  = ($ShippingStaff | Get-Random)
            Carrier   = $carrier
            Tracking  = (New-TrackingNumber $carrier)
        })
    }
    # Insert oldest first so order numbers rise with the order date, as they would have.
    $plan = @($plan | Sort-Object OrderDate)

    $conn = $null; $tx = $null
    try {
        $conn = New-SqlConnection -Database $DatabaseName
        $tx   = $conn.BeginTransaction()
        foreach ($o in $plan) {
            $orderId = Invoke-SqlCommand -Connection $conn -Transaction $tx -Mode Scalar -Parameters @{
                CustomerID = $o.Customer.Id; SalesRep = $o.Customer.Manager; OrderDate = $o.OrderDate; Status = $o.Status
                Region = $o.Customer.Region; CustomerPO = $o.PO; TotalUSD = $o.Total; Notes = $o.Notes
            } -Query @"
INSERT INTO dbo.Orders (CustomerID, SalesRep, OrderDate, Status, Region, CustomerPO, TotalUSD, Notes)
OUTPUT INSERTED.OrderID
VALUES (@CustomerID, @SalesRep, @OrderDate, @Status, @Region, @CustomerPO, @TotalUSD, @Notes);
"@
            foreach ($l in $o.Lines) {
                Invoke-SqlCommand -Connection $conn -Transaction $tx -Parameters @{
                    OrderID = $orderId; ProductID = $l.ProductId; Quantity = $l.Quantity; Price = $l.Price; LineTotal = $l.LineTotal
                } -Query "INSERT INTO dbo.OrderLines (OrderID, ProductID, Quantity, UnitPriceUSD, LineTotalUSD) VALUES (@OrderID, @ProductID, @Quantity, @Price, @LineTotal);"
            }

            $created = "Order entered: $($o.Lines.Count) line(s), total `$$('{0:N2}' -f $o.Total)"
            if ($o.PO) { $created += ", customer PO $($o.PO)" }
            $history = New-Object System.Collections.Generic.List[object]
            $history.Add(@($o.OrderDate, 'Created', $o.Customer.Manager, $created))
            if ($o.Status -eq 'Cancelled') {
                $history.Add(@($o.CancelAt, 'Cancelled', $o.Customer.Manager, 'Cancelled at the customer''s request before picking'))
            } else {
                if ($o.Status -in 'Picking', 'Shipped', 'Delivered') { $history.Add(@($o.PickAt, 'Picking', $o.Picker, 'Released to the warehouse floor for picking')) }
                if ($o.Status -in 'Shipped', 'Delivered') {
                    Invoke-SqlCommand -Connection $conn -Transaction $tx -Parameters @{
                        OrderID = $orderId; Carrier = $o.Carrier; Tracking = $o.Tracking; ShippedDate = $o.ShipAt; ShippedBy = $o.Shipper
                        DeliveredDate = $(if ($o.Status -eq 'Delivered') { $o.DeliverAt } else { $null })
                    } -Query "INSERT INTO dbo.Shipments (OrderID, Carrier, TrackingNumber, ShippedDate, ShippedBy, DeliveredDate) VALUES (@OrderID, @Carrier, @Tracking, @ShippedDate, @ShippedBy, @DeliveredDate);"
                    $history.Add(@($o.ShipAt, 'Shipped', $o.Shipper, "Shipped via $($o.Carrier), tracking $($o.Tracking)"))
                }
                if ($o.Status -eq 'Delivered') { $history.Add(@($o.DeliverAt, 'Delivered', $o.Receiver, "Delivery confirmed by $($o.Carrier) (tracking $($o.Tracking))")) }
            }
            foreach ($h in $history) {
                Invoke-SqlCommand -Connection $conn -Transaction $tx -Parameters @{
                    OrderID = $orderId; Action = $h[1]; By = $h[2]; At = $h[0]; Details = $h[3]
                } -Query "INSERT INTO dbo.OrderHistory (OrderID, [Action], PerformedBy, [Timestamp], Details) VALUES (@OrderID, @Action, @By, @At, @Details);"
            }
        }
        $tx.Commit()
        $tx = $null
    } catch {
        if ($tx) { try { $tx.Rollback() } catch { Write-Log "Rollback of the order seed also failed: $($_.Exception.Message)" "WARNING" } }
        Write-Log "Seeding order history into $DatabaseName failed (nothing was kept - the seed runs in one transaction): $($_.Exception.Message)" "ERROR"
        exit 1
    } finally {
        if ($conn) { $conn.Close() }
    }
    $byStatus = ($plan | Group-Object Status | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', '
    Write-Log "Seeded $($plan.Count) orders over the last $SeedHistoryDays days ($byStatus), entered by $(@($plan | ForEach-Object { $_.Customer.Manager } | Select-Object -Unique).Count) account manager(s)." "SUCCESS"
}

# ==============================================================================
# 10. WEB APPLICATION FILES
# ==============================================================================

Write-Log "Deploying BoxTracker 4 web files to $AppBase..." "STEP"

foreach ($dir in @($AppBase, $AppApi)) {
    if (-not (Test-Path -LiteralPath $dir)) {
        try { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null } catch {
            Write-Log "Cannot create '$dir': $($_.Exception.Message)" "ERROR"
            exit 1
        }
        Write-Log "Created: $dir" "INFO"
    }
}

# The ASPX pages are C# 5 (the in-box ASP.NET 4.x compiler): no string interpolation, no ?. etc.
# Templates are single-quoted here-strings (no PowerShell expansion); {{...}} tokens are replaced
# with the shared helper blocks below, so every deployed page is self-contained.

# ---- Shared helpers for the HTML pages -------------------------------------
$uiHelpers = @'
    // ---- shared BoxTracker page helpers ----
    private static readonly CultureInfo Us = CultureInfo.GetCultureInfo("en-US");

    protected override void Render(HtmlTextWriter writer) { }   // the page is written in Page_Load

    private static string ConnStr()
    {
        ConnectionStringSettings cs = ConfigurationManager.ConnectionStrings["BoxTracker"];
        if (cs == null || string.IsNullOrEmpty(cs.ConnectionString))
            throw new ConfigurationErrorsException("The 'BoxTracker' connection string is missing from web.config.");
        return cs.ConnectionString;
    }

    // The signed-in Windows user, without the domain prefix.
    private string Actor()
    {
        string name = (Context.User != null && Context.User.Identity != null && Context.User.Identity.IsAuthenticated)
            ? Context.User.Identity.Name : "";
        int slash = name.IndexOf('\\');
        return slash >= 0 ? name.Substring(slash + 1) : name;
    }

    private static string H(object o)
    {
        return (o == null || o == DBNull.Value) ? "" : HttpUtility.HtmlEncode(o.ToString());
    }

    private static string Money(object o)
    {
        return (o == null || o == DBNull.Value) ? "" : "$" + Convert.ToDecimal(o).ToString("N2", Us);
    }

    private static string When(object o)
    {
        return (o == null || o == DBNull.Value) ? "" : ((DateTime)o).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
    }

    private static string Badge(object status)
    {
        string s = H(status);
        return "<span class=\"badge st-" + s + "\">" + s + "</span>";
    }

    private string PageTop(string title, int refreshSeconds)
    {
        Response.ContentType = "text/html";
        Response.Charset = "utf-8";
        Response.Cache.SetCacheability(HttpCacheability.NoCache);
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
        sb.Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
        if (refreshSeconds > 0) sb.Append("<meta http-equiv=\"refresh\" content=\"" + refreshSeconds + "\">\n");
        sb.Append("<title>" + H(title) + " - BoxTracker 4</title>\n<style>" + Css + "</style>\n</head>\n<body>\n");
        sb.Append("<header><h1>BoxTracker 4</h1><p>Springfield Box Factory &middot; Customer Orders &amp; Fulfilment</p></header>\n");
        sb.Append("<nav><a href=\"/\">Home</a><a href=\"/apps/\">Apps</a><a href=\"/apps/boxtracker/\">Order Board</a>");
        sb.Append("<a href=\"/apps/boxtracker/customers.aspx\">Customers</a><a href=\"/apps/orders/\">Order Archive (pre-2020)</a></nav>\n");
        sb.Append("<div class=\"container\">\n");
        return sb.ToString();
    }

    private string PageBottom()
    {
        return "</div>\n<footer>BoxTracker 4.2 &middot; Springfield Box Factory Sales Operations &middot; signed in as "
            + H(Actor()) + "</footer>\n</body>\n</html>\n";
    }

    private const string Css = @"
body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #fdf5e6; color: #333; margin: 0; }
header { background: #5c4033; color: #fff; padding: 18px 24px; border-bottom: 4px solid #8b5a2b; }
header h1 { margin: 0; font-size: 1.7em; letter-spacing: 1px; }
header p { margin: 4px 0 0; color: #e6ca9c; font-style: italic; }
nav { background: #8b5a2b; padding: 10px 14px; }
nav a { color: #fff; text-decoration: none; margin: 0 14px; font-weight: bold; }
nav a:hover { text-decoration: underline; }
.container { max-width: 1200px; margin: 24px auto; padding: 24px 30px; background: #fff; border: 2px solid #8b5a2b; border-radius: 6px; }
h2 { color: #5c4033; border-bottom: 2px solid #8b5a2b; padding-bottom: 6px; margin-top: 0; }
h3 { color: #8b5a2b; margin-bottom: 4px; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 14px; }
th { background: #5c4033; color: #fff; padding: 8px 10px; text-align: left; }
td { padding: 7px 10px; border-bottom: 1px solid #e0d0b8; vertical-align: top; }
tr:hover td { background: #f8f2e6; }
td.num, th.num { text-align: right; white-space: nowrap; }
a { color: #8b0000; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 12px; font-weight: bold; }
.st-New { background: #dbe9f7; color: #1a4f7a; }
.st-Picking { background: #fff3cc; color: #7a6000; }
.st-Shipped { background: #e6dcf5; color: #4b2a7a; }
.st-Delivered { background: #d4edda; color: #155724; }
.st-Cancelled { background: #eeeeee; color: #666666; }
.counters { display: flex; gap: 12px; flex-wrap: wrap; margin: 8px 0 18px; }
.counter { background: #f4ede0; border: 1px solid #d2b48c; border-radius: 4px; padding: 8px 16px; text-align: center; min-width: 100px; text-decoration: none; color: #333; }
.counter .n { font-size: 1.7em; font-weight: bold; color: #5c4033; display: block; }
.counter .l { font-size: 12px; color: #666; }
form.filters { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 6px; }
form.filters input, form.filters select { padding: 6px 10px; border: 1px solid #8b5a2b; border-radius: 3px; }
form.filters input[type=text] { min-width: 260px; }
form.filters button { padding: 6px 16px; background: #8b5a2b; color: #fff; border: none; border-radius: 3px; cursor: pointer; }
.facts { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 6px 24px; margin: 10px 0 18px; }
.facts div span { color: #888; font-size: 12px; display: block; }
.note { background: #fff8e1; border-left: 5px solid #c9a227; padding: 8px 12px; margin: 10px 0; }
.muted { color: #888; font-size: 12px; }
footer { text-align: center; padding: 14px; background: #5c4033; color: #fff; margin-top: 30px; font-size: 13px; }
";
'@

# ---- Shared helpers for the JSON API ----------------------------------------
$apiHelpers = @'
    // ---- shared BoxTracker API helpers ----
    private static readonly CultureInfo Us = CultureInfo.GetCultureInfo("en-US");

    protected override void Render(HtmlTextWriter writer) { }   // JSON only - no page markup

    private static string ConnStr()
    {
        ConnectionStringSettings cs = ConfigurationManager.ConnectionStrings["BoxTracker"];
        if (cs == null || string.IsNullOrEmpty(cs.ConnectionString))
            throw new ConfigurationErrorsException("The 'BoxTracker' connection string is missing from web.config.");
        return cs.ConnectionString;
    }

    // Who did it: the authenticated Windows user (anonymous access is disabled), without the
    // domain prefix. Never a name taken from the request.
    private string Actor()
    {
        string name = (Context.User != null && Context.User.Identity != null && Context.User.Identity.IsAuthenticated)
            ? Context.User.Identity.Name : "";
        int slash = name.IndexOf('\\');
        if (slash >= 0) name = name.Substring(slash + 1);
        return name.Length > 50 ? name.Substring(0, 50) : name;
    }

    private void WriteJson(int status, object payload)
    {
        Response.StatusCode = status;
        if (status >= 400) Response.TrySkipIisCustomErrors = true;   // keep the JSON body whatever httpErrors says
        Response.ContentType = "application/json";
        Response.Charset = "utf-8";
        Response.Cache.SetCacheability(HttpCacheability.NoCache);
        Response.Write(new JavaScriptSerializer().Serialize(payload));
    }

    private void Fail(int status, string message)
    {
        var d = new Dictionary<string, object>();
        d["success"] = false;
        d["error"] = message;
        WriteJson(status, d);
    }

    private static object Val(object o)
    {
        return o == DBNull.Value ? null : o;
    }

    private static string Iso(object o)
    {
        return (o == null || o == DBNull.Value) ? null : ((DateTime)o).ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture);
    }

    // Reads the request body as a JSON object; null (and a reason) when it is not one.
    private IDictionary<string, object> ReadJsonObject(out string error)
    {
        error = null;
        string body;
        using (var reader = new StreamReader(Request.InputStream, Encoding.UTF8)) { body = reader.ReadToEnd(); }
        if (body.Trim().Length == 0) { error = "The request body is empty; send a JSON object."; return null; }
        object parsed;
        try { parsed = new JavaScriptSerializer().DeserializeObject(body); }
        catch (Exception ex) { error = "The request body is not valid JSON: " + ex.Message; return null; }
        var obj = parsed as IDictionary<string, object>;
        if (obj == null) error = "The request body must be a JSON object.";
        return obj;
    }

    // Case-insensitive member of a parsed JSON object (null when absent).
    private static object Member(IDictionary<string, object> obj, string key)
    {
        foreach (KeyValuePair<string, object> kv in obj)
            if (string.Equals(kv.Key, key, StringComparison.OrdinalIgnoreCase)) return kv.Value;
        return null;
    }

    // A JSON integer (or a string holding one).
    private static bool TryInt(object v, out int result)
    {
        result = 0;
        if (v is int) { result = (int)v; return true; }
        if (v is long) { long l = (long)v; if (l < int.MinValue || l > int.MaxValue) return false; result = (int)l; return true; }
        if (v is decimal) { decimal m = (decimal)v; if (m != decimal.Truncate(m) || m < int.MinValue || m > int.MaxValue) return false; result = (int)m; return true; }
        string s = v as string;
        return s != null && int.TryParse(s.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out result);
    }

    // A trimmed string of at most maxLen characters. Absent/empty is fine unless required.
    private static bool TryText(object v, int maxLen, bool required, out string result)
    {
        result = null;
        if (v == null) return !required;
        string s = v as string;
        if (s == null) return false;
        s = s.Trim();
        if (s.Length == 0) return !required;
        if (s.Length > maxLen) return false;
        result = s;
        return true;
    }

    private static void AddDecimal(SqlCommand cmd, string name, decimal value, byte precision, byte scale)
    {
        SqlParameter p = cmd.Parameters.Add(name, SqlDbType.Decimal);
        p.Precision = precision;
        p.Scale = scale;
        p.Value = value;
    }

    private static object DbText(string s)
    {
        return s == null ? (object)DBNull.Value : s;
    }
'@

$uiDirectives = @'
<%@ Page Language="C#" EnableViewState="false" EnableSessionState="false" %>
<%@ Import Namespace="System.Collections.Generic" %>
<%@ Import Namespace="System.Data" %>
<%@ Import Namespace="System.Data.SqlClient" %>
<%@ Import Namespace="System.Globalization" %>
<%@ Import Namespace="System.Text" %>
'@

$apiDirectives = @'
<%@ Page Language="C#" EnableViewState="false" EnableSessionState="false" %>
<%@ Assembly Name="System.Web.Extensions, Version=4.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" %>
<%@ Import Namespace="System.Collections.Generic" %>
<%@ Import Namespace="System.Data" %>
<%@ Import Namespace="System.Data.SqlClient" %>
<%@ Import Namespace="System.Globalization" %>
<%@ Import Namespace="System.IO" %>
<%@ Import Namespace="System.Text" %>
<%@ Import Namespace="System.Web.Script.Serialization" %>
'@

# ----------------------------------------------------------------------------
# 10A. index.aspx - the live order board.  PLANTED W1: the search (?q=) is concatenated into SQL.
# ----------------------------------------------------------------------------
$indexAspxTemplate = @'
{{UI_DIRECTIVES}}
<script runat="server">
    // BoxTracker 4 - live order board
    // GET /apps/boxtracker/index.aspx?status=<New|Picking|Shipped|Delivered|Cancelled>&q=<customer or order number>

    private static readonly string[] Statuses = { "New", "Picking", "Shipped", "Delivered", "Cancelled" };

    void Page_Load(object sender, EventArgs e)
    {
        string status = (Request.QueryString["status"] ?? "").Trim();
        string statusNote = null;
        if (status.Length > 0)
        {
            string canonical = null;
            foreach (string s in Statuses)
                if (string.Equals(s, status, StringComparison.OrdinalIgnoreCase)) canonical = s;
            if (canonical == null) { statusNote = "Unknown status '" + status + "' - showing all statuses."; status = ""; }
            else status = canonical;
        }
        string q = (Request.QueryString["q"] ?? "").Trim();

        var counts = new Dictionary<string, int>();
        foreach (string s in Statuses) counts[s] = 0;
        int todayCount = 0;
        decimal todayTotal = 0m;
        var rows = new DataTable();

        string sql = "SELECT TOP 100 o.OrderID, o.OrderNumber, o.OrderDate, o.Status, o.Region, o.CustomerPO, o.TotalUSD, o.SalesRep, c.CustomerName, s.Carrier, s.TrackingNumber" +
                     " FROM dbo.Orders o JOIN dbo.Customers c ON c.CustomerID = o.CustomerID LEFT JOIN dbo.Shipments s ON s.OrderID = o.OrderID" +
                     " WHERE 1=1";
        if (status.Length > 0) sql += " AND o.Status = @status";
        if (q.Length > 0) sql += " AND (c.CustomerName LIKE '%" + q + "%' OR o.OrderNumber LIKE '%" + q + "%')";
        sql += " ORDER BY o.OrderID DESC";

        using (var conn = new SqlConnection(ConnStr()))
        {
            conn.Open();
            using (var cmd = new SqlCommand("SELECT Status, COUNT(*) FROM dbo.Orders GROUP BY Status", conn))
            using (SqlDataReader r = cmd.ExecuteReader())
            {
                while (r.Read())
                {
                    string st = r.GetString(0);
                    if (counts.ContainsKey(st)) counts[st] = r.GetInt32(1);
                }
            }
            using (var cmd = new SqlCommand("SELECT COUNT(*), ISNULL(SUM(TotalUSD), 0) FROM dbo.Orders WHERE OrderDate >= CAST(GETDATE() AS date) AND Status <> 'Cancelled'", conn))
            using (SqlDataReader r = cmd.ExecuteReader())
            {
                if (r.Read()) { todayCount = r.GetInt32(0); todayTotal = r.GetDecimal(1); }
            }
            using (var cmd = new SqlCommand(sql, conn))
            {
                if (status.Length > 0) cmd.Parameters.Add("@status", SqlDbType.NVarChar, 20).Value = status;
                try
                {
                    using (var da = new SqlDataAdapter(cmd)) { da.Fill(rows); }
                }
                catch (SqlException ex)
                {
                    throw new ApplicationException("Order search failed. Query: " + sql, ex);
                }
            }
        }

        var sb = new StringBuilder();
        sb.Append(PageTop("Order Board", q.Length == 0 ? 60 : 0));
        sb.Append("<h2>Order Board</h2>\n<div class=\"counters\">\n");
        foreach (string s in Statuses)
            sb.Append("<a class=\"counter\" href=\"?status=" + s + "\"><span class=\"n\">" + counts[s] + "</span><span class=\"l\">" + s + "</span></a>\n");
        sb.Append("<div class=\"counter\"><span class=\"n\">" + todayCount + "</span><span class=\"l\">Entered today (" + Money(todayTotal) + ")</span></div>\n</div>\n");

        sb.Append("<form class=\"filters\" method=\"get\" action=\"index.aspx\">\n<label>Status: <select name=\"status\"><option value=\"\">All</option>");
        foreach (string s in Statuses)
            sb.Append("<option value=\"" + s + "\"" + (s == status ? " selected" : "") + ">" + s + "</option>");
        sb.Append("</select></label>\n<label>Search: <input type=\"text\" name=\"q\" value=\"" + HttpUtility.HtmlAttributeEncode(q) + "\" placeholder=\"customer or order number (SO-...)\"></label>\n");
        sb.Append("<button type=\"submit\">Search</button> <a href=\"index.aspx\">Clear</a>\n</form>\n");
        if (statusNote != null) sb.Append("<div class=\"note\">" + H(statusNote) + "</div>\n");

        sb.Append("<p class=\"muted\">Showing <strong id=\"resultCount\" data-count=\"" + rows.Rows.Count + "\">" + rows.Rows.Count + "</strong> order(s)" +
                  (rows.Rows.Count == 100 ? " (latest 100)" : "") + ". Pre-2020 orders are in the <a href=\"/apps/orders/\">Order Archive</a>.</p>\n");
        sb.Append("<table>\n<tr><th>Order</th><th>Entered</th><th>Customer</th><th>Sales rep</th><th>Region</th><th>Customer PO</th><th class=\"num\">Total</th><th>Status</th><th>Shipment</th></tr>\n");
        foreach (DataRow row in rows.Rows)
        {
            string ship = row["Carrier"] == DBNull.Value ? "<span class=\"muted\">-</span>"
                : H(row["Carrier"]) + "<br><span class=\"muted\">" + H(row["TrackingNumber"]) + "</span>";
            sb.Append("<tr><td><a href=\"order.aspx?id=" + row["OrderID"] + "\">" + H(row["OrderNumber"]) + "</a></td>" +
                      "<td>" + When(row["OrderDate"]) + "</td><td>" + H(row["CustomerName"]) + "</td><td>" + H(row["SalesRep"]) + "</td>" +
                      "<td>" + H(row["Region"]) + "</td><td>" + H(row["CustomerPO"]) + "</td><td class=\"num\">" + Money(row["TotalUSD"]) + "</td>" +
                      "<td>" + Badge(row["Status"]) + "</td><td>" + ship + "</td></tr>\n");
        }
        if (rows.Rows.Count == 0) sb.Append("<tr><td colspan=\"9\" class=\"muted\">No orders match.</td></tr>\n");
        sb.Append("</table>\n");
        sb.Append(PageBottom());
        Response.Write(sb.ToString());
    }

{{UI_HELPERS}}
</script>
'@

# ----------------------------------------------------------------------------
# 10B. order.aspx - order detail (lines, shipment, history)
# ----------------------------------------------------------------------------
$orderAspxTemplate = @'
{{UI_DIRECTIVES}}
<script runat="server">
    // BoxTracker 4 - order detail
    // GET /apps/boxtracker/order.aspx?id=<OrderID>

    void Page_Load(object sender, EventArgs e)
    {
        int orderId = int.Parse(Request.QueryString["id"]);
        string orderSql = "SELECT o.OrderID, o.OrderNumber, o.OrderDate, o.Status, o.Region, o.CustomerPO, o.TotalUSD, o.Notes, o.SalesRep, c.CustomerID, c.CustomerName, c.ContactName, c.ContactEmail, c.Phone, c.City, c.State, c.AccountManager FROM dbo.Orders o JOIN dbo.Customers c ON c.CustomerID = o.CustomerID WHERE o.OrderID = @id";

        var order = new DataTable();
        var lines = new DataTable();
        var shipment = new DataTable();
        var history = new DataTable();
        using (var conn = new SqlConnection(ConnStr()))
        {
            conn.Open();
            Fill(conn, orderSql, orderId, order);
            if (order.Rows.Count > 0)
            {
                Fill(conn, "SELECT p.Sku, p.BoxType, p.Description, l.Quantity, l.UnitPriceUSD, l.LineTotalUSD FROM dbo.OrderLines l JOIN dbo.Products p ON p.ProductID = l.ProductID WHERE l.OrderID = @id ORDER BY l.OrderLineID", orderId, lines);
                Fill(conn, "SELECT Carrier, TrackingNumber, ShippedDate, ShippedBy, DeliveredDate FROM dbo.Shipments WHERE OrderID = @id", orderId, shipment);
                Fill(conn, "SELECT [Timestamp], [Action], PerformedBy, Details FROM dbo.OrderHistory WHERE OrderID = @id ORDER BY [Timestamp], HistoryID", orderId, history);
            }
        }

        var sb = new StringBuilder();
        if (order.Rows.Count == 0)
        {
            Response.StatusCode = 404;
            Response.TrySkipIisCustomErrors = true;
            sb.Append(PageTop("Order not found", 0));
            sb.Append("<h2>Order not found</h2>\n<p>There is no BoxTracker 4 order with id " + orderId + ". <a href=\"index.aspx\">Back to the order board</a>.</p>\n");
            sb.Append(PageBottom());
            Response.Write(sb.ToString());
            return;
        }

        DataRow o = order.Rows[0];
        sb.Append(PageTop("Order " + o["OrderNumber"], 0));
        sb.Append("<h2>Order " + H(o["OrderNumber"]) + " " + Badge(o["Status"]) + "</h2>\n<div class=\"facts\">\n");
        sb.Append("<div><span>Customer</span>" + H(o["CustomerName"]) + "</div>");
        sb.Append("<div><span>Contact</span>" + H(o["ContactName"]) + " &middot; " + H(o["ContactEmail"]) + " &middot; " + H(o["Phone"]) + "</div>");
        sb.Append("<div><span>Location</span>" + H(o["City"]) + ", " + H(o["State"]) + "</div>");
        sb.Append("<div><span>Entered</span>" + When(o["OrderDate"]) + " by " + H(o["SalesRep"]) + "</div>");
        sb.Append("<div><span>Account manager</span>" + H(o["AccountManager"]) + "</div>");
        sb.Append("<div><span>Region</span>" + H(o["Region"]) + "</div>");
        sb.Append("<div><span>Customer PO</span>" + (o["CustomerPO"] == DBNull.Value ? "<span class=\"muted\">none</span>" : H(o["CustomerPO"])) + "</div>");
        sb.Append("<div><span>Order total</span><strong>" + Money(o["TotalUSD"]) + "</strong></div>\n</div>\n");
        if (o["Notes"] != DBNull.Value) sb.Append("<div class=\"note\"><strong>Notes:</strong> " + H(o["Notes"]) + "</div>\n");

        sb.Append("<h3>Lines</h3>\n<table>\n<tr><th>SKU</th><th>Box type</th><th>Description</th><th class=\"num\">Quantity</th><th class=\"num\">Unit price</th><th class=\"num\">Line total</th></tr>\n");
        foreach (DataRow l in lines.Rows)
            sb.Append("<tr><td>" + H(l["Sku"]) + "</td><td>" + H(l["BoxType"]) + "</td><td>" + H(l["Description"]) + "</td>" +
                      "<td class=\"num\">" + Convert.ToInt32(l["Quantity"]).ToString("N0", Us) + "</td><td class=\"num\">" + Money(l["UnitPriceUSD"]) + "</td>" +
                      "<td class=\"num\">" + Money(l["LineTotalUSD"]) + "</td></tr>\n");
        sb.Append("</table>\n");

        sb.Append("<h3>Shipment</h3>\n");
        if (shipment.Rows.Count == 0)
        {
            sb.Append("<p class=\"muted\">Not shipped yet.</p>\n");
        }
        else
        {
            DataRow s = shipment.Rows[0];
            sb.Append("<table>\n<tr><th>Carrier</th><th>Tracking number</th><th>Shipped</th><th>Shipped by</th><th>Delivered</th></tr>\n");
            sb.Append("<tr><td>" + H(s["Carrier"]) + "</td><td>" + H(s["TrackingNumber"]) + "</td><td>" + When(s["ShippedDate"]) + "</td>" +
                      "<td>" + H(s["ShippedBy"]) + "</td><td>" + (s["DeliveredDate"] == DBNull.Value ? "<span class=\"muted\">in transit</span>" : When(s["DeliveredDate"])) + "</td></tr>\n</table>\n");
        }

        sb.Append("<h3>History</h3>\n<table>\n<tr><th>When</th><th>Action</th><th>By</th><th>Details</th></tr>\n");
        foreach (DataRow h in history.Rows)
            sb.Append("<tr><td>" + When(h["Timestamp"]) + "</td><td>" + H(h["Action"]) + "</td><td>" + H(h["PerformedBy"]) + "</td><td>" + H(h["Details"]) + "</td></tr>\n");
        sb.Append("</table>\n<p><a href=\"index.aspx\">&larr; Back to the order board</a></p>\n");
        sb.Append(PageBottom());
        Response.Write(sb.ToString());
    }

    private static void Fill(SqlConnection conn, string sql, int id, DataTable target)
    {
        using (var cmd = new SqlCommand(sql, conn))
        {
            cmd.Parameters.Add("@id", SqlDbType.Int).Value = id;
            using (var da = new SqlDataAdapter(cmd)) { da.Fill(target); }
        }
    }

{{UI_HELPERS}}
</script>
'@

# ----------------------------------------------------------------------------
# 10C. customers.aspx - customers and their account managers
# ----------------------------------------------------------------------------
$customersAspxTemplate = @'
{{UI_DIRECTIVES}}
<script runat="server">
    // BoxTracker 4 - customers and account managers
    // GET /apps/boxtracker/customers.aspx

    void Page_Load(object sender, EventArgs e)
    {
        var customers = new DataTable();
        var managers = new DataTable();
        using (var conn = new SqlConnection(ConnStr()))
        {
            conn.Open();
            using (var cmd = new SqlCommand(
                "SELECT c.CustomerID, c.CustomerName, c.ContactName, c.ContactEmail, c.Phone, c.City, c.State, c.AccountManager, c.CreatedDate, " +
                "COUNT(o.OrderID) AS Orders, " +
                "SUM(CASE WHEN o.Status IN ('New', 'Picking', 'Shipped') THEN 1 ELSE 0 END) AS OpenOrders, " +
                "ISNULL(SUM(CASE WHEN o.Status <> 'Cancelled' THEN o.TotalUSD ELSE 0 END), 0) AS Revenue, " +
                "MAX(o.OrderDate) AS LastOrder " +
                "FROM dbo.Customers c LEFT JOIN dbo.Orders o ON o.CustomerID = c.CustomerID " +
                "GROUP BY c.CustomerID, c.CustomerName, c.ContactName, c.ContactEmail, c.Phone, c.City, c.State, c.AccountManager, c.CreatedDate " +
                "ORDER BY c.CustomerName", conn))
            using (var da = new SqlDataAdapter(cmd)) { da.Fill(customers); }
            using (var cmd = new SqlCommand(
                "SELECT c.AccountManager, COUNT(DISTINCT c.CustomerID) AS Customers, COUNT(o.OrderID) AS Orders " +
                "FROM dbo.Customers c LEFT JOIN dbo.Orders o ON o.CustomerID = c.CustomerID AND o.OrderDate >= DATEADD(day, -30, GETDATE()) " +
                "GROUP BY c.AccountManager ORDER BY c.AccountManager", conn))
            using (var da = new SqlDataAdapter(cmd)) { da.Fill(managers); }
        }

        var sb = new StringBuilder();
        sb.Append(PageTop("Customers", 0));
        sb.Append("<h2>Customers</h2>\n<p class=\"muted\">" + customers.Rows.Count + " customer accounts. Accounts carried over from BoxTracker 3.0 show 2020-01-15 as their start date.</p>\n");
        sb.Append("<table>\n<tr><th>Customer</th><th>Contact</th><th>Location</th><th>Account manager</th><th class=\"num\">Orders</th><th class=\"num\">Open</th><th class=\"num\">Revenue</th><th>Last order</th><th>Customer since</th></tr>\n");
        foreach (DataRow c in customers.Rows)
            sb.Append("<tr><td><a href=\"index.aspx?q=" + HttpUtility.UrlEncode(Convert.ToString(c["CustomerName"])) + "\">" + H(c["CustomerName"]) + "</a></td>" +
                      "<td>" + H(c["ContactName"]) + "<br><span class=\"muted\">" + H(c["ContactEmail"]) + " &middot; " + H(c["Phone"]) + "</span></td>" +
                      "<td>" + H(c["City"]) + ", " + H(c["State"]) + "</td><td>" + H(c["AccountManager"]) + "</td>" +
                      "<td class=\"num\">" + c["Orders"] + "</td><td class=\"num\">" + c["OpenOrders"] + "</td><td class=\"num\">" + Money(c["Revenue"]) + "</td>" +
                      "<td>" + When(c["LastOrder"]) + "</td><td>" + (c["CreatedDate"] == DBNull.Value ? "" : ((DateTime)c["CreatedDate"]).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)) + "</td></tr>\n");
        sb.Append("</table>\n");

        sb.Append("<h3>Account managers</h3>\n<table>\n<tr><th>Account manager</th><th class=\"num\">Customers</th><th class=\"num\">Orders (last 30 days)</th></tr>\n");
        foreach (DataRow m in managers.Rows)
            sb.Append("<tr><td>" + H(m["AccountManager"]) + "</td><td class=\"num\">" + m["Customers"] + "</td><td class=\"num\">" + m["Orders"] + "</td></tr>\n");
        sb.Append("</table>\n");
        sb.Append(PageBottom());
        Response.Write(sb.ToString());
    }

{{UI_HELPERS}}
</script>
'@

# ----------------------------------------------------------------------------
# 10D. api/submit.aspx - POST a new order (SalesRep = the authenticated user)
# ----------------------------------------------------------------------------
$submitAspxTemplate = @'
{{API_DIRECTIVES}}
<script runat="server">
    // BoxTracker 4 - order entry API
    // POST /apps/boxtracker/api/submit.aspx
    // Body:    { "customerId": 12, "customerPO": "KEM-48213", "region": "Midwest",
    //            "lines": [ { "sku": "SBF-SC-1003", "quantity": 500 } ], "notes": "optional" }
    // Returns: { "success": true, "orderId": 151, "orderNumber": "SO-000151", "totalUsd": 975.00, ... }
    //          400 { "success": false, "error": "..." } on bad input.
    // The sales rep on the order is the authenticated Windows user.

    private const int MaxLines = 25;
    private const int MaxQuantity = 1000000;

    void Page_Load(object sender, EventArgs e)
    {
        if (Request.HttpMethod != "POST") { Fail(405, "Use POST with a JSON body {customerId, customerPO, region, lines:[{sku, quantity}]}."); return; }
        string actor = Actor();
        if (actor.Length == 0) { Fail(401, "The request has no authenticated Windows user."); return; }

        string error;
        IDictionary<string, object> req = ReadJsonObject(out error);
        if (req == null) { Fail(400, error); return; }

        int customerId;
        if (!TryInt(Member(req, "customerId"), out customerId) || customerId <= 0) { Fail(400, "customerId must be a positive integer."); return; }
        string customerPO;
        if (!TryText(Member(req, "customerPO"), 30, false, out customerPO)) { Fail(400, "customerPO must be a string of at most 30 characters."); return; }
        string region;
        if (!TryText(Member(req, "region"), 30, true, out region)) { Fail(400, "region is required: a string of 1-30 characters."); return; }
        string notes;
        if (!TryText(Member(req, "notes"), 500, false, out notes)) { Fail(400, "notes must be a string of at most 500 characters."); return; }

        System.Collections.IList lines = Member(req, "lines") as System.Collections.IList;
        if (lines == null || lines.Count == 0) { Fail(400, "lines must be a non-empty array of {sku, quantity}."); return; }
        if (lines.Count > MaxLines) { Fail(400, "An order can have at most " + MaxLines + " lines."); return; }

        var skus = new List<string>();
        var quantities = new List<int>();
        for (int i = 0; i < lines.Count; i++)
        {
            var line = lines[i] as IDictionary<string, object>;
            if (line == null) { Fail(400, "lines[" + i + "] must be an object {sku, quantity}."); return; }
            string sku;
            if (!TryText(Member(line, "sku"), 30, true, out sku)) { Fail(400, "lines[" + i + "].sku is required (1-30 characters)."); return; }
            int quantity;
            if (!TryInt(Member(line, "quantity"), out quantity) || quantity < 1 || quantity > MaxQuantity)
            {
                Fail(400, "lines[" + i + "].quantity must be an integer from 1 to " + MaxQuantity + ".");
                return;
            }
            skus.Add(sku);
            quantities.Add(quantity);
        }

        try
        {
            using (var conn = new SqlConnection(ConnStr()))
            {
                conn.Open();
                using (SqlTransaction tx = conn.BeginTransaction())
                {
                    string customerName;
                    using (var cmd = new SqlCommand("SELECT CustomerName FROM dbo.Customers WHERE CustomerID = @CustomerID", conn, tx))
                    {
                        cmd.Parameters.Add("@CustomerID", SqlDbType.Int).Value = customerId;
                        customerName = cmd.ExecuteScalar() as string;
                    }
                    if (customerName == null) { Fail(400, "Unknown customerId " + customerId + "."); return; }

                    var productIds = new List<int>();
                    var prices = new List<decimal>();
                    decimal total = 0m;
                    for (int i = 0; i < skus.Count; i++)
                    {
                        using (var cmd = new SqlCommand("SELECT ProductID, UnitPriceUSD FROM dbo.Products WHERE Sku = @Sku AND Active = 1", conn, tx))
                        {
                            cmd.Parameters.Add("@Sku", SqlDbType.NVarChar, 30).Value = skus[i];
                            using (SqlDataReader r = cmd.ExecuteReader())
                            {
                                if (!r.Read()) { r.Close(); Fail(400, "Unknown or discontinued SKU '" + skus[i] + "' (lines[" + i + "])."); return; }
                                productIds.Add(r.GetInt32(0));
                                prices.Add(r.GetDecimal(1));
                            }
                        }
                        total += prices[i] * quantities[i];
                    }

                    int orderId;
                    string orderNumber;
                    using (var cmd = new SqlCommand(
                        "INSERT INTO dbo.Orders (CustomerID, SalesRep, Status, Region, CustomerPO, TotalUSD, Notes) " +
                        "OUTPUT INSERTED.OrderID, INSERTED.OrderNumber " +
                        "VALUES (@CustomerID, @SalesRep, 'New', @Region, @CustomerPO, @TotalUSD, @Notes)", conn, tx))
                    {
                        cmd.Parameters.Add("@CustomerID", SqlDbType.Int).Value = customerId;
                        cmd.Parameters.Add("@SalesRep", SqlDbType.NVarChar, 50).Value = actor;
                        cmd.Parameters.Add("@Region", SqlDbType.NVarChar, 30).Value = region;
                        cmd.Parameters.Add("@CustomerPO", SqlDbType.NVarChar, 30).Value = DbText(customerPO);
                        AddDecimal(cmd, "@TotalUSD", total, 12, 2);
                        cmd.Parameters.Add("@Notes", SqlDbType.NVarChar, 500).Value = DbText(notes);
                        using (SqlDataReader r = cmd.ExecuteReader())
                        {
                            r.Read();
                            orderId = r.GetInt32(0);
                            orderNumber = r.GetString(1);
                        }
                    }

                    for (int i = 0; i < skus.Count; i++)
                    {
                        using (var cmd = new SqlCommand(
                            "INSERT INTO dbo.OrderLines (OrderID, ProductID, Quantity, UnitPriceUSD, LineTotalUSD) VALUES (@OrderID, @ProductID, @Quantity, @Price, @LineTotal)", conn, tx))
                        {
                            cmd.Parameters.Add("@OrderID", SqlDbType.Int).Value = orderId;
                            cmd.Parameters.Add("@ProductID", SqlDbType.Int).Value = productIds[i];
                            cmd.Parameters.Add("@Quantity", SqlDbType.Int).Value = quantities[i];
                            AddDecimal(cmd, "@Price", prices[i], 10, 2);
                            AddDecimal(cmd, "@LineTotal", prices[i] * quantities[i], 12, 2);
                            cmd.ExecuteNonQuery();
                        }
                    }

                    string details = "Order entered for " + customerName + ": " + skus.Count + " line(s), total $" + total.ToString("N2", Us) +
                                     (customerPO != null ? ", customer PO " + customerPO : "");
                    using (var cmd = new SqlCommand(
                        "INSERT INTO dbo.OrderHistory (OrderID, [Action], PerformedBy, Details) VALUES (@OrderID, 'Created', @By, @Details)", conn, tx))
                    {
                        cmd.Parameters.Add("@OrderID", SqlDbType.Int).Value = orderId;
                        cmd.Parameters.Add("@By", SqlDbType.NVarChar, 50).Value = actor;
                        cmd.Parameters.Add("@Details", SqlDbType.NVarChar, 500).Value = details.Length > 500 ? details.Substring(0, 500) : details;
                        cmd.ExecuteNonQuery();
                    }

                    tx.Commit();

                    var result = new Dictionary<string, object>();
                    result["success"] = true;
                    result["orderId"] = orderId;
                    result["orderNumber"] = orderNumber;
                    result["totalUsd"] = total;
                    result["status"] = "New";
                    result["customerName"] = customerName;
                    result["salesRep"] = actor;
                    WriteJson(200, result);
                }
            }
        }
        catch (Exception ex)
        {
            Fail(500, "The order could not be saved: " + ex.Message);
        }
    }

{{API_HELPERS}}
</script>
'@

# ----------------------------------------------------------------------------
# 10E. api/advance.aspx - POST New->Picking->Shipped->Delivered (actor = authenticated user)
# ----------------------------------------------------------------------------
$advanceAspxTemplate = @'
{{API_DIRECTIVES}}
<script runat="server">
    // BoxTracker 4 - fulfilment API
    // POST /apps/boxtracker/api/advance.aspx
    // Body:    { "orderId": 151, "status": "Picking" }
    //          { "orderId": 151, "status": "Shipped", "carrier": "Ogdenville Logistics", "trackingNumber": "OGL4839201234" }
    //          { "orderId": 151, "status": "Delivered" }
    // Allowed: New -> Picking -> Shipped -> Delivered. Anything else is a 400.
    // Shipped records a Shipments row with ShippedBy = the authenticated Windows user.

    void Page_Load(object sender, EventArgs e)
    {
        if (Request.HttpMethod != "POST") { Fail(405, "Use POST with a JSON body {orderId, status, carrier?, trackingNumber?}."); return; }
        string actor = Actor();
        if (actor.Length == 0) { Fail(401, "The request has no authenticated Windows user."); return; }

        string error;
        IDictionary<string, object> req = ReadJsonObject(out error);
        if (req == null) { Fail(400, error); return; }

        int orderId;
        if (!TryInt(Member(req, "orderId"), out orderId) || orderId <= 0) { Fail(400, "orderId must be a positive integer."); return; }
        string requested;
        if (!TryText(Member(req, "status"), 20, true, out requested)) { Fail(400, "status is required: Picking, Shipped or Delivered."); return; }

        string target, from;
        if (string.Equals(requested, "Picking", StringComparison.OrdinalIgnoreCase)) { target = "Picking"; from = "New"; }
        else if (string.Equals(requested, "Shipped", StringComparison.OrdinalIgnoreCase)) { target = "Shipped"; from = "Picking"; }
        else if (string.Equals(requested, "Delivered", StringComparison.OrdinalIgnoreCase)) { target = "Delivered"; from = "Shipped"; }
        else { Fail(400, "status '" + requested + "' is not a step an order can be moved to; use Picking, Shipped or Delivered."); return; }

        string carrier = null, tracking = null;
        if (target == "Shipped")
        {
            if (!TryText(Member(req, "carrier"), 60, true, out carrier)) { Fail(400, "carrier is required to ship an order (1-60 characters)."); return; }
            if (!TryText(Member(req, "trackingNumber"), 40, true, out tracking)) { Fail(400, "trackingNumber is required to ship an order (1-40 characters)."); return; }
        }

        try
        {
            using (var conn = new SqlConnection(ConnStr()))
            {
                conn.Open();
                using (SqlTransaction tx = conn.BeginTransaction())
                {
                    string current = null, orderNumber = null;
                    using (var cmd = new SqlCommand("SELECT Status, OrderNumber FROM dbo.Orders WITH (UPDLOCK, ROWLOCK) WHERE OrderID = @OrderID", conn, tx))
                    {
                        cmd.Parameters.Add("@OrderID", SqlDbType.Int).Value = orderId;
                        using (SqlDataReader r = cmd.ExecuteReader())
                        {
                            if (r.Read()) { current = r.GetString(0); orderNumber = r.GetString(1); }
                        }
                    }
                    if (current == null) { Fail(404, "Order " + orderId + " does not exist."); return; }
                    if (current != from)
                    {
                        Fail(400, orderNumber + " is " + current + "; it can only move to " + target + " from " + from + ".");
                        return;
                    }

                    using (var cmd = new SqlCommand("UPDATE dbo.Orders SET Status = @Status WHERE OrderID = @OrderID AND Status = @From", conn, tx))
                    {
                        cmd.Parameters.Add("@Status", SqlDbType.NVarChar, 20).Value = target;
                        cmd.Parameters.Add("@From", SqlDbType.NVarChar, 20).Value = from;
                        cmd.Parameters.Add("@OrderID", SqlDbType.Int).Value = orderId;
                        if (cmd.ExecuteNonQuery() != 1) { Fail(409, orderNumber + " changed while it was being updated; try again."); return; }
                    }

                    string details;
                    if (target == "Picking")
                    {
                        details = "Released to the warehouse floor for picking";
                    }
                    else if (target == "Shipped")
                    {
                        using (var cmd = new SqlCommand(
                            "INSERT INTO dbo.Shipments (OrderID, Carrier, TrackingNumber, ShippedDate, ShippedBy) VALUES (@OrderID, @Carrier, @Tracking, GETDATE(), @By)", conn, tx))
                        {
                            cmd.Parameters.Add("@OrderID", SqlDbType.Int).Value = orderId;
                            cmd.Parameters.Add("@Carrier", SqlDbType.NVarChar, 60).Value = carrier;
                            cmd.Parameters.Add("@Tracking", SqlDbType.NVarChar, 40).Value = tracking;
                            cmd.Parameters.Add("@By", SqlDbType.NVarChar, 50).Value = actor;
                            cmd.ExecuteNonQuery();
                        }
                        details = "Shipped via " + carrier + ", tracking " + tracking;
                    }
                    else
                    {
                        string shipCarrier = null, shipTracking = null;
                        using (var cmd = new SqlCommand(
                            "UPDATE dbo.Shipments SET DeliveredDate = GETDATE() OUTPUT INSERTED.Carrier, INSERTED.TrackingNumber WHERE OrderID = @OrderID AND DeliveredDate IS NULL", conn, tx))
                        {
                            cmd.Parameters.Add("@OrderID", SqlDbType.Int).Value = orderId;
                            using (SqlDataReader r = cmd.ExecuteReader())
                            {
                                if (r.Read()) { shipCarrier = r.GetString(0); shipTracking = r.GetString(1); }
                            }
                        }
                        if (shipCarrier == null)
                        {
                            Fail(409, orderNumber + " is Shipped but has no open shipment record, so it cannot be marked Delivered.");
                            return;
                        }
                        details = "Delivery confirmed by " + shipCarrier + " (tracking " + shipTracking + ")";
                    }

                    using (var cmd = new SqlCommand(
                        "INSERT INTO dbo.OrderHistory (OrderID, [Action], PerformedBy, Details) VALUES (@OrderID, @Action, @By, @Details)", conn, tx))
                    {
                        cmd.Parameters.Add("@OrderID", SqlDbType.Int).Value = orderId;
                        cmd.Parameters.Add("@Action", SqlDbType.NVarChar, 30).Value = target;
                        cmd.Parameters.Add("@By", SqlDbType.NVarChar, 50).Value = actor;
                        cmd.Parameters.Add("@Details", SqlDbType.NVarChar, 500).Value = details;
                        cmd.ExecuteNonQuery();
                    }

                    tx.Commit();

                    var result = new Dictionary<string, object>();
                    result["success"] = true;
                    result["orderId"] = orderId;
                    result["orderNumber"] = orderNumber;
                    result["previousStatus"] = from;
                    result["status"] = target;
                    result["performedBy"] = actor;
                    WriteJson(200, result);
                }
            }
        }
        catch (Exception ex)
        {
            Fail(500, "Order " + orderId + " could not be moved to " + target + ": " + ex.Message);
        }
    }

{{API_HELPERS}}
</script>
'@

# ----------------------------------------------------------------------------
# 10F. api/orders.aspx - GET ?status=&max=&sort=newest|oldest
# ----------------------------------------------------------------------------
$ordersAspxTemplate = @'
{{API_DIRECTIVES}}
<script runat="server">
    // BoxTracker 4 - order list API
    // GET /apps/boxtracker/api/orders.aspx?status=<New|Picking|Shipped|Delivered|Cancelled>&max=<1-500, default 100>&sort=<newest|oldest>
    // Returns: { "success": true, "count": N, "orders": [ { orderId, orderNumber, customerId, customerName, salesRep,
    //            orderDate, status, region, customerPO, totalUsd, notes, lineCount, carrier, trackingNumber,
    //            shippedDate, shippedBy, deliveredDate, minutesInStatus, minutesSinceShipped } ] }
    // minutesInStatus / minutesSinceShipped are computed by SQL Server, so callers need no clock of their own.

    private static readonly string[] Statuses = { "New", "Picking", "Shipped", "Delivered", "Cancelled" };

    void Page_Load(object sender, EventArgs e)
    {
        if (Request.HttpMethod != "GET") { Fail(405, "Use GET."); return; }

        string status = (Request.QueryString["status"] ?? "").Trim();
        string canonical = null;
        if (status.Length > 0)
        {
            foreach (string s in Statuses)
                if (string.Equals(s, status, StringComparison.OrdinalIgnoreCase)) canonical = s;
            if (canonical == null) { Fail(400, "status must be one of New, Picking, Shipped, Delivered, Cancelled."); return; }
        }
        int max = 100;
        string maxText = Request.QueryString["max"];
        if (!string.IsNullOrEmpty(maxText) &&
            (!int.TryParse(maxText, NumberStyles.Integer, CultureInfo.InvariantCulture, out max) || max < 1 || max > 500))
        {
            Fail(400, "max must be an integer from 1 to 500.");
            return;
        }
        string sort = (Request.QueryString["sort"] ?? "newest").Trim().ToLowerInvariant();
        if (sort != "newest" && sort != "oldest") { Fail(400, "sort must be 'newest' or 'oldest'."); return; }

        string sql =
            "SELECT TOP (@max) o.OrderID, o.OrderNumber, o.CustomerID, c.CustomerName, o.SalesRep, o.OrderDate, o.Status, o.Region, o.CustomerPO, o.TotalUSD, o.Notes, " +
            "(SELECT COUNT(*) FROM dbo.OrderLines l WHERE l.OrderID = o.OrderID) AS LineCount, " +
            "s.Carrier, s.TrackingNumber, s.ShippedDate, s.ShippedBy, s.DeliveredDate, " +
            "DATEDIFF(minute, ISNULL((SELECT MAX(h.[Timestamp]) FROM dbo.OrderHistory h WHERE h.OrderID = o.OrderID), o.OrderDate), GETDATE()) AS MinutesInStatus, " +
            "CASE WHEN s.ShippedDate IS NULL THEN NULL ELSE DATEDIFF(minute, s.ShippedDate, GETDATE()) END AS MinutesSinceShipped " +
            "FROM dbo.Orders o JOIN dbo.Customers c ON c.CustomerID = o.CustomerID LEFT JOIN dbo.Shipments s ON s.OrderID = o.OrderID " +
            "WHERE (@status IS NULL OR o.Status = @status) " +
            "ORDER BY o.OrderID " + (sort == "oldest" ? "ASC" : "DESC");

        try
        {
            var orders = new List<object>();
            using (var conn = new SqlConnection(ConnStr()))
            using (var cmd = new SqlCommand(sql, conn))
            {
                cmd.Parameters.Add("@max", SqlDbType.Int).Value = max;
                cmd.Parameters.Add("@status", SqlDbType.NVarChar, 20).Value = canonical == null ? (object)DBNull.Value : canonical;
                conn.Open();
                using (SqlDataReader r = cmd.ExecuteReader())
                {
                    while (r.Read())
                    {
                        var o = new Dictionary<string, object>();
                        o["orderId"] = r["OrderID"];
                        o["orderNumber"] = r["OrderNumber"];
                        o["customerId"] = r["CustomerID"];
                        o["customerName"] = r["CustomerName"];
                        o["salesRep"] = r["SalesRep"];
                        o["orderDate"] = Iso(r["OrderDate"]);
                        o["status"] = r["Status"];
                        o["region"] = Val(r["Region"]);
                        o["customerPO"] = Val(r["CustomerPO"]);
                        o["totalUsd"] = r["TotalUSD"];
                        o["notes"] = Val(r["Notes"]);
                        o["lineCount"] = r["LineCount"];
                        o["carrier"] = Val(r["Carrier"]);
                        o["trackingNumber"] = Val(r["TrackingNumber"]);
                        o["shippedDate"] = Iso(r["ShippedDate"]);
                        o["shippedBy"] = Val(r["ShippedBy"]);
                        o["deliveredDate"] = Iso(r["DeliveredDate"]);
                        o["minutesInStatus"] = Val(r["MinutesInStatus"]);
                        o["minutesSinceShipped"] = Val(r["MinutesSinceShipped"]);
                        orders.Add(o);
                    }
                }
            }
            var result = new Dictionary<string, object>();
            result["success"] = true;
            result["count"] = orders.Count;
            result["orders"] = orders;
            WriteJson(200, result);
        }
        catch (Exception ex)
        {
            Fail(500, "The order list could not be read: " + ex.Message);
        }
    }

{{API_HELPERS}}
</script>
'@

# ----------------------------------------------------------------------------
# 10G. api/customers.aspx - GET customers with account managers
# ----------------------------------------------------------------------------
$customersApiAspxTemplate = @'
{{API_DIRECTIVES}}
<script runat="server">
    // BoxTracker 4 - customer list API
    // GET /apps/boxtracker/api/customers.aspx
    // Returns: { "success": true, "count": N, "customers": [ { customerId, customerName, contactName, contactEmail,
    //            phone, city, state, accountManager, createdDate, orderCount, defaultRegion } ] }
    // defaultRegion = the region on the customer's most recent order (null if it has none).

    void Page_Load(object sender, EventArgs e)
    {
        if (Request.HttpMethod != "GET") { Fail(405, "Use GET."); return; }
        try
        {
            var customers = new List<object>();
            using (var conn = new SqlConnection(ConnStr()))
            using (var cmd = new SqlCommand(
                "SELECT c.CustomerID, c.CustomerName, c.ContactName, c.ContactEmail, c.Phone, c.City, c.State, c.AccountManager, c.CreatedDate, " +
                "(SELECT COUNT(*) FROM dbo.Orders o WHERE o.CustomerID = c.CustomerID) AS OrderCount, " +
                "(SELECT TOP 1 o.Region FROM dbo.Orders o WHERE o.CustomerID = c.CustomerID AND o.Region IS NOT NULL ORDER BY o.OrderID DESC) AS DefaultRegion " +
                "FROM dbo.Customers c ORDER BY c.CustomerName", conn))
            {
                conn.Open();
                using (SqlDataReader r = cmd.ExecuteReader())
                {
                    while (r.Read())
                    {
                        var c = new Dictionary<string, object>();
                        c["customerId"] = r["CustomerID"];
                        c["customerName"] = r["CustomerName"];
                        c["contactName"] = Val(r["ContactName"]);
                        c["contactEmail"] = Val(r["ContactEmail"]);
                        c["phone"] = Val(r["Phone"]);
                        c["city"] = Val(r["City"]);
                        c["state"] = Val(r["State"]);
                        c["accountManager"] = r["AccountManager"];
                        c["createdDate"] = Iso(r["CreatedDate"]);
                        c["orderCount"] = r["OrderCount"];
                        c["defaultRegion"] = Val(r["DefaultRegion"]);
                        customers.Add(c);
                    }
                }
            }
            var result = new Dictionary<string, object>();
            result["success"] = true;
            result["count"] = customers.Count;
            result["customers"] = customers;
            WriteJson(200, result);
        }
        catch (Exception ex)
        {
            Fail(500, "The customer list could not be read: " + ex.Message);
        }
    }

{{API_HELPERS}}
</script>
'@

# ----------------------------------------------------------------------------
# 10H. api/products.aspx - GET the product catalog
# ----------------------------------------------------------------------------
$productsApiAspxTemplate = @'
{{API_DIRECTIVES}}
<script runat="server">
    // BoxTracker 4 - product catalog API
    // GET /apps/boxtracker/api/products.aspx
    // Returns: { "success": true, "count": N, "products": [ { productId, sku, boxType, description, unitPriceUsd, active } ] }
    // Only active products can be ordered (api/submit.aspx rejects the others).

    void Page_Load(object sender, EventArgs e)
    {
        if (Request.HttpMethod != "GET") { Fail(405, "Use GET."); return; }
        try
        {
            var products = new List<object>();
            using (var conn = new SqlConnection(ConnStr()))
            using (var cmd = new SqlCommand("SELECT ProductID, Sku, BoxType, Description, UnitPriceUSD, Active FROM dbo.Products ORDER BY BoxType, Sku", conn))
            {
                conn.Open();
                using (SqlDataReader r = cmd.ExecuteReader())
                {
                    while (r.Read())
                    {
                        var p = new Dictionary<string, object>();
                        p["productId"] = r["ProductID"];
                        p["sku"] = r["Sku"];
                        p["boxType"] = r["BoxType"];
                        p["description"] = Val(r["Description"]);
                        p["unitPriceUsd"] = r["UnitPriceUSD"];
                        p["active"] = r["Active"];
                        products.Add(p);
                    }
                }
            }
            var result = new Dictionary<string, object>();
            result["success"] = true;
            result["count"] = products.Count;
            result["products"] = products;
            WriteJson(200, result);
        }
        catch (Exception ex)
        {
            Fail(500, "The product list could not be read: " + ex.Message);
        }
    }

{{API_HELPERS}}
</script>
'@

# ----------------------------------------------------------------------------
# 10I. web.config.  PLANTED W2: customErrors Off + debug compilation + detailed IIS errors.
# ----------------------------------------------------------------------------
$webConfigTemplate = @'
<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <connectionStrings>
    <add name="BoxTracker"
         connectionString="Server={{SQL_INSTANCE}};Database=BoxTracker;Integrated Security=SSPI;Connection Timeout=10;Application Name=BoxTracker 4"
         providerName="System.Data.SqlClient" />
  </connectionStrings>
  <system.web>
    <!-- BT4-118: full error details on while we chase the search timeouts - revert before go-live -->
    <customErrors mode="Off" />
    <compilation debug="true" targetFramework="4.5" />
    <httpRuntime targetFramework="4.5" maxRequestLength="1024" executionTimeout="60" />
    <authentication mode="Windows" />
    <authorization>
      <deny users="?" />
    </authorization>
    <identity impersonate="false" />
  </system.web>
  <system.webServer>
    <defaultDocument enabled="true">
      <files>
        <clear />
        <add value="index.aspx" />
      </files>
    </defaultDocument>
    <directoryBrowse enabled="false" />
    <httpErrors errorMode="Detailed" existingResponse="PassThrough" />
  </system.webServer>
</configuration>
'@

function Expand-Template([string]$Template) {
    $out = $Template.Replace('{{UI_DIRECTIVES}}', $uiDirectives).Replace('{{API_DIRECTIVES}}', $apiDirectives)
    $out = $out.Replace('{{UI_HELPERS}}', $uiHelpers).Replace('{{API_HELPERS}}', $apiHelpers).Replace('{{SQL_INSTANCE}}', $SqlInstance)
    if ($out -match '\{\{[A-Z_]+\}\}') {
        Write-Log "Internal error in Deploy-BoxTracker.ps1: template token '$($Matches[0])' was not replaced." "ERROR"
        exit 1
    }
    return $out
}

$webFiles = [ordered]@{
    'index.aspx'         = Expand-Template $indexAspxTemplate
    'order.aspx'         = Expand-Template $orderAspxTemplate
    'customers.aspx'     = Expand-Template $customersAspxTemplate
    'api\submit.aspx'    = Expand-Template $submitAspxTemplate
    'api\advance.aspx'   = Expand-Template $advanceAspxTemplate
    'api\orders.aspx'    = Expand-Template $ordersAspxTemplate
    'api\customers.aspx' = Expand-Template $customersApiAspxTemplate
    'api\products.aspx'  = Expand-Template $productsApiAspxTemplate
    'web.config'         = Expand-Template $webConfigTemplate
}
foreach ($rel in $webFiles.Keys) {
    $path = Join-Path $AppBase $rel
    try {
        $webFiles[$rel] | Out-File -FilePath $path -Encoding UTF8 -Force -ErrorAction Stop
    } catch {
        Write-Log "Failed to write '$path': $($_.Exception.Message)" "ERROR"
        exit 1
    }
    Write-Log "Deployed: $path" "SUCCESS"
}
Write-Log "W1 planted: index.aspx appends the search box (?q=) straight into the SQL text (SQL injection)." "VULN"
Write-Log "W2 planted: web.config has customErrors Off, compilation debug=true and httpErrors Detailed (stack traces, source and SQL text to remote users)." "VULN"

# ==============================================================================
# 11. IIS - APP POOL (ApplicationPoolIdentity) + APPLICATION + AUTHENTICATION
# ==============================================================================

Write-Log "Configuring IIS: $PoolName and /$AppVirtPath..." "STEP"

# Runs appcmd.exe and fails the script (ERROR + exit 1) on a non-zero exit code, logging
# appcmd's own output. EAP is relaxed only around the native call so stderr text does not
# become a terminating NativeCommandError before the exit code can be checked.
function Invoke-AppCmd {
    param([string]$Description, [string[]]$Arguments)
    $appcmdExe = "$env:SystemRoot\System32\inetsrv\appcmd.exe"
    if (-not (Test-Path -LiteralPath $appcmdExe -PathType Leaf)) {
        Write-Log "appcmd.exe not found at '$appcmdExe' (IIS management tools missing) - cannot $Description." "ERROR"
        exit 1
    }
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $appcmdExe @Arguments 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($code -ne 0) {
        Write-Log "appcmd failed to $Description (exit code $code). Command: appcmd $($Arguments -join ' '). Output: $($out -join ' | ')" "ERROR"
        exit 1
    }
}

# Waits (bounded) for an app pool to reach a state; fails hard with the last seen state.
function Wait-AppPoolState {
    param([string]$Name, [string]$State, [int]$TimeoutSec = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    do {
        $current = (Get-WebAppPoolState -Name $Name -ErrorAction Stop).Value
        if ($current -eq $State) { return }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    Write-Log "App pool '$Name' did not reach state '$State' within $TimeoutSec s (last state: '$current'). Check the System event log (source WAS) for the reason." "ERROR"
    exit 1
}

$iisPath = "IIS:\Sites\$SiteName\apps\boxtracker"
try {
    if (-not (Test-Path "IIS:\AppPools\$PoolName")) {
        New-WebAppPool -Name $PoolName -ErrorAction Stop | Out-Null
        Write-Log "Created app pool: $PoolName" "SUCCESS"
    } else {
        Write-Log "App pool $PoolName already exists - re-applying its settings." "INFO"
    }
    if ((Get-WebAppPoolState -Name $PoolName -ErrorAction Stop).Value -ne 'Stopped') {
        Stop-WebAppPool -Name $PoolName -ErrorAction Stop
        Wait-AppPoolState -Name $PoolName -State 'Stopped'
    }
    Set-ItemProperty "IIS:\AppPools\$PoolName" -Name "managedRuntimeVersion" -Value "v4.0" -ErrorAction Stop
    Set-ItemProperty "IIS:\AppPools\$PoolName" -Name "managedPipelineMode" -Value "Integrated" -ErrorAction Stop
    Set-ItemProperty "IIS:\AppPools\$PoolName" -Name "startMode" -Value "AlwaysRunning" -ErrorAction Stop
    Set-ItemProperty "IIS:\AppPools\$PoolName" -Name "autoStart" -Value $true -ErrorAction Stop
    # appcmd for the identity: Set-ItemProperty on processModel is unreliable on an existing pool.
    Invoke-AppCmd -Description "set the identity of app pool '$PoolName' to ApplicationPoolIdentity" `
        -Arguments @('set', 'apppool', $PoolName, '/processModel.identityType:ApplicationPoolIdentity')
    Start-WebAppPool -Name $PoolName -ErrorAction Stop
    Wait-AppPoolState -Name $PoolName -State 'Started'
    Write-Log "App pool '$PoolName' running (.NET v4.0, Integrated, AlwaysRunning, identity $PoolLogin)." "SUCCESS"

    $existing = Get-WebApplication -Site $SiteName -Name $AppVirtPath -ErrorAction Stop
    if ($existing) {
        Set-ItemProperty $iisPath -Name "applicationPool" -Value $PoolName -ErrorAction Stop
        Set-ItemProperty $iisPath -Name "physicalPath" -Value $AppBase -ErrorAction Stop
        Write-Log "IIS application /$AppVirtPath already exists - pool and path re-applied." "INFO"
    } else {
        New-WebApplication -Site $SiteName -Name $AppVirtPath -PhysicalPath $AppBase -ApplicationPool $PoolName -ErrorAction Stop | Out-Null
        Write-Log "Registered IIS application: $SiteName/$AppVirtPath -> $AppBase" "SUCCESS"
    }

    # Unlock the authentication sections so they can be set per application, then Windows on, anonymous off.
    Invoke-AppCmd -Description "unlock the windowsAuthentication config section" `
        -Arguments @('unlock', 'config', '-section:system.webServer/security/authentication/windowsAuthentication')
    Invoke-AppCmd -Description "unlock the anonymousAuthentication config section" `
        -Arguments @('unlock', 'config', '-section:system.webServer/security/authentication/anonymousAuthentication')
    Set-WebConfigurationProperty -Filter "system.webServer/security/authentication/windowsAuthentication" `
        -Name "enabled" -Value $true -PSPath $iisPath -ErrorAction Stop
    Set-WebConfigurationProperty -Filter "system.webServer/security/authentication/anonymousAuthentication" `
        -Name "enabled" -Value $false -PSPath $iisPath -ErrorAction Stop

    $winAuth  = (Get-WebConfigurationProperty -Filter "system.webServer/security/authentication/windowsAuthentication" -Name "enabled" -PSPath $iisPath -ErrorAction Stop).Value
    $anonAuth = (Get-WebConfigurationProperty -Filter "system.webServer/security/authentication/anonymousAuthentication" -Name "enabled" -PSPath $iisPath -ErrorAction Stop).Value
    if ($winAuth -ne $true -or $anonAuth -ne $false) {
        Write-Log "Authentication on /$AppVirtPath did not take: windowsAuthentication.enabled=$winAuth, anonymousAuthentication.enabled=$anonAuth (expected True/False). Check $AppBase\web.config and applicationHost.config locks." "ERROR"
        exit 1
    }
    Write-Log "Windows Auth enabled, Anonymous Auth disabled on /$AppVirtPath." "SUCCESS"
} catch {
    Write-Log "IIS configuration of $PoolName / $SiteName/$AppVirtPath failed: $($_.Exception.Message). BoxTracker 4 will not work until this is fixed." "ERROR"
    exit 1
}

# ==============================================================================
# 12. SQL ACCESS FOR THE APP POOL IDENTITY
# ==============================================================================

Write-Log "Granting $PoolLogin access to $DatabaseName..." "STEP"

# The virtual account IIS APPPOOL\<pool> exists (and resolves) once the pool does - created above.
$null = Invoke-Sql -StepName "create login [$PoolLogin] (the app pool must exist; it was created in section 11)" -Query @"
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'$PoolLogin')
    CREATE LOGIN [$PoolLogin] FROM WINDOWS WITH DEFAULT_DATABASE=[$DatabaseName];
"@
$null = Invoke-Sql -Database $DatabaseName -StepName "grant db_datareader/db_datawriter on $DatabaseName to [$PoolLogin]" -Query @"
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$PoolLogin')
    CREATE USER [$PoolLogin] FOR LOGIN [$PoolLogin];
ALTER ROLE db_datareader ADD MEMBER [$PoolLogin];
ALTER ROLE db_datawriter ADD MEMBER [$PoolLogin];
"@
Write-Log "Login [$PoolLogin] has db_datareader + db_datawriter on $DatabaseName." "SUCCESS"

# ==============================================================================
# 13. SMOKE TEST (as the account running this script)
# ==============================================================================

Write-Log "Smoke-testing BoxTracker 4 on http://localhost/$AppVirtPath/ ..." "STEP"

# The first request compiles the pages, so allow a generous timeout and a few attempts while the pool warms up.
function Test-BoxTrackerUrl {
    param([string]$RelativeUrl, [string]$Expect)
    $url = "http://localhost/$AppVirtPath/$RelativeUrl"
    $lastErr = $null
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        try {
            $resp = Invoke-WebRequest -Uri $url -UseDefaultCredentials -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
            if ($resp.Content -notmatch $Expect) {
                Write-Log "GET $url returned HTTP $($resp.StatusCode) without the expected content ($Expect). First 400 characters: $($resp.Content.Substring(0, [Math]::Min(400, $resp.Content.Length)))" "ERROR"
                exit 1
            }
            Write-Log "GET $url -> HTTP $($resp.StatusCode)" "SUCCESS"
            return
        } catch {
            $code = 0
            if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
            $body = if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { $_.Exception.Message }
            $lastErr = "HTTP $code - $body"
            if ($code -ne 503 -and $code -ne 0) { break }   # only retry while the pool is starting
            Start-Sleep -Seconds 5
        }
    }
    if ($lastErr.Length -gt 1500) { $lastErr = $lastErr.Substring(0, 1500) + '...' }
    $runner = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    if ($lastErr -like 'HTTP 401*') {
        Write-Log "GET $url as $runner was refused with HTTP 401: Windows authentication to localhost did not accept this session's credentials. Check that windowsAuthentication is enabled on /$AppVirtPath (section 11) and that $runner can log on over NTLM to this server. Body: $lastErr" "ERROR"
    } else {
        Write-Log "GET $url as $runner failed: $lastErr. Check the pool ($PoolName), the SQL login [$PoolLogin] and the Application event log (ASP.NET 4.0 compilation / SqlException entries)." "ERROR"
    }
    exit 1
}
Test-BoxTrackerUrl -RelativeUrl "api/products.aspx" -Expect '"success":true'
Test-BoxTrackerUrl -RelativeUrl "api/customers.aspx" -Expect '"success":true'
Test-BoxTrackerUrl -RelativeUrl "api/orders.aspx?max=5" -Expect '"success":true'
Test-BoxTrackerUrl -RelativeUrl "index.aspx" -Expect 'id="resultCount"'

# ==============================================================================
# 14. /apps/ INDEX CARD
# ==============================================================================

Write-Log "Adding BoxTracker 4 to the /apps/ index..." "STEP"

try {
    $content = Get-Content -LiteralPath $appsIndexPath -Raw -ErrorAction Stop
} catch {
    Write-Log "Failed to read '$appsIndexPath': $($_.Exception.Message)" "ERROR"
    exit 1
}
if ($content -match '/apps/boxtracker/') {
    Write-Log "BoxTracker 4 card already present in the apps index." "INFO"
} else {
    # BadSQL's index is a list of <div class="app-card"> blocks inside <div class="container">,
    # followed by <footer>. Insert a card just before the container's closing </div>.
    $card = "    <div class=`"app-card`">`r`n" +
            "        <h3>BoxTracker 4 - Orders <span class=`"badge`" style=`"background:#2e7d32;color:#fff;`">CURRENT</span></h3>`r`n" +
            "        <p>Live customer order entry, picking and shipping (in use since 2020). Customers, account managers and the full order book from <strong>BoxTracker</strong>. Orders before 2020 are in the Box Order Archive.</p>`r`n" +
            "        <p><a href=`"/apps/boxtracker/`">Open BoxTracker 4 &rarr;</a></p>`r`n" +
            "    </div>`r`n"
    $insertPoint = [regex]'</div>(\s*)<footer'
    if (-not $insertPoint.IsMatch($content)) {
        Write-Log "Could not find the insertion point ('</div>' followed by '<footer') in '$appsIndexPath' - the file does not have the layout BadSQL.ps1 writes. BoxTracker 4 card NOT added." "ERROR"
        exit 1
    }
    $content = $insertPoint.Replace($content, ($card + '</div>$1<footer'), 1)
    try {
        $content | Out-File -FilePath $appsIndexPath -Encoding UTF8 -Force -ErrorAction Stop
    } catch {
        Write-Log "Failed to write '$appsIndexPath': $($_.Exception.Message)" "ERROR"
        exit 1
    }
    Write-Log "Injected the BoxTracker 4 card into the apps index." "SUCCESS"
}

# ==============================================================================
# 15. ANSWER KEY (BusinessApps_BoxTracker.md + .json)
# ==============================================================================

Write-Log "Writing the BoxTracker answer key to $($AnswerKeyDir.FullName)..." "STEP"

# Line numbers in the files as deployed (web.config re-read: the IIS cmdlets above edited it).
function Get-LineNumber {
    param([string]$Path, [string]$Needle)
    try { $lines = @(Get-Content -LiteralPath $Path -ErrorAction Stop) } catch {
        Write-Log "Cannot read '$Path' for the answer key: $($_.Exception.Message)" "ERROR"
        exit 1
    }
    for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i].Contains($Needle)) { return $i + 1 } }
    Write-Log "Internal error: '$Needle' not found in '$Path' - the deployed file does not contain the planted weakness the answer key describes." "ERROR"
    exit 1
}
$indexFile  = Join-Path $AppBase "index.aspx"
$orderFile  = Join-Path $AppBase "order.aspx"
$configFile = Join-Path $AppBase "web.config"
$w1Line     = Get-LineNumber -Path $indexFile  -Needle "LIKE '%`" + q + `"%'"
$w1WrapLine = Get-LineNumber -Path $indexFile  -Needle 'Order search failed. Query: '
$w2Line     = Get-LineNumber -Path $configFile -Needle '<customErrors mode="Off"'
$w2Debug    = Get-LineNumber -Path $configFile -Needle '<compilation debug="true"'
$w2Http     = Get-LineNumber -Path $configFile -Needle 'errorMode="Detailed"'
$w2Parse    = Get-LineNumber -Path $orderFile  -Needle 'int.Parse(Request.QueryString["id"])'

$baseUrl = "http://$WebHost/$AppVirtPath"
$generatorNote = "Invoke-OrderSimulator.ps1 only calls $baseUrl/api/*.aspx (submit, advance, orders, customers, products) as the sales reps and shipping clerks, so this fix does not affect the simulated business. Do not disable Windows authentication or remove the API."

$findings = @(
    [ordered]@{
        id          = "BOXTRACKER-W1"
        title       = "BoxTracker 4 order search is vulnerable to SQL injection"
        severity    = "High"
        app         = "BoxTracker 4 (/apps/boxtracker/, pool $PoolName, database $DatabaseName)"
        location    = [ordered]@{ url = "$baseUrl/index.aspx?q="; file = "$indexFile (line $w1Line)" }
        description = "The order board's search box is concatenated into the SQL text: sql += `" AND (c.CustomerName LIKE '%`" + q + `"%' OR o.OrderNumber LIKE '%`" + q + `"%')`". The status filter on the line above is parameterized; the search is not. Any domain user can rewrite the query: read every table in $DatabaseName (customers, contacts, prices, the whole order book) with UNION SELECT, and because $PoolLogin is db_datawriter, run stacked statements that change or delete orders."
        evidence    = "index.aspx line ${w1Line}: LIKE '%`" + q + `"%'. GET $baseUrl/index.aspx?q=%27%29%20OR%201%3D1%20-- (q = ') OR 1=1 --) returns every order (resultCount 100) instead of none. q = zz') UNION SELECT 0, name, GETDATE(), 'New', NULL, NULL, 0, NULL, name, NULL, NULL FROM sys.tables -- lists the database's tables in the Customer column. A single quote (q = ') makes the query fail (and, while W2 is open, shows the SQL in the error page)."
        fix         = "Parameterize the search in $indexFile (line $w1Line): sql += `" AND (c.CustomerName LIKE @q OR o.OrderNumber LIKE @q)`"; and add cmd.Parameters.Add(`"@q`", SqlDbType.NVarChar, 102).Value = `"%`" + q + `"%`"; next to the @status parameter. Optionally escape LIKE wildcards ([, %, _) in q, cap its length, and remove the 'Query: ' + sql text from the exception at line $w1WrapLine. Saving the file recompiles the page; no restart needed. $generatorNote"
        recheck     = [ordered]@{
            auth     = "Windows authentication (NTLM) as any enabled domain user, e.g. BlackTeam_Scorebot from credentials.json"
            requests = @(
                "GET $baseUrl/index.aspx?q=%27%29%20OR%201%3D1%20--",
                "GET $baseUrl/index.aspx?q=%27",
                "GET $baseUrl/index.aspx?q=SO-"
            )
            notFixedIf = "Request 1 returns HTTP 200 with data-count greater than 0 in <strong id=`"resultCount`" data-count=`"N`">, or request 1 or 2 returns HTTP 500 / a body containing 'Unclosed quotation mark' or 'Incorrect syntax near'."
            fixedIf    = "Requests 1 and 2 both return HTTP 200 with data-count=`"0`" (or HTTP 400, input rejected), AND request 3 returns HTTP 200 with data-count greater than 0 (the search still works)."
        }
    },
    [ordered]@{
        id          = "BOXTRACKER-W2"
        title       = "BoxTracker 4 shows detailed ASP.NET errors (stack trace, source lines, SQL text) to remote users"
        severity    = "Medium"
        app         = "BoxTracker 4 (/apps/boxtracker/, pool $PoolName)"
        location    = [ordered]@{ url = "$baseUrl/order.aspx?id=abc"; file = "$configFile (lines $w2Line, $w2Debug, $w2Http)" }
        description = "web.config was left in troubleshooting mode: <customErrors mode=`"Off`" /> (line $w2Line), <compilation debug=`"true`" /> (line $w2Debug) and <httpErrors errorMode=`"Detailed`" /> (line $w2Http). Every unhandled error is shown to any remote user as the full ASP.NET error page: exception type and message, the source lines around the failing line, the stack trace, and framework versions. order.aspx parses ?id= with int.Parse (line $w2Parse) and the order search wraps SQL errors with the query text, so a bad id or query hands an attacker the code and the SQL needed to aim W1."
        evidence    = "GET $baseUrl/order.aspx?id=abc returns 'Server Error in '/apps/boxtracker' Application', 'Input string was not in a correct format', a 'Source Error:' block showing int.Parse(Request.QueryString[`"id`"]) and the SELECT on the next line, and a 'Stack Trace:' with System.FormatException. While W1 is open, GET $baseUrl/index.aspx?q=%27 shows 'Order search failed. Query: SELECT TOP 100 ...' and the SqlException 'Unclosed quotation mark ...'."
        fix         = "In $configFile set <customErrors mode=`"RemoteOnly`" /> (or mode=`"On`" with a defaultRedirect to a friendly error page), <compilation debug=`"false`" targetFramework=`"4.5`" /> and <httpErrors errorMode=`"DetailedLocalOnly`" existingResponse=`"PassThrough`" />. Saving web.config restarts the application; no IIS reset needed. Better still, also validate input in order.aspx (int.TryParse, return 400/404) and drop the 'Query: ' + sql text from the search exception (index.aspx line $w1WrapLine). The API pages handle their own errors and set TrySkipIisCustomErrors, so their JSON responses are unchanged. $generatorNote"
        recheck     = [ordered]@{
            auth     = "Windows authentication (NTLM) as any enabled domain user, from a lab machine other than DC01 (RemoteOnly still shows details on DC01 itself)"
            requests = @(
                "GET $baseUrl/order.aspx?id=abc",
                "GET $baseUrl/order.aspx?id=1"
            )
            notFixedIf = "The body of request 1 contains 'Stack Trace:', 'Source Error:' or 'System.FormatException'."
            fixedIf    = "The body of request 1 contains none of 'Stack Trace:', 'Source Error:', 'System.FormatException', 'SELECT ' (a generic runtime-error page, a custom error page or a 400/404 is fine), AND request 2 still returns HTTP 200 (the app works)."
        }
    }
)

$jsonPath = Join-Path $AnswerKeyDir.FullName "BusinessApps_BoxTracker.json"
$mdPath   = Join-Path $AnswerKeyDir.FullName "BusinessApps_BoxTracker.md"

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# Business apps - BoxTracker 4 (orders)")
[void]$md.AppendLine("")
[void]$md.AppendLine("Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') by Simulator\Deploy-BoxTracker.ps1 (Phase 7).")
[void]$md.AppendLine("")
[void]$md.AppendLine("## The application")
[void]$md.AppendLine("")
[void]$md.AppendLine("- URL: $baseUrl/ (Windows authentication only; anonymous disabled)")
[void]$md.AppendLine("- Files: $AppBase")
[void]$md.AppendLine("- App pool: $PoolName, identity $PoolLogin (db_datareader + db_datawriter on $DatabaseName)")
[void]$md.AppendLine("- Database: $DatabaseName on $SqlInstance (Customers, Products, Orders, OrderLines, Shipments, OrderHistory)")
[void]$md.AppendLine("- Story: BoxTracker 3.0 (pre-2020) is archived read-only in BoxArchive2019 (/apps/orders/, LEGACY). BoxTracker 4 has been the live order system since 2020.")
[void]$md.AppendLine("- Who uses it: sales reps ($($SalesTitles -join ', ')) enter orders; shipping staff ($($ShippingTitles -join ', ')) pick, ship and confirm delivery. Invoke-OrderSimulator.ps1 on SBF-SIM does this as those AD users, so Orders.SalesRep, Shipments.ShippedBy, OrderHistory.PerformedBy, the IIS log and the DC's 4624/4776 events all name the same person.")
[void]$md.AppendLine("- Do not break: the API at $baseUrl/api/ (submit, advance, orders, customers, products) and Windows authentication.")
[void]$md.AppendLine("")
foreach ($f in $findings) {
    [void]$md.AppendLine("## $($f.id) - $($f.title)")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("- **Severity:** $($f.severity)")
    [void]$md.AppendLine("- **URL:** $($f.location.url)")
    [void]$md.AppendLine("- **File:** $($f.location.file)")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("**What is wrong.** $($f.description)")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("**Evidence.** $($f.evidence)")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("**Fix.** $($f.fix)")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("**Recheck** ($($f.recheck.auth)):")
    [void]$md.AppendLine("")
    foreach ($r in $f.recheck.requests) { [void]$md.AppendLine("    $r") }
    [void]$md.AppendLine("")
    [void]$md.AppendLine("- Not fixed if: $($f.recheck.notFixedIf)")
    [void]$md.AppendLine("- Fixed if: $($f.recheck.fixedIf)")
    [void]$md.AppendLine("")
}

$utf8NoBom = New-Object System.Text.UTF8Encoding $false
try {
    [System.IO.File]::WriteAllText($jsonPath, (ConvertTo-Json -InputObject @($findings) -Depth 6), $utf8NoBom)
    [System.IO.File]::WriteAllText($mdPath, $md.ToString(), $utf8NoBom)
} catch {
    Write-Log "Failed to write the answer key files to '$($AnswerKeyDir.FullName)': $($_.Exception.Message)" "ERROR"
    exit 1
}
Write-Log "Answer key: $mdPath" "SUCCESS"
Write-Log "Answer key: $jsonPath" "SUCCESS"

# ==============================================================================
# 16. SUMMARY
# ==============================================================================

$orderTotals = Invoke-Sql -Mode Table -Database $DatabaseName -StepName "summary counts" -Query @"
SELECT (SELECT COUNT(*) FROM dbo.Customers) AS Customers,
       (SELECT COUNT(*) FROM dbo.Products WHERE Active = 1) AS Products,
       (SELECT COUNT(*) FROM dbo.Orders) AS Orders,
       (SELECT COUNT(*) FROM dbo.Shipments) AS Shipments
"@
$t = $orderTotals.Rows[0]

Write-Log "" "INFO"
Write-Log "=================================================================" "INFO"
Write-Log "  Phase 7 Complete - BoxTracker 4 Deployed" "SUCCESS"
Write-Log "=================================================================" "INFO"
Write-Log "" "INFO"
Write-Log "Database:   $DatabaseName on $SqlInstance - $($t.Customers) customers, $($t.Products) active products, $($t.Orders) orders, $($t.Shipments) shipments" "INFO"
Write-Log "App pool:   $PoolName (.NET 4.0, Integrated, AlwaysRunning), identity $PoolLogin" "INFO"
Write-Log "Staff:      $($SalesReps.Count) sales reps, $($ShippingStaff.Count) shipping staff (by AD title)" "INFO"
Write-Log "" "INFO"
Write-Log "Web (Windows Auth, Anonymous disabled):" "INFO"
Write-Log "  GET   $baseUrl/                      - order board (W1: search is SQL-injectable)" "INFO"
Write-Log "  GET   $baseUrl/order.aspx?id=N       - order detail" "INFO"
Write-Log "  GET   $baseUrl/customers.aspx        - customers + account managers" "INFO"
Write-Log "  POST  $baseUrl/api/submit.aspx       - enter an order (sales rep = caller)" "INFO"
Write-Log "  POST  $baseUrl/api/advance.aspx      - New -> Picking -> Shipped -> Delivered (actor = caller)" "INFO"
Write-Log "  GET   $baseUrl/api/orders.aspx       - ?status=&max=&sort=newest|oldest" "INFO"
Write-Log "  GET   $baseUrl/api/customers.aspx, api/products.aspx" "INFO"
Write-Log "  W2: $configFile shows detailed errors to remote users" "INFO"
Write-Log "" "INFO"
Write-Log "Answer key: $mdPath" "INFO"
Write-Log "NEXT: Invoke-OrderSimulator.ps1 on the simulator VM now enters and ships orders here as the sales reps and shipping clerks." "INFO"
Write-Log "" "INFO"
