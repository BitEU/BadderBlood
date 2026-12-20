<#
.SYNOPSIS
    Phase 8: Deploys the Springfield Box Factory purchasing app (/apps/purchasing/) and the
    vendor-facing Supplier Portal (/suppliers/) on NailInventoryDB, and appoints the vendor liaisons.

.DESCRIPTION
    Purchasing at Springfield Box Factory is done by people, in two web apps on the DC's IIS:

      /apps/purchasing/  (internal, app pool PurchasingAppPool)
          index.aspx         live nail inventory vs reorder points (low stock highlighted), open purchase
                             orders and recent stock movements
          pos.aspx           every purchase order and who created / shipped / received it
          suppliers.aspx     supplier directory with a "Test EDI connection" button      [PLANTED W3]
          api/inventory.aspx GET   inventory rows as JSON (with the open PO and a suggested order quantity)
          api/pos.aspx       GET   ?status=&max=  purchase orders as JSON
          api/createpo.aspx  POST  {nailTypeId, supplierId?, quantity, notes?} -> PENDING PO, CreatedBy = caller
          api/receive.aspx   POST  {poId} SHIPPED -> RECEIVED, adds the quantity to stock, ReceivedBy = caller
          api/issue.aspx     POST  {nailTypeId, quantity, reference?} production draws stock, IssuedBy = caller

      /suppliers/  (vendor-facing, app pool SupplierPortalAppPool; only users in dbo.PortalUsers, 403 otherwise)
          index.aspx         the liaison's own supplier's purchase orders, with a ship form        [PLANTED W4]
          api/pos.aspx       GET   ?status=&max=  the caller's supplier's purchase orders           [PLANTED W4]
          api/ship.aspx      POST  {poId, carrier, trackingNumber} PENDING -> SHIPPED, ShippedBy = caller;
                                   checks that the PO belongs to the caller's supplier (403 if not)

    NailInventoryDB itself belongs to BadSQL.ps1 (TRUSTWORTHY, plaintext Suppliers.APIKey and PUBLIC SELECT
    are BadSQL findings and are left alone). This script extends it idempotently:
      - dbo.PurchaseOrders gains NailTypeID (FK NailTypes), Quantity, UnitCostUSD, CreatedBy, ShippedBy,
        ShippedDate, Carrier, TrackingNumber, ReceivedBy, ReceivedDate. Lifecycle PENDING -> SHIPPED -> RECEIVED.
        Rows written by the retired SQL-only simulation (no line item) stay readable; any still PENDING are
        closed as CANCELLED because nobody can ship or receive an order that does not say what was ordered.
      - dbo.PortalUsers(Sam PK, SupplierID FK, Role default 'VendorLiaison', AddedDate): who may use the portal.
      - dbo.StockMovements: every ISSUE (negative) and RECEIPT (positive) with who did it and a reference.

    Vendor liaisons: each supplier gets one enabled AD user titled 'Materials Handler' or 'Production
    Associate' - a plant worker who is also a contractor managing that supplier's ordering. Their Title is
    kept, their Description becomes "<Title>; vendor liaison (contractor) for <Supplier>", they join the AD
    group VND-Supplier-Liaisons (Production's Tier 2 Groups OU, next to BadderBlood's groups) and get a
    PortalUsers row. Existing assignments are always kept. Users whose Description holds a password (a
    BadderBlood finding) or who are adminCount=1 are never picked, so no planted finding is overwritten.

    First run only (or -Force): ~2-4 historical RECEIVED purchase orders per inventory item over the last
    90 days, credited to real inventory control specialists, the supplier's liaison and receiving clerks.
    If no item is below its reorder point, two items are drawn down below it (recorded as production
    ISSUE movements by a real production worker) so Invoke-SupplierSimulator.ps1 has work in its first cycles.

    Both app pools run as ApplicationPoolIdentity; [IIS APPPOOL\<pool>] gets db_datareader + db_datawriter
    on NailInventoryDB. Windows authentication only (anonymous disabled). Answer key: BusinessApps_Purchasing.md
    and .json in the newest C:\content\AnswerKey_yyyyMMdd_HHmmss.

    No fallbacks: AD, SQL, NailInventoryDB and its BadSQL tables, the IIS features (ASP.NET 4.5 + Windows
    auth, installed by Phase 3), the /apps/ index (BadSQL.ps1), enough liaison candidates, inventory control
    staff, receiving clerks, production workers and the answer-key folder are all required. Any failure logs
    an ERROR naming what failed and how to fix it, and exits 1.

.PARAMETER Force
    Recreates what this script owns: the two IIS applications and app pools, and the purchasing history
    (deletes purchase orders that have CreatedBy set, i.e. made through the apps, and all StockMovements,
    then seeds the history again). NailInventoryDB itself is never dropped - BadSQL.ps1 owns it - and the
    liaison assignments in PortalUsers are kept.

.PARAMETER SkipHttpSelfTest
    Skips the final loopback HTTP check (Windows auth as the account running this script). Only for hosts
    where loopback Windows authentication is not available; the check is what proves the pages compile.

.PARAMETER NonInteractive
    Accepted for orchestrator parity; this script never prompts.

.NOTES
    Run AFTER: Invoke-BadderBlood.ps1 (AD + answer key), BadIIS.ps1, BadSQL.ps1 (NailInventoryDB + /apps/
    index), Deploy-HelpdeskSystem.ps1 (Phase 3: ASP.NET 4.5 + Windows auth IIS features).
    Runtime: Invoke-SupplierSimulator.ps1 on the simulator VM.
    Must be run as Domain Admin + local admin on the IIS/SQL host (DC01).

    Context: Educational / CTF / Active Directory Lab Environment
#>

#Requires -RunAsAdministrator

param(
    [string]$SqlInstance          = "localhost\BADSQL",
    [SecureString]$SqlSaPassword  = $null,
    [string]$IisBasePath          = "C:\inetpub\SpringfieldBoxFactory",
    [string]$SiteName             = "SpringfieldBoxFactory",
    [string]$AnswerKeyRoot        = "C:\content",
    [string]$LiaisonGroupName     = "VND-Supplier-Liaisons",
    [switch]$SkipHttpSelfTest,
    [switch]$Force,
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"

$Database        = "NailInventoryDB"
$PurchasingPool  = "PurchasingAppPool"
$PortalPool      = "SupplierPortalAppPool"
$PurchasingVPath = "apps/purchasing"
$PortalVPath     = "suppliers"
$PurchasingDir   = Join-Path $IisBasePath "apps\purchasing"
$PortalDir       = Join-Path $IisBasePath "suppliers"

$LiaisonTitles          = @('Materials Handler', 'Production Associate')
$ProductionTitles       = @('Machine Operator', 'Corrugator Operator', 'Production Associate')
$InventoryControlTitles = @('Inventory Control Specialist')
$ReceivingTitles        = @('Receiving Clerk')
$ProductionLines        = @('Corrugator Line 1', 'Corrugator Line 2', 'Die Cutter 3', 'Folder-Gluer 2', 'Flexo Press 1', 'Crate & Pallet Shop')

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
Write-Log "  Phase 8: Purchasing app + Supplier Portal Deployment" "INFO"
Write-Log "  Educational / CTF / Lab Use Only" "WARNING"
Write-Log "=================================================================" "INFO"

# ==============================================================================
# 1. RESOLVE DOMAIN (AD is required: liaisons, staff, group)
# ==============================================================================

Write-Log "Resolving domain..." "STEP"
try {
    Import-Module ActiveDirectory -ErrorAction Stop
    $Domain = Get-ADDomain -ErrorAction Stop
} catch {
    Write-Log "Cannot query Active Directory (Import-Module ActiveDirectory / Get-ADDomain): $($_.Exception.Message). Phase 8 picks the vendor liaisons and staff from AD; run it on the DC or a host with RSAT and domain connectivity." "ERROR"
    exit 1
}
$DomainDN  = $Domain.DistinguishedName
$DomainDNS = $Domain.DNSRoot
$DomainNB  = $Domain.NetBIOSName
if (-not $DomainDN -or -not $DomainDNS -or -not $DomainNB) {
    Write-Log "Get-ADDomain returned an empty DistinguishedName ('$DomainDN'), DNSRoot ('$DomainDNS') or NetBIOSName ('$DomainNB')." "ERROR"
    exit 1
}
Write-Log "Domain: $DomainDNS | NetBIOS: $DomainNB" "SUCCESS"
$WebHostName = ("{0}.{1}" -f $env:COMPUTERNAME, $DomainDNS).ToLower()
$CurrentYear = Get-Date -Format "yyyy"

# ==============================================================================
# 2. SQL HELPERS (values always passed as parameters)
# ==============================================================================

function Get-SqlConnectionString {
    param([string]$Db)
    if ($SqlSaPassword) {
        $saPlain = [System.Net.NetworkCredential]::new('', $SqlSaPassword).Password
        return "Server=$SqlInstance;Database=$Db;User Id=sa;Password=$saPlain;Connection Timeout=15;"
    }
    return "Server=$SqlInstance;Database=$Db;Integrated Security=SSPI;Connection Timeout=15;"
}

function Add-SqlParameters {
    param($Command, [hashtable]$Parameters)
    if (-not $Parameters) { return }
    foreach ($k in $Parameters.Keys) {
        $v = $Parameters[$k]
        if ($v -is [System.Management.Automation.PSObject]) { $v = $v.psobject.BaseObject }
        if ($null -eq $v) { $v = [DBNull]::Value }
        [void]$Command.Parameters.AddWithValue($k, $v)
    }
}

# Throws on any SQL error. Use Invoke-Sql unless the caller handles the error itself.
function Invoke-SqlRaw {
    param([string]$Query, [string]$Db = "master", [hashtable]$Parameters = @{}, [switch]$ReturnReader)
    $conn = New-Object System.Data.SqlClient.SqlConnection (Get-SqlConnectionString -Db $Db)
    try {
        $conn.Open()
        $cmd = $conn.CreateCommand()
        $cmd.CommandText    = $Query
        $cmd.CommandTimeout = 120
        Add-SqlParameters -Command $cmd -Parameters $Parameters
        if ($ReturnReader) {
            $adapter = New-Object System.Data.SqlClient.SqlDataAdapter $cmd
            $table   = New-Object System.Data.DataTable
            $null    = $adapter.Fill($table)
            return , $table
        }
        return $cmd.ExecuteNonQuery()
    } finally {
        $conn.Close()
    }
}

# Any SQL failure is fatal: logs ERROR (instance, DB, auth mode, step, SQL message) and exits 1.
function Invoke-Sql {
    param([string]$Query, [string]$Db = $Database, [hashtable]$Parameters = @{}, [switch]$ReturnReader, [string]$StepName = "SQL query")
    $authMode = if ($SqlSaPassword) { "SQL auth (sa)" } else { "Windows auth (SSPI) as $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)" }
    try {
        $result = Invoke-SqlRaw -Query $Query -Db $Db -Parameters $Parameters -ReturnReader:$ReturnReader
        return , $result
    } catch {
        Write-Log "SQL step '$StepName' failed on '$SqlInstance' (DB=$Db, $authMode): $($_.Exception.Message)" "ERROR"
        exit 1
    }
}

# Runs several parameterized commands in ONE transaction (all or nothing). Each command is a hashtable
# @{ Sql = '...'; Params = @{...}; ExpectRows = N (optional, checked against ExecuteNonQuery) }.
function Invoke-SqlTransaction {
    param([object[]]$Commands, [string]$StepName, [string]$Db = $Database)
    $conn = New-Object System.Data.SqlClient.SqlConnection (Get-SqlConnectionString -Db $Db)
    $tx = $null
    $i = 0
    try {
        $conn.Open()
        $tx = $conn.BeginTransaction()
        foreach ($c in $Commands) {
            $i++
            $cmd = $conn.CreateCommand()
            $cmd.Transaction    = $tx
            $cmd.CommandText    = $c.Sql
            $cmd.CommandTimeout = 120
            Add-SqlParameters -Command $cmd -Parameters $c.Params
            $rows = $cmd.ExecuteNonQuery()
            if ($c.ContainsKey('ExpectRows') -and $rows -ne $c.ExpectRows) {
                throw "command $i of $($Commands.Count) changed $rows row(s), expected $($c.ExpectRows) - the data changed underneath this step"
            }
        }
        $tx.Commit()
    } catch {
        $msg = $_.Exception.Message
        if ($tx) {
            try { $tx.Rollback() } catch { Write-Log "Rollback after the failure below also failed: $($_.Exception.Message)" "WARNING" }
        }
        Write-Log "SQL step '$StepName' failed on '$SqlInstance' (DB=$Db) at command $i of $($Commands.Count); nothing from this step was saved: $msg" "ERROR"
        exit 1
    } finally {
        $conn.Close()
    }
}

function ConvertTo-LdapFilterValue([string]$s) {
    return ($s -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29' -replace "`0", '\00')
}

# Enabled AD users holding one of the titles (BlackTeam accounts never do business work).
function Get-EnabledUsersByTitle {
    param([string[]]$Titles)
    $or = ($Titles | ForEach-Object { "(title=$(ConvertTo-LdapFilterValue $_))" }) -join ''
    $filter = "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|$or))"
    try {
        $users = @(Get-ADUser -LDAPFilter $filter -Properties Title, Description, adminCount, DisplayName -ErrorAction Stop |
            Where-Object { $_.SamAccountName -notlike 'BlackTeam*' })
    } catch {
        Write-Log "AD query for enabled users titled '$($Titles -join "' / '")' failed: $($_.Exception.Message)" "ERROR"
        exit 1
    }
    return , $users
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

function Format-PoNumber([int]$PoId) { return ('PO-{0:D6}' -f $PoId) }

# ==============================================================================
# 3. VERIFY PREREQUISITES
# ==============================================================================

Write-Log "Verifying prerequisites..." "STEP"

$null = Invoke-Sql -Db "master" -Query "SELECT 1 AS ok" -ReturnReader -StepName "connectivity check (is the instance running? are the credentials right?)"
Write-Log "SQL connectivity confirmed: $SqlInstance" "SUCCESS"

$dbCheck = Invoke-Sql -Db "master" -ReturnReader -Query "SELECT COUNT(*) AS n FROM sys.databases WHERE name = @Name" -Parameters @{ '@Name' = $Database } -StepName "check whether $Database exists"
if ($dbCheck.Rows[0].n -eq 0) {
    Write-Log "$Database not found on $SqlInstance. BadSQL.ps1 creates it - run BadSQL.ps1 first." "ERROR"
    exit 1
}
$tables = Invoke-Sql -ReturnReader -Query "SELECT name FROM sys.tables WHERE schema_id = SCHEMA_ID('dbo') AND name IN ('NailTypes', 'Suppliers', 'Inventory', 'PurchaseOrders')" -StepName "check the BadSQL tables in $Database"
$haveTables = @($tables.Rows | ForEach-Object { [string]$_.name })
$missingTables = @('NailTypes', 'Suppliers', 'Inventory', 'PurchaseOrders' | Where-Object { $haveTables -notcontains $_ })
if ($missingTables.Count -gt 0) {
    Write-Log "$Database is missing table(s) $($missingTables -join ', ') (BadSQL.ps1 section 10 creates them). Re-run BadSQL.ps1." "ERROR"
    exit 1
}
$supplierRows = Invoke-Sql -ReturnReader -Query "SELECT SupplierID, SupplierName, Country, APIKey FROM dbo.Suppliers ORDER BY SupplierID" -StepName "read dbo.Suppliers"
if ($supplierRows.Rows.Count -eq 0) {
    Write-Log "dbo.Suppliers in $Database is empty - BadSQL.ps1 seeds five suppliers. Re-run BadSQL.ps1." "ERROR"
    exit 1
}
$invCount = Invoke-Sql -ReturnReader -Query "SELECT COUNT(*) AS n FROM dbo.Inventory" -StepName "count dbo.Inventory"
if ($invCount.Rows[0].n -eq 0) {
    Write-Log "dbo.Inventory in $Database is empty - BadSQL.ps1 seeds it. Re-run BadSQL.ps1." "ERROR"
    exit 1
}
Write-Log "$Database confirmed: $($supplierRows.Rows.Count) suppliers, $($invCount.Rows[0].n) inventory rows." "SUCCESS"

if (-not (Test-Path -LiteralPath $IisBasePath -PathType Container)) {
    Write-Log "IIS base path '$IisBasePath' not found. Run BadIIS.ps1 first." "ERROR"
    exit 1
}
$appsIndexPath = Join-Path $IisBasePath "apps\index.html"
if (-not (Test-Path -LiteralPath $appsIndexPath -PathType Leaf)) {
    Write-Log "Apps index not found at '$appsIndexPath'. BadSQL.ps1 creates it (section 18C) - run BadIIS.ps1, then BadSQL.ps1, then this phase." "ERROR"
    exit 1
}

foreach ($feat in @('Web-Asp-Net45', 'Web-Windows-Auth')) {
    try {
        $f = Get-WindowsFeature -Name $feat -ErrorAction Stop
    } catch {
        Write-Log "Get-WindowsFeature '$feat' failed: $($_.Exception.Message) (ServerManager module required - run on Windows Server)." "ERROR"
        exit 1
    }
    if (-not $f -or -not $f.Installed) {
        Write-Log "IIS feature '$feat' is not installed. Phase 3 (Deploy-HelpdeskSystem.ps1) installs ASP.NET 4.5 and Windows authentication - run it first, or Install-WindowsFeature $feat." "ERROR"
        exit 1
    }
}
try {
    Import-Module WebAdministration -ErrorAction Stop
} catch {
    Write-Log "Import-Module WebAdministration failed: $($_.Exception.Message) (Install-WindowsFeature Web-Scripting-Tools)." "ERROR"
    exit 1
}
if (-not (Test-Path "IIS:\Sites\$SiteName")) {
    Write-Log "IIS site '$SiteName' not found. Run BadIIS.ps1 first (or pass -SiteName)." "ERROR"
    exit 1
}
Write-Log "IIS site $SiteName, ASP.NET 4.5 and Windows authentication confirmed." "SUCCESS"

# Answer key folder: Invoke-BadderBlood creates C:\content\AnswerKey_yyyyMMdd_HHmmss; use the newest.
$answerKeyDir = $null
if (Test-Path -LiteralPath $AnswerKeyRoot -PathType Container) {
    $answerKeyDir = Get-ChildItem -LiteralPath $AnswerKeyRoot -Directory -ErrorAction Stop |
        Where-Object { $_.Name -match '^AnswerKey_\d{8}_\d{6}$' } | Sort-Object Name | Select-Object -Last 1
}
if (-not $answerKeyDir) {
    Write-Log "No answer-key folder '$AnswerKeyRoot\AnswerKey_yyyyMMdd_HHmmss' exists. Invoke-BadderBlood.ps1 creates it; run it first (or pass -AnswerKeyRoot). The planted weaknesses must be written to the answer key." "ERROR"
    exit 1
}
Write-Log "Answer key folder: $($answerKeyDir.FullName)" "SUCCESS"

# ==============================================================================
# 4. EXTEND NailInventoryDB (idempotent)
# ==============================================================================

Write-Log "Extending $Database for the purchasing apps..." "STEP"

$poColumns = [ordered]@{
    NailTypeID     = 'INT NULL'
    Quantity       = 'INT NULL'
    UnitCostUSD    = 'DECIMAL(10,4) NULL'
    CreatedBy      = 'NVARCHAR(50) NULL'
    ShippedBy      = 'NVARCHAR(50) NULL'
    ShippedDate    = 'DATETIME NULL'
    Carrier        = 'NVARCHAR(50) NULL'
    TrackingNumber = 'NVARCHAR(50) NULL'
    ReceivedBy     = 'NVARCHAR(50) NULL'
    ReceivedDate   = 'DATETIME NULL'
}
$existingCols = Invoke-Sql -ReturnReader -Query "SELECT name FROM sys.columns WHERE object_id = OBJECT_ID(N'dbo.PurchaseOrders')" -StepName "read dbo.PurchaseOrders columns"
$haveCols = @($existingCols.Rows | ForEach-Object { [string]$_.name })
foreach ($col in $poColumns.Keys) {
    if ($haveCols -contains $col) { continue }
    # Column names and types are constants of this script (DDL cannot take parameters).
    $null = Invoke-Sql -Query "IF COL_LENGTH(N'dbo.PurchaseOrders', N'$col') IS NULL ALTER TABLE dbo.PurchaseOrders ADD [$col] $($poColumns[$col]);" -StepName "add PurchaseOrders.$col"
    Write-Log "Added dbo.PurchaseOrders.$col ($($poColumns[$col]))" "SUCCESS"
}

$null = Invoke-Sql -StepName "add FK PurchaseOrders.NailTypeID -> NailTypes" -Query @"
IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name = N'FK_PurchaseOrders_NailTypes' AND parent_object_id = OBJECT_ID(N'dbo.PurchaseOrders'))
    ALTER TABLE dbo.PurchaseOrders WITH CHECK ADD CONSTRAINT FK_PurchaseOrders_NailTypes FOREIGN KEY (NailTypeID) REFERENCES dbo.NailTypes (NailTypeID);
"@
$null = Invoke-Sql -StepName "create index IX_PurchaseOrders_Item_Status" -Query @"
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_PurchaseOrders_Item_Status' AND object_id = OBJECT_ID(N'dbo.PurchaseOrders'))
    CREATE INDEX IX_PurchaseOrders_Item_Status ON dbo.PurchaseOrders (NailTypeID, SupplierID, Status);
"@

$null = Invoke-Sql -StepName "create dbo.PortalUsers" -Query @"
IF OBJECT_ID(N'dbo.PortalUsers', N'U') IS NULL
CREATE TABLE dbo.PortalUsers (
    Sam        NVARCHAR(50) NOT NULL CONSTRAINT PK_PortalUsers PRIMARY KEY,
    SupplierID INT          NOT NULL CONSTRAINT FK_PortalUsers_Suppliers REFERENCES dbo.Suppliers (SupplierID),
    Role       NVARCHAR(30) NOT NULL CONSTRAINT DF_PortalUsers_Role DEFAULT (N'VendorLiaison'),
    AddedDate  DATETIME     NOT NULL CONSTRAINT DF_PortalUsers_AddedDate DEFAULT (GETDATE())
);
"@

$null = Invoke-Sql -StepName "create dbo.StockMovements" -Query @"
IF OBJECT_ID(N'dbo.StockMovements', N'U') IS NULL
CREATE TABLE dbo.StockMovements (
    MovementID   INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_StockMovements PRIMARY KEY,
    NailTypeID   INT           NOT NULL CONSTRAINT FK_StockMovements_NailTypes REFERENCES dbo.NailTypes (NailTypeID),
    SupplierID   INT           NULL     CONSTRAINT FK_StockMovements_Suppliers REFERENCES dbo.Suppliers (SupplierID),
    Quantity     INT           NOT NULL,
    MovementType NVARCHAR(10)  NOT NULL CONSTRAINT CK_StockMovements_Type CHECK (MovementType IN (N'ISSUE', N'RECEIPT')),
    PerformedBy  NVARCHAR(50)  NOT NULL,
    [Timestamp]  DATETIME      NOT NULL CONSTRAINT DF_StockMovements_Timestamp DEFAULT (GETDATE()),
    Reference    NVARCHAR(100) NULL,
    CONSTRAINT CK_StockMovements_Sign CHECK ((MovementType = N'ISSUE' AND Quantity < 0) OR (MovementType = N'RECEIPT' AND Quantity > 0))
);
"@
Write-Log "Schema ready: PurchaseOrders line item + lifecycle columns, PortalUsers, StockMovements." "SUCCESS"

# Orders from the retired SQL-only simulation have no line item: they can never be shipped or received.
$closed = Invoke-Sql -ReturnReader -StepName "close legacy PENDING purchase orders without a line item" -Query @"
SET NOCOUNT ON;
UPDATE dbo.PurchaseOrders
SET Status = N'CANCELLED',
    Notes  = LEFT(ISNULL(Notes + N' ', N'') + N'[Closed at purchasing-portal go-live: no line item. Re-raise in /apps/purchasing if still needed.]', 500)
WHERE NailTypeID IS NULL AND Status = N'PENDING';
SELECT @@ROWCOUNT AS n;
"@
if ($closed.Rows[0].n -gt 0) {
    Write-Log "Closed $($closed.Rows[0].n) legacy PENDING purchase order(s) that have no line item (written by the retired SQL-only simulation) as CANCELLED. They stay readable in pos.aspx." "WARNING"
} else {
    Write-Log "No legacy PENDING purchase orders without a line item." "INFO"
}

# ==============================================================================
# 5. VENDOR LIAISONS (AD) + PortalUsers
# ==============================================================================

Write-Log "Appointing vendor liaisons (one per supplier)..." "STEP"

$portalRows = Invoke-Sql -ReturnReader -Query "SELECT Sam, SupplierID, Role, AddedDate FROM dbo.PortalUsers ORDER BY AddedDate, Sam" -StepName "read dbo.PortalUsers"
$portalSams = @{}
foreach ($r in $portalRows.Rows) { $portalSams[([string]$r.Sam).ToLower()] = [int]$r.SupplierID }

# Existing assignments are kept; they must still name a real AD user.
foreach ($r in $portalRows.Rows) {
    $sam = [string]$r.Sam
    $u = @(Get-ADUser -LDAPFilter "(sAMAccountName=$(ConvertTo-LdapFilterValue $sam))" -Properties Enabled -ErrorAction Stop)
    if ($u.Count -ne 1) {
        Write-Log "dbo.PortalUsers names '$sam' (SupplierID $($r.SupplierID)), which is not an AD user. Delete the row (DELETE FROM $Database.dbo.PortalUsers WHERE Sam = N'$sam') and re-run this script to appoint a new liaison." "ERROR"
        exit 1
    }
    if (-not $u[0].Enabled) {
        Write-Log "Existing portal user '$sam' (SupplierID $($r.SupplierID)) is DISABLED in AD - kept as assigned, but that supplier's orders will not ship until the account is enabled or the PortalUsers row is replaced." "WARNING"
    }
}

$suppliersWithLiaison = @{}
foreach ($r in $portalRows.Rows) { if ([string]$r.Role -eq 'VendorLiaison') { $suppliersWithLiaison[[int]$r.SupplierID] = $true } }
$needLiaison = @($supplierRows.Rows | Where-Object { -not $suppliersWithLiaison.ContainsKey([int]$_.SupplierID) })

if ($needLiaison.Count -gt 0) {
    $pool = Get-EnabledUsersByTitle -Titles $LiaisonTitles
    # Never overwrite a planted finding: skip users whose Description holds a password (BadderBlood's
    # "password in description" accounts) and protected accounts (adminCount=1 - not low-level staff).
    $eligible = @($pool | Where-Object {
        -not $portalSams.ContainsKey($_.SamAccountName.ToLower()) -and
        $_.adminCount -ne 1 -and
        -not ([string]$_.Description -match '(?i)pass|pwd')
    })
    if ($eligible.Count -lt $needLiaison.Count) {
        Write-Log "Need $($needLiaison.Count) new vendor liaison(s) but only $($eligible.Count) eligible user(s): enabled, titled '$($LiaisonTitles -join "' or '")', not already a portal user, adminCount not 1, no password in the Description ($($pool.Count) enabled user(s) hold those titles). Create more such users (BadderBlood CreateUsers) and re-run." "ERROR"
        exit 1
    }
    $picked = @($eligible | Get-Random -Count $needLiaison.Count)
    for ($i = 0; $i -lt $needLiaison.Count; $i++) {
        $s = $needLiaison[$i]
        $u = $picked[$i]
        $null = Invoke-Sql -StepName "add PortalUsers row for $($u.SamAccountName)" -Query "INSERT INTO dbo.PortalUsers (Sam, SupplierID, Role) VALUES (@Sam, @SupplierID, N'VendorLiaison');" `
            -Parameters @{ '@Sam' = $u.SamAccountName; '@SupplierID' = [int]$s.SupplierID }
        Write-Log "Appointed $($u.SamAccountName) ($($u.DisplayName), $($u.Title)) as vendor liaison for $($s.SupplierName) (SupplierID $($s.SupplierID))." "SUCCESS"
    }
} else {
    Write-Log "Every supplier already has a vendor liaison in dbo.PortalUsers - assignments kept." "INFO"
}

# The AD group, next to BadderBlood's groups: Production's Tier 2 Groups OU.
$groupOu = "OU=Groups,OU=PRD,OU=Tier 2,$DomainDN"
$group = Get-ADGroup -LDAPFilter "(sAMAccountName=$(ConvertTo-LdapFilterValue $LiaisonGroupName))" -Properties member -ErrorAction Stop
if (-not $group) {
    $ouOk = Get-ADOrganizationalUnit -LDAPFilter "(distinguishedName=$(ConvertTo-LdapFilterValue $groupOu))" -ErrorAction Stop
    if (-not $ouOk) {
        Write-Log "OU '$groupOu' does not exist - BadderBlood's CreateOUStructure.ps1 builds OU=Groups under every department in Tier 1/Tier 2. Run Invoke-BadderBlood.ps1 first." "ERROR"
        exit 1
    }
    try {
        New-ADGroup -Name $LiaisonGroupName -SamAccountName $LiaisonGroupName -Path $groupOu `
            -GroupCategory Security -GroupScope Global `
            -Description "Vendor liaisons: staff who manage a supplier's ordering as its contractor. Supplier Portal (/suppliers/) users." `
            -OtherAttributes @{ mail = "$($LiaisonGroupName.ToLower())@$DomainDNS"; adminDescription = 'BadderBlood' } -ErrorAction Stop
    } catch {
        Write-Log "New-ADGroup '$LiaisonGroupName' in '$groupOu' failed: $($_.Exception.Message)" "ERROR"
        exit 1
    }
    $group = Get-ADGroup -LDAPFilter "(sAMAccountName=$(ConvertTo-LdapFilterValue $LiaisonGroupName))" -Properties member -ErrorAction Stop
    if (-not $group) {
        Write-Log "Created group '$LiaisonGroupName' but cannot read it back from AD." "ERROR"
        exit 1
    }
    Write-Log "Created AD group $LiaisonGroupName in $groupOu" "SUCCESS"
} else {
    Write-Log "AD group $LiaisonGroupName exists: $($group.DistinguishedName)" "INFO"
}

# Every VendorLiaison row: Description and group membership (re-asserted on every run).
$portalRows = Invoke-Sql -ReturnReader -StepName "re-read dbo.PortalUsers" -Query @"
SELECT pu.Sam, pu.SupplierID, pu.Role, pu.AddedDate, s.SupplierName, s.Country
FROM dbo.PortalUsers pu JOIN dbo.Suppliers s ON s.SupplierID = pu.SupplierID
ORDER BY pu.SupplierID, pu.AddedDate, pu.Sam
"@
$memberDns = @{}
foreach ($m in @($group.member | Where-Object { $_ })) { $memberDns[([string]$m).ToLower()] = $true }
$Liaisons = New-Object System.Collections.Generic.List[object]
foreach ($r in $portalRows.Rows) {
    if ([string]$r.Role -ne 'VendorLiaison') { continue }
    $u = Get-ADUser -LDAPFilter "(sAMAccountName=$(ConvertTo-LdapFilterValue ([string]$r.Sam)))" -Properties Title, Description, DisplayName -ErrorAction Stop
    $title = [string]$u.Title
    if (-not $title) {
        Write-Log "Vendor liaison '$($r.Sam)' has no Title in AD; the liaison Description is '<Title>; vendor liaison (contractor) for <Supplier>'. Set the user's Title and re-run." "ERROR"
        exit 1
    }
    $desc = "$title; vendor liaison (contractor) for $($r.SupplierName)"
    if ([string]$u.Description -ne $desc) {
        try { Set-ADUser -Identity $u.DistinguishedName -Description $desc -ErrorAction Stop } catch {
            Write-Log "Set-ADUser -Description failed for $($u.SamAccountName): $($_.Exception.Message)" "ERROR"
            exit 1
        }
        Write-Log "Description of $($u.SamAccountName): '$desc'" "SUCCESS"
    }
    if (-not $memberDns.ContainsKey(([string]$u.DistinguishedName).ToLower())) {
        try { Add-ADGroupMember -Identity $group.DistinguishedName -Members $u.DistinguishedName -ErrorAction Stop } catch {
            Write-Log "Add-ADGroupMember $LiaisonGroupName <- $($u.SamAccountName) failed: $($_.Exception.Message)" "ERROR"
            exit 1
        }
        Write-Log "Added $($u.SamAccountName) to $LiaisonGroupName" "SUCCESS"
    }
    $Liaisons.Add([pscustomobject]@{
        Sam = $u.SamAccountName; DisplayName = $u.DisplayName; Title = $title
        SupplierID = [int]$r.SupplierID; SupplierName = [string]$r.SupplierName; Country = [string]$r.Country
    })
}
$liaisonSams = @{}
foreach ($l in $Liaisons) { $liaisonSams[$l.Sam.ToLower()] = $true }
$portalSamSet = @{}
foreach ($r in $portalRows.Rows) { $portalSamSet[([string]$r.Sam).ToLower()] = $true }
$groupNow = Get-ADGroup -Identity $group.DistinguishedName -Properties member -ErrorAction Stop
foreach ($m in @($groupNow.member | Where-Object { $_ })) {
    $mu = Get-ADObject -Identity $m -Properties sAMAccountName -ErrorAction Stop
    if ($mu.sAMAccountName -and -not $portalSamSet.ContainsKey(([string]$mu.sAMAccountName).ToLower())) {
        Write-Log "$LiaisonGroupName member '$($mu.sAMAccountName)' has no dbo.PortalUsers row: the Supplier Portal will answer 403 for them (left as is)." "WARNING"
    }
}
$liaisonBySupplier = @{}
foreach ($l in $Liaisons) { if (-not $liaisonBySupplier.ContainsKey($l.SupplierID)) { $liaisonBySupplier[$l.SupplierID] = $l } }
foreach ($s in $supplierRows.Rows) {
    if (-not $liaisonBySupplier.ContainsKey([int]$s.SupplierID)) {
        Write-Log "Supplier $($s.SupplierName) (SupplierID $($s.SupplierID)) has no VendorLiaison after the appointment step - its orders could never ship." "ERROR"
        exit 1
    }
}
Write-Log "$($Liaisons.Count) vendor liaison(s) in place for $($supplierRows.Rows.Count) supplier(s)." "SUCCESS"

# ==============================================================================
# 6. THE STAFF WHO DO PURCHASING (seed history + first-cycle draw-down)
# ==============================================================================

Write-Log "Finding inventory control, receiving and production staff in AD..." "STEP"
$icStaff   = Get-EnabledUsersByTitle -Titles $InventoryControlTitles
$rcvStaff  = Get-EnabledUsersByTitle -Titles $ReceivingTitles
$prodStaff = @((Get-EnabledUsersByTitle -Titles $ProductionTitles) | Where-Object { -not $liaisonSams.ContainsKey($_.SamAccountName.ToLower()) })
foreach ($need in @(
        @{ Name = 'inventory control specialists'; Titles = $InventoryControlTitles; Users = $icStaff },
        @{ Name = 'receiving clerks'; Titles = $ReceivingTitles; Users = $rcvStaff },
        @{ Name = 'production workers (excluding vendor liaisons)'; Titles = $ProductionTitles; Users = $prodStaff })) {
    if (@($need.Users).Count -eq 0) {
        Write-Log "No enabled $($need.Name) in AD (title '$($need.Titles -join "' / '")'). Invoke-SupplierSimulator.ps1 works as these people; run BadderBlood (CreateUsers) so the titles are staffed." "ERROR"
        exit 1
    }
    Write-Log "$(@($need.Users).Count) $($need.Name)" "SUCCESS"
}

# ==============================================================================
# 7. PURCHASE HISTORY (first run, or -Force)
# ==============================================================================

Write-Log "Seeding purchase order history..." "STEP"

if ($Force) {
    Write-Log "-Force: deleting purchase orders made through the apps (CreatedBy set) and all stock movements before re-seeding." "WARNING"
    Invoke-SqlTransaction -StepName "-Force: delete app purchase orders + stock movements" -Commands @(
        @{ Sql = "DELETE FROM dbo.StockMovements;"; Params = @{} },
        @{ Sql = "DELETE FROM dbo.PurchaseOrders WHERE CreatedBy IS NOT NULL;"; Params = @{} }
    )
}
$haveHistory = Invoke-Sql -ReturnReader -Query "SELECT COUNT(*) AS n FROM dbo.PurchaseOrders WHERE CreatedBy IS NOT NULL" -StepName "count app purchase orders"
if ($haveHistory.Rows[0].n -gt 0) {
    Write-Log "$($haveHistory.Rows[0].n) purchase order(s) made through the apps already exist - history not seeded again (-Force to re-seed)." "INFO"
} else {
    $items = Invoke-Sql -ReturnReader -StepName "read inventory items for the history" -Query @"
SELECT i.InventoryID, i.NailTypeID, i.SupplierID, ISNULL(i.ReorderPoint, 0) AS ReorderPoint, nt.TypeCode, nt.UnitCostUSD, s.SupplierName, s.Country
FROM dbo.Inventory i
JOIN dbo.NailTypes nt ON nt.NailTypeID = i.NailTypeID
JOIN dbo.Suppliers s  ON s.SupplierID  = i.SupplierID
WHERE ISNULL(nt.IsDiscontinued, 0) = 0 AND nt.UnitCostUSD IS NOT NULL
"@
    $now  = Get-Date
    $hist = New-Object System.Collections.Generic.List[object]
    foreach ($it in $items.Rows) {
        $liaison = $liaisonBySupplier[[int]$it.SupplierID]
        $rp = [int]$it.ReorderPoint
        foreach ($d in @(7..90 | Get-Random -Count (Get-Random -Minimum 2 -Maximum 5))) {
            $ordered  = $now.Date.AddDays(-$d).AddHours((Get-Random -Minimum 7 -Maximum 16)).AddMinutes((Get-Random -Minimum 0 -Maximum 60))
            $shipped  = $ordered.Date.AddDays((Get-Random -Minimum 1 -Maximum 3)).AddHours((Get-Random -Minimum 8 -Maximum 17)).AddMinutes((Get-Random -Minimum 0 -Maximum 60))
            $received = $shipped.Date.AddDays((Get-Random -Minimum 1 -Maximum 4)).AddHours((Get-Random -Minimum 7 -Maximum 15)).AddMinutes((Get-Random -Minimum 0 -Maximum 60))
            $qty  = [int]([Math]::Max(500, [Math]::Ceiling(($rp * (Get-Random -Minimum 1.5 -Maximum 2.5)) / 500.0) * 500))
            $cost = [decimal]$it.UnitCostUSD
            $ship = New-Shipment -Country ([string]$it.Country)
            $hist.Add([pscustomobject]@{
                OrderDate = $ordered; ShippedDate = $shipped; ReceivedDate = $received; ExpectedDate = $ordered.Date.AddDays(5)
                SupplierID = [int]$it.SupplierID; NailTypeID = [int]$it.NailTypeID; Quantity = $qty; UnitCostUSD = $cost
                TotalUSD = [Math]::Round([decimal]$qty * $cost, 2)
                CreatedBy = ($icStaff | Get-Random).SamAccountName; ShippedBy = $liaison.Sam; ReceivedBy = ($rcvStaff | Get-Random).SamAccountName
                Carrier = $ship.Carrier; TrackingNumber = $ship.TrackingNumber
                Notes = "Reorder: $($it.TypeCode) below reorder point ($rp)"
            })
        }
    }
    $insertPo = @"
INSERT INTO dbo.PurchaseOrders (SupplierID, NailTypeID, Quantity, UnitCostUSD, TotalUSD, OrderDate, ExpectedDate, Status,
                                CreatedBy, ShippedBy, ShippedDate, Carrier, TrackingNumber, ReceivedBy, ReceivedDate, Notes)
VALUES (@SupplierID, @NailTypeID, @Quantity, @UnitCostUSD, @TotalUSD, @OrderDate, @ExpectedDate, N'RECEIVED',
        @CreatedBy, @ShippedBy, @ShippedDate, @Carrier, @TrackingNumber, @ReceivedBy, @ReceivedDate, @Notes);
DECLARE @POID INT = CAST(SCOPE_IDENTITY() AS INT);
INSERT INTO dbo.StockMovements (NailTypeID, SupplierID, Quantity, MovementType, PerformedBy, [Timestamp], Reference)
VALUES (@NailTypeID, @SupplierID, @Quantity, N'RECEIPT', @ReceivedBy, @ReceivedDate, N'PO-' + RIGHT(N'000000' + CAST(@POID AS NVARCHAR(10)), 6));
"@
    $cmds = @($hist | Sort-Object OrderDate | ForEach-Object {
        @{ Sql = $insertPo; ExpectRows = 2; Params = @{
            '@SupplierID' = $_.SupplierID; '@NailTypeID' = $_.NailTypeID; '@Quantity' = $_.Quantity
            '@UnitCostUSD' = $_.UnitCostUSD; '@TotalUSD' = $_.TotalUSD; '@OrderDate' = $_.OrderDate; '@ExpectedDate' = $_.ExpectedDate
            '@CreatedBy' = $_.CreatedBy; '@ShippedBy' = $_.ShippedBy; '@ShippedDate' = $_.ShippedDate
            '@Carrier' = $_.Carrier; '@TrackingNumber' = $_.TrackingNumber; '@ReceivedBy' = $_.ReceivedBy
            '@ReceivedDate' = $_.ReceivedDate; '@Notes' = $_.Notes } }
    })
    if ($cmds.Count -eq 0) {
        Write-Log "No orderable inventory items (all discontinued or without a unit cost) - nothing to seed, and nothing the supplier simulation could order. Check NailTypes/Inventory in $Database." "ERROR"
        exit 1
    }
    Invoke-SqlTransaction -StepName "seed purchase order history" -Commands $cmds
    Write-Log "Seeded $($cmds.Count) RECEIVED purchase orders (last 90 days) with their RECEIPT stock movements, credited to inventory control, the suppliers' liaisons and receiving." "SUCCESS"
}

# ==============================================================================
# 8. FIRST-CYCLE WORK: something below its reorder point
# ==============================================================================

Write-Log "Checking that something is below its reorder point..." "STEP"
$below = Invoke-Sql -ReturnReader -StepName "count items below reorder point" -Query @"
SELECT COUNT(*) AS n FROM dbo.Inventory i JOIN dbo.NailTypes nt ON nt.NailTypeID = i.NailTypeID
WHERE ISNULL(nt.IsDiscontinued, 0) = 0 AND ISNULL(i.QuantityOnHand, 0) < ISNULL(i.ReorderPoint, 0)
"@
if ($below.Rows[0].n -gt 0) {
    Write-Log "$($below.Rows[0].n) item(s) already below their reorder point - stock left as is." "INFO"
} else {
    $cands = Invoke-Sql -ReturnReader -StepName "read items that can be drawn down" -Query @"
SELECT i.InventoryID, i.NailTypeID, i.SupplierID, i.QuantityOnHand, i.ReorderPoint, nt.TypeCode, s.SupplierName
FROM dbo.Inventory i
JOIN dbo.NailTypes nt ON nt.NailTypeID = i.NailTypeID
JOIN dbo.Suppliers s  ON s.SupplierID  = i.SupplierID
WHERE ISNULL(nt.IsDiscontinued, 0) = 0 AND nt.UnitCostUSD IS NOT NULL AND i.ReorderPoint > 0 AND i.QuantityOnHand >= i.ReorderPoint
  AND NOT EXISTS (SELECT 1 FROM dbo.PurchaseOrders po WHERE po.NailTypeID = i.NailTypeID AND po.SupplierID = i.SupplierID AND po.Status IN (N'PENDING', N'SHIPPED'))
"@
    if ($cands.Rows.Count -eq 0) {
        Write-Log "No item is below its reorder point and none can be drawn down (every orderable item already has an open PO, or none has a reorder point). Check dbo.Inventory in $Database." "ERROR"
        exit 1
    }
    $pick = @($cands.Rows | Get-Random -Count ([Math]::Min(2, $cands.Rows.Count)))
    $cmds = @()
    $notes = @()
    foreach ($row in $pick) {
        $old = [int]$row.QuantityOnHand
        $rp  = [int]$row.ReorderPoint
        $new = [int]([Math]::Floor(($rp * (Get-Random -Minimum 0.55 -Maximum 0.85)) / 50.0) * 50)
        $worker = $prodStaff | Get-Random
        $when = (Get-Date).AddMinutes(-(Get-Random -Minimum 15 -Maximum 61))
        $ref = "WO-$($when.ToString('yyMMdd'))-$(Get-Random -Minimum 1000 -Maximum 10000) $($ProductionLines | Get-Random)"
        $cmds += @{ Sql = "UPDATE dbo.Inventory SET QuantityOnHand = @New WHERE InventoryID = @InventoryID AND QuantityOnHand = @Old;"; ExpectRows = 1
                    Params = @{ '@New' = $new; '@Old' = $old; '@InventoryID' = [int]$row.InventoryID } }
        $cmds += @{ Sql = "INSERT INTO dbo.StockMovements (NailTypeID, SupplierID, Quantity, MovementType, PerformedBy, [Timestamp], Reference) VALUES (@NailTypeID, @SupplierID, @Quantity, N'ISSUE', @PerformedBy, @When, @Reference);"; ExpectRows = 1
                    Params = @{ '@NailTypeID' = [int]$row.NailTypeID; '@SupplierID' = [int]$row.SupplierID; '@Quantity' = ($new - $old)
                                '@PerformedBy' = $worker.SamAccountName; '@When' = $when; '@Reference' = $ref } }
        $notes += "$($row.TypeCode) from $($row.SupplierName): $old -> $new on hand (reorder point $rp), issued to production by $($worker.SamAccountName)"
    }
    Invoke-SqlTransaction -StepName "draw down items below their reorder point" -Commands $cmds
    foreach ($n in $notes) { Write-Log "Drew down $n - so the first supplier-simulator cycles have something to reorder." "WARNING" }
}

# ==============================================================================
# 9. WEB FILES
# ==============================================================================

Write-Log "Writing the purchasing and supplier portal files..." "STEP"

foreach ($dir in @($PurchasingDir, (Join-Path $PurchasingDir 'api'), $PortalDir, (Join-Path $PortalDir 'api'))) {
    if (-not (Test-Path -LiteralPath $dir)) {
        try { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null } catch {
            Write-Log "Cannot create '$dir': $($_.Exception.Message)" "ERROR"
            exit 1
        }
        Write-Log "Created: $dir" "INFO"
    }
}

$appConnStr = "Server=$SqlInstance;Database=$Database;Integrated Security=SSPI;Connection Timeout=10;Application Name=SBF Purchasing"
$portalConnStr = "Server=$SqlInstance;Database=$Database;Integrated Security=SSPI;Connection Timeout=10;Application Name=SBF Supplier Portal"

# ---- Page header: directives shared by every page ------------------------------------------------
$aspxHeader = @'
<%@ Page Language="C#" EnableViewState="false" EnableSessionState="false" %>
<%@ Assembly Name="System.Web.Extensions, Version=4.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" %>
<%@ Import Namespace="System.Collections.Generic" %>
<%@ Import Namespace="System.Data" %>
<%@ Import Namespace="System.Data.SqlClient" %>
<%@ Import Namespace="System.Globalization" %>
<%@ Import Namespace="System.IO" %>
<%@ Import Namespace="System.Web.Script.Serialization" %>
'@

# ---- C# shared by every page (C# 5: the ASP.NET 4.x in-box compiler) -----------------------------
$commonCs = @'
    // ---- Shared helpers (identical in every page of this app) ----
    private static readonly string ConnStr = @"__CONNSTR__";

    private static JavaScriptSerializer NewSerializer() {
        JavaScriptSerializer js = new JavaScriptSerializer();
        js.MaxJsonLength = 8 * 1024 * 1024;
        return js;
    }

    private static Dictionary<string, object> Obj() { return new Dictionary<string, object>(); }

    // sAMAccountName of the authenticated Windows user (DOMAIN\sam -> sam). Who did something is
    // always taken from here, never from the request.
    private string CallerSam() {
        if (Context.User == null || Context.User.Identity == null || !Context.User.Identity.IsAuthenticated) return null;
        string name = Context.User.Identity.Name ?? "";
        int slash = name.IndexOf('\\');
        string sam = slash >= 0 ? name.Substring(slash + 1) : name;
        return sam.Length == 0 ? null : sam;
    }

    private void WriteJson(int status, object payload) {
        Response.Clear();
        Response.TrySkipIisCustomErrors = true;
        Response.StatusCode = status;
        Response.ContentType = "application/json";
        Response.ContentEncoding = Encoding.UTF8;
        Response.Cache.SetCacheability(HttpCacheability.NoCache);
        Response.Write(NewSerializer().Serialize(payload));
    }

    private void Fail(int status, string message) {
        Dictionary<string, object> d = Obj();
        d["success"] = false;
        d["error"] = message;
        WriteJson(status, d);
    }

    private bool RequireGet() {
        if (string.Equals(Request.HttpMethod, "GET", StringComparison.OrdinalIgnoreCase)) return true;
        Response.AppendHeader("Allow", "GET");
        Fail(405, "Method not allowed: use GET.");
        return false;
    }

    // Reads a JSON object body (POST, Content-Type application/json, at most 64 KB). Keys are
    // case-insensitive. Returns null after writing the error response.
    private Dictionary<string, object> ReadJsonBody() {
        if (!string.Equals(Request.HttpMethod, "POST", StringComparison.OrdinalIgnoreCase)) {
            Response.AppendHeader("Allow", "POST");
            Fail(405, "Method not allowed: use POST with a JSON body.");
            return null;
        }
        string contentType = Request.ContentType ?? "";
        if (!contentType.StartsWith("application/json", StringComparison.OrdinalIgnoreCase)) {
            Fail(415, "Content-Type must be application/json.");
            return null;
        }
        if (Request.ContentLength > 65536) {
            Fail(413, "Request body is larger than 64 KB.");
            return null;
        }
        string body;
        using (StreamReader reader = new StreamReader(Request.InputStream, Encoding.UTF8)) {
            body = reader.ReadToEnd();
        }
        if (string.IsNullOrWhiteSpace(body)) {
            Fail(400, "Empty request body: a JSON object is required.");
            return null;
        }
        object parsed;
        try {
            parsed = NewSerializer().DeserializeObject(body);
        } catch (Exception ex) {
            Fail(400, "Request body is not valid JSON: " + ex.Message);
            return null;
        }
        Dictionary<string, object> obj = parsed as Dictionary<string, object>;
        if (obj == null) {
            Fail(400, "Request body must be a JSON object.");
            return null;
        }
        Dictionary<string, object> result = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        foreach (KeyValuePair<string, object> kv in obj) result[kv.Key] = kv.Value;
        return result;
    }

    // Whole number from a JSON number without a fraction, or a string of digits.
    private static bool TryGetInt(Dictionary<string, object> d, string key, out int value) {
        value = 0;
        object o;
        if (d == null || !d.TryGetValue(key, out o) || o == null) return false;
        if (o is int) { value = (int)o; return true; }
        if (o is long) {
            long l = (long)o;
            if (l < int.MinValue || l > int.MaxValue) return false;
            value = (int)l; return true;
        }
        if (o is decimal) {
            decimal m = (decimal)o;
            if (m != decimal.Truncate(m) || m < int.MinValue || m > int.MaxValue) return false;
            value = (int)m; return true;
        }
        if (o is double) {
            double x = (double)o;
            if (x != Math.Floor(x) || x < int.MinValue || x > int.MaxValue) return false;
            value = (int)x; return true;
        }
        string s = o as string;
        if (s != null) return int.TryParse(s.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out value);
        return false;
    }

    // Optional text field: value = null when absent or JSON null; returns false when present but not text.
    private static bool TryGetString(Dictionary<string, object> d, string key, out string value) {
        value = null;
        object o;
        if (d == null || !d.TryGetValue(key, out o) || o == null) return true;
        string s = o as string;
        if (s == null) return false;
        value = s.Trim();
        return true;
    }

    private static bool HasValue(Dictionary<string, object> d, string key) {
        object o;
        return d != null && d.TryGetValue(key, out o) && o != null;
    }

    // Optional ?name= whole number from the query string. Returns false (after writing a 400) when present but invalid.
    private bool TryGetQueryInt(string name, int min, int max, ref int value) {
        string text = Request.QueryString[name];
        if (string.IsNullOrEmpty(text)) return true;
        int parsed;
        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out parsed) || parsed < min || parsed > max) {
            Fail(400, name + " must be a whole number from " + min + " to " + max + ".");
            return false;
        }
        value = parsed;
        return true;
    }

    private static void AddParam(SqlCommand cmd, string name, SqlDbType type, object value) {
        cmd.Parameters.Add(name, type).Value = value ?? DBNull.Value;
    }

    private static void AddParam(SqlCommand cmd, string name, SqlDbType type, int size, object value) {
        cmd.Parameters.Add(name, type, size).Value = value ?? DBNull.Value;
    }

    private static object Nz(object o) { return (o == null || o is DBNull) ? null : o; }

    private static string IsoDateTime(object o) {
        if (o == null || o is DBNull) return null;
        return ((DateTime)o).ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture);
    }

    private static string IsoDate(object o) {
        if (o == null || o is DBNull) return null;
        return ((DateTime)o).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    }

    private static string ShowDateTime(object o) {
        if (o == null || o is DBNull) return "";
        return ((DateTime)o).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
    }

    private static string PoNumber(int poId) { return "PO-" + poId.ToString("D6", CultureInfo.InvariantCulture); }

    private static string H(object o) {
        if (o == null || o is DBNull) return "";
        return HttpUtility.HtmlEncode(Convert.ToString(o, CultureInfo.InvariantCulture));
    }

    private static string Int0(object o) {
        if (o == null || o is DBNull) return "";
        return Convert.ToInt32(o, CultureInfo.InvariantCulture).ToString("N0", CultureInfo.InvariantCulture);
    }

    private static string Money(object o) {
        if (o == null || o is DBNull) return "";
        return "$" + Convert.ToDecimal(o, CultureInfo.InvariantCulture).ToString("N2", CultureInfo.InvariantCulture);
    }

    private static string UnitCost(object o) {
        if (o == null || o is DBNull) return "";
        return "$" + Convert.ToDecimal(o, CultureInfo.InvariantCulture).ToString("0.0000", CultureInfo.InvariantCulture);
    }

    private static string StatusBadge(object status) {
        string s = H(status);
        return "<span class=\"badge st-" + s + "\">" + s + "</span>";
    }

    // Purchase order columns shared by the list endpoints and pages.
    private const string PoColumns = @"
       po.POID, po.SupplierID, s.SupplierName, po.NailTypeID, nt.TypeCode, nt.Description AS NailDescription,
       po.Quantity, po.UnitCostUSD, po.TotalUSD, po.Status, po.OrderDate, po.ExpectedDate,
       po.ApprovedBy, po.CreatedBy, po.ShippedBy, po.ShippedDate, po.Carrier, po.TrackingNumber,
       po.ReceivedBy, po.ReceivedDate, po.Notes,
       DATEDIFF(MINUTE, po.OrderDate, GETDATE())   AS MinutesSinceOrdered,
       DATEDIFF(MINUTE, po.ShippedDate, GETDATE()) AS MinutesSinceShipped ";

    private const string PoFrom = @"
FROM dbo.PurchaseOrders po
LEFT JOIN dbo.Suppliers s  ON s.SupplierID  = po.SupplierID
LEFT JOIN dbo.NailTypes nt ON nt.NailTypeID = po.NailTypeID ";

    private static Dictionary<string, object> PoToJson(SqlDataReader r) {
        Dictionary<string, object> d = Obj();
        int poId = Convert.ToInt32(r["POID"], CultureInfo.InvariantCulture);
        d["poId"] = poId;
        d["poNumber"] = PoNumber(poId);
        d["supplierId"] = Nz(r["SupplierID"]);
        d["supplierName"] = Nz(r["SupplierName"]);
        d["nailTypeId"] = Nz(r["NailTypeID"]);
        d["typeCode"] = Nz(r["TypeCode"]);
        d["description"] = Nz(r["NailDescription"]);
        d["quantity"] = Nz(r["Quantity"]);
        d["unitCostUsd"] = Nz(r["UnitCostUSD"]);
        d["totalUsd"] = Nz(r["TotalUSD"]);
        d["status"] = Nz(r["Status"]);
        d["orderDate"] = IsoDateTime(r["OrderDate"]);
        d["expectedDate"] = IsoDate(r["ExpectedDate"]);
        d["approvedBy"] = Nz(r["ApprovedBy"]);
        d["createdBy"] = Nz(r["CreatedBy"]);
        d["shippedBy"] = Nz(r["ShippedBy"]);
        d["shippedDate"] = IsoDateTime(r["ShippedDate"]);
        d["carrier"] = Nz(r["Carrier"]);
        d["trackingNumber"] = Nz(r["TrackingNumber"]);
        d["receivedBy"] = Nz(r["ReceivedBy"]);
        d["receivedDate"] = IsoDateTime(r["ReceivedDate"]);
        d["notes"] = Nz(r["Notes"]);
        d["minutesSinceOrdered"] = Nz(r["MinutesSinceOrdered"]);
        d["minutesSinceShipped"] = Nz(r["MinutesSinceShipped"]);
        d["hasLineItem"] = !(r["NailTypeID"] is DBNull) && !(r["Quantity"] is DBNull);
        return d;
    }
'@

# ---- C# for the purchasing app only ---------------------------------------------------------------
$purchasingCs = @'
    // ---- Purchasing helpers ----
    private const string InventorySelect = @"
SELECT i.InventoryID, i.NailTypeID, nt.TypeCode, nt.Description, nt.Material, nt.UnitCostUSD,
       CAST(ISNULL(nt.IsDiscontinued, 0) AS bit) AS IsDiscontinued,
       i.SupplierID, s.SupplierName,
       ISNULL(i.QuantityOnHand, 0) AS QuantityOnHand, ISNULL(i.ReorderPoint, 0) AS ReorderPoint,
       i.WarehouseZone, i.LastAuditDate, i.LastAuditBy,
       op.POID AS OpenPOID, op.Status AS OpenPOStatus, op.Quantity AS OpenPOQuantity
FROM dbo.Inventory i
JOIN dbo.NailTypes nt ON nt.NailTypeID = i.NailTypeID
JOIN dbo.Suppliers s  ON s.SupplierID  = i.SupplierID
OUTER APPLY (SELECT TOP (1) po.POID, po.Status, po.Quantity
             FROM dbo.PurchaseOrders po
             WHERE po.NailTypeID = i.NailTypeID AND po.SupplierID = i.SupplierID
               AND po.Status IN (N'PENDING', N'SHIPPED')
             ORDER BY po.POID DESC) op
ORDER BY nt.TypeCode, s.SupplierName;";

    // Order up to three times the reorder point, in cases of 500.
    private static int SuggestedOrderQty(int onHand, int reorderPoint) {
        int target = 3 * reorderPoint - onHand;
        int cases = (int)Math.Ceiling(target / 500.0);
        return Math.Max(500, cases * 500);
    }

    private static Dictionary<string, object> InventoryToJson(SqlDataReader r) {
        Dictionary<string, object> d = Obj();
        int onHand = Convert.ToInt32(r["QuantityOnHand"], CultureInfo.InvariantCulture);
        int reorder = Convert.ToInt32(r["ReorderPoint"], CultureInfo.InvariantCulture);
        d["inventoryId"] = Nz(r["InventoryID"]);
        d["nailTypeId"] = Nz(r["NailTypeID"]);
        d["typeCode"] = Nz(r["TypeCode"]);
        d["description"] = Nz(r["Description"]);
        d["material"] = Nz(r["Material"]);
        d["unitCostUsd"] = Nz(r["UnitCostUSD"]);
        d["discontinued"] = Convert.ToBoolean(r["IsDiscontinued"], CultureInfo.InvariantCulture);
        d["supplierId"] = Nz(r["SupplierID"]);
        d["supplierName"] = Nz(r["SupplierName"]);
        d["onHand"] = onHand;
        d["reorderPoint"] = reorder;
        d["belowReorder"] = onHand < reorder;
        d["suggestedOrderQty"] = SuggestedOrderQty(onHand, reorder);
        d["warehouseZone"] = Nz(r["WarehouseZone"]);
        d["lastAuditDate"] = IsoDate(r["LastAuditDate"]);
        d["lastAuditBy"] = Nz(r["LastAuditBy"]);
        if (r["OpenPOID"] is DBNull) {
            d["openPo"] = null;
        } else {
            int openId = Convert.ToInt32(r["OpenPOID"], CultureInfo.InvariantCulture);
            Dictionary<string, object> op = Obj();
            op["poId"] = openId;
            op["poNumber"] = PoNumber(openId);
            op["status"] = Nz(r["OpenPOStatus"]);
            op["quantity"] = Nz(r["OpenPOQuantity"]);
            d["openPo"] = op;
        }
        return d;
    }

    // One purchase order as a table row (index.aspx open orders, pos.aspx).
    private static string PoRowHtml(SqlDataReader r) {
        int poId = Convert.ToInt32(r["POID"], CultureInfo.InvariantCulture);
        string status = Convert.ToString(r["Status"], CultureInfo.InvariantCulture);
        bool hasLine = !(r["NailTypeID"] is DBNull) && !(r["Quantity"] is DBNull);
        StringBuilder sb = new StringBuilder();
        sb.Append("<tr><td><strong>").Append(H(PoNumber(poId))).Append("</strong></td>");
        sb.Append("<td>").Append(H(r["SupplierName"])).Append("</td>");
        if (hasLine) {
            sb.Append("<td>").Append(H(r["TypeCode"])).Append("<br><span class=\"muted\">").Append(H(r["NailDescription"])).Append("</span></td>");
        } else {
            sb.Append("<td><span class=\"muted\">no line item (legacy)</span></td>");
        }
        sb.Append("<td class=\"num\">").Append(Int0(r["Quantity"])).Append("</td>");
        sb.Append("<td class=\"num\">").Append(UnitCost(r["UnitCostUSD"])).Append("</td>");
        sb.Append("<td class=\"num\">").Append(Money(r["TotalUSD"])).Append("</td>");
        sb.Append("<td>").Append(StatusBadge(r["Status"])).Append("</td>");
        sb.Append("<td>").Append(H(ShowDateTime(r["OrderDate"]))).Append("<br><span class=\"muted\">");
        if (!(r["CreatedBy"] is DBNull)) sb.Append(H(r["CreatedBy"]));
        else if (!(r["ApprovedBy"] is DBNull)) sb.Append(H(r["ApprovedBy"])).Append(" (legacy)");
        sb.Append("</span></td>");
        sb.Append("<td>");
        if (!(r["ShippedDate"] is DBNull)) {
            sb.Append(H(ShowDateTime(r["ShippedDate"]))).Append("<br><span class=\"muted\">").Append(H(r["ShippedBy"]))
              .Append(" - ").Append(H(r["Carrier"])).Append(" ").Append(H(r["TrackingNumber"])).Append("</span>");
        }
        sb.Append("</td><td>");
        if (!(r["ReceivedDate"] is DBNull)) {
            sb.Append(H(ShowDateTime(r["ReceivedDate"]))).Append("<br><span class=\"muted\">").Append(H(r["ReceivedBy"])).Append("</span>");
        } else if (status == "SHIPPED" && hasLine) {
            string label = PoNumber(poId) + " (" + Convert.ToString(r["Quantity"], CultureInfo.InvariantCulture) + " x " +
                           Convert.ToString(r["TypeCode"], CultureInfo.InvariantCulture) + ")";
            sb.Append("<button class=\"btn\" data-po=\"").Append(poId.ToString(CultureInfo.InvariantCulture))
              .Append("\" data-label=\"").Append(H(label)).Append("\" onclick=\"receivePo(this)\">Receive</button>");
        }
        sb.Append("</td></tr>");
        return sb.ToString();
    }
'@

# ---- C# for the supplier portal only ----------------------------------------------------------------
$portalCs = @'
    // ---- Supplier portal helpers ----
    private class PortalCaller {
        public string Sam;
        public int SupplierId;
        public string SupplierName;
        public string Role;
    }

    // The caller's portal registration (dbo.PortalUsers), or null when they have none.
    private static PortalCaller LookupPortalUser(SqlConnection conn, string sam) {
        using (SqlCommand cmd = new SqlCommand(@"
SELECT pu.Sam, pu.SupplierID, s.SupplierName, pu.Role
FROM dbo.PortalUsers pu JOIN dbo.Suppliers s ON s.SupplierID = pu.SupplierID
WHERE pu.Sam = @Sam;", conn)) {
            AddParam(cmd, "@Sam", SqlDbType.NVarChar, 50, sam);
            using (SqlDataReader r = cmd.ExecuteReader()) {
                if (!r.Read()) return null;
                PortalCaller c = new PortalCaller();
                c.Sam = Convert.ToString(r["Sam"], CultureInfo.InvariantCulture);
                c.SupplierId = Convert.ToInt32(r["SupplierID"], CultureInfo.InvariantCulture);
                c.SupplierName = Convert.ToString(r["SupplierName"], CultureInfo.InvariantCulture);
                c.Role = Convert.ToString(r["Role"], CultureInfo.InvariantCulture);
                return c;
            }
        }
    }

    private static string DeniedMessage(string sam) {
        return "Access denied: " + sam + " is not registered as a supplier contact in the Springfield Box Factory " +
               "Supplier Portal. Ask Springfield Box Factory Purchasing to register your account for your supplier.";
    }
'@

# ---- CSS shared by both apps ----------------------------------------------------------------------
$css = @'
        .container { max-width: 1200px; margin: 20px auto; padding: 0 16px; }
        .who { color: #5c4033; font-size: 13px; text-align: right; margin: 0 0 10px; }
        .stats { display: flex; flex-wrap: wrap; gap: 16px; background: #f4ede0; border: 1px solid #d2b48c; border-radius: 4px; padding: 12px 18px; margin-bottom: 18px; }
        .stat { text-align: center; min-width: 110px; }
        .stat .n { font-size: 1.8em; font-weight: bold; color: #5c4033; }
        .stat .l { font-size: 12px; color: #666; }
        table.grid { width: 100%; border-collapse: collapse; font-size: 13px; margin: 8px 0 24px; }
        table.grid th { background: #5c4033; color: #fff; padding: 8px 10px; text-align: left; }
        table.grid td { padding: 7px 10px; border-bottom: 1px solid #e0d0b8; vertical-align: top; }
        table.grid tr:hover td { background: #f5f0e0; }
        table.grid .num { text-align: right; white-space: nowrap; }
        tr.low td { background: #fde2e2; }
        tr.low td.onhand { color: #8b0000; font-weight: bold; }
        .badge { display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: bold; background: #eee; color: #555; }
        .st-PENDING { background: #fff3cd; color: #856404; }
        .st-SHIPPED { background: #d1ecf1; color: #0c5460; }
        .st-RECEIVED { background: #d4edda; color: #155724; }
        .st-DELIVERED { background: #e2e3f3; color: #383d7c; }
        .st-ISSUE { background: #fde2e2; color: #8b0000; }
        .st-RECEIPT { background: #d4edda; color: #155724; }
        .btn { padding: 4px 10px; background: #5c4033; color: #fff; border: none; border-radius: 3px; cursor: pointer; font-size: 12px; }
        .btn:hover { background: #8b5a2b; }
        .btn:disabled { background: #aaa; cursor: default; }
        .err { background: #f8d7da; border-left: 5px solid #8b0000; padding: 10px 15px; margin-bottom: 15px; }
        .note { background: #d4e8f5; border-left: 5px solid #1a73a7; padding: 10px 15px; margin-bottom: 15px; font-size: 13px; }
        .muted { color: #888; font-size: 12px; }
        .filters { margin: 6px 0 4px; font-size: 13px; }
        .filters a { margin-right: 12px; }
        .filters a.on { font-weight: bold; text-decoration: underline; }
        input.tracking { width: 150px; padding: 3px 6px; }
        select.carrier { padding: 3px; }
'@

# ---- JS for the purchasing pages ------------------------------------------------------------------
$purchasingJs = @'
function postJson(url, payload, done, failed) {
    var x = new XMLHttpRequest();
    x.open('POST', url, true);
    x.setRequestHeader('Content-Type', 'application/json');
    x.onreadystatechange = function () {
        if (x.readyState !== 4) { return; }
        var d = null;
        try { d = JSON.parse(x.responseText); } catch (e) { d = null; }
        if (x.status >= 200 && x.status < 300 && d && d.success) { done(d); return; }
        alert('Request failed (HTTP ' + x.status + '): ' + ((d && d.error) ? d.error : x.responseText));
        if (failed) { failed(); }
    };
    x.send(JSON.stringify(payload));
}
function raisePo(btn) {
    var q = prompt('Order quantity for ' + btn.getAttribute('data-label') + ':', btn.getAttribute('data-qty'));
    if (q === null) { return; }
    var qty = parseInt(q, 10);
    if (!(qty > 0)) { alert('Enter a whole number greater than 0.'); return; }
    btn.disabled = true;
    postJson('/apps/purchasing/api/createpo.aspx', {
        nailTypeId: parseInt(btn.getAttribute('data-nail-type'), 10),
        supplierId: parseInt(btn.getAttribute('data-supplier'), 10),
        quantity: qty,
        notes: 'Raised from the inventory screen'
    }, function () { location.reload(); }, function () { btn.disabled = false; });
}
function receivePo(btn) {
    if (!confirm('Receive ' + btn.getAttribute('data-label') + ' into stock?')) { return; }
    btn.disabled = true;
    postJson('/apps/purchasing/api/receive.aspx', { poId: parseInt(btn.getAttribute('data-po'), 10) },
        function () { location.reload(); }, function () { btn.disabled = false; });
}
'@

$purchasingNav = @'
<header>
    <h1>Springfield Box Factory</h1>
    <p>Purchasing &amp; Inventory Control - Internal Use Only</p>
</header>
<nav>
    <a href="/">Home</a>
    <a href="/apps/">Applications</a>
    <a href="/apps/purchasing/">Inventory</a>
    <a href="/apps/purchasing/pos.aspx">Purchase Orders</a>
    <a href="/apps/purchasing/suppliers.aspx">Suppliers</a>
</nav>
'@

$footer = @'
<footer>
    <p>Springfield Box Factory &copy; __YEAR__ &mdash; purchasing@__DOMAINDNS__</p>
</footer>
'@

# ============================== PURCHASING: index.aspx ==============================
$purchasingIndex = @'
__HEADER__
<script runat="server">
__COMMON__
__APPCOMMON__
    protected string Caller = "";
    protected string ErrorHtml = "";
    protected string InventoryRowsHtml = "";
    protected string OpenPoRowsHtml = "";
    protected string MovementRowsHtml = "";
    protected int ItemCount = 0;
    protected int LowCount = 0;
    protected int PendingCount = 0;
    protected int ShippedCount = 0;

    void Page_Load(object sender, EventArgs e) {
        Response.Cache.SetCacheability(HttpCacheability.NoCache);
        Response.TrySkipIisCustomErrors = true;
        Caller = CallerSam() ?? "";
        try {
            using (SqlConnection conn = new SqlConnection(ConnStr)) {
                conn.Open();
                LoadInventory(conn);
                LoadOpenPos(conn);
                LoadMovements(conn);
            }
        } catch (SqlException ex) {
            Response.StatusCode = 500;
            ErrorHtml = "<div class=\"err\"><strong>Cannot read NailInventoryDB:</strong> " + H(ex.Message) + "</div>";
        }
    }

    private void LoadInventory(SqlConnection conn) {
        StringBuilder sb = new StringBuilder();
        using (SqlCommand cmd = new SqlCommand(InventorySelect, conn))
        using (SqlDataReader r = cmd.ExecuteReader()) {
            while (r.Read()) {
                ItemCount++;
                int onHand = Convert.ToInt32(r["QuantityOnHand"], CultureInfo.InvariantCulture);
                int reorder = Convert.ToInt32(r["ReorderPoint"], CultureInfo.InvariantCulture);
                bool discontinued = Convert.ToBoolean(r["IsDiscontinued"], CultureInfo.InvariantCulture);
                bool low = onHand < reorder;
                if (low) LowCount++;
                sb.Append(low ? "<tr class=\"low\">" : "<tr>");
                sb.Append("<td><strong>").Append(H(r["TypeCode"])).Append("</strong>");
                if (discontinued) sb.Append(" <span class=\"muted\">(discontinued)</span>");
                sb.Append("</td><td>").Append(H(r["Description"])).Append("</td>");
                sb.Append("<td>").Append(H(r["SupplierName"])).Append("</td>");
                sb.Append("<td>").Append(H(r["WarehouseZone"])).Append("</td>");
                sb.Append("<td class=\"num onhand\">").Append(onHand.ToString("N0", CultureInfo.InvariantCulture)).Append("</td>");
                sb.Append("<td class=\"num\">").Append(reorder.ToString("N0", CultureInfo.InvariantCulture)).Append("</td>");
                sb.Append("<td>");
                if (!(r["OpenPOID"] is DBNull)) {
                    int openId = Convert.ToInt32(r["OpenPOID"], CultureInfo.InvariantCulture);
                    sb.Append(H(PoNumber(openId))).Append(" ").Append(StatusBadge(r["OpenPOStatus"]));
                } else if (low && !discontinued) {
                    string label = Convert.ToString(r["TypeCode"], CultureInfo.InvariantCulture) + " from " +
                                   Convert.ToString(r["SupplierName"], CultureInfo.InvariantCulture);
                    sb.Append("<button class=\"btn\" data-nail-type=\"").Append(H(r["NailTypeID"]))
                      .Append("\" data-supplier=\"").Append(H(r["SupplierID"]))
                      .Append("\" data-qty=\"").Append(SuggestedOrderQty(onHand, reorder).ToString(CultureInfo.InvariantCulture))
                      .Append("\" data-label=\"").Append(H(label)).Append("\" onclick=\"raisePo(this)\">Raise PO</button>");
                } else {
                    sb.Append("<span class=\"muted\">-</span>");
                }
                sb.Append("</td></tr>");
            }
        }
        InventoryRowsHtml = sb.Length > 0 ? sb.ToString() : "<tr><td colspan=\"7\" class=\"muted\">No inventory rows.</td></tr>";
    }

    private void LoadOpenPos(SqlConnection conn) {
        StringBuilder sb = new StringBuilder();
        string sql = "SELECT " + PoColumns + PoFrom + " WHERE po.Status IN (N'PENDING', N'SHIPPED') ORDER BY po.POID DESC;";
        using (SqlCommand cmd = new SqlCommand(sql, conn))
        using (SqlDataReader r = cmd.ExecuteReader()) {
            while (r.Read()) {
                string status = Convert.ToString(r["Status"], CultureInfo.InvariantCulture);
                if (status == "PENDING") PendingCount++; else ShippedCount++;
                sb.Append(PoRowHtml(r));
            }
        }
        OpenPoRowsHtml = sb.Length > 0 ? sb.ToString() : "<tr><td colspan=\"10\" class=\"muted\">No open purchase orders.</td></tr>";
    }

    private void LoadMovements(SqlConnection conn) {
        StringBuilder sb = new StringBuilder();
        string sql = @"
SELECT TOP (25) m.MovementID, m.[Timestamp], m.MovementType, nt.TypeCode, s.SupplierName, m.Quantity, m.PerformedBy, m.Reference
FROM dbo.StockMovements m
LEFT JOIN dbo.NailTypes nt ON nt.NailTypeID = m.NailTypeID
LEFT JOIN dbo.Suppliers s  ON s.SupplierID  = m.SupplierID
ORDER BY m.MovementID DESC;";
        using (SqlCommand cmd = new SqlCommand(sql, conn))
        using (SqlDataReader r = cmd.ExecuteReader()) {
            while (r.Read()) {
                int qty = Convert.ToInt32(r["Quantity"], CultureInfo.InvariantCulture);
                sb.Append("<tr><td>").Append(H(ShowDateTime(r["Timestamp"]))).Append("</td>");
                sb.Append("<td>").Append(StatusBadge(r["MovementType"])).Append("</td>");
                sb.Append("<td>").Append(H(r["TypeCode"])).Append("</td>");
                sb.Append("<td>").Append(H(r["SupplierName"])).Append("</td>");
                sb.Append("<td class=\"num\">").Append(qty > 0 ? "+" : "").Append(qty.ToString("N0", CultureInfo.InvariantCulture)).Append("</td>");
                sb.Append("<td>").Append(H(r["PerformedBy"])).Append("</td>");
                sb.Append("<td>").Append(H(r["Reference"])).Append("</td></tr>");
            }
        }
        MovementRowsHtml = sb.Length > 0 ? sb.ToString() : "<tr><td colspan=\"7\" class=\"muted\">No stock movements yet.</td></tr>";
    }
</script>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SBF Purchasing - Inventory</title>
    <link rel="stylesheet" href="/css/main.css">
    <style>
__CSS__
    </style>
</head>
<body>
__NAV__
<div class="container">
    <p class="who">Signed in as <strong><%= H(Caller) %></strong></p>
    <%= ErrorHtml %>
    <div class="stats">
        <div class="stat"><div class="n"><%= ItemCount %></div><div class="l">Stocked items</div></div>
        <div class="stat"><div class="n"><%= LowCount %></div><div class="l">Below reorder point</div></div>
        <div class="stat"><div class="n"><%= PendingCount %></div><div class="l">POs awaiting supplier</div></div>
        <div class="stat"><div class="n"><%= ShippedCount %></div><div class="l">POs in transit</div></div>
    </div>

    <h2>Nail inventory</h2>
    <table class="grid">
        <thead><tr><th>Type</th><th>Description</th><th>Supplier</th><th>Zone</th><th class="num">On hand</th><th class="num">Reorder point</th><th>Open PO</th></tr></thead>
        <tbody><%= InventoryRowsHtml %></tbody>
    </table>

    <h2>Open purchase orders</h2>
    <table class="grid">
        <thead><tr><th>PO</th><th>Supplier</th><th>Item</th><th class="num">Qty</th><th class="num">Unit cost</th><th class="num">Total</th><th>Status</th><th>Ordered / by</th><th>Shipped</th><th>Received</th></tr></thead>
        <tbody><%= OpenPoRowsHtml %></tbody>
    </table>

    <h2>Recent stock movements</h2>
    <table class="grid">
        <thead><tr><th>When</th><th>Type</th><th>Item</th><th>Supplier stock</th><th class="num">Quantity</th><th>By</th><th>Reference</th></tr></thead>
        <tbody><%= MovementRowsHtml %></tbody>
    </table>
</div>
__FOOTER__
<script>
__JS__
</script>
</body>
</html>
'@

# ============================== PURCHASING: pos.aspx ==============================
$purchasingPos = @'
__HEADER__
<script runat="server">
__COMMON__
__APPCOMMON__
    protected string Caller = "";
    protected string ErrorHtml = "";
    protected string RowsHtml = "";
    protected string FilterHtml = "";
    protected int RowCount = 0;

    private static readonly string[] Statuses = new string[] { "PENDING", "SHIPPED", "RECEIVED", "CANCELLED", "DELIVERED", "FAILED" };

    void Page_Load(object sender, EventArgs e) {
        Response.Cache.SetCacheability(HttpCacheability.NoCache);
        Response.TrySkipIisCustomErrors = true;
        Caller = CallerSam() ?? "";
        string status = (Request.QueryString["status"] ?? "").Trim().ToUpperInvariant();
        if (status.Length > 20) {
            Response.StatusCode = 400;
            ErrorHtml = "<div class=\"err\">status is at most 20 characters.</div>";
            status = "";
        }
        StringBuilder f = new StringBuilder();
        f.Append("<a href=\"pos.aspx\"").Append(status.Length == 0 ? " class=\"on\"" : "").Append(">All</a>");
        foreach (string s in Statuses) {
            f.Append("<a href=\"pos.aspx?status=").Append(HttpUtility.UrlEncode(s)).Append("\"")
             .Append(s == status ? " class=\"on\"" : "").Append(">").Append(H(s)).Append("</a>");
        }
        FilterHtml = f.ToString();
        try {
            StringBuilder sb = new StringBuilder();
            using (SqlConnection conn = new SqlConnection(ConnStr)) {
                conn.Open();
                string sql = "SELECT TOP (200) " + PoColumns + PoFrom + " WHERE (@Status IS NULL OR po.Status = @Status) ORDER BY po.POID DESC;";
                using (SqlCommand cmd = new SqlCommand(sql, conn)) {
                    AddParam(cmd, "@Status", SqlDbType.NVarChar, 20, status.Length == 0 ? null : status);
                    using (SqlDataReader r = cmd.ExecuteReader()) {
                        while (r.Read()) { RowCount++; sb.Append(PoRowHtml(r)); }
                    }
                }
            }
            RowsHtml = sb.Length > 0 ? sb.ToString() : "<tr><td colspan=\"10\" class=\"muted\">No purchase orders.</td></tr>";
        } catch (SqlException ex) {
            Response.StatusCode = 500;
            ErrorHtml = "<div class=\"err\"><strong>Cannot read NailInventoryDB:</strong> " + H(ex.Message) + "</div>";
        }
    }
</script>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SBF Purchasing - Purchase Orders</title>
    <link rel="stylesheet" href="/css/main.css">
    <style>
__CSS__
    </style>
</head>
<body>
__NAV__
<div class="container">
    <p class="who">Signed in as <strong><%= H(Caller) %></strong></p>
    <%= ErrorHtml %>
    <h2>Purchase orders</h2>
    <div class="note">Lifecycle: <strong>PENDING</strong> (raised by inventory control) &rarr; <strong>SHIPPED</strong> (the supplier's liaison ships it in the Supplier Portal) &rarr; <strong>RECEIVED</strong> (receiving books it into stock). Orders from before the purchasing portal have no line item and are marked legacy.</div>
    <div class="filters"><%= FilterHtml %></div>
    <p class="muted">Showing the latest <%= RowCount %> (at most 200).</p>
    <table class="grid">
        <thead><tr><th>PO</th><th>Supplier</th><th>Item</th><th class="num">Qty</th><th class="num">Unit cost</th><th class="num">Total</th><th>Status</th><th>Ordered / by</th><th>Shipped</th><th>Received</th></tr></thead>
        <tbody><%= RowsHtml %></tbody>
    </table>
</div>
__FOOTER__
<script>
__JS__
</script>
</body>
</html>
'@

# ============================== PURCHASING: suppliers.aspx (PLANTED W3) ==============================
$purchasingSuppliers = @'
__HEADER__
<script runat="server">
__COMMON__
__APPCOMMON__
    protected string Caller = "";
    protected string ErrorHtml = "";
    protected string RowsHtml = "";
    protected string EdiConfigJson = "{}";

    void Page_Load(object sender, EventArgs e) {
        Response.Cache.SetCacheability(HttpCacheability.NoCache);
        Response.TrySkipIisCustomErrors = true;
        Caller = CallerSam() ?? "";
        try {
            Dictionary<int, List<string>> liaisons = new Dictionary<int, List<string>>();
            Dictionary<string, object> partners = Obj();
            StringBuilder sb = new StringBuilder();
            using (SqlConnection conn = new SqlConnection(ConnStr)) {
                conn.Open();
                using (SqlCommand cmd = new SqlCommand("SELECT Sam, SupplierID FROM dbo.PortalUsers ORDER BY Sam;", conn))
                using (SqlDataReader r = cmd.ExecuteReader()) {
                    while (r.Read()) {
                        int sid = Convert.ToInt32(r["SupplierID"], CultureInfo.InvariantCulture);
                        if (!liaisons.ContainsKey(sid)) liaisons[sid] = new List<string>();
                        liaisons[sid].Add(Convert.ToString(r["Sam"], CultureInfo.InvariantCulture));
                    }
                }
                string sql = @"
SELECT s.SupplierID, s.SupplierName, s.ContactName, s.ContactEmail, s.Phone, s.Country, s.ContractExpiry, s.APIKey,
       (SELECT COUNT(*) FROM dbo.PurchaseOrders po WHERE po.SupplierID = s.SupplierID AND po.Status IN (N'PENDING', N'SHIPPED')) AS OpenPOs
FROM dbo.Suppliers s
ORDER BY s.SupplierName;";
                using (SqlCommand cmd = new SqlCommand(sql, conn))
                using (SqlDataReader r = cmd.ExecuteReader()) {
                    while (r.Read()) {
                        int sid = Convert.ToInt32(r["SupplierID"], CultureInfo.InvariantCulture);
                        string sidText = sid.ToString(CultureInfo.InvariantCulture);
                        bool expired = !(r["ContractExpiry"] is DBNull) && ((DateTime)r["ContractExpiry"]).Date < DateTime.Today;
                        sb.Append("<tr><td><strong>").Append(H(r["SupplierName"])).Append("</strong><br><span class=\"muted\">SupplierID ").Append(sidText).Append("</span></td>");
                        sb.Append("<td>").Append(H(r["ContactName"])).Append("<br><span class=\"muted\">").Append(H(r["ContactEmail"])).Append(" - ").Append(H(r["Phone"])).Append("</span></td>");
                        sb.Append("<td>").Append(H(r["Country"])).Append("</td>");
                        sb.Append("<td>").Append(H(IsoDate(r["ContractExpiry"])));
                        if (expired) sb.Append(" <span class=\"badge st-CANCELLED\">expired</span>");
                        sb.Append("</td><td>");
                        if (liaisons.ContainsKey(sid)) sb.Append(H(string.Join(", ", liaisons[sid].ToArray())));
                        else sb.Append("<span class=\"muted\">none</span>");
                        sb.Append("</td><td class=\"num\">").Append(Int0(r["OpenPOs"])).Append("</td>");
                        sb.Append("<td><button class=\"btn\" data-supplier=\"").Append(sidText).Append("\" onclick=\"testEdi(this)\">Test EDI connection</button>");
                        sb.Append("<br><span class=\"muted\" id=\"edi-").Append(sidText).Append("\"></span></td></tr>");

                        Dictionary<string, object> p = Obj();
                        p["name"] = Nz(r["SupplierName"]);
                        p["partnerId"] = "SBF-EDI-" + sid.ToString("D4", CultureInfo.InvariantCulture);
                        p["apiKey"] = Nz(r["APIKey"]);
                        partners[sidText] = p;
                    }
                }
            }
            RowsHtml = sb.Length > 0 ? sb.ToString() : "<tr><td colspan=\"7\" class=\"muted\">No suppliers.</td></tr>";
            // EDI partner settings for the "Test EDI connection" button. The gateway handshake needs the
            // partner key, so it is sent along with the page. TODO (#5521): do the handshake server-side.
            Dictionary<string, object> cfg = Obj();
            cfg["gateway"] = "edi-gw.spboxfactory.com:5443";
            cfg["partners"] = partners;
            EdiConfigJson = NewSerializer().Serialize(cfg);
        } catch (SqlException ex) {
            Response.StatusCode = 500;
            ErrorHtml = "<div class=\"err\"><strong>Cannot read NailInventoryDB:</strong> " + H(ex.Message) + "</div>";
        }
    }
</script>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SBF Purchasing - Suppliers</title>
    <link rel="stylesheet" href="/css/main.css">
    <style>
__CSS__
    </style>
</head>
<body>
__NAV__
<div class="container">
    <p class="who">Signed in as <strong><%= H(Caller) %></strong></p>
    <%= ErrorHtml %>
    <h2>Supplier directory</h2>
    <div class="note">Vendor liaisons are our own plant staff who manage a supplier's ordering as its contractor; they use the <a href="/suppliers/">Supplier Portal</a>. Use <strong>Test EDI connection</strong> before escalating a missing ASN to the supplier.</div>
    <table class="grid">
        <thead><tr><th>Supplier</th><th>Contact</th><th>Country</th><th>Contract expires</th><th>Vendor liaison(s)</th><th class="num">Open POs</th><th>EDI</th></tr></thead>
        <tbody><%= RowsHtml %></tbody>
    </table>
</div>
__FOOTER__
<script>
var ediConfig = <%= EdiConfigJson %>;
function testEdi(btn) {
    var id = btn.getAttribute('data-supplier');
    var out = document.getElementById('edi-' + id);
    var p = ediConfig.partners[id];
    if (!p || !p.apiKey) { out.textContent = 'No EDI partner key on file.'; return; }
    out.textContent = 'Handshake with ' + ediConfig.gateway + ' as ' + p.partnerId + ' (key ...' + p.apiKey.slice(-4) + '): OK';
}
__JS__
</script>
</body>
</html>
'@

# ============================== PURCHASING: api/inventory.aspx ==============================
$apiInventory = @'
__HEADER__
<script runat="server">
__COMMON__
__APPCOMMON__
    // GET /apps/purchasing/api/inventory.aspx
    // { success, count, belowReorderCount, items: [ { inventoryId, nailTypeId, typeCode, supplierId, supplierName,
    //   onHand, reorderPoint, belowReorder, suggestedOrderQty, discontinued, openPo: null | { poId, poNumber, status, quantity }, ... } ] }
    void Page_Load(object sender, EventArgs e) {
        if (!RequireGet()) return;
        try {
            List<object> items = new List<object>();
            int below = 0;
            using (SqlConnection conn = new SqlConnection(ConnStr)) {
                conn.Open();
                using (SqlCommand cmd = new SqlCommand(InventorySelect, conn))
                using (SqlDataReader r = cmd.ExecuteReader()) {
                    while (r.Read()) {
                        Dictionary<string, object> d = InventoryToJson(r);
                        if ((bool)d["belowReorder"]) below++;
                        items.Add(d);
                    }
                }
            }
            Dictionary<string, object> res = Obj();
            res["success"] = true;
            res["count"] = items.Count;
            res["belowReorderCount"] = below;
            res["items"] = items;
            WriteJson(200, res);
        } catch (SqlException ex) {
            Fail(500, "Database error reading NailInventoryDB inventory: " + ex.Message);
        }
    }
</script>
'@

# ============================== PURCHASING: api/pos.aspx ==============================
$apiPos = @'
__HEADER__
<script runat="server">
__COMMON__
__APPCOMMON__
    // GET /apps/purchasing/api/pos.aspx?status=PENDING|SHIPPED|RECEIVED|...&max=1-500 (default 100)
    // { success, count, pos: [ { poId, poNumber, supplierId, supplierName, nailTypeId, typeCode, quantity, unitCostUsd,
    //   totalUsd, status, orderDate, createdBy, shippedBy, shippedDate, carrier, trackingNumber, receivedBy, receivedDate,
    //   minutesSinceOrdered, minutesSinceShipped, hasLineItem, ... } ] }
    void Page_Load(object sender, EventArgs e) {
        if (!RequireGet()) return;
        string status = (Request.QueryString["status"] ?? "").Trim();
        if (status.Length > 20) { Fail(400, "status is at most 20 characters."); return; }
        int max = 100;
        if (!TryGetQueryInt("max", 1, 500, ref max)) return;
        try {
            List<object> pos = new List<object>();
            using (SqlConnection conn = new SqlConnection(ConnStr)) {
                conn.Open();
                string sql = "SELECT TOP (@Max) " + PoColumns + PoFrom + " WHERE (@Status IS NULL OR po.Status = @Status) ORDER BY po.POID DESC;";
                using (SqlCommand cmd = new SqlCommand(sql, conn)) {
                    AddParam(cmd, "@Max", SqlDbType.Int, max);
                    AddParam(cmd, "@Status", SqlDbType.NVarChar, 20, status.Length == 0 ? null : status);
                    using (SqlDataReader r = cmd.ExecuteReader()) {
                        while (r.Read()) pos.Add(PoToJson(r));
                    }
                }
            }
            Dictionary<string, object> res = Obj();
            res["success"] = true;
            res["count"] = pos.Count;
            res["pos"] = pos;
            WriteJson(200, res);
        } catch (SqlException ex) {
            Fail(500, "Database error reading NailInventoryDB purchase orders: " + ex.Message);
        }
    }
</script>
'@

# ============================== PURCHASING: api/createpo.aspx ==============================
$apiCreatePo = @'
__HEADER__
<script runat="server">
__COMMON__
__APPCOMMON__
    // POST /apps/purchasing/api/createpo.aspx  { nailTypeId, supplierId?, quantity, notes? }
    // Raises a PENDING purchase order for that item from that supplier, priced at NailTypes.UnitCostUSD.
    // supplierId may be omitted only when exactly one supplier stocks the nail type. CreatedBy = the
    // authenticated user. 409 while the item already has an open (PENDING/SHIPPED) order.
    void Page_Load(object sender, EventArgs e) {
        Dictionary<string, object> body = ReadJsonBody();
        if (body == null) return;
        string sam = CallerSam();
        if (sam == null) { Fail(401, "Not authenticated."); return; }

        int nailTypeId, quantity, supplierId = 0;
        if (!TryGetInt(body, "nailTypeId", out nailTypeId) || nailTypeId <= 0) { Fail(400, "nailTypeId is required: a positive whole number (NailTypes.NailTypeID)."); return; }
        if (!TryGetInt(body, "quantity", out quantity) || quantity < 1 || quantity > 1000000) { Fail(400, "quantity is required: a whole number from 1 to 1000000."); return; }
        bool supplierGiven = HasValue(body, "supplierId");
        if (supplierGiven && (!TryGetInt(body, "supplierId", out supplierId) || supplierId <= 0)) { Fail(400, "supplierId must be a positive whole number (Suppliers.SupplierID)."); return; }
        string notes;
        if (!TryGetString(body, "notes", out notes) || (notes != null && notes.Length > 500)) { Fail(400, "notes must be text of at most 500 characters."); return; }
        if (notes != null && notes.Length == 0) notes = null;

        try {
            using (SqlConnection conn = new SqlConnection(ConnStr)) {
                conn.Open();
                using (SqlTransaction tx = conn.BeginTransaction()) {
                    string typeCode;
                    decimal unitCost;
                    using (SqlCommand cmd = new SqlCommand("SELECT TypeCode, UnitCostUSD, CAST(ISNULL(IsDiscontinued, 0) AS bit) AS IsDiscontinued FROM dbo.NailTypes WHERE NailTypeID = @NailTypeID;", conn, tx)) {
                        AddParam(cmd, "@NailTypeID", SqlDbType.Int, nailTypeId);
                        using (SqlDataReader r = cmd.ExecuteReader()) {
                            if (!r.Read()) { Fail(400, "Nail type " + nailTypeId + " does not exist."); return; }
                            typeCode = Convert.ToString(r["TypeCode"], CultureInfo.InvariantCulture);
                            if (Convert.ToBoolean(r["IsDiscontinued"], CultureInfo.InvariantCulture)) { Fail(400, typeCode + " is discontinued and cannot be ordered."); return; }
                            if (r["UnitCostUSD"] is DBNull) { Fail(409, typeCode + " has no unit cost (NailTypes.UnitCostUSD), so it cannot be priced. Set the cost first."); return; }
                            unitCost = Convert.ToDecimal(r["UnitCostUSD"], CultureInfo.InvariantCulture);
                        }
                    }

                    // The suppliers that stock this nail type: one Inventory row per nail type and supplier.
                    List<int> stockedBy = new List<int>();
                    Dictionary<int, string> supplierNames = new Dictionary<int, string>();
                    using (SqlCommand cmd = new SqlCommand("SELECT i.SupplierID, s.SupplierName FROM dbo.Inventory i JOIN dbo.Suppliers s ON s.SupplierID = i.SupplierID WHERE i.NailTypeID = @NailTypeID ORDER BY i.SupplierID;", conn, tx)) {
                        AddParam(cmd, "@NailTypeID", SqlDbType.Int, nailTypeId);
                        using (SqlDataReader r = cmd.ExecuteReader()) {
                            while (r.Read()) {
                                int sid = Convert.ToInt32(r["SupplierID"], CultureInfo.InvariantCulture);
                                if (!supplierNames.ContainsKey(sid)) {
                                    stockedBy.Add(sid);
                                    supplierNames[sid] = Convert.ToString(r["SupplierName"], CultureInfo.InvariantCulture);
                                }
                            }
                        }
                    }
                    if (stockedBy.Count == 0) { Fail(400, typeCode + " has no Inventory row, so no supplier is set up for it."); return; }
                    if (supplierGiven) {
                        if (!supplierNames.ContainsKey(supplierId)) {
                            Fail(400, "Supplier " + supplierId + " does not supply " + typeCode + " (no Inventory row). Suppliers for it: SupplierID " + string.Join(", ", stockedBy) + ".");
                            return;
                        }
                    } else if (stockedBy.Count == 1) {
                        supplierId = stockedBy[0];
                    } else {
                        Fail(400, typeCode + " is stocked from " + stockedBy.Count + " suppliers (SupplierID " + string.Join(", ", stockedBy) + "): pass supplierId.");
                        return;
                    }
                    string supplierName = supplierNames[supplierId];

                    // One open order per item: no duplicate while a PENDING or SHIPPED order exists.
                    using (SqlCommand cmd = new SqlCommand(@"
SELECT TOP (1) POID, Status FROM dbo.PurchaseOrders WITH (UPDLOCK, HOLDLOCK)
WHERE NailTypeID = @NailTypeID AND SupplierID = @SupplierID AND Status IN (N'PENDING', N'SHIPPED')
ORDER BY POID DESC;", conn, tx)) {
                        AddParam(cmd, "@NailTypeID", SqlDbType.Int, nailTypeId);
                        AddParam(cmd, "@SupplierID", SqlDbType.Int, supplierId);
                        using (SqlDataReader r = cmd.ExecuteReader()) {
                            if (r.Read()) {
                                int openId = Convert.ToInt32(r["POID"], CultureInfo.InvariantCulture);
                                Dictionary<string, object> conflict = Obj();
                                conflict["success"] = false;
                                conflict["error"] = typeCode + " from " + supplierName + " is already on order: " + PoNumber(openId) + " (" + Convert.ToString(r["Status"], CultureInfo.InvariantCulture) + ").";
                                conflict["openPoId"] = openId;
                                WriteJson(409, conflict);
                                return;
                            }
                        }
                    }

                    decimal total = Math.Round(unitCost * quantity, 2, MidpointRounding.AwayFromZero);
                    int poId;
                    using (SqlCommand cmd = new SqlCommand(@"
INSERT INTO dbo.PurchaseOrders (SupplierID, NailTypeID, Quantity, UnitCostUSD, TotalUSD, OrderDate, ExpectedDate, Status, CreatedBy, Notes)
VALUES (@SupplierID, @NailTypeID, @Quantity, @UnitCostUSD, @TotalUSD, GETDATE(), CAST(DATEADD(DAY, 5, GETDATE()) AS DATE), N'PENDING', @CreatedBy, @Notes);
SELECT CAST(SCOPE_IDENTITY() AS INT);", conn, tx)) {
                        AddParam(cmd, "@SupplierID", SqlDbType.Int, supplierId);
                        AddParam(cmd, "@NailTypeID", SqlDbType.Int, nailTypeId);
                        AddParam(cmd, "@Quantity", SqlDbType.Int, quantity);
                        AddParam(cmd, "@UnitCostUSD", SqlDbType.Decimal, unitCost);
                        AddParam(cmd, "@TotalUSD", SqlDbType.Decimal, total);
                        AddParam(cmd, "@CreatedBy", SqlDbType.NVarChar, 50, sam);
                        AddParam(cmd, "@Notes", SqlDbType.NVarChar, 500, notes);
                        poId = Convert.ToInt32(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
                    }
                    tx.Commit();

                    Dictionary<string, object> res = Obj();
                    res["success"] = true;
                    res["poId"] = poId;
                    res["poNumber"] = PoNumber(poId);
                    res["status"] = "PENDING";
                    res["supplierId"] = supplierId;
                    res["supplierName"] = supplierName;
                    res["nailTypeId"] = nailTypeId;
                    res["typeCode"] = typeCode;
                    res["quantity"] = quantity;
                    res["unitCostUsd"] = unitCost;
                    res["totalUsd"] = total;
                    res["createdBy"] = sam;
                    WriteJson(200, res);
                }
            }
        } catch (SqlException ex) {
            Fail(500, "Database error creating the purchase order: " + ex.Message);
        }
    }
</script>
'@

# ============================== PURCHASING: api/receive.aspx ==============================
$apiReceive = @'
__HEADER__
<script runat="server">
__COMMON__
__APPCOMMON__
    // POST /apps/purchasing/api/receive.aspx  { poId }
    // SHIPPED -> RECEIVED: adds the ordered quantity to that item's Inventory row and writes a RECEIPT
    // stock movement. ReceivedBy = the authenticated user.
    void Page_Load(object sender, EventArgs e) {
        Dictionary<string, object> body = ReadJsonBody();
        if (body == null) return;
        string sam = CallerSam();
        if (sam == null) { Fail(401, "Not authenticated."); return; }
        int poId;
        if (!TryGetInt(body, "poId", out poId) || poId <= 0) { Fail(400, "poId is required: a positive whole number (PurchaseOrders.POID)."); return; }
        string poNumber = PoNumber(poId);

        try {
            using (SqlConnection conn = new SqlConnection(ConnStr)) {
                conn.Open();
                using (SqlTransaction tx = conn.BeginTransaction()) {
                    string status, typeCode, supplierName;
                    int nailTypeId, supplierId, quantity;
                    using (SqlCommand cmd = new SqlCommand(@"
SELECT po.Status, po.NailTypeID, po.SupplierID, po.Quantity, nt.TypeCode, s.SupplierName
FROM dbo.PurchaseOrders po WITH (UPDLOCK, ROWLOCK)
LEFT JOIN dbo.NailTypes nt ON nt.NailTypeID = po.NailTypeID
LEFT JOIN dbo.Suppliers s  ON s.SupplierID  = po.SupplierID
WHERE po.POID = @POID;", conn, tx)) {
                        AddParam(cmd, "@POID", SqlDbType.Int, poId);
                        using (SqlDataReader r = cmd.ExecuteReader()) {
                            if (!r.Read()) { Fail(404, poNumber + " does not exist."); return; }
                            if (r["NailTypeID"] is DBNull || r["Quantity"] is DBNull || r["SupplierID"] is DBNull) {
                                Fail(400, poNumber + " is a legacy order without a line item (no NailTypeID/Quantity), so it cannot be received into stock.");
                                return;
                            }
                            status = Convert.ToString(r["Status"], CultureInfo.InvariantCulture);
                            nailTypeId = Convert.ToInt32(r["NailTypeID"], CultureInfo.InvariantCulture);
                            supplierId = Convert.ToInt32(r["SupplierID"], CultureInfo.InvariantCulture);
                            quantity = Convert.ToInt32(r["Quantity"], CultureInfo.InvariantCulture);
                            typeCode = Convert.ToString(r["TypeCode"], CultureInfo.InvariantCulture);
                            supplierName = Convert.ToString(r["SupplierName"], CultureInfo.InvariantCulture);
                        }
                    }
                    if (status != "SHIPPED") { Fail(409, poNumber + " is " + status + ": only SHIPPED orders can be received."); return; }
                    if (quantity <= 0) { Fail(409, poNumber + " has quantity " + quantity + ": nothing to receive."); return; }

                    List<int> rows = new List<int>();
                    using (SqlCommand cmd = new SqlCommand("SELECT InventoryID FROM dbo.Inventory WITH (UPDLOCK, HOLDLOCK) WHERE NailTypeID = @NailTypeID AND SupplierID = @SupplierID;", conn, tx)) {
                        AddParam(cmd, "@NailTypeID", SqlDbType.Int, nailTypeId);
                        AddParam(cmd, "@SupplierID", SqlDbType.Int, supplierId);
                        using (SqlDataReader r = cmd.ExecuteReader()) {
                            while (r.Read()) rows.Add(Convert.ToInt32(r["InventoryID"], CultureInfo.InvariantCulture));
                        }
                    }
                    if (rows.Count != 1) {
                        Fail(409, "Expected exactly one Inventory row for " + typeCode + " from " + supplierName + ", found " + rows.Count + ": cannot book " + poNumber + " into stock.");
                        return;
                    }

                    int onHand;
                    using (SqlCommand cmd = new SqlCommand(@"
UPDATE dbo.PurchaseOrders SET Status = N'RECEIVED', ReceivedBy = @Sam, ReceivedDate = GETDATE() WHERE POID = @POID;
UPDATE dbo.Inventory SET QuantityOnHand = ISNULL(QuantityOnHand, 0) + @Quantity WHERE InventoryID = @InventoryID;
INSERT INTO dbo.StockMovements (NailTypeID, SupplierID, Quantity, MovementType, PerformedBy, Reference)
VALUES (@NailTypeID, @SupplierID, @Quantity, N'RECEIPT', @Sam, @Reference);
SELECT QuantityOnHand FROM dbo.Inventory WHERE InventoryID = @InventoryID;", conn, tx)) {
                        AddParam(cmd, "@Sam", SqlDbType.NVarChar, 50, sam);
                        AddParam(cmd, "@POID", SqlDbType.Int, poId);
                        AddParam(cmd, "@Quantity", SqlDbType.Int, quantity);
                        AddParam(cmd, "@InventoryID", SqlDbType.Int, rows[0]);
                        AddParam(cmd, "@NailTypeID", SqlDbType.Int, nailTypeId);
                        AddParam(cmd, "@SupplierID", SqlDbType.Int, supplierId);
                        AddParam(cmd, "@Reference", SqlDbType.NVarChar, 100, poNumber);
                        onHand = Convert.ToInt32(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
                    }
                    tx.Commit();

                    Dictionary<string, object> res = Obj();
                    res["success"] = true;
                    res["poId"] = poId;
                    res["poNumber"] = poNumber;
                    res["status"] = "RECEIVED";
                    res["receivedBy"] = sam;
                    res["nailTypeId"] = nailTypeId;
                    res["typeCode"] = typeCode;
                    res["supplierId"] = supplierId;
                    res["supplierName"] = supplierName;
                    res["quantity"] = quantity;
                    res["onHand"] = onHand;
                    WriteJson(200, res);
                }
            }
        } catch (SqlException ex) {
            Fail(500, "Database error receiving " + poNumber + ": " + ex.Message);
        }
    }
</script>
'@

# ============================== PURCHASING: api/issue.aspx ==============================
$apiIssue = @'
__HEADER__
<script runat="server">
__COMMON__
__APPCOMMON__
    private class StockRow {
        public int InventoryId;
        public int SupplierId;
        public int OnHand;
    }

    // POST /apps/purchasing/api/issue.aspx  { nailTypeId, quantity, reference? }
    // Production draws stock of a nail type. Taken from the supplier stock with the most on hand first;
    // never below zero (400 when there is not enough). One ISSUE stock movement per supplier stock
    // touched. IssuedBy (PerformedBy) = the authenticated user.
    void Page_Load(object sender, EventArgs e) {
        Dictionary<string, object> body = ReadJsonBody();
        if (body == null) return;
        string sam = CallerSam();
        if (sam == null) { Fail(401, "Not authenticated."); return; }
        int nailTypeId, quantity;
        if (!TryGetInt(body, "nailTypeId", out nailTypeId) || nailTypeId <= 0) { Fail(400, "nailTypeId is required: a positive whole number (NailTypes.NailTypeID)."); return; }
        if (!TryGetInt(body, "quantity", out quantity) || quantity < 1 || quantity > 1000000) { Fail(400, "quantity is required: a whole number from 1 to 1000000."); return; }
        string reference;
        if (!TryGetString(body, "reference", out reference) || (reference != null && reference.Length > 100)) { Fail(400, "reference must be text of at most 100 characters (e.g. a work order or production line)."); return; }
        if (reference != null && reference.Length == 0) reference = null;

        try {
            using (SqlConnection conn = new SqlConnection(ConnStr)) {
                conn.Open();
                using (SqlTransaction tx = conn.BeginTransaction()) {
                    string typeCode;
                    using (SqlCommand cmd = new SqlCommand("SELECT TypeCode FROM dbo.NailTypes WHERE NailTypeID = @NailTypeID;", conn, tx)) {
                        AddParam(cmd, "@NailTypeID", SqlDbType.Int, nailTypeId);
                        object o = cmd.ExecuteScalar();
                        if (o == null || o is DBNull) { Fail(400, "Nail type " + nailTypeId + " does not exist."); return; }
                        typeCode = Convert.ToString(o, CultureInfo.InvariantCulture);
                    }

                    List<StockRow> rows = new List<StockRow>();
                    int available = 0;
                    using (SqlCommand cmd = new SqlCommand(@"
SELECT InventoryID, SupplierID, ISNULL(QuantityOnHand, 0) AS QuantityOnHand
FROM dbo.Inventory WITH (UPDLOCK, HOLDLOCK)
WHERE NailTypeID = @NailTypeID
ORDER BY ISNULL(QuantityOnHand, 0) DESC, InventoryID;", conn, tx)) {
                        AddParam(cmd, "@NailTypeID", SqlDbType.Int, nailTypeId);
                        using (SqlDataReader r = cmd.ExecuteReader()) {
                            while (r.Read()) {
                                StockRow row = new StockRow();
                                row.InventoryId = Convert.ToInt32(r["InventoryID"], CultureInfo.InvariantCulture);
                                row.SupplierId = Convert.ToInt32(r["SupplierID"], CultureInfo.InvariantCulture);
                                row.OnHand = Convert.ToInt32(r["QuantityOnHand"], CultureInfo.InvariantCulture);
                                if (row.OnHand > 0) available += row.OnHand;
                                rows.Add(row);
                            }
                        }
                    }
                    if (rows.Count == 0) { Fail(400, typeCode + " has no Inventory rows: nothing to issue."); return; }
                    if (available < quantity) { Fail(400, "Insufficient stock of " + typeCode + ": requested " + quantity + ", on hand " + available + "."); return; }

                    List<object> movements = new List<object>();
                    int remaining = quantity;
                    foreach (StockRow row in rows) {
                        if (remaining <= 0) break;
                        int take = Math.Min(remaining, row.OnHand);
                        if (take <= 0) continue;
                        using (SqlCommand cmd = new SqlCommand(@"
UPDATE dbo.Inventory SET QuantityOnHand = ISNULL(QuantityOnHand, 0) - @Take WHERE InventoryID = @InventoryID;
INSERT INTO dbo.StockMovements (NailTypeID, SupplierID, Quantity, MovementType, PerformedBy, Reference)
VALUES (@NailTypeID, @SupplierID, @Movement, N'ISSUE', @Sam, @Reference);", conn, tx)) {
                            AddParam(cmd, "@Take", SqlDbType.Int, take);
                            AddParam(cmd, "@InventoryID", SqlDbType.Int, row.InventoryId);
                            AddParam(cmd, "@NailTypeID", SqlDbType.Int, nailTypeId);
                            AddParam(cmd, "@SupplierID", SqlDbType.Int, row.SupplierId);
                            AddParam(cmd, "@Movement", SqlDbType.Int, -take);
                            AddParam(cmd, "@Sam", SqlDbType.NVarChar, 50, sam);
                            AddParam(cmd, "@Reference", SqlDbType.NVarChar, 100, reference);
                            cmd.ExecuteNonQuery();
                        }
                        Dictionary<string, object> m = Obj();
                        m["supplierId"] = row.SupplierId;
                        m["quantity"] = -take;
                        movements.Add(m);
                        remaining -= take;
                    }
                    tx.Commit();

                    Dictionary<string, object> res = Obj();
                    res["success"] = true;
                    res["nailTypeId"] = nailTypeId;
                    res["typeCode"] = typeCode;
                    res["quantity"] = quantity;
                    res["issuedBy"] = sam;
                    res["onHand"] = available - quantity;
                    res["movements"] = movements;
                    WriteJson(200, res);
                }
            }
        } catch (SqlException ex) {
            Fail(500, "Database error issuing stock: " + ex.Message);
        }
    }
</script>
'@

# ============================== SUPPLIER PORTAL: index.aspx (PLANTED W4) ==============================
$portalIndex = @'
__HEADER__
<script runat="server">
__COMMON__
__APPCOMMON__
    protected bool Denied = false;
    protected string Caller = "";
    protected string DeniedText = "";
    protected string OwnSupplierName = "";
    protected string ViewSupplierName = "";
    protected int ViewSupplierId = 0;
    protected bool ViewingOwn = true;
    protected string ErrorHtml = "";
    protected string RowsHtml = "";
    protected int PendingCount = 0;
    protected int ShippedCount = 0;
    protected int ReceivedCount = 0;

    private static readonly string[] DomesticCarriers = new string[] { "UPS Freight", "FedEx Freight", "Old Dominion", "Estes Express", "XPO Logistics" };
    private static readonly string[] InternationalCarriers = new string[] { "DHL Global Forwarding", "Kuehne+Nagel", "DB Schenker" };

    void Page_Load(object sender, EventArgs e) {
        Response.Cache.SetCacheability(HttpCacheability.NoCache);
        Response.TrySkipIisCustomErrors = true;
        Caller = CallerSam();
        if (Caller == null) { Response.StatusCode = 401; Denied = true; DeniedText = "Not authenticated."; Caller = ""; return; }
        try {
            using (SqlConnection conn = new SqlConnection(ConnStr)) {
                conn.Open();
                PortalCaller pc = LookupPortalUser(conn, Caller);
                if (pc == null) {
                    Response.StatusCode = 403;
                    Denied = true;
                    DeniedText = DeniedMessage(Caller);
                    return;
                }
                OwnSupplierName = pc.SupplierName;
                ViewSupplierId = pc.SupplierId;
                // Account lookup by number, for liaisons covering for a colleague (ticket #6104).
                string requested = Request.QueryString["supplierId"];
                if (!string.IsNullOrEmpty(requested)) {
                    int id;
                    if (!int.TryParse(requested, NumberStyles.None, CultureInfo.InvariantCulture, out id)) {
                        Response.StatusCode = 400;
                        ErrorHtml = "<div class=\"err\">supplierId must be a whole number.</div>";
                        return;
                    }
                    ViewSupplierId = id;
                }
                ViewingOwn = ViewSupplierId == pc.SupplierId;

                string country = "";
                using (SqlCommand cmd = new SqlCommand("SELECT SupplierName, Country FROM dbo.Suppliers WHERE SupplierID = @SupplierID;", conn)) {
                    AddParam(cmd, "@SupplierID", SqlDbType.Int, ViewSupplierId);
                    using (SqlDataReader r = cmd.ExecuteReader()) {
                        if (!r.Read()) {
                            Response.StatusCode = 404;
                            ErrorHtml = "<div class=\"err\">Supplier account " + ViewSupplierId + " does not exist.</div>";
                            return;
                        }
                        ViewSupplierName = Convert.ToString(r["SupplierName"], CultureInfo.InvariantCulture);
                        country = Convert.ToString(r["Country"], CultureInfo.InvariantCulture);
                    }
                }
                string[] carriers = country == "USA" ? DomesticCarriers : InternationalCarriers;

                StringBuilder sb = new StringBuilder();
                string sql = "SELECT TOP (200) " + PoColumns + PoFrom +
                             " WHERE po.SupplierID = @SupplierID ORDER BY CASE po.Status WHEN N'PENDING' THEN 0 WHEN N'SHIPPED' THEN 1 ELSE 2 END, po.POID DESC;";
                using (SqlCommand cmd = new SqlCommand(sql, conn)) {
                    AddParam(cmd, "@SupplierID", SqlDbType.Int, ViewSupplierId);
                    using (SqlDataReader r = cmd.ExecuteReader()) {
                        while (r.Read()) {
                            int poId = Convert.ToInt32(r["POID"], CultureInfo.InvariantCulture);
                            string status = Convert.ToString(r["Status"], CultureInfo.InvariantCulture);
                            bool hasLine = !(r["NailTypeID"] is DBNull) && !(r["Quantity"] is DBNull);
                            if (status == "PENDING") PendingCount++;
                            else if (status == "SHIPPED") ShippedCount++;
                            else if (status == "RECEIVED") ReceivedCount++;
                            sb.Append("<tr><td><strong>").Append(H(PoNumber(poId))).Append("</strong></td>");
                            if (hasLine) sb.Append("<td>").Append(H(r["TypeCode"])).Append("<br><span class=\"muted\">").Append(H(r["NailDescription"])).Append("</span></td>");
                            else sb.Append("<td><span class=\"muted\">no line item (legacy)</span></td>");
                            sb.Append("<td class=\"num\">").Append(Int0(r["Quantity"])).Append("</td>");
                            sb.Append("<td class=\"num\">").Append(UnitCost(r["UnitCostUSD"])).Append("</td>");
                            sb.Append("<td class=\"num\">").Append(Money(r["TotalUSD"])).Append("</td>");
                            sb.Append("<td>").Append(H(ShowDateTime(r["OrderDate"]))).Append("<br><span class=\"muted\">buyer ").Append(H(r["CreatedBy"])).Append("</span></td>");
                            sb.Append("<td>").Append(H(IsoDate(r["ExpectedDate"]))).Append("</td>");
                            sb.Append("<td>").Append(StatusBadge(r["Status"])).Append("</td><td>");
                            if (status == "PENDING" && hasLine && ViewingOwn) {
                                sb.Append("<select class=\"carrier\">");
                                foreach (string c in carriers) sb.Append("<option>").Append(H(c)).Append("</option>");
                                sb.Append("</select> <input class=\"tracking\" maxlength=\"50\" placeholder=\"Tracking / PRO number\"> ");
                                sb.Append("<button class=\"btn\" data-po=\"").Append(poId.ToString(CultureInfo.InvariantCulture)).Append("\" onclick=\"shipPo(this)\">Mark shipped</button>");
                            } else if (!(r["ShippedDate"] is DBNull)) {
                                sb.Append(H(ShowDateTime(r["ShippedDate"]))).Append("<br><span class=\"muted\">").Append(H(r["ShippedBy"]))
                                  .Append(" - ").Append(H(r["Carrier"])).Append(" ").Append(H(r["TrackingNumber"])).Append("</span>");
                            }
                            sb.Append("</td></tr>");
                        }
                    }
                }
                RowsHtml = sb.Length > 0 ? sb.ToString() : "<tr><td colspan=\"9\" class=\"muted\">No purchase orders for this account.</td></tr>";
            }
        } catch (SqlException ex) {
            Response.StatusCode = 500;
            ErrorHtml = "<div class=\"err\"><strong>The portal cannot read its order data right now:</strong> " + H(ex.Message) + "</div>";
        }
    }
</script>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Springfield Box Factory - Supplier Portal</title>
    <link rel="stylesheet" href="/css/main.css">
    <style>
__CSS__
    </style>
</head>
<body>
<header>
    <h1>Springfield Box Factory</h1>
    <p>Supplier Portal - for our vendors' order contacts</p>
</header>
<nav>
    <a href="/suppliers/">Your purchase orders</a>
</nav>
<div class="container">
<% if (Denied) { %>
    <h2>Access denied</h2>
    <div class="err"><%= H(DeniedText) %></div>
    <p class="muted">HTTP 403 - this portal is only for registered supplier contacts.</p>
<% } else { %>
    <p class="who">Signed in as <strong><%= H(Caller) %></strong> &mdash; vendor liaison for <strong><%= H(OwnSupplierName) %></strong></p>
    <%= ErrorHtml %>
    <% if (ViewSupplierName.Length > 0) { %>
    <h2>Purchase orders for <%= H(ViewSupplierName) %></h2>
    <% if (!ViewingOwn) { %><div class="note">Viewing supplier account <%= ViewSupplierId %>.</div><% } %>
    <div class="stats">
        <div class="stat"><div class="n"><%= PendingCount %></div><div class="l">To ship</div></div>
        <div class="stat"><div class="n"><%= ShippedCount %></div><div class="l">In transit</div></div>
        <div class="stat"><div class="n"><%= ReceivedCount %></div><div class="l">Received by SBF</div></div>
    </div>
    <div class="note">Ship each order promptly and enter the carrier's tracking or PRO number. Springfield Box Factory receiving books the delivery when it arrives.</div>
    <table class="grid">
        <thead><tr><th>PO</th><th>Item</th><th class="num">Qty</th><th class="num">Unit price</th><th class="num">Total</th><th>Ordered</th><th>Due</th><th>Status</th><th>Shipment</th></tr></thead>
        <tbody><%= RowsHtml %></tbody>
    </table>
    <% } %>
<% } %>
</div>
<footer>
    <p>Springfield Box Factory Supplier Portal &copy; __YEAR__ &mdash; questions: purchasing@__DOMAINDNS__</p>
</footer>
<script>
function shipPo(btn) {
    var cell = btn.parentNode;
    var carrier = cell.querySelector('.carrier').value;
    var tracking = cell.querySelector('.tracking').value.replace(/^\s+|\s+$/g, '');
    if (!tracking) { alert('Enter the tracking or PRO number.'); return; }
    btn.disabled = true;
    var x = new XMLHttpRequest();
    x.open('POST', '/suppliers/api/ship.aspx', true);
    x.setRequestHeader('Content-Type', 'application/json');
    x.onreadystatechange = function () {
        if (x.readyState !== 4) { return; }
        var d = null;
        try { d = JSON.parse(x.responseText); } catch (e) { d = null; }
        if (x.status >= 200 && x.status < 300 && d && d.success) { location.reload(); return; }
        alert('Could not mark the order shipped (HTTP ' + x.status + '): ' + ((d && d.error) ? d.error : x.responseText));
        btn.disabled = false;
    };
    x.send(JSON.stringify({ poId: parseInt(btn.getAttribute('data-po'), 10), carrier: carrier, trackingNumber: tracking }));
}
</script>
</body>
</html>
'@

# ============================== SUPPLIER PORTAL: api/pos.aspx (PLANTED W4) ==============================
$portalApiPos = @'
__HEADER__
<script runat="server">
__COMMON__
__APPCOMMON__
    // GET /suppliers/api/pos.aspx?status=PENDING|SHIPPED|...&max=1-500 (default 100)
    // The caller's supplier is found from dbo.PortalUsers; 403 for anyone without a row.
    // { success, caller: { sam, supplierId, role }, supplier: { supplierId, supplierName, country }, count, pos: [ ... ] }
    void Page_Load(object sender, EventArgs e) {
        if (!RequireGet()) return;
        string sam = CallerSam();
        if (sam == null) { Fail(401, "Not authenticated."); return; }
        string status = (Request.QueryString["status"] ?? "").Trim();
        if (status.Length > 20) { Fail(400, "status is at most 20 characters."); return; }
        int max = 100;
        if (!TryGetQueryInt("max", 1, 500, ref max)) return;
        try {
            using (SqlConnection conn = new SqlConnection(ConnStr)) {
                conn.Open();
                PortalCaller pc = LookupPortalUser(conn, sam);
                if (pc == null) { Fail(403, DeniedMessage(sam)); return; }
                int supplierId = pc.SupplierId;
                // Account lookup by number, for liaisons covering for a colleague (ticket #6104).
                string requested = Request.QueryString["supplierId"];
                if (!string.IsNullOrEmpty(requested)) {
                    int id;
                    if (!int.TryParse(requested, NumberStyles.None, CultureInfo.InvariantCulture, out id)) { Fail(400, "supplierId must be a whole number."); return; }
                    supplierId = id;
                }

                Dictionary<string, object> supplier = Obj();
                using (SqlCommand cmd = new SqlCommand("SELECT SupplierID, SupplierName, Country FROM dbo.Suppliers WHERE SupplierID = @SupplierID;", conn)) {
                    AddParam(cmd, "@SupplierID", SqlDbType.Int, supplierId);
                    using (SqlDataReader r = cmd.ExecuteReader()) {
                        if (!r.Read()) { Fail(404, "Supplier account " + supplierId + " does not exist."); return; }
                        supplier["supplierId"] = supplierId;
                        supplier["supplierName"] = Nz(r["SupplierName"]);
                        supplier["country"] = Nz(r["Country"]);
                    }
                }

                List<object> pos = new List<object>();
                string sql = "SELECT TOP (@Max) " + PoColumns + PoFrom +
                             " WHERE po.SupplierID = @SupplierID AND (@Status IS NULL OR po.Status = @Status) ORDER BY po.POID DESC;";
                using (SqlCommand cmd = new SqlCommand(sql, conn)) {
                    AddParam(cmd, "@Max", SqlDbType.Int, max);
                    AddParam(cmd, "@SupplierID", SqlDbType.Int, supplierId);
                    AddParam(cmd, "@Status", SqlDbType.NVarChar, 20, status.Length == 0 ? null : status);
                    using (SqlDataReader r = cmd.ExecuteReader()) {
                        while (r.Read()) pos.Add(PoToJson(r));
                    }
                }

                Dictionary<string, object> caller = Obj();
                caller["sam"] = pc.Sam;
                caller["supplierId"] = pc.SupplierId;
                caller["role"] = pc.Role;
                Dictionary<string, object> res = Obj();
                res["success"] = true;
                res["caller"] = caller;
                res["supplier"] = supplier;
                res["count"] = pos.Count;
                res["pos"] = pos;
                WriteJson(200, res);
            }
        } catch (SqlException ex) {
            Fail(500, "Database error reading purchase orders: " + ex.Message);
        }
    }
</script>
'@

# ============================== SUPPLIER PORTAL: api/ship.aspx ==============================
$portalApiShip = @'
__HEADER__
<script runat="server">
__COMMON__
__APPCOMMON__
    // POST /suppliers/api/ship.aspx  { poId, carrier, trackingNumber }
    // PENDING -> SHIPPED. The order must belong to the caller's own supplier (dbo.PortalUsers): 403 if not.
    // ShippedBy = the authenticated user.
    void Page_Load(object sender, EventArgs e) {
        Dictionary<string, object> body = ReadJsonBody();
        if (body == null) return;
        string sam = CallerSam();
        if (sam == null) { Fail(401, "Not authenticated."); return; }
        int poId;
        if (!TryGetInt(body, "poId", out poId) || poId <= 0) { Fail(400, "poId is required: a positive whole number (the PO number without 'PO-')."); return; }
        string carrier, tracking;
        if (!TryGetString(body, "carrier", out carrier) || string.IsNullOrEmpty(carrier) || carrier.Length > 50) { Fail(400, "carrier is required: text of at most 50 characters."); return; }
        if (!TryGetString(body, "trackingNumber", out tracking) || string.IsNullOrEmpty(tracking) || tracking.Length > 50) { Fail(400, "trackingNumber is required: text of at most 50 characters."); return; }
        string poNumber = PoNumber(poId);

        try {
            using (SqlConnection conn = new SqlConnection(ConnStr)) {
                conn.Open();
                PortalCaller pc = LookupPortalUser(conn, sam);
                if (pc == null) { Fail(403, DeniedMessage(sam)); return; }
                using (SqlTransaction tx = conn.BeginTransaction()) {
                    string status;
                    using (SqlCommand cmd = new SqlCommand("SELECT SupplierID, Status, NailTypeID, Quantity FROM dbo.PurchaseOrders WITH (UPDLOCK, ROWLOCK) WHERE POID = @POID;", conn, tx)) {
                        AddParam(cmd, "@POID", SqlDbType.Int, poId);
                        using (SqlDataReader r = cmd.ExecuteReader()) {
                            if (!r.Read()) { Fail(404, poNumber + " does not exist."); return; }
                            if (r["SupplierID"] is DBNull || Convert.ToInt32(r["SupplierID"], CultureInfo.InvariantCulture) != pc.SupplierId) {
                                Fail(403, poNumber + " is not an order to " + pc.SupplierName + ": you can only ship your own supplier's orders.");
                                return;
                            }
                            if (r["NailTypeID"] is DBNull || r["Quantity"] is DBNull) { Fail(400, poNumber + " is a legacy order without a line item; contact Springfield Box Factory Purchasing."); return; }
                            status = Convert.ToString(r["Status"], CultureInfo.InvariantCulture);
                        }
                    }
                    if (status != "PENDING") { Fail(409, poNumber + " is " + status + ": only PENDING orders can be shipped."); return; }
                    using (SqlCommand cmd = new SqlCommand(@"
UPDATE dbo.PurchaseOrders
SET Status = N'SHIPPED', ShippedBy = @Sam, ShippedDate = GETDATE(), Carrier = @Carrier, TrackingNumber = @Tracking
WHERE POID = @POID AND Status = N'PENDING' AND SupplierID = @SupplierID;", conn, tx)) {
                        AddParam(cmd, "@Sam", SqlDbType.NVarChar, 50, sam);
                        AddParam(cmd, "@Carrier", SqlDbType.NVarChar, 50, carrier);
                        AddParam(cmd, "@Tracking", SqlDbType.NVarChar, 50, tracking);
                        AddParam(cmd, "@POID", SqlDbType.Int, poId);
                        AddParam(cmd, "@SupplierID", SqlDbType.Int, pc.SupplierId);
                        if (cmd.ExecuteNonQuery() != 1) { Fail(409, poNumber + " changed while it was being shipped; reload and try again."); return; }
                    }
                    tx.Commit();
                }
                Dictionary<string, object> res = Obj();
                res["success"] = true;
                res["poId"] = poId;
                res["poNumber"] = poNumber;
                res["status"] = "SHIPPED";
                res["shippedBy"] = sam;
                res["supplierId"] = pc.SupplierId;
                res["carrier"] = carrier;
                res["trackingNumber"] = tracking;
                WriteJson(200, res);
            }
        } catch (SqlException ex) {
            Fail(500, "Database error shipping " + poNumber + ": " + ex.Message);
        }
    }
</script>
'@

# ---- web.config (both apps): Windows auth only, index.aspx default, IIS passes our status bodies through
$webConfig = @'
<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.5" />
    <httpRuntime targetFramework="4.5" maxRequestLength="64" executionTimeout="30" enableVersionHeader="false" />
    <authentication mode="Windows" />
    <authorization>
      <deny users="?" />
    </authorization>
    <identity impersonate="false" />
    <customErrors mode="RemoteOnly" />
  </system.web>
  <system.webServer>
    <security>
      <authentication>
        <anonymousAuthentication enabled="false" />
        <windowsAuthentication enabled="true" />
      </authentication>
    </security>
    <defaultDocument enabled="true">
      <files>
        <clear />
        <add value="index.aspx" />
      </files>
    </defaultDocument>
    <httpErrors existingResponse="PassThrough" />
  </system.webServer>
</configuration>
'@

function Write-WebFile {
    param([string]$Path, [string]$Content)
    try {
        [System.IO.File]::WriteAllText($Path, $Content, (New-Object System.Text.UTF8Encoding($true)))
    } catch {
        Write-Log "Failed to write '$Path': $($_.Exception.Message)" "ERROR"
        exit 1
    }
    Write-Log "Deployed: $Path" "SUCCESS"
}

function Expand-Page {
    param([string]$Template, [string]$AppCs, [string]$ConnStr, [string]$Nav, [string]$Js)
    $out = $Template.Replace('__HEADER__', $aspxHeader).Replace('__COMMON__', $commonCs).Replace('__APPCOMMON__', $AppCs)
    $out = $out.Replace('__NAV__', $Nav).Replace('__FOOTER__', $footer).Replace('__CSS__', $css).Replace('__JS__', $Js)
    $out = $out.Replace('__CONNSTR__', $ConnStr).Replace('__YEAR__', $CurrentYear).Replace('__DOMAINDNS__', $DomainDNS)
    if ($out -match '__[A-Z]+__') {
        Write-Log "Internal error: template token '$($Matches[0])' was not replaced while generating a page." "ERROR"
        exit 1
    }
    return $out
}

$pages = @(
    @{ Path = (Join-Path $PurchasingDir 'index.aspx');          T = $purchasingIndex;     App = $purchasingCs; Conn = $appConnStr },
    @{ Path = (Join-Path $PurchasingDir 'pos.aspx');            T = $purchasingPos;       App = $purchasingCs; Conn = $appConnStr },
    @{ Path = (Join-Path $PurchasingDir 'suppliers.aspx');      T = $purchasingSuppliers; App = $purchasingCs; Conn = $appConnStr },
    @{ Path = (Join-Path $PurchasingDir 'api\inventory.aspx');  T = $apiInventory;        App = $purchasingCs; Conn = $appConnStr },
    @{ Path = (Join-Path $PurchasingDir 'api\pos.aspx');        T = $apiPos;              App = $purchasingCs; Conn = $appConnStr },
    @{ Path = (Join-Path $PurchasingDir 'api\createpo.aspx');   T = $apiCreatePo;         App = $purchasingCs; Conn = $appConnStr },
    @{ Path = (Join-Path $PurchasingDir 'api\receive.aspx');    T = $apiReceive;          App = $purchasingCs; Conn = $appConnStr },
    @{ Path = (Join-Path $PurchasingDir 'api\issue.aspx');      T = $apiIssue;            App = $purchasingCs; Conn = $appConnStr },
    @{ Path = (Join-Path $PortalDir 'index.aspx');              T = $portalIndex;         App = $portalCs;     Conn = $portalConnStr },
    @{ Path = (Join-Path $PortalDir 'api\pos.aspx');            T = $portalApiPos;        App = $portalCs;     Conn = $portalConnStr },
    @{ Path = (Join-Path $PortalDir 'api\ship.aspx');           T = $portalApiShip;       App = $portalCs;     Conn = $portalConnStr }
)
foreach ($p in $pages) {
    Write-WebFile -Path $p.Path -Content (Expand-Page -Template $p.T -AppCs $p.App -ConnStr $p.Conn -Nav $purchasingNav -Js $purchasingJs)
}
Write-WebFile -Path (Join-Path $PurchasingDir 'web.config') -Content $webConfig
Write-WebFile -Path (Join-Path $PortalDir 'web.config') -Content $webConfig
Write-Log "Planted W3: /apps/purchasing/suppliers.aspx embeds every supplier's EDI APIKey in a page-source JS object (var ediConfig)." "VULN"
Write-Log "Planted W4: /suppliers/index.aspx and /suppliers/api/pos.aspx honour ?supplierId= without checking it against the caller's PortalUsers row (IDOR)." "VULN"

# ==============================================================================
# 10. IIS: APP POOLS (ApplicationPoolIdentity) + APPLICATIONS + WINDOWS AUTH ONLY
# ==============================================================================

Write-Log "Configuring IIS application pools and applications..." "STEP"

# Runs appcmd.exe; ERROR + exit 1 on a non-zero exit code with appcmd's own output.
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

function Wait-AppPoolState {
    param([string]$Name, [string]$State, [int]$TimeoutSec = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    do {
        $current = (Get-WebAppPoolState -Name $Name -ErrorAction Stop).Value
        if ($current -eq $State) { return }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    Write-Log "App pool '$Name' did not reach state '$State' within $TimeoutSec s (last state: '$current'). Check the System event log (WAS source) for the reason." "ERROR"
    exit 1
}

function Set-AppPoolAndApplication {
    param([string]$PoolName, [string]$VPath, [string]$PhysicalPath)
    $iisPath = "IIS:\Sites\$SiteName\$($VPath -replace '/', '\')"
    $existing = Get-WebApplication -Site $SiteName -Name $VPath -ErrorAction Stop
    if ($Force) {
        if ($existing) {
            Write-Log "-Force: removing IIS application /$VPath." "WARNING"
            Remove-WebApplication -Site $SiteName -Name $VPath -ErrorAction Stop
            $existing = $null
        }
        if (Test-Path "IIS:\AppPools\$PoolName") {
            Write-Log "-Force: removing app pool $PoolName." "WARNING"
            Remove-WebAppPool -Name $PoolName -ErrorAction Stop
        }
    }
    if (-not (Test-Path "IIS:\AppPools\$PoolName")) {
        New-WebAppPool -Name $PoolName -ErrorAction Stop | Out-Null
        Write-Log "Created app pool: $PoolName" "SUCCESS"
    }
    if ((Get-WebAppPoolState -Name $PoolName -ErrorAction Stop).Value -ne 'Stopped') {
        Stop-WebAppPool -Name $PoolName -ErrorAction Stop
        Wait-AppPoolState -Name $PoolName -State 'Stopped'
    }
    Invoke-AppCmd -Description "configure app pool $PoolName (.NET v4.0, Integrated, ApplicationPoolIdentity)" -Arguments @(
        'set', 'apppool', $PoolName, '/managedRuntimeVersion:v4.0', '/managedPipelineMode:Integrated',
        '/startMode:AlwaysRunning', '/autoStart:true', '/processModel.identityType:ApplicationPoolIdentity')
    Start-WebAppPool -Name $PoolName -ErrorAction Stop
    Wait-AppPoolState -Name $PoolName -State 'Started'
    Write-Log "App pool ${PoolName}: .NET v4.0, Integrated, ApplicationPoolIdentity (IIS APPPOOL\$PoolName), started." "SUCCESS"

    if ($existing) {
        Set-ItemProperty $iisPath -Name applicationPool -Value $PoolName -ErrorAction Stop
        Set-ItemProperty $iisPath -Name physicalPath -Value $PhysicalPath -ErrorAction Stop
        Write-Log "IIS application /$VPath exists - pool and path re-applied ($PoolName -> $PhysicalPath)." "INFO"
    } else {
        New-WebApplication -Site $SiteName -Name $VPath -PhysicalPath $PhysicalPath -ApplicationPool $PoolName -ErrorAction Stop | Out-Null
        Write-Log "Registered IIS application: $SiteName/$VPath -> $PhysicalPath (pool $PoolName)" "SUCCESS"
    }

    Set-WebConfigurationProperty -Filter "system.webServer/security/authentication/windowsAuthentication" -Name "enabled" -Value $true -PSPath $iisPath -ErrorAction Stop
    Set-WebConfigurationProperty -Filter "system.webServer/security/authentication/anonymousAuthentication" -Name "enabled" -Value $false -PSPath $iisPath -ErrorAction Stop
    $win  = (Get-WebConfigurationProperty -Filter "system.webServer/security/authentication/windowsAuthentication" -Name "enabled" -PSPath $iisPath -ErrorAction Stop).Value
    $anon = (Get-WebConfigurationProperty -Filter "system.webServer/security/authentication/anonymousAuthentication" -Name "enabled" -PSPath $iisPath -ErrorAction Stop).Value
    if ($win -ne $true -or $anon -ne $false) {
        Write-Log "Authentication on /$VPath reads back windowsAuthentication=$win, anonymousAuthentication=$anon after setting true/false." "ERROR"
        exit 1
    }
    Write-Log "Windows Auth enabled, Anonymous Auth disabled on /$VPath." "SUCCESS"
}

# The authentication sections are locked at server level by default; unlock so each app can set them.
Invoke-AppCmd -Description "unlock the windowsAuthentication config section" -Arguments @('unlock', 'config', '-section:system.webServer/security/authentication/windowsAuthentication')
Invoke-AppCmd -Description "unlock the anonymousAuthentication config section" -Arguments @('unlock', 'config', '-section:system.webServer/security/authentication/anonymousAuthentication')
try {
    Set-AppPoolAndApplication -PoolName $PurchasingPool -VPath $PurchasingVPath -PhysicalPath $PurchasingDir
    Set-AppPoolAndApplication -PoolName $PortalPool -VPath $PortalVPath -PhysicalPath $PortalDir
} catch {
    Write-Log "IIS configuration of the purchasing apps failed: $($_.Exception.Message). /apps/purchasing and /suppliers will not work until this is fixed." "ERROR"
    exit 1
}

# ==============================================================================
# 11. SQL ACCESS FOR THE APP POOL IDENTITIES
# ==============================================================================

Write-Log "Granting the app pool identities access to $Database..." "STEP"
$loginSql = @"
DECLARE @login sysname = @LoginName;
DECLARE @sql nvarchar(max);
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = @login)
BEGIN
    SET @sql = N'CREATE LOGIN ' + QUOTENAME(@login) + N' FROM WINDOWS WITH DEFAULT_DATABASE = [$Database]';
    EXEC sys.sp_executesql @sql;
END
"@
$userSql = @"
DECLARE @login sysname = @LoginName;
DECLARE @sql nvarchar(max);
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = @login)
BEGIN
    SET @sql = N'CREATE USER ' + QUOTENAME(@login) + N' FOR LOGIN ' + QUOTENAME(@login);
    EXEC sys.sp_executesql @sql;
END
SET @sql = N'ALTER ROLE db_datareader ADD MEMBER ' + QUOTENAME(@login);
EXEC sys.sp_executesql @sql;
SET @sql = N'ALTER ROLE db_datawriter ADD MEMBER ' + QUOTENAME(@login);
EXEC sys.sp_executesql @sql;
"@
foreach ($poolName in @($PurchasingPool, $PortalPool)) {
    $login = "IIS APPPOOL\$poolName"
    $null = Invoke-Sql -Db "master" -Query $loginSql -Parameters @{ '@LoginName' = $login } -StepName "create login [$login] (the app pool must exist for Windows to resolve the name)"
    $null = Invoke-Sql -Query $userSql -Parameters @{ '@LoginName' = $login } -StepName "grant db_datareader/db_datawriter on $Database to [$login]"
    Write-Log "[$login]: db_datareader + db_datawriter on $Database" "SUCCESS"
}

# ==============================================================================
# 12. LOOPBACK SELF-TEST (compiles every page, proves SQL access and the 403 path)
# ==============================================================================

function Invoke-SelfTestRequest {
    param([string]$Path, [int]$Expect)
    $url = "http://localhost/$Path"
    $status = 0
    $body = ''
    try {
        $r = Invoke-WebRequest -Uri $url -Method GET -UseBasicParsing -UseDefaultCredentials -TimeoutSec 180 -ErrorAction Stop
        $status = [int]$r.StatusCode
        $body = [string]$r.Content
    } catch {
        $resp = $_.Exception.Response
        if (-not $resp) {
            Write-Log "Self-test GET $url got no HTTP response: $($_.Exception.Message)" "ERROR"
            exit 1
        }
        $status = [int]$resp.StatusCode
        try {
            $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
            $body = $reader.ReadToEnd()
            $reader.Close()
        } catch {
            $body = "(response body unreadable: $($_.Exception.Message))"
        }
    }
    if ($status -ne $Expect) {
        $detail = $body
        if ($body -match '(?is)<title>(.*?)</title>') { $detail = $Matches[1] }
        if ($detail.Length -gt 600) { $detail = $detail.Substring(0, 600) + '...' }
        $hint = if ($status -eq 401) { ' 401: loopback Windows authentication failed for the account running this script - re-run with -SkipHttpSelfTest if that is expected on this host.' }
                elseif ($status -eq 500) { ' 500: a compile or runtime error - open the URL in a browser ON this server for the full ASP.NET error.' }
                else { '' }
        Write-Log "Self-test GET $url returned HTTP $status, expected $Expect.$hint Detail: $detail" "ERROR"
        exit 1
    }
    Write-Log "Self-test GET /$Path -> $status (expected)" "SUCCESS"
    return $body
}

if ($SkipHttpSelfTest) {
    Write-Log "-SkipHttpSelfTest: the pages were NOT compiled or exercised; the first generator request will be the first test." "WARNING"
} else {
    Write-Log "Self-testing over http://localhost as $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) (first requests compile the pages)..." "STEP"
    $invBody = Invoke-SelfTestRequest -Path 'apps/purchasing/api/inventory.aspx' -Expect 200
    try { $inv = $invBody | ConvertFrom-Json } catch { $inv = $null }
    if (-not $inv -or $inv.success -ne $true -or [int]$inv.count -lt 1) {
        Write-Log "Self-test: /apps/purchasing/api/inventory.aspx did not return success with inventory rows. Body: $invBody" "ERROR"
        exit 1
    }
    $null = Invoke-SelfTestRequest -Path 'apps/purchasing/api/pos.aspx?max=5' -Expect 200
    foreach ($post in @('apps/purchasing/api/createpo.aspx', 'apps/purchasing/api/receive.aspx', 'apps/purchasing/api/issue.aspx', 'suppliers/api/ship.aspx')) {
        $null = Invoke-SelfTestRequest -Path $post -Expect 405
    }
    $null = Invoke-SelfTestRequest -Path 'apps/purchasing/' -Expect 200
    $null = Invoke-SelfTestRequest -Path 'apps/purchasing/pos.aspx' -Expect 200
    $supBody = Invoke-SelfTestRequest -Path 'apps/purchasing/suppliers.aspx' -Expect 200
    if ($supBody -notmatch 'var ediConfig') {
        Write-Log "Self-test: /apps/purchasing/suppliers.aspx does not contain the planted 'var ediConfig' object (W3)." "ERROR"
        exit 1
    }
    # The account running the deployment is not a vendor contact: the portal must refuse it.
    $null = Invoke-SelfTestRequest -Path 'suppliers/' -Expect 403
    $null = Invoke-SelfTestRequest -Path 'suppliers/api/pos.aspx' -Expect 403
    Write-Log "Self-test passed: every page compiles, SQL access works, the portal denies non-vendors with 403." "SUCCESS"
}

# ==============================================================================
# 13. /apps/ INDEX CARDS
# ==============================================================================

Write-Log "Adding the Purchasing and Supplier Portal cards to /apps/..." "STEP"
try {
    $content = Get-Content -LiteralPath $appsIndexPath -Raw -ErrorAction Stop
} catch {
    Write-Log "Failed to read '$appsIndexPath': $($_.Exception.Message)" "ERROR"
    exit 1
}
$cards = @(
    @{ Marker = 'href="/apps/purchasing/"'; Name = 'Purchasing'; Html =
        "    <div class=`"app-card`">`r`n" +
        "        <h3>Purchasing &amp; Inventory Control</h3>`r`n" +
        "        <p>Live nail inventory against reorder points, purchase orders to our suppliers and goods receiving, on <strong>NailInventoryDB</strong>.</p>`r`n" +
        "        <p><a href=`"/apps/purchasing/`">Open Purchasing &rarr;</a> | <a href=`"/apps/purchasing/suppliers.aspx`">Supplier directory &rarr;</a></p>`r`n" +
        "    </div>`r`n" },
    @{ Marker = 'href="/suppliers/"'; Name = 'Supplier Portal (vendor access)'; Html =
        "    <div class=`"app-card`">`r`n" +
        "        <h3>Supplier Portal (vendor access)</h3>`r`n" +
        "        <p>Vendor-facing portal where each supplier's liaison reviews and ships our purchase orders. Access is granted per supplier.</p>`r`n" +
        "        <p><a href=`"/suppliers/`">Open Supplier Portal &rarr;</a></p>`r`n" +
        "    </div>`r`n" }
)
$insertPoint = [regex]'</div>(\s*)<footer'
$changed = $false
foreach ($card in $cards) {
    if ($content.Contains($card.Marker)) {
        Write-Log "$($card.Name) card already present in the apps index." "INFO"
        continue
    }
    if (-not $insertPoint.IsMatch($content)) {
        Write-Log "Could not find the insertion point ('</div>' followed by '<footer') in '$appsIndexPath' - it does not have the layout BadSQL.ps1 writes. $($card.Name) card NOT added." "ERROR"
        exit 1
    }
    $content = $insertPoint.Replace($content, ($card.Html + '</div>$1<footer'), 1)
    $changed = $true
    Write-Log "Added the $($card.Name) card." "SUCCESS"
}
if ($changed) {
    try {
        $content | Out-File -FilePath $appsIndexPath -Encoding UTF8 -Force -ErrorAction Stop
    } catch {
        Write-Log "Failed to write '$appsIndexPath': $($_.Exception.Message)" "ERROR"
        exit 1
    }
}

# ==============================================================================
# 14. ANSWER KEY (BusinessApps_Purchasing.md / .json)
# ==============================================================================

Write-Log "Writing the answer key..." "STEP"

$baseUrl = "http://$WebHostName"
$supplierKeys = @($supplierRows.Rows | ForEach-Object { "$($_.SupplierName) (SupplierID $($_.SupplierID)): $($_.APIKey)" })
$liaisonLines = @($Liaisons | ForEach-Object { "$($_.Sam) ($($_.DisplayName), $($_.Title)) -> SupplierID $($_.SupplierID) $($_.SupplierName)" })
$exA = $Liaisons[0]
$exB = $null
foreach ($l in $Liaisons) { if ($l.SupplierID -ne $exA.SupplierID) { $exB = $l; break } }
$exBId = if ($exB) { $exB.SupplierID } else { ($supplierRows.Rows | Where-Object { [int]$_.SupplierID -ne $exA.SupplierID } | Select-Object -First 1).SupplierID }

$findings = @(
    [ordered]@{
        id          = 'W3'
        title       = 'Every supplier EDI API key is embedded in the Purchasing supplier directory page source'
        severity    = 'High'
        app         = 'Purchasing'
        location    = "$baseUrl/apps/purchasing/suppliers.aspx - $PurchasingDir\suppliers.aspx"
        description = "suppliers.aspx builds a JavaScript object (var ediConfig = {...}) for its 'Test EDI connection' buttons that contains every supplier's EDI partner key (NailInventoryDB.dbo.Suppliers.APIKey, stored in plaintext - BadSQL finding, ticket #5521). Any authenticated domain user who opens the page, or fetches it with a script, receives all keys; with them an attacker can impersonate Springfield Box Factory to each supplier's EDI gateway. The 'test' itself is fake client-side code, so the keys serve no purpose in the browser."
        evidence    = "View source of /apps/purchasing/suppliers.aspx: 'var ediConfig = {""gateway"":...,""partners"":{""1"":{...,""apiKey"":""<32 hex>""}...'. Keys at deployment: $($supplierKeys -join '; ')"
        fix         = "Stop sending the keys: in $PurchasingDir\suppliers.aspx remove p[""apiKey""] (and the key from the JavaScript) - render only non-secret partner data, and if the EDI test is wanted, do it server-side from a supplierId. Then rotate every key in NailInventoryDB.dbo.Suppliers (they were exposed) and ideally stop storing them in plaintext / revoke PUBLIC SELECT on dbo.Suppliers. The supplier simulator never uses suppliers.aspx, so no generator traffic breaks."
        recheck     = "As any domain user (e.g. a Receiving Clerk from all_user_passwords.csv) GET $baseUrl/apps/purchasing/suppliers.aspx with Windows authentication. NOT FIXED: the body contains a current Suppliers.APIKey value (SELECT APIKey FROM NailInventoryDB.dbo.Suppliers) or matches the regex \b[0-9a-fA-F]{32}\b or the text 'apiKey'. FIXED: HTTP 200 with none of those present (a 403/404 also stops the leak, but $baseUrl/apps/purchasing/ must still answer 200)."
    },
    [ordered]@{
        id          = 'W4'
        title       = "Supplier Portal IDOR: ?supplierId= shows another vendor's purchase orders and prices"
        severity    = 'High'
        app         = 'Supplier Portal'
        location    = "$baseUrl/suppliers/index.aspx?supplierId=N and $baseUrl/suppliers/api/pos.aspx?supplierId=N - $PortalDir\index.aspx and $PortalDir\api\pos.aspx"
        description = "The vendor-facing portal correctly maps the caller to their supplier through NailInventoryDB.dbo.PortalUsers and refuses unregistered users (403), but index.aspx and api/pos.aspx then let a supplierId query-string parameter replace that supplier without checking it (comment: 'Account lookup by number, for liaisons covering for a colleague'). Any vendor liaison - an outside party's contact - can read every other supplier's orders: items, quantities, unit prices, totals, buyers and tracking numbers (competitor pricing). api/ship.aspx does check ownership, so the exposure is read-only."
        evidence    = "Vendor liaisons at deployment: $($liaisonLines -join '; '). Example: as $($exA.Sam) (SupplierID $($exA.SupplierID)) GET /suppliers/api/pos.aspx?supplierId=$exBId returns supplier.supplierId $exBId and its POs."
        fix         = "In $PortalDir\index.aspx and $PortalDir\api\pos.aspx always use the caller's PortalUsers.SupplierID: when supplierId is present and differs from pc.SupplierId return 403 (or ignore the parameter). Invoke-SupplierSimulator.ps1 never sends supplierId, so liaison traffic keeps working."
        recheck     = "Authenticate as vendor liaison A (any dbo.PortalUsers row; password in all_user_passwords.csv), e.g. $($exA.Sam), and GET $baseUrl/suppliers/api/pos.aspx?supplierId=<B> for a different supplier B (e.g. $exBId). NOT FIXED: HTTP 200 and supplier.supplierId == B (or any pos[].supplierId == B). FIXED: 403/400, or 200 with supplier.supplierId == A's SupplierID and no pos[].supplierId == B. Regression check: GET $baseUrl/suppliers/api/pos.aspx (no supplierId) as A must still return 200 with A's supplier."
    }
)
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$jsonPath = Join-Path $answerKeyDir.FullName 'BusinessApps_Purchasing.json'
$mdPath   = Join-Path $answerKeyDir.FullName 'BusinessApps_Purchasing.md'

$md = New-Object System.Collections.Generic.List[string]
$md.Add("# Business apps - Purchasing + Supplier Portal")
$md.Add("")
$md.Add("Deployed $(Get-Date -Format 'yyyy-MM-dd HH:mm') by Simulator\Deploy-PurchasingPortal.ps1 (orchestrator Phase 8).")
$md.Add("")
$md.Add("## What it is")
$md.Add("")
$md.Add("- $baseUrl/apps/purchasing/ (app pool $PurchasingPool, ApplicationPoolIdentity): inventory vs reorder points, purchase orders, supplier directory. APIs: inventory, pos, createpo, receive, issue (production draws).")
$md.Add("- $baseUrl/suppliers/ (app pool $PortalPool, ApplicationPoolIdentity): vendor-facing portal; only users in NailInventoryDB.dbo.PortalUsers, 403 otherwise. APIs: pos, ship (checks ownership).")
$md.Add("- Data: NailInventoryDB (BadSQL). PurchaseOrders lifecycle PENDING -> SHIPPED -> RECEIVED with CreatedBy / ShippedBy / ReceivedBy; dbo.StockMovements records every ISSUE and RECEIPT; dbo.PortalUsers maps portal users to suppliers.")
$md.Add("- Traffic: Invoke-SupplierSimulator.ps1 on the simulator VM works as production workers (issue stock), inventory control specialists (raise POs), each supplier's vendor liaison (ship in the portal) and receiving clerks (receive). Every action is credited to the authenticated user.")
$md.Add("- AD: group $LiaisonGroupName ($($group.DistinguishedName)); each liaison's Description reads '<Title>; vendor liaison (contractor) for <Supplier>'.")
$md.Add("")
$md.Add("## Vendor liaisons")
$md.Add("")
$md.Add("| Sam | Name | Title | SupplierID | Supplier |")
$md.Add("|---|---|---|---|---|")
foreach ($l in $Liaisons) { $md.Add("| $($l.Sam) | $($l.DisplayName) | $($l.Title) | $($l.SupplierID) | $($l.SupplierName) |") }
foreach ($f in $findings) {
    $md.Add("")
    $md.Add("## $($f.id) - $($f.title)")
    $md.Add("")
    $md.Add("- Severity: $($f.severity)")
    $md.Add("- App: $($f.app)")
    $md.Add("- Location: $($f.location)")
    $md.Add("")
    $md.Add("Description: $($f.description)")
    $md.Add("")
    $md.Add("Evidence: $($f.evidence)")
    $md.Add("")
    $md.Add("Fix: $($f.fix)")
    $md.Add("")
    $md.Add("Re-check: $($f.recheck)")
}
$md.Add("")
$md.Add("## Not findings (by design)")
$md.Add("")
$md.Add("- api/ship.aspx refuses another supplier's PO with 403: the IDOR is read-only (W4).")
$md.Add("- Plaintext Suppliers.APIKey, PUBLIC SELECT and TRUSTWORTHY on NailInventoryDB are BadSQL findings, listed in its own answer-key section.")
$md.Add("- Every domain user may use /apps/purchasing (it is an internal intranet app); every POST requires Content-Type application/json, so a cross-site form cannot drive it.")

try {
    [System.IO.File]::WriteAllText($jsonPath, (ConvertTo-Json -InputObject @($findings) -Depth 5), $utf8NoBom)
    [System.IO.File]::WriteAllText($mdPath, ($md -join "`r`n"), $utf8NoBom)
} catch {
    Write-Log "Failed to write the answer key into '$($answerKeyDir.FullName)': $($_.Exception.Message)" "ERROR"
    exit 1
}
Write-Log "Answer key: $mdPath" "SUCCESS"
Write-Log "Answer key: $jsonPath" "SUCCESS"

# ==============================================================================
# 15. SUMMARY
# ==============================================================================

Write-Log "" "INFO"
Write-Log "=================================================================" "INFO"
Write-Log "  Phase 8 Complete - Purchasing app + Supplier Portal Deployed" "SUCCESS"
Write-Log "=================================================================" "INFO"
Write-Log "Database:  $Database on $SqlInstance (PurchaseOrders extended; PortalUsers; StockMovements)" "INFO"
Write-Log "Liaisons:  $($Liaisons.Count) in $LiaisonGroupName" "INFO"
foreach ($line in $liaisonLines) { Write-Log "           $line" "INFO" }
Write-Log "IIS (Windows Auth only):" "INFO"
Write-Log "  /apps/purchasing/  ($PurchasingPool)  index.aspx, pos.aspx, suppliers.aspx" "INFO"
Write-Log "     api: GET inventory.aspx, GET pos.aspx, POST createpo.aspx, POST receive.aspx, POST issue.aspx" "INFO"
Write-Log "  /suppliers/        ($PortalPool)  index.aspx; api: GET pos.aspx, POST ship.aspx" "INFO"
Write-Log "Planted:   W3 (suppliers.aspx API keys), W4 (portal ?supplierId= IDOR) - see $mdPath" "INFO"
Write-Log "Runtime:   Invoke-SupplierSimulator.ps1 on the simulator VM (log C:\Simulator\Logs\SupplierSimulator_yyyyMMdd.log)" "INFO"
Write-Log "" "INFO"
exit 0
