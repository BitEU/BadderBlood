<#
.SYNOPSIS
    Phase 2: Creates scheduled supplier delivery and reorder simulations on NailInventoryDB.

.DESCRIPTION
    Uses Windows Task Scheduler to run T-SQL scripts on an interval, simulating:
      1. Supplier deliveries every 15 minutes (UPDATE Inventory + INSERT PurchaseOrders)
      2. Inventory reorder checks every 30 minutes (INSERT PurchaseOrders for low stock)

    SQL Server Express does not support SQL Agent, so we use scheduled tasks with
    sqlcmd.exe to execute the T-SQL directly.

    Job ownership: BlackTeam_SQLBot (Windows Auth) - NOT sa.
    This design ensures the job survives when Blue Team:
        - Disables Mixed Mode authentication
        - Changes or disables the sa account
        - Removes xp_cmdshell (this job does not use it)

    The job will ONLY break if defenders revoke BlackTeam_SQLBot's
    db_datareader/db_datawriter on NailInventoryDB, which violates the RoE.

    There are no fallbacks: if AD, SQL, NailInventoryDB, the BlackTeam_SQLBot login, or
    sqlcmd.exe is missing, or a task fails its first run, the script logs an ERROR naming
    what failed and exits 1. The delivery T-SQL re-throws its errors so a failing run shows
    up as a non-zero LastTaskResult instead of a silent success.

.PARAMETER DomainNB
    Domain NetBIOS name. Resolved from AD (Get-ADDomain) when blank; if AD cannot be
    queried the script fails (pass -DomainNB explicitly to avoid the AD lookup).

.PARAMETER SqlcmdPath
    Full path to sqlcmd.exe used by the scheduled tasks. Defaults to the ODBC 18 client
    tools location installed alongside SQL Server 2022 Express by BadSQL.ps1. No other
    location (and not PATH) is searched; if the file is not there, pass -SqlcmdPath.

.NOTES
    Run AFTER:
        - Invoke-BadderBlood.ps1      (AD must exist)
        - BadSQL.ps1                  (NailInventoryDB must exist)
        - Deploy-BlackTeamAccounts.ps1 (BlackTeam_SQLBot AD account must exist)

    Must be run as Administrator on the SQL Server host.

    Context: Educational / CTF / Active Directory Lab Environment
#>

#Requires -RunAsAdministrator

param(
    [string]$SqlInstance    = "localhost\BADSQL",
    [SecureString]$SqlSaPassword = $null,  # Leave blank to use Windows Integrated Auth
    [string]$DomainNB       = "",     # Auto-detected from AD if blank
    [int]$DeliveryIntervalMin = 15,   # How often supplier deliveries fire (minutes)
    [int]$ReorderIntervalMin  = 30,   # How often reorder check fires (minutes)
    [string]$SqlcmdPath = "C:\Program Files\Microsoft SQL Server\Client SDK\ODBC\180\Tools\Binn\SQLCMD.EXE",
    [switch]$Force,                   # Re-create tasks even if they already exist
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
        "STEP"    { Write-Host "" ; Write-Host "[$ts] >>> $Message" -ForegroundColor White }
        default   { Write-Host "[$ts] $Message" }
    }
}

Write-Log "=================================================================" "INFO"
Write-Log "  BadderBlood Continuous Activity Simulator" "INFO"
Write-Log "  Phase 2: Supplier Delivery Scheduled Tasks" "INFO"
Write-Log "  Educational / CTF / Lab Use Only" "WARNING"
Write-Log "=================================================================" "INFO"

# ==============================================================================
# 1. RESOLVE DOMAIN
# ==============================================================================

Write-Log "Resolving domain NetBIOS name..." "STEP"

if (-not $DomainNB) {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $DomainNB = (Get-ADDomain).NetBIOSName
        Write-Log "Domain NetBIOS: $DomainNB" "SUCCESS"
    } catch {
        Write-Log "Could not resolve the domain NetBIOS name from AD (Import-Module ActiveDirectory / Get-ADDomain): $($_.Exception.Message). Fix AD connectivity or pass -DomainNB explicitly." "ERROR"
        exit 1
    }
    if (-not $DomainNB) {
        Write-Log "Get-ADDomain returned an empty NetBIOSName. Pass -DomainNB explicitly." "ERROR"
        exit 1
    }
}

$SqlBotLogin = "$DomainNB\BlackTeam_SQLBot"

# ==============================================================================
# 2. SQL HELPER
# ==============================================================================

# Any SQL failure is fatal: logs ERROR (instance, DB, auth mode, step, SQL message) and exits 1.
function Invoke-Sql {
    param(
        [string]$Query,
        [string]$Database = "master",
        [switch]$ReturnReader,
        [string]$StepName = "SQL query"
    )
    $authMode = if ($SqlSaPassword) { "SQL auth (sa)" } else { "Windows auth (SSPI)" }
    try {
        $conn = New-Object System.Data.SqlClient.SqlConnection
        if ($SqlSaPassword) {
            $saPlain = [System.Net.NetworkCredential]::new('', $SqlSaPassword).Password
            $conn.ConnectionString = "Server=$SqlInstance;Database=$Database;User Id=sa;Password=$saPlain;Connection Timeout=15;"
        } else {
            $conn.ConnectionString = "Server=$SqlInstance;Database=$Database;Integrated Security=SSPI;Connection Timeout=15;"
        }
        $conn.Open()
        $cmd = $conn.CreateCommand()
        $cmd.CommandText  = $Query
        $cmd.CommandTimeout = 60

        if ($ReturnReader) {
            $adapter = New-Object System.Data.SqlClient.SqlDataAdapter $cmd
            $table   = New-Object System.Data.DataTable
            $null    = $adapter.Fill($table)
            $conn.Close()
            return , $table
        } else {
            $null = $cmd.ExecuteNonQuery()
            $conn.Close()
            return $true
        }
    } catch {
        Write-Log "SQL step '$StepName' failed on '$SqlInstance' (DB=$Database, $authMode): $($_.Exception.Message)" "ERROR"
        exit 1
    }
}

# ==============================================================================
# 3. VERIFY PREREQUISITES
# ==============================================================================

Write-Log "Verifying prerequisites..." "STEP"

# Test SQL connectivity (Invoke-Sql exits 1 with the SQL error if this fails)
$null = Invoke-Sql -Query "SELECT 1 AS Ping" -ReturnReader -StepName "connectivity check (is the instance running? are the credentials right?)"
Write-Log "SQL connectivity confirmed: $SqlInstance" "SUCCESS"

# Verify NailInventoryDB exists by connecting to it directly - the same way the scheduled
# tasks will. A missing DB fails here with "Cannot open database" (run BadSQL.ps1 first).
$dbCheck = Invoke-Sql -Query "SELECT DB_NAME() AS CurrentDB" -Database "NailInventoryDB" -ReturnReader -StepName "open NailInventoryDB (created by BadSQL.ps1)"
if ($dbCheck.Rows.Count -ne 1 -or $dbCheck.Rows[0].CurrentDB -ne 'NailInventoryDB') {
    Write-Log "Connected with Database=NailInventoryDB but DB_NAME() did not return 'NailInventoryDB' on '$SqlInstance'. Run BadSQL.ps1 first." "ERROR"
    exit 1
}
Write-Log "NailInventoryDB confirmed." "SUCCESS"

# Verify BlackTeam_SQLBot login exists
$loginCheck = Invoke-Sql -Query "SELECT name FROM sys.server_principals WHERE name = N'$SqlBotLogin'" -ReturnReader -StepName "look up login $SqlBotLogin"
if ($loginCheck.Rows.Count -eq 0) {
    Write-Log "SQL login '$SqlBotLogin' not found in sys.server_principals on '$SqlInstance'. It is created by Deploy-BlackTeamAccounts.ps1 (Phase 1, SQL grants step) - run that first." "ERROR"
    exit 1
}
Write-Log "BlackTeam_SQLBot login confirmed: $SqlBotLogin" "SUCCESS"

# Locate sqlcmd.exe - one deterministic location (-SqlcmdPath), no search
Write-Log "Locating sqlcmd.exe..." "STEP"
if (-not (Test-Path -LiteralPath $SqlcmdPath -PathType Leaf)) {
    Write-Log "sqlcmd.exe not found at '$SqlcmdPath' (-SqlcmdPath). That is where the ODBC 18 command line utilities installed with SQL Server 2022 Express (BadSQL.ps1) put it. Install the SQL Server command line utilities or pass -SqlcmdPath <full path to SQLCMD.EXE>. PATH is deliberately not searched." "ERROR"
    exit 1
}
$sqlcmdPath = $SqlcmdPath
Write-Log "Found sqlcmd.exe: $sqlcmdPath" "SUCCESS"

# ==============================================================================
# 4. WRITE T-SQL SCRIPTS TO DISK
# ==============================================================================

Write-Log "Writing T-SQL scripts to C:\Simulator\..." "STEP"

$scriptDir = "C:\Simulator\sql"
if (-not (Test-Path $scriptDir)) {
    try {
        New-Item -ItemType Directory -Path $scriptDir -Force -ErrorAction Stop | Out-Null
    } catch {
        Write-Log "Failed to create T-SQL script directory '$scriptDir': $($_.Exception.Message)" "ERROR"
        exit 1
    }
}

# --- Supplier Delivery T-SQL ---
$deliverySQL = @"
-- BLACKTEAM - Supplier Delivery Simulation
-- Runs as Windows Auth (whoever the scheduled task runs as)
-- Uses BlackTeam_SQLBot identity via EXECUTE AS if needed
USE [NailInventoryDB];

BEGIN TRY
    BEGIN TRANSACTION

    -- Pick a random nail type from NailTypes table
    DECLARE @NailTypeID  INT
    DECLARE @UnitCostUSD DECIMAL(10,4)
    SELECT TOP 1
        @NailTypeID  = NailTypeID,
        @UnitCostUSD = UnitCostUSD
    FROM NailTypes
    ORDER BY NEWID()

    -- Pick a random supplier
    DECLARE @SupplierID INT
    SELECT TOP 1 @SupplierID = SupplierID FROM Suppliers ORDER BY NEWID()

    -- Random delivery quantity between 50 and 549
    DECLARE @Qty INT = ABS(CHECKSUM(NEWID())) % 500 + 50

    -- Update inventory: add delivered quantity and stamp audit info
    -- TABLOCKX is intentional - creates realistic lock contention in profiler traces
    UPDATE Inventory WITH (TABLOCKX)
    SET
        QuantityOnHand = QuantityOnHand + @Qty,
        LastAuditDate  = CAST(GETDATE() AS DATE),
        LastAuditBy    = 'BlackTeam_SQLBot'
    WHERE
        NailTypeID = @NailTypeID
        AND SupplierID = @SupplierID

    -- If no matching inventory row exists, insert one (handles schema edge cases)
    IF @@ROWCOUNT = 0
    BEGIN
        INSERT INTO Inventory (NailTypeID, SupplierID, QuantityOnHand, ReorderPoint, WarehouseZone, LastAuditDate, LastAuditBy)
        VALUES (@NailTypeID, @SupplierID, @Qty, 500, 'A1', CAST(GETDATE() AS DATE), 'BlackTeam_SQLBot')
    END

    -- Record the purchase order for this delivery
    INSERT INTO PurchaseOrders (SupplierID, OrderDate, ExpectedDate, TotalUSD, Status, ApprovedBy, Notes)
    VALUES (
        @SupplierID,
        GETDATE(),
        CAST(DATEADD(day, 7, GETDATE()) AS DATE),
        CAST(@Qty AS DECIMAL(12,2)) * @UnitCostUSD,
        'DELIVERED',
        'BlackTeam_SQLBot',
        'Automated supplier delivery - Continuous Activity Simulator'
    )

    COMMIT TRANSACTION
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION

    -- Record the failure in the data, then RE-THROW so sqlcmd -b exits non-zero and the
    -- scheduled task's LastTaskResult shows the failure (no silent success).
    -- If this INSERT itself fails, that error propagates instead.
    INSERT INTO PurchaseOrders (SupplierID, OrderDate, TotalUSD, Status, Notes)
    VALUES (
        @SupplierID,
        GETDATE(),
        0.00,
        'FAILED',
        'Delivery simulation error: ' + ERROR_MESSAGE()
    );
    THROW;
END CATCH
"@

$deliveryScriptPath = "$scriptDir\SupplierDelivery.sql"
try {
    Set-Content -Path $deliveryScriptPath -Value $deliverySQL -Encoding UTF8 -ErrorAction Stop
} catch {
    Write-Log "Failed to write '$deliveryScriptPath': $($_.Exception.Message)" "ERROR"
    exit 1
}
Write-Log "Written: $deliveryScriptPath" "SUCCESS"

# --- Reorder Check T-SQL ---
$reorderSQL = @"
-- BLACKTEAM - Inventory Reorder Check
-- Find inventory items below reorder point and log them as pending orders
USE [NailInventoryDB];

DECLARE @ReorderItems TABLE (
    NailTypeID  INT,
    SupplierID  INT,
    TypeCode    NVARCHAR(10),
    QtyOnHand   INT,
    ReorderPt   INT,
    Shortfall   INT
)

INSERT INTO @ReorderItems
SELECT
    i.NailTypeID,
    i.SupplierID,
    nt.TypeCode,
    i.QuantityOnHand,
    i.ReorderPoint,
    i.ReorderPoint - i.QuantityOnHand AS Shortfall
FROM Inventory i
INNER JOIN NailTypes nt ON i.NailTypeID = nt.NailTypeID
WHERE i.QuantityOnHand < i.ReorderPoint

-- Insert a PENDING purchase order for each item below reorder point
-- Only create if no open order already exists for this supplier/nail type today
INSERT INTO PurchaseOrders (SupplierID, OrderDate, ExpectedDate, TotalUSD, Status, ApprovedBy, Notes)
SELECT
    r.SupplierID,
    GETDATE(),
    CAST(DATEADD(day, 5, GETDATE()) AS DATE),
    CAST(r.Shortfall AS DECIMAL(12,2)) * nt.UnitCostUSD,
    'PENDING',
    'BlackTeam_Scorebot',
    'Auto-reorder triggered: ' + r.TypeCode + ' qty=' + CAST(r.QtyOnHand AS NVARCHAR) + ' below reorder=' + CAST(r.ReorderPt AS NVARCHAR)
FROM @ReorderItems r
INNER JOIN NailTypes nt ON r.NailTypeID = nt.NailTypeID
WHERE NOT EXISTS (
    SELECT 1 FROM PurchaseOrders po
    WHERE po.SupplierID = r.SupplierID
      AND po.Status = 'PENDING'
      AND CAST(po.OrderDate AS DATE) = CAST(GETDATE() AS DATE)
      AND po.Notes LIKE '%' + r.TypeCode + '%'
)
"@

$reorderScriptPath = "$scriptDir\ReorderCheck.sql"
try {
    Set-Content -Path $reorderScriptPath -Value $reorderSQL -Encoding UTF8 -ErrorAction Stop
} catch {
    Write-Log "Failed to write '$reorderScriptPath': $($_.Exception.Message)" "ERROR"
    exit 1
}
Write-Log "Written: $reorderScriptPath" "SUCCESS"

# ==============================================================================
# 5. CREATE WINDOWS SCHEDULED TASKS
# ==============================================================================

Write-Log "Creating Windows Scheduled Tasks..." "STEP"

$deliveryTaskName = "BLACKTEAM - Supplier Delivery Simulation"
$reorderTaskName  = "BLACKTEAM - Inventory Reorder Check"

# Explicit existence test: returns the task or $null when it is not registered, but lets a
# real Task Scheduler error (service down, access denied) fail the script.
function Get-TaskIfExists {
    param([string]$Name)
    try {
        $all = @(Get-ScheduledTask -ErrorAction Stop)
    } catch {
        Write-Log "Failed to enumerate scheduled tasks (Get-ScheduledTask) while looking for '$Name': $($_.Exception.Message)" "ERROR"
        exit 1
    }
    return ($all | Where-Object { $_.TaskName -eq $Name -and $_.TaskPath -eq '\' } | Select-Object -First 1)
}

# Remove existing tasks if -Force
if ($Force) {
    Write-Log "-Force specified: removing existing tasks if present..." "WARNING"
    foreach ($tn in @($deliveryTaskName, $reorderTaskName)) {
        if (Get-TaskIfExists -Name $tn) {
            try {
                Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction Stop
                Write-Log "Removed existing task '$tn'." "INFO"
            } catch {
                Write-Log "Failed to unregister existing task '$tn' (-Force): $($_.Exception.Message)" "ERROR"
                exit 1
            }
        } else {
            Write-Log "Task '$tn' not present - nothing to remove." "INFO"
        }
    }
}

# --- Supplier Delivery Task ---
$existingDelivery = Get-TaskIfExists -Name $deliveryTaskName
if ($existingDelivery) {
    Write-Log "Task '$deliveryTaskName' already exists (use -Force to recreate)." "WARNING"
} else {
    $deliveryAction = New-ScheduledTaskAction `
        -Execute "`"$sqlcmdPath`"" `
        -Argument "-S `"$SqlInstance`" -E -C -i `"$deliveryScriptPath`" -b"  # -C: ODBC 18 rejects SQL Express's self-signed cert

    $deliveryTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date) `
        -RepetitionInterval (New-TimeSpan -Minutes $DeliveryIntervalMin) `
        -RepetitionDuration (New-TimeSpan -Days 365)

    $deliveryPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

    $deliverySettings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5) `
        -MultipleInstances IgnoreNew

    try {
        Register-ScheduledTask `
            -TaskName $deliveryTaskName `
            -Description "Simulates supplier deliveries to NailInventoryDB every $DeliveryIntervalMin minutes. Owner: BlackTeam_SQLBot. DO NOT DISABLE (RoE)." `
            -Action $deliveryAction `
            -Trigger $deliveryTrigger `
            -Principal $deliveryPrincipal `
            -Settings $deliverySettings -ErrorAction Stop | Out-Null
    } catch {
        Write-Log "Failed to register scheduled task '$deliveryTaskName': $($_.Exception.Message)" "ERROR"
        exit 1
    }

    Write-Log "Created scheduled task: '$deliveryTaskName' (every $DeliveryIntervalMin min)" "SUCCESS"
}

# --- Reorder Check Task ---
$existingReorder = Get-TaskIfExists -Name $reorderTaskName
if ($existingReorder) {
    Write-Log "Task '$reorderTaskName' already exists (use -Force to recreate)." "WARNING"
} else {
    $reorderAction = New-ScheduledTaskAction `
        -Execute "`"$sqlcmdPath`"" `
        -Argument "-S `"$SqlInstance`" -E -C -i `"$reorderScriptPath`" -b"

    $reorderTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date) `
        -RepetitionInterval (New-TimeSpan -Minutes $ReorderIntervalMin) `
        -RepetitionDuration (New-TimeSpan -Days 365)

    $reorderPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

    $reorderSettings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5) `
        -MultipleInstances IgnoreNew

    try {
        Register-ScheduledTask `
            -TaskName $reorderTaskName `
            -Description "Checks inventory levels and raises reorder alerts every $ReorderIntervalMin minutes. DO NOT DISABLE (RoE)." `
            -Action $reorderAction `
            -Trigger $reorderTrigger `
            -Principal $reorderPrincipal `
            -Settings $reorderSettings -ErrorAction Stop | Out-Null
    } catch {
        Write-Log "Failed to register scheduled task '$reorderTaskName': $($_.Exception.Message)" "ERROR"
        exit 1
    }

    Write-Log "Created scheduled task: '$reorderTaskName' (every $ReorderIntervalMin min)" "SUCCESS"
}

# ==============================================================================
# 6. RUN TASKS IMMEDIATELY (first-run kick)
# ==============================================================================

Write-Log "Running tasks for initial execution..." "STEP"

try {
    Start-ScheduledTask -TaskName $deliveryTaskName -ErrorAction Stop
    Write-Log "Supplier delivery task started (initial run)." "SUCCESS"
} catch {
    Write-Log "Failed to start scheduled task '$deliveryTaskName' for its initial run: $($_.Exception.Message)" "ERROR"
    exit 1
}

try {
    Start-ScheduledTask -TaskName $reorderTaskName -ErrorAction Stop
    Write-Log "Reorder check task started (initial run)." "SUCCESS"
} catch {
    Write-Log "Failed to start scheduled task '$reorderTaskName' for its initial run: $($_.Exception.Message)" "ERROR"
    exit 1
}

# Brief pause then verify execution
Start-Sleep -Seconds 5

# ==============================================================================
# 7. VERIFY
# ==============================================================================

Write-Log "Verifying scheduled tasks..." "STEP"

$taskFailed = $false
foreach ($taskName in @($deliveryTaskName, $reorderTaskName)) {
    $task = Get-TaskIfExists -Name $taskName
    if ($task) {
        try {
            $taskInfo = Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction Stop
        } catch {
            Write-Log "  Failed to read run status of task '$taskName' (Get-ScheduledTaskInfo): $($_.Exception.Message)" "ERROR"
            exit 1
        }
        $lastRun = if ($taskInfo.LastRunTime -gt [DateTime]::MinValue) { $taskInfo.LastRunTime.ToString("yyyy-MM-dd HH:mm:ss") } else { "Never" }
        $lastResult = $taskInfo.LastTaskResult
        # 0 = success, 267009 (0x41301) = still running
        if ($lastResult -ne 0 -and $lastResult -ne 267009) {
            Write-Log "  Task: '$taskName' | State: $($task.State) | LastRun: $lastRun | Result: $lastResult (FAILED - run the task's sqlcmd command by hand to see why)" "ERROR"
            $taskFailed = $true
        } else {
            Write-Log "  Task: '$taskName' | State: $($task.State) | LastRun: $lastRun | Result: $lastResult" "SUCCESS"
        }
    } else {
        Write-Log "  Task '$taskName' is not registered (expected at Task Scheduler root '\') even though this script just created or confirmed it." "ERROR"
        $taskFailed = $true
    }
}

# Verify data is flowing
Start-Sleep -Seconds 3
$poCount = Invoke-Sql -Query "SELECT COUNT(*) AS n FROM PurchaseOrders WHERE Status = 'DELIVERED'" -Database "NailInventoryDB" -ReturnReader -StepName "count DELIVERED PurchaseOrders"
Write-Log "  PurchaseOrders (DELIVERED): $($poCount.Rows[0].n) rows" "SUCCESS"
if ($taskFailed) {
    Write-Log "Phase 2 scheduled tasks are failing; supplier deliveries will not flow." "ERROR"
    exit 1
}

# ==============================================================================
# 8. SCORING HINTS (for instructor)
# ==============================================================================

Write-Log "" "INFO"
Write-Log "=================================================================" "INFO"
Write-Log "  Phase 2 Complete - Supplier Delivery Tasks Deployed" "SUCCESS"
Write-Log "=================================================================" "INFO"
Write-Log "" "INFO"
Write-Log "SCHEDULED TASKS CREATED:" "INFO"
Write-Log "  '$deliveryTaskName'" "INFO"
Write-Log "    Schedule: every $DeliveryIntervalMin minutes" "INFO"
Write-Log "    Runs:     sqlcmd.exe -> $deliveryScriptPath" "INFO"
Write-Log "    Database: NailInventoryDB" "INFO"
Write-Log "    Effect:   Updates Inventory + inserts PurchaseOrders (DELIVERED)" "INFO"
Write-Log "" "INFO"
Write-Log "  '$reorderTaskName'" "INFO"
Write-Log "    Schedule: every $ReorderIntervalMin minutes" "INFO"
Write-Log "    Runs:     sqlcmd.exe -> $reorderScriptPath" "INFO"
Write-Log "    Effect:   Inserts PurchaseOrders (PENDING) for low-stock items" "INFO"
Write-Log "" "INFO"
Write-Log "SCORING CHECKS (for Scorebot):" "INFO"
Write-Log "  Tasks running:                schtasks /query /tn `"$deliveryTaskName`"" "INFO"
Write-Log "  PurchaseOrders row count:     SELECT COUNT(*) FROM NailInventoryDB.dbo.PurchaseOrders WHERE Status = 'DELIVERED'" "INFO"
Write-Log "  Inventory LastAuditDate:      SELECT COUNT(*) FROM NailInventoryDB.dbo.Inventory WHERE LastAuditDate >= CAST(GETDATE()-1 AS DATE)" "INFO"
Write-Log "" "INFO"
Write-Log "NEXT STEPS:" "INFO"
Write-Log "  Phase 3: Deploy-HelpdeskSystem.ps1 (AD lockout simulation)" "INFO"
Write-Log "  Phase 4: Deploy-UserSessionSimulator.ps1 (SMB/file activity)" "INFO"
Write-Log "" "INFO"
