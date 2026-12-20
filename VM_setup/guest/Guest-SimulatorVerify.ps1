# Runs INSIDE DC01 over SSH (stage simulator-vm). Proves the simulator VM's runtime generators work by
# what they leave on the DC, not by their own logs:
#   -Mode Baseline  record the current counts (before the generators start)
#   -Mode Check     count what appeared since the baseline; exit 0 once every generator left evidence,
#                   1 while something is still missing (the host polls), 2 on an error
# Evidence per generator:
#   LockoutSimulator      new helpdesk tickets (it files one per lockout it causes)
#   HelpdeskAutoResolve   tickets resolved since the baseline (by helpdesk staff)
#   OrderSimulator        BoxTracker orders entered (by sales reps) and shipped (by shipping staff)
#   SupplierSimulator     stock issued to production, purchase orders raised, shipped by the vendor
#                         liaisons in the supplier portal, and received into stock
#   EmailSimulator        new messages in hMailServer's data directory
#   UserSessionSimulator  files written under the CorpData share's Users folders
# Every "who did it" field must name a person, never a bot or Black Team account.
# Plus the Security-log telemetry Blue Team sees from the simulator's address (informational).
param(
    [Parameter(Mandatory = $true)][ValidateSet('Baseline', 'Check')][string]$Mode,
    [string]$SimIp = '',
    [string]$BaselineFile = 'C:\BBSetup\sim-baseline.json',
    [string]$SqlInstance = 'localhost\BADSQL',
    [string]$HMailAdminPassword = 'MyP@ssw0rd123!'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Invoke-Scalar([string]$Database, [string]$Query, [hashtable]$Params = @{}) {
    $c = New-Object System.Data.SqlClient.SqlConnection("Server=$SqlInstance;Database=$Database;Integrated Security=SSPI;Connection Timeout=10")
    try {
        $c.Open(); $cmd = $c.CreateCommand(); $cmd.CommandText = $Query
        foreach ($k in $Params.Keys) { [void]$cmd.Parameters.AddWithValue($k, $Params[$k]) }
        $v = $cmd.ExecuteScalar(); if ($v -is [DBNull]) { return 0 }; return [int64]$v
    } finally { $c.Dispose() }
}

function Get-MailDataDir {
    $hms = New-Object -ComObject hMailServer.Application
    if (-not $hms.Authenticate('Administrator', $HMailAdminPassword)) { throw 'hMailServer rejected the Administrator password.' }
    return $hms.Settings.Directories.DataDirectory
}

function Get-EventCount([int]$Id, [datetime]$Since, [string]$Ip, [int]$LogonType = 0) {
    $t = $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $data = ''
    if ($Ip) { $data += " and EventData[Data[@Name='IpAddress']='$Ip']" }
    if ($LogonType) { $data += " and EventData[Data[@Name='LogonType']='$LogonType']" }
    $x = "*[System[(EventID=$Id) and TimeCreated[@SystemTime>='$t']]$data]"
    return @(Get-WinEvent -LogName Security -FilterXPath $x -ErrorAction SilentlyContinue).Count
}

try {
    if ($Mode -eq 'Baseline') {
        $b = [ordered]@{
            Time        = (Get-Date).ToString('o')
            TicketMaxId = Invoke-Scalar 'ITDeskDB' 'SELECT ISNULL(MAX(TicketID), 0) FROM Tickets'
            OrderMaxId  = Invoke-Scalar 'BoxTracker' 'SELECT ISNULL(MAX(OrderID), 0) FROM Orders'
            POMaxId     = Invoke-Scalar 'NailInventoryDB' 'SELECT ISNULL(MAX(POID), 0) FROM PurchaseOrders'
        }
        [IO.File]::WriteAllText($BaselineFile, ($b | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))
        Write-Output "[simcheck] baseline at $($b.Time): last ticket id $($b.TicketMaxId), last order id $($b.OrderMaxId), last PO id $($b.POMaxId)"
        exit 0
    }

    if (-not (Test-Path -LiteralPath $BaselineFile)) { throw "$BaselineFile missing (run -Mode Baseline first)." }
    $b = Get-Content -LiteralPath $BaselineFile -Raw | ConvertFrom-Json
    $since = [datetime]::Parse($b.Time, $null, [Globalization.DateTimeStyles]::RoundtripKind)
    $users = Join-Path (Get-SmbShare -Name CorpData).Path 'Users'
    $e = [ordered]@{
        'lockout tickets'  = Invoke-Scalar 'ITDeskDB' 'SELECT COUNT(*) FROM Tickets WHERE TicketID > @id' @{ '@id' = [int]$b.TicketMaxId }
        # Resolved by a person (the helpdesk technician the auto-resolver works as), never a bot name
        'tickets resolved' = Invoke-Scalar 'ITDeskDB' "SELECT COUNT(*) FROM Tickets WHERE ResolvedDate >= @t AND ResolvedBy NOT IN ('AutoResolve_Bot', 'BluTeam_ITStaff') AND ResolvedBy NOT LIKE 'BlackTeam%'" @{ '@t' = $since }
        'orders entered'   = Invoke-Scalar 'BoxTracker' 'SELECT COUNT(*) FROM Orders WHERE OrderID > @id' @{ '@id' = [int]$b.OrderMaxId }
        'orders shipped'   = Invoke-Scalar 'BoxTracker' 'SELECT COUNT(*) FROM Shipments WHERE ShippedDate >= @t' @{ '@t' = $since }
        'stock issued'     = Invoke-Scalar 'NailInventoryDB' "SELECT COUNT(*) FROM StockMovements WHERE MovementType = 'ISSUE' AND Timestamp >= @t" @{ '@t' = $since }
        'POs raised'       = Invoke-Scalar 'NailInventoryDB' 'SELECT COUNT(*) FROM PurchaseOrders WHERE POID > @id' @{ '@id' = [int]$b.POMaxId }
        'POs shipped'      = Invoke-Scalar 'NailInventoryDB' 'SELECT COUNT(*) FROM PurchaseOrders WHERE ShippedDate >= @t' @{ '@t' = $since }
        'POs received'     = Invoke-Scalar 'NailInventoryDB' 'SELECT COUNT(*) FROM PurchaseOrders WHERE ReceivedDate >= @t' @{ '@t' = $since }
        'emails'           = @(Get-ChildItem -LiteralPath (Get-MailDataDir) -Recurse -Filter *.eml -File | Where-Object { $_.CreationTime -ge $since }).Count
        'session files'    = @(Get-ChildItem -LiteralPath $users -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since }).Count
    }
    $mins = [Math]::Round(((Get-Date) - $since).TotalMinutes, 1)
    Write-Output ("[simcheck] after $mins min: " + (($e.Keys | ForEach-Object { "$_ $($e[$_])" }) -join ', '))
    if ($SimIp) {
        Write-Output ('[simcheck] DC Security log since baseline: 4625 failed logons from {0}: {1}; 4740 lockouts: {2}; 4624 network logons from {0}: {3}' -f $SimIp, (Get-EventCount 4625 $since $SimIp), (Get-EventCount 4740 $since ''), (Get-EventCount 4624 $since $SimIp 3))
    }
    # Who did the work: every "by" field names a person. The helpdesk ticket's resolver and the DC's
    # 4767 (account unlocked) must be the same kind of person - a technician, not a bot.
    function Get-Distinct([string]$Database, [string]$Query) {
        $c = New-Object System.Data.SqlClient.SqlConnection("Server=$SqlInstance;Database=$Database;Integrated Security=SSPI;Connection Timeout=10")
        try {
            $c.Open(); $cmd = $c.CreateCommand(); $cmd.CommandText = $Query; [void]$cmd.Parameters.AddWithValue('@t', $since)
            $r = $cmd.ExecuteReader(); $out = @(); while ($r.Read()) { if (-not ($r[0] -is [DBNull])) { $out += [string]$r[0] } }; return $out
        } finally { $c.Dispose() }
    }
    $who = [ordered]@{
        'tickets resolved by'    = Get-Distinct 'ITDeskDB' 'SELECT DISTINCT ResolvedBy FROM Tickets WHERE ResolvedDate >= @t'
        'orders entered by'      = Get-Distinct 'BoxTracker' 'SELECT DISTINCT SalesRep FROM Orders WHERE OrderDate >= @t'
        'orders shipped by'      = Get-Distinct 'BoxTracker' 'SELECT DISTINCT ShippedBy FROM Shipments WHERE ShippedDate >= @t'
        'POs raised by'          = Get-Distinct 'NailInventoryDB' 'SELECT DISTINCT CreatedBy FROM PurchaseOrders WHERE OrderDate >= @t'
        'POs shipped by'         = Get-Distinct 'NailInventoryDB' 'SELECT DISTINCT ShippedBy FROM PurchaseOrders WHERE ShippedDate >= @t'
        'POs received by'        = Get-Distinct 'NailInventoryDB' 'SELECT DISTINCT ReceivedBy FROM PurchaseOrders WHERE ReceivedDate >= @t'
    }
    $t = $since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $who['accounts unlocked (4767) by'] = @(Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4767) and TimeCreated[@SystemTime>='$t']]]" -ErrorAction SilentlyContinue |
        ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq 'SubjectUserName' } | ForEach-Object { $_.'#text' } } | Sort-Object -Unique)
    Write-Output ('[simcheck] ' + (($who.Keys | ForEach-Object { "$_ : $(if ($who[$_]) { $who[$_] -join ', ' } else { '-' })" }) -join ' | '))
    $bots = @($who.Values | ForEach-Object { $_ } | Where-Object { $_ -in 'AutoResolve_Bot', 'BluTeam_ITStaff' -or $_ -like 'BlackTeam*' } | Sort-Object -Unique)
    if ($bots.Count -gt 0) { throw "work credited to or done by a bot/Black Team account: $($bots -join ', ')" }
    $missing = @($e.Keys | Where-Object { $e[$_] -lt 1 })
    if ($missing.Count -eq 0) { Write-Output '[simcheck] every generator has left evidence on DC01'; exit 0 }
    Write-Output "[simcheck] still waiting for: $($missing -join ', ')"
    exit 1
} catch {
    Write-Output "[simcheck] ERROR: $($_.Exception.Message)"
    exit 2
}
