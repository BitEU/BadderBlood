# Runs INSIDE DC01 over SSH (stage simulator-vm). Proves the simulator VM's runtime generators work by
# what they leave on the DC, not by their own logs:
#   -Mode Baseline  record the current counts (before the generators start)
#   -Mode Check     count what appeared since the baseline; exit 0 once every generator left evidence,
#                   1 while something is still missing (the host polls), 2 on an error
# Evidence per generator:
#   LockoutSimulator      new helpdesk tickets (it files one per lockout it causes)
#   HelpdeskAutoResolve   tickets resolved since the baseline
#   OrderSimulator        new rows in BoxArchive2019.ArchivedOrders
#   EmailSimulator        new messages in hMailServer's data directory
#   UserSessionSimulator  files written under the CorpData share's Users folders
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
            Orders      = Invoke-Scalar 'BoxArchive2019' 'SELECT COUNT(*) FROM ArchivedOrders'
        }
        [IO.File]::WriteAllText($BaselineFile, ($b | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))
        Write-Output "[simcheck] baseline at $($b.Time): last ticket id $($b.TicketMaxId), $($b.Orders) archived orders"
        exit 0
    }

    if (-not (Test-Path -LiteralPath $BaselineFile)) { throw "$BaselineFile missing (run -Mode Baseline first)." }
    $b = Get-Content -LiteralPath $BaselineFile -Raw | ConvertFrom-Json
    $since = [datetime]::Parse($b.Time, $null, [Globalization.DateTimeStyles]::RoundtripKind)
    $users = Join-Path (Get-SmbShare -Name CorpData).Path 'Users'
    $e = [ordered]@{
        'lockout tickets'  = Invoke-Scalar 'ITDeskDB' 'SELECT COUNT(*) FROM Tickets WHERE TicketID > @id' @{ '@id' = [int]$b.TicketMaxId }
        'tickets resolved' = Invoke-Scalar 'ITDeskDB' 'SELECT COUNT(*) FROM Tickets WHERE ResolvedDate >= @t' @{ '@t' = $since }
        'orders'           = (Invoke-Scalar 'BoxArchive2019' 'SELECT COUNT(*) FROM ArchivedOrders') - [int64]$b.Orders
        'emails'           = @(Get-ChildItem -LiteralPath (Get-MailDataDir) -Recurse -Filter *.eml -File | Where-Object { $_.CreationTime -ge $since }).Count
        'session files'    = @(Get-ChildItem -LiteralPath $users -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since }).Count
    }
    $mins = [Math]::Round(((Get-Date) - $since).TotalMinutes, 1)
    Write-Output ("[simcheck] after $mins min: " + (($e.Keys | ForEach-Object { "$_ $($e[$_])" }) -join ', '))
    if ($SimIp) {
        Write-Output ('[simcheck] DC Security log since baseline: 4625 failed logons from {0}: {1}; 4740 lockouts: {2}; 4624 network logons from {0}: {3}' -f $SimIp, (Get-EventCount 4625 $since $SimIp), (Get-EventCount 4740 $since ''), (Get-EventCount 4624 $since $SimIp 3))
    }
    $missing = @($e.Keys | Where-Object { $e[$_] -lt 1 })
    if ($missing.Count -eq 0) { Write-Output '[simcheck] every generator has left evidence on DC01'; exit 0 }
    Write-Output "[simcheck] still waiting for: $($missing -join ', ')"
    exit 1
} catch {
    Write-Output "[simcheck] ERROR: $($_.Exception.Message)"
    exit 2
}
