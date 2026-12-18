<#
.SYNOPSIS
    Dev-time sanity checks for BadderBlood\AD_Data\jobtitles.csv. No AD needed.
.DESCRIPTION
    Fails (exit 1) if the title hierarchy is broken:
      - every ReportsTo names a title that exists
      - every manager is strictly higher rank (lower Level number) than their report
      - every reporting chain reaches the CEO without loops
      - every department acronym exists in AD_Departments.csv
      - every department has supervisors (L7) and staff (L8) under its managers
    Also prints the supervisor:staff mix CreateUsers.ps1 will aim for per department.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\tests\Test-JobTitles.ps1
#>
$ErrorActionPreference = 'Stop'
$dataDir = Join-Path $PSScriptRoot '..\BadderBlood\AD_Data'
$titles  = @(Import-Csv (Join-Path $dataDir 'jobtitles.csv'))
$depts   = @(Import-Csv (Join-Path $dataDir 'AD_Departments.csv') | ForEach-Object { $_.Acronym })

$failures = [System.Collections.Generic.List[string]]::new()
$byTitle  = @{}
foreach ($t in $titles) {
    if ($byTitle.ContainsKey($t.Title)) { $failures.Add("Duplicate title: $($t.Title)") }
    $byTitle[$t.Title] = $t
}

foreach ($t in $titles) {
    if ($t.Acronym -ne 'CORP' -and $depts -notcontains $t.Acronym) {
        $failures.Add("$($t.Title): department '$($t.Acronym)' not in AD_Departments.csv")
    }
    if (-not $t.ReportsTo) {
        if ($t.Title -ne 'Chief Executive Officer') { $failures.Add("$($t.Title): no ReportsTo") }
        continue
    }
    $boss = $byTitle[$t.ReportsTo]
    if (-not $boss) { $failures.Add("$($t.Title): ReportsTo '$($t.ReportsTo)' does not exist"); continue }
    if ([int]$boss.Level -ge [int]$t.Level) {
        $failures.Add("$($t.Title) (L$($t.Level)) reports to $($boss.Title) (L$($boss.Level)), which is not higher rank")
    }

    # Walk to the top
    $seen = @{}; $cur = $t
    while ($cur.ReportsTo) {
        if ($seen[$cur.Title]) { $failures.Add("$($t.Title): reporting loop at $($cur.Title)"); break }
        $seen[$cur.Title] = $true
        $cur = $byTitle[$cur.ReportsTo]
        if (-not $cur) { break }
    }
    if ($cur -and $cur.Title -ne 'Chief Executive Officer' -and -not $seen[$cur.Title]) {
        $failures.Add("$($t.Title): chain tops out at $($cur.Title), not the CEO")
    }
}

Write-Host "Supervisor:staff mix per department (uncapped hires):"
foreach ($d in ($titles | Where-Object Acronym -ne 'CORP' | Group-Object Acronym)) {
    $sup   = @($d.Group | Where-Object { $_.Level -eq '7' -and $_.MaxCount -eq '0' }).Count
    $staff = @($d.Group | Where-Object { $_.Level -eq '8' -and $_.MaxCount -eq '0' }).Count
    if ($sup -eq 0)   { $failures.Add("$($d.Name): no supervisor (L7) titles") }
    if ($staff -eq 0) { $failures.Add("$($d.Name): no staff (L8) titles") }
    Write-Host ("  {0,-5} {1} supervisor titles, {2,2} staff titles -> ~1 supervisor per 9 staff" -f $d.Name, $sup, $staff)
}

Write-Host ""
if ($failures.Count) {
    Write-Host "FAIL: $($failures.Count) problem(s) in jobtitles.csv" -ForegroundColor Red
    $failures | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}
Write-Host "PASS: $($titles.Count) titles, hierarchy is consistent" -ForegroundColor Green
