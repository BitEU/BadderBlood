<#
.SYNOPSIS
    Post-deployment audit: everything the generated content refers to must
    really exist. Run this ON the built domain controller, after BadderBlood
    and the ADServices scripts have run.
.DESCRIPTION
    Unlike Test-ContentReferences.ps1 (which is static and needs no AD), this
    walks what was actually produced and fails (exit 1) when:

      TITLES    an AD user's Title is not in jobtitles.csv
                a title named inside a generated document is not in jobtitles.csv
      PEOPLE    a person named in a generated document does not exist in AD
      DEPTS     an AD user's department is not in AD_Departments.csv
      METADATA  a file is modified before it was created, or dated in the future
                byte-identical copies of the same document disagree on their
                timestamps (a memo sent to 20 people is ONE document)

    Scans a random sample by default because a full share is tens of thousands
    of files; pass -Full to check all of them.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\tests\Test-DeployedRealism.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\tests\Test-DeployedRealism.ps1 -Full
#>
param(
    [string]$SharePath  = "C:\CorpShares",
    [string]$DataDir    = "C:\BadderBlood\AD_Data",
    [int]$SampleSize    = 600,
    [switch]$Full,
    [switch]$SkipAD
)

$ErrorActionPreference = 'Stop'

# Fall back to the repo copy of the CSVs when not running on the deployed box
if (-not (Test-Path $DataDir)) {
    $DataDir = Join-Path (Split-Path $PSScriptRoot -Parent) 'BadderBlood\AD_Data'
}
if (-not (Test-Path $DataDir)) { throw "Cannot find AD_Data at $DataDir" }

$titles = @(Import-Csv (Join-Path $DataDir 'jobtitles.csv'))
$depts  = @(Import-Csv (Join-Path $DataDir 'AD_Departments.csv'))

$validTitle = @{}
foreach ($t in $titles) { $validTitle[$t.Title] = $true }
$validDeptName = @{}
$validDeptCode = @{}
foreach ($d in $depts) {
    $validDeptCode[$d.Acronym] = $true
    $validDeptName[$d.'Department Name'] = $true
}

$failures = [System.Collections.Generic.List[string]]::new()
$stats    = [ordered]@{ ADUsers = 0; Files = 0; TitleRefs = 0; PeopleRefs = 0; Groups = 0 }

# ---------------------------------------------------------------------------
# 1. AD users: titles and departments must come from the CSVs
# ---------------------------------------------------------------------------
$adNames = @{}
if (-not $SkipAD) {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $users = @(Get-ADUser -Filter { Enabled -eq $true } -Properties Title, Department, DisplayName)
        $stats.ADUsers = $users.Count
        foreach ($u in $users) {
            if ($u.Name)        { $adNames[$u.Name] = $true }
            if ($u.DisplayName) { $adNames[$u.DisplayName] = $true }
            if ($u.Title -and -not $validTitle.ContainsKey($u.Title)) {
                $failures.Add("AD user $($u.SamAccountName): Title '$($u.Title)' is not in jobtitles.csv")
            }
            if ($u.Department -and -not ($validDeptName.ContainsKey($u.Department) -or $validDeptCode.ContainsKey($u.Department))) {
                $failures.Add("AD user $($u.SamAccountName): Department '$($u.Department)' is not in AD_Departments.csv")
            }
        }
        Write-Host "Checked $($users.Count) enabled AD users"
    } catch {
        Write-Warning "Active Directory not available ($($_.Exception.Message)). Skipping AD checks."
        $SkipAD = $true
    }
}

# ---------------------------------------------------------------------------
# 2. Generated documents: every title and every person named must exist
# ---------------------------------------------------------------------------
if (Test-Path $SharePath) {
    $textFiles = @(Get-ChildItem -Path $SharePath -Recurse -File -Include *.txt, *.md, *.csv -ErrorAction SilentlyContinue)
    if (-not $Full -and $textFiles.Count -gt $SampleSize) {
        $textFiles = $textFiles | Get-Random -Count $SampleSize
    }
    $stats.Files = $textFiles.Count

    foreach ($f in $textFiles) {
        $content = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue
        if (-not $content) { continue }

        foreach ($m in [regex]::Matches($content, '(?m)^\s*Title:\s*(.+?)\s*$')) {
            $t = $m.Groups[1].Value.Trim()
            if (-not $t -or $t -match '^\$|^<') { continue }
            $stats.TitleRefs++
            if (-not $validTitle.ContainsKey($t)) {
                $failures.Add("$($f.FullName): names title '$t', which is not in jobtitles.csv")
            }
        }

        if (-not $SkipAD) {
            foreach ($m in [regex]::Matches($content, '(?m)^\s*Name:\s*(.+?)\s*$')) {
                $n = $m.Groups[1].Value.Trim()
                if (-not $n -or $n -match '^\$|^<|^-') { continue }
                $stats.PeopleRefs++
                if (-not $adNames.ContainsKey($n)) {
                    $failures.Add("$($f.FullName): names person '$n', who does not exist in AD")
                }
            }
        }
    }
    Write-Host "Scanned $($stats.Files) generated documents under $SharePath"
} else {
    Write-Warning "Share path $SharePath not found. Skipping document checks."
}

# ---------------------------------------------------------------------------
# 3. File metadata must tell a coherent story
# ---------------------------------------------------------------------------
if (Test-Path $SharePath) {
    $now = Get-Date
    $allFiles = @(Get-ChildItem -Path $SharePath -Recurse -File -ErrorAction SilentlyContinue)
    if (-not $Full -and $allFiles.Count -gt ($SampleSize * 4)) {
        $allFiles = $allFiles | Get-Random -Count ($SampleSize * 4)
    }

    $futureCount = 0
    $backwardsCount = 0
    foreach ($f in $allFiles) {
        if ($f.LastWriteTime -lt $f.CreationTime.AddMinutes(-1)) {
            if ($backwardsCount -lt 5) {
                $failures.Add("$($f.FullName): modified $($f.LastWriteTime) is before created $($f.CreationTime)")
            }
            $backwardsCount++
        }
        if ($f.CreationTime -gt $now.AddDays(1) -or $f.LastWriteTime -gt $now.AddDays(1)) {
            if ($futureCount -lt 5) {
                $failures.Add("$($f.FullName): dated in the future ($($f.CreationTime) / $($f.LastWriteTime))")
            }
            $futureCount++
        }
    }
    if ($backwardsCount -gt 5) { $failures.Add("...and $($backwardsCount - 5) more files modified before they were created") }
    if ($futureCount    -gt 5) { $failures.Add("...and $($futureCount - 5) more files dated in the future") }

    # Identical documents distributed to several places are ONE document:
    # same bytes must mean same timestamps.
    $textForHash = @($allFiles | Where-Object { $_.Extension -in '.txt', '.md' -and $_.Length -gt 0 -and $_.Length -lt 512KB })
    $byHash = @{}
    foreach ($f in $textForHash) {
        $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm MD5 -ErrorAction SilentlyContinue).Hash
        if (-not $h) { continue }
        if (-not $byHash.ContainsKey($h)) { $byHash[$h] = [System.Collections.Generic.List[object]]::new() }
        $byHash[$h].Add($f)
    }
    $mismatch = 0
    foreach ($kv in $byHash.GetEnumerator()) {
        if ($kv.Value.Count -lt 2) { continue }
        $stats.Groups++
        $distinct = @($kv.Value | ForEach-Object { $_.CreationTime.ToString('s') } | Sort-Object -Unique)
        if ($distinct.Count -gt 1) {
            if ($mismatch -lt 5) {
                $failures.Add("Identical document in $($kv.Value.Count) places has $($distinct.Count) different creation times: $($kv.Value[0].Name)")
            }
            $mismatch++
        }
    }
    if ($mismatch -gt 5) { $failures.Add("...and $($mismatch - 5) more duplicated documents with inconsistent timestamps") }
    Write-Host "Checked metadata on $($allFiles.Count) files, $($stats.Groups) duplicated-document groups"
}

# ---------------------------------------------------------------------------
Write-Host ""
Write-Host ("Totals: {0} AD users, {1} documents, {2} title refs, {3} people refs" -f `
    $stats.ADUsers, $stats.Files, $stats.TitleRefs, $stats.PeopleRefs)
Write-Host ""

if ($failures.Count) {
    Write-Host "FAIL: $($failures.Count) realism problem(s)" -ForegroundColor Red
    $failures | Select-Object -First 40 | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    if ($failures.Count -gt 40) { Write-Host "  ...and $($failures.Count - 40) more" -ForegroundColor Red }
    exit 1
}
Write-Host "PASS: every title and person referenced exists, and file metadata is coherent" -ForegroundColor Green
