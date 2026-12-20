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

    This is a LIVE test. If it cannot reach what it tests - the AD_Data CSVs,
    Active Directory, or the share - it FAILS (exit 1); it never passes by
    skipping. -SkipAD is the only explicit opt-out (it also disables the
    "person exists in AD" check).
.PARAMETER DataDir
    Folder holding jobtitles.csv and AD_Departments.csv. Defaults to the
    deployed location; pass the repo's BadderBlood\AD_Data explicitly when
    running elsewhere. There is no automatic substitute.
.PARAMETER SharePath
    Root of the generated file shares to scan. Must exist.
.PARAMETER GeneratedBefore
    On a lab that has already been used (the VM_setup simulator VM copies and edits files in home
    folders), pass the time content generation finished - for a VM_setup build, the 'services' stage
    time in state.txt. Files created at or after it are later activity and are left out of the two
    metadata checks, because a Windows copy legitimately keeps the modified time and gets a new
    creation time. Without it every file is judged (right for a fresh build).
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
    [switch]$SkipAD,
    [datetime]$GeneratedBefore      # see .PARAMETER GeneratedBefore
)

$ErrorActionPreference = 'Stop'

function Stop-Test([string]$Message) {
    Write-Host "FAIL: $Message" -ForegroundColor Red
    exit 1
}

# The data source is whatever -DataDir says - no substitute location.
$jobTitlesCsv = Join-Path $DataDir 'jobtitles.csv'
$deptsCsv     = Join-Path $DataDir 'AD_Departments.csv'
foreach ($csv in @($jobTitlesCsv, $deptsCsv)) {
    if (-not (Test-Path -LiteralPath $csv -PathType Leaf)) {
        Stop-Test "'$csv' not found. -DataDir is '$DataDir'; on a machine other than the deployed DC pass -DataDir <repo>\BadderBlood\AD_Data."
    }
}

$titles = @(Import-Csv -LiteralPath $jobTitlesCsv)
$depts  = @(Import-Csv -LiteralPath $deptsCsv)
if ($titles.Count -eq 0) { Stop-Test "'$jobTitlesCsv' has no rows." }
if ($depts.Count -eq 0)  { Stop-Test "'$deptsCsv' has no rows." }

$validTitle = @{}
foreach ($t in $titles) { $validTitle[$t.Title] = $true }
$validDeptName = @{}
$validDeptCode = @{}
foreach ($d in $depts) {
    $validDeptCode[$d.Acronym] = $true
    $validDeptName[$d.'Department Name'] = $true
}

$failures = [System.Collections.Generic.List[string]]::new()
$script:vanished = 0
$stats    = [ordered]@{ ADUsers = 0; Files = 0; TitleRefs = 0; PeopleRefs = 0; Groups = 0 }

# ---------------------------------------------------------------------------
# 1. AD users: titles and departments must come from the CSVs
# ---------------------------------------------------------------------------
$adNames = @{}
if ($SkipAD) {
    Write-Host "AD checks SKIPPED (-SkipAD): AD user titles/departments and people named in documents are NOT verified." -ForegroundColor Yellow
} else {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $users = @(Get-ADUser -Filter { Enabled -eq $true } -Properties Title, Department, DisplayName -ErrorAction Stop)
        # A document may name a disabled account (e.g. the built-in Guest in a group roster): it exists
        $disabled = @(Get-ADUser -Filter { Enabled -eq $false } -Properties DisplayName -ErrorAction Stop)
    } catch {
        Stop-Test "Active Directory is not reachable ($($_.Exception.Message)). This test must run on the built DC; pass -SkipAD only to deliberately skip the AD checks."
    }
    if ($users.Count -eq 0) {
        Stop-Test "Get-ADUser returned 0 enabled users - BadderBlood has not populated this domain."
    }
    & {
        $stats.ADUsers = $users.Count
        foreach ($u in $disabled) {
            if ($u.Name)        { $adNames[$u.Name] = $true }
            if ($u.DisplayName) { $adNames[$u.DisplayName] = $true }
        }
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
    }
}

# ---------------------------------------------------------------------------
# 2. Generated documents: every title and every person named must exist
# ---------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $SharePath -PathType Container)) {
    Stop-Test "Share path '$SharePath' not found. Run this on the built file server/DC, or pass -SharePath to the generated shares."
}
& {
    $textFiles = @(Get-ChildItem -Path $SharePath -Recurse -File -Include *.txt, *.md, *.csv -ErrorAction Stop)
    if ($textFiles.Count -eq 0) {
        Stop-Test "No .txt/.md/.csv files under '$SharePath' - content generation did not run or wrote elsewhere."
    }
    if (-not $Full -and $textFiles.Count -gt $SampleSize) {
        $textFiles = $textFiles | Get-Random -Count $SampleSize
    }
    $stats.Files = $textFiles.Count

    foreach ($f in $textFiles) {
        # A live lab's share changes while it is scanned (the user-session simulator renames and
        # deletes files): a file gone since the listing is counted, not an error.
        try { $content = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { $script:vanished++; continue }
        # An empty file names nothing; that is a result, not a read failure.
        if (-not $content) { continue }

        # [ \t] not \s: an empty "Title:" field must not swallow the next line ("Department: ...")
        foreach ($m in [regex]::Matches($content, '(?m)^[ \t]*Title:[ \t]*(.+?)[ \t]*\r?$')) {
            $t = $m.Groups[1].Value.Trim()
            if (-not $t -or $t -match '^\$|^<') { continue }
            $stats.TitleRefs++
            if (-not $validTitle.ContainsKey($t)) {
                $failures.Add("$($f.FullName): names title '$t', which is not in jobtitles.csv")
            }
        }

        if (-not $SkipAD) {
            foreach ($m in [regex]::Matches($content, '(?m)^[ \t]*Name:[ \t]*(.+?)[ \t]*\r?$')) {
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
}

# ---------------------------------------------------------------------------
# 3. File metadata must tell a coherent story
# ---------------------------------------------------------------------------
& {
    $now = Get-Date
    $allFiles = @(Get-ChildItem -Path $SharePath -Recurse -File -ErrorAction Stop)
    if (-not $Full -and $allFiles.Count -gt ($SampleSize * 4)) {
        $allFiles = $allFiles | Get-Random -Count ($SampleSize * 4)
    }

    # Activity after generation is judged by Windows' rules, not the generator's: copying a file keeps
    # its modified time and gives the copy a new creation time, so on a lab that has been used (the
    # user-session simulator copies files) "modified before created" and identical copies with
    # different creation times are normal. -GeneratedBefore leaves such later files out of both checks.
    if ($GeneratedBefore) {
        $later = @($allFiles | Where-Object { $_.CreationTime -ge $GeneratedBefore }).Count
        $allFiles = @($allFiles | Where-Object { $_.CreationTime -lt $GeneratedBefore })
        Write-Host "Metadata checks: $later file(s) created at or after $GeneratedBefore are later activity and are not judged"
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
        if (-not (Test-Path -LiteralPath $f.FullName -PathType Leaf)) { $script:vanished++; continue }   # see section 2
        $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm MD5 -ErrorAction Stop).Hash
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
if ($script:vanished) { Write-Host "$($script:vanished) file(s) disappeared while being scanned (live share: renamed or deleted since the listing)" }
Write-Host ""

if ($failures.Count) {
    Write-Host "FAIL: $($failures.Count) realism problem(s)" -ForegroundColor Red
    $failures | Select-Object -First 40 | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    if ($failures.Count -gt 40) { Write-Host "  ...and $($failures.Count - 40) more" -ForegroundColor Red }
    exit 1
}
Write-Host "PASS: every title and person referenced exists, and file metadata is coherent" -ForegroundColor Green
