<#
.SYNOPSIS
    Dev-time sanity checks that generated content never references a job title,
    department or data file that does not exist. No AD and no deployment needed.
.DESCRIPTION
    Fails (exit 1) when any of these drift apart:
      - a data file a script loads (jobtitles.csv, AD_Departments.csv, ...) does
        not resolve, either in the repo or in the deployed C:\ layout
      - a hard-coded job title does not exist in jobtitles.csv
      - a hard-coded department acronym does not exist in AD_Departments.csv
      - a title-to-level map disagrees with jobtitles.csv, or still refers to
        level 6 (removed: "Senior" is a title, not a layer)
      - a department in AD_Departments.csv has no job titles at all

    Uses the PowerShell AST rather than text matching, so it finds real title
    and department references instead of guessing at quoted strings.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\tests\Test-ContentReferences.ps1
#>
$ErrorActionPreference = 'Stop'
$repo    = Split-Path $PSScriptRoot -Parent
$dataDir = Join-Path $repo 'BadderBlood\AD_Data'

$titles = @(Import-Csv (Join-Path $dataDir 'jobtitles.csv'))
$depts  = @(Import-Csv (Join-Path $dataDir 'AD_Departments.csv'))

$validTitle = @{}
foreach ($t in $titles) { $validTitle[$t.Title] = [int]$t.Level }
$validDept = @{}
foreach ($d in $depts) { $validDept[$d.Acronym] = $d.'Department Name' }
$validDept['CORP'] = 'Corporate'   # executive pseudo-department, jobtitles.csv only

$failures = [System.Collections.Generic.List[string]]::new()
$checked  = [ordered]@{ Files = 0; Paths = 0; Titles = 0; Depts = 0 }

$StrAst  = [System.Management.Automation.Language.StringConstantExpressionAst]
$scripts = Get-ChildItem -Path $repo -Recurse -Filter *.ps1 |
    Where-Object { $_.FullName -notmatch '\\tests\\' -and $_.FullName -notmatch '\\\.git\\' }

function Rel([string]$p) { $p.Substring($repo.Length).TrimStart('\') }

foreach ($f in $scripts) {
    $checked.Files++
    $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errs)
    if ($errs -and $errs.Count) {
        $failures.Add("$(Rel $f.FullName): does not parse - $($errs[0].Message)")
        continue
    }

    # ---- 1. Data files a script loads must actually resolve -----------------
    # Matches: Join-Path $PSScriptRoot "..\Some\Path\file.csv"
    $cmds = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
    foreach ($c in $cmds) {
        if ($c.GetCommandName() -ne 'Join-Path') { continue }
        foreach ($s in ($c.CommandElements | Where-Object { $_ -is $StrAst })) {
            if ($s.Value -notmatch '\.(csv|png|txt|json)$') { continue }
            if ($s.Value -notmatch '^\.\.') { continue }
            # Written during the build, not shipped in the repo.
            if ($s.Value -match 'employee_master\.csv|all_user_passwords\.csv') { continue }
            $checked.Paths++
            $resolved = [System.IO.Path]::GetFullPath((Join-Path $f.DirectoryName $s.Value))
            if (-not (Test-Path $resolved)) {
                $failures.Add("$(Rel $f.FullName):$($s.Extent.StartLineNumber): loads '$($s.Value)' -> '$resolved' does not exist")
            }
        }
    }

    $assigns = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)

    # ---- 2a. Literal string arrays assigned to a *Title* variable -----------
    # Only a plain array of string literals counts, e.g.
    #   $LeadershipTitles = @('Chief Executive Officer', 'General Counsel')
    # Anything computed is skipped: recursing into arbitrary expressions picks
    # up command names and property names, which are string AST nodes too.
    foreach ($a in $assigns) {
        $name = $a.Left.Extent.Text
        if ($name -notmatch 'Title') { continue }
        if ($name -match 'TitleLevelMap') { continue }   # handled by check 4

        $rhs = $a.Right
        if ($rhs -is [System.Management.Automation.Language.CommandExpressionAst]) { $rhs = $rhs.Expression }

        $elements = $null
        if ($rhs -is [System.Management.Automation.Language.ArrayExpressionAst]) {
            $stmts = $rhs.SubExpression.Statements
            if ($stmts.Count -eq 1 -and $stmts[0].PipelineElements.Count -eq 1) {
                $inner = $stmts[0].PipelineElements[0].Expression
                if ($inner -is [System.Management.Automation.Language.ArrayLiteralAst]) { $elements = $inner.Elements }
                elseif ($inner -is $StrAst) { $elements = @($inner) }
            }
        }
        elseif ($rhs -is [System.Management.Automation.Language.ArrayLiteralAst]) {
            $elements = $rhs.Elements
        }

        if (-not $elements) { continue }
        if (@($elements | Where-Object { $_ -isnot $StrAst }).Count -gt 0) { continue }

        foreach ($s in $elements) {
            if ($s.Value -notmatch '[A-Za-z]{3}') { continue }
            $checked.Titles++
            if (-not $validTitle.ContainsKey($s.Value)) {
                $failures.Add("$(Rel $f.FullName):$($s.Extent.StartLineNumber): job title '$($s.Value)' is not in jobtitles.csv")
            }
        }
    }

    # ---- 2b. Anything compared directly against a .Title property -----------
    foreach ($b in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.BinaryExpressionAst] }, $true)) {
        $l = $b.Left.Extent.Text
        if ($l -notmatch '\.Title$' -and $l -ne 'Title') { continue }
        if ($b.Right -isnot $StrAst) { continue }
        $checked.Titles++
        if (-not $validTitle.ContainsKey($b.Right.Value)) {
            $failures.Add("$(Rel $f.FullName):$($b.Extent.StartLineNumber): compares Title to '$($b.Right.Value)', not in jobtitles.csv")
        }
    }

    # ---- 3a. Array literals that are all 3-4 letter uppercase codes ---------
    foreach ($arr in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ArrayLiteralAst] }, $true)) {
        $vals = @($arr.Elements | Where-Object { $_ -is $StrAst } | ForEach-Object { $_.Value })
        if ($vals.Count -lt 3) { continue }
        $codes = @($vals | Where-Object { $_ -cmatch '^[A-Z]{3,4}$' })
        if ($codes.Count -lt 3) { continue }
        if ($codes.Count -ne $vals.Count) { continue }
        foreach ($code in $codes) {
            $checked.Depts++
            if (-not $validDept.ContainsKey($code)) {
                $failures.Add("$(Rel $f.FullName):$($arr.Extent.StartLineNumber): department '$code' is not in AD_Departments.csv")
            }
        }
    }

    # ---- 3b. Regex alternations such as '^(BDE|HRE|FIN)$' -------------------
    foreach ($s in $ast.FindAll({ param($n) $n -is $StrAst }, $true)) {
        if ($s.Value -notmatch '^\^?\(?[A-Z]{3,4}(\|[A-Z]{3,4}){2,}\)?\$?$') { continue }
        foreach ($code in ($s.Value -replace '[\^\$\(\)]', '').Split('|')) {
            $checked.Depts++
            if (-not $validDept.ContainsKey($code)) {
                $failures.Add("$(Rel $f.FullName):$($s.Extent.StartLineNumber): department '$code' in pattern '$($s.Value)' is not in AD_Departments.csv")
            }
        }
    }

    # ---- 4. Title-to-level maps must agree with jobtitles.csv ---------------
    foreach ($a in $assigns) {
        if ($a.Left.Extent.Text -notmatch 'TitleLevelMap') { continue }
        foreach ($h in $a.Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true)) {
            foreach ($pair in $h.KeyValuePairs) {
                $k = $pair.Item1.Extent.Text.Trim([char]34, [char]39)
                $v = $pair.Item2.Extent.Text.Trim()
                if ($v -notmatch '^\d+$') { continue }
                if ($validTitle.ContainsKey($k) -and $validTitle[$k] -ne [int]$v) {
                    $failures.Add("$(Rel $f.FullName):$($h.Extent.StartLineNumber): '$k' mapped to level $v but jobtitles.csv says $($validTitle[$k])")
                }
                if ([int]$v -eq 6) {
                    $failures.Add("$(Rel $f.FullName):$($h.Extent.StartLineNumber): '$k' mapped to level 6, which no longer exists")
                }
            }
        }
    }

    foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        if ($fn.Name -notmatch 'TitleLevel') { continue }
        if ($fn.Extent.Text -match 'return\s+6\b') {
            $failures.Add("$(Rel $f.FullName):$($fn.Extent.StartLineNumber): $($fn.Name) can return level 6, which no longer exists")
        }
    }
}

# ---- 5. Every department must have job titles -------------------------------
$titleDepts = $titles | Group-Object Acronym | ForEach-Object { $_.Name }
foreach ($d in $depts) {
    if ($titleDepts -notcontains $d.Acronym) {
        $failures.Add("AD_Departments.csv: '$($d.Acronym)' ($($d.'Department Name')) has no job titles in jobtitles.csv")
    }
}

Write-Host ("Scanned {0} scripts: {1} data paths, {2} title refs, {3} department refs" -f `
    $checked.Files, $checked.Paths, $checked.Titles, $checked.Depts)
Write-Host ("Validated against {0} titles across {1} departments" -f $titles.Count, $depts.Count)
Write-Host ""

if ($failures.Count) {
    Write-Host "FAIL: $($failures.Count) content reference problem(s)" -ForegroundColor Red
    $failures | Sort-Object -Unique | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}
Write-Host "PASS: every title, department and data file reference resolves" -ForegroundColor Green
