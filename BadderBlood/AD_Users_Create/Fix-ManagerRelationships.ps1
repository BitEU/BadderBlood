################################
# Fix-ManagerRelationships.ps1 - BadderBlood Manager Relationship Fixer
# Runs after user creation to ensure all manager relationships are properly set
# based on jobtitles.csv (ReportsTo column), particularly for high-level executives.
################################

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$JobTitlesPath,
    
    [Parameter(Mandatory = $false)]
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'

# throw, not exit: Invoke-BadderBlood runs this script with '&', and 'exit 1'
# there only sets $LASTEXITCODE and lets the build carry on.
try {
    $domain = Get-ADDomain -ErrorAction Stop
    $setDC  = $domain.PDCEmulator
} catch {
    throw "Fix-ManagerRelationships: Get-ADDomain failed - cannot connect to AD. Run this on a domain-joined machine with RSAT installed. Error: $($_.Exception.Message)"
}

# Load job titles (contains ReportsTo hierarchy column)
if (-not $JobTitlesPath) {
    $scriptPath = Split-Path -Parent $PSCommandPath
    $scriptParent = (Get-Item $scriptPath).Parent.FullName
    $JobTitlesPath = Join-Path $scriptParent "AD_Data\jobtitles.csv"
}

if (-not (Test-Path $JobTitlesPath)) {
    throw "Fix-ManagerRelationships: job titles file not found: $JobTitlesPath"
}

$orgHierarchy = @(Import-Csv $JobTitlesPath)
if ($orgHierarchy.Count -eq 0) {
    throw "Fix-ManagerRelationships: job titles file '$JobTitlesPath' has no rows."
}
Write-Host "[*] Loaded job titles (with hierarchy) - $($orgHierarchy.Count) titles" -ForegroundColor Cyan

# Get all enabled users
Write-Host "[*] Querying all enabled users from $setDC ..." -ForegroundColor Cyan
$allUsers = Get-ADUser -Filter { Enabled -eq $true } -Properties Title,Manager,DistinguishedName,DisplayName -Server $setDC
Write-Host "[*] Found $($allUsers.Count) enabled users" -ForegroundColor Cyan

# Build title -> user lookup
$usersByTitle = @{}
foreach ($u in $allUsers) {
    if ([string]::IsNullOrEmpty($u.Title)) { continue }
    if (-not $usersByTitle.ContainsKey($u.Title)) {
        $usersByTitle[$u.Title] = [System.Collections.Generic.List[object]]::new()
    }
    $usersByTitle[$u.Title].Add($u)
}

# Process each title in the hierarchy
$fixed = 0
$skipped = 0
$errors = 0
$failures = [System.Collections.Generic.List[string]]::new()

Write-Host "[*] Processing manager relationships..." -ForegroundColor Cyan

foreach ($entry in $orgHierarchy) {
    $title = $entry.Title
    $reportsTo = $entry.ReportsTo
    
    # Skip if no manager defined (e.g., CEO)
    if ([string]::IsNullOrEmpty($reportsTo)) { continue }
    
    # Find all users with this title
    if (-not $usersByTitle.ContainsKey($title)) {
        # No users with this title exist - nothing to fix
        continue
    }

    $usersToFix = @($usersByTitle[$title] | Where-Object { [string]::IsNullOrEmpty($_.Manager) })
    $skipped += ($usersByTitle[$title].Count - $usersToFix.Count)
    if ($usersToFix.Count -eq 0) { continue }

    # The manager must hold EXACTLY the ReportsTo title. Re-parenting to an
    # ancestor title's holder when nobody holds it silently produced a wrong
    # org chart, so a vacant manager title is an error, named below.
    if (-not $usersByTitle.ContainsKey($reportsTo) -or $usersByTitle[$reportsTo].Count -eq 0) {
        $names = ($usersToFix | ForEach-Object { $_.SamAccountName }) -join ', '
        $msg = "No enabled user holds title '$reportsTo', which '$title' reports to (JobTitles.csv ReportsTo). $($usersToFix.Count) user(s) with title '$title' have no manager: $names"
        Write-Host "  [X] $msg" -ForegroundColor Red
        $failures.Add($msg)
        $errors += $usersToFix.Count
        continue
    }
    $potentialManagers = $usersByTitle[$reportsTo]

    foreach ($user in $usersToFix) {
        # Assign a random manager from the pool with the correct title
        $manager = $potentialManagers | Get-Random

        if ($WhatIf) {
            Write-Host "  [WHATIF] Would set manager for $($user.DisplayName) ($title) -> $($manager.DisplayName) ($reportsTo)" -ForegroundColor Yellow
            $fixed++
        } else {
            try {
                Set-ADUser -Identity $user.DistinguishedName -Manager $manager.DistinguishedName -Server $setDC -ErrorAction Stop
                Write-Host "  [+] Set manager: $($user.DisplayName) ($title) -> $($manager.DisplayName) ($reportsTo)" -ForegroundColor Green
                $fixed++
            } catch {
                $msg = "Set-ADUser -Manager failed for '$($user.DistinguishedName)' -> manager '$($manager.DistinguishedName)' on ${setDC}: $($_.Exception.Message)"
                Write-Host "  [X] $msg" -ForegroundColor Red
                $failures.Add($msg)
                $errors++
            }
        }
    }
}

Write-Host ""
Write-Host "[*] Manager relationship fix complete:" -ForegroundColor Cyan
Write-Host "    Fixed:   $fixed" -ForegroundColor Green
Write-Host "    Skipped: $skipped (already had manager)" -ForegroundColor Gray
Write-Host "    Errors:  $errors" -ForegroundColor $(if ($errors -gt 0) { 'Red' } else { 'Gray' })

# Every problem was listed above as it was found; now stop the build.
if ($failures.Count -gt 0) {
    throw ("Fix-ManagerRelationships: $($failures.Count) problem(s), $errors user(s) left without a correct manager:`n  - " + ($failures -join "`n  - "))
}
