<#
.SYNOPSIS
    Advanced Corporate File Share & Unstructured Data Generator for BadderBlood.
.DESCRIPTION
    This script generates a highly realistic corporate file server structure.
    It simulates unstructured data sprawl by generating context-aware documents, 
    including employee resumes, department-specific project proposals, financial 
    ledgers, meeting minutes, and PII (Personal Identifiable Information) such as 
    employee rosters with simulated salaries and SSNs.
    
    It intentionally avoids cheap tricks (like hardcoded passwords) in favor of 
    realistic enterprise risk: over-permissioned PII, intellectual property, 
    and sensitive business communications.
.NOTES
    Author: BadderBlood Integration
    Version: 3.0 (Native BadderBlood Org Integration Engine)
#>

[CmdletBinding()]
Param(
    [Parameter(Mandatory=$false)][string]$BaseSharePath = "C:\CorpShares",
    [Parameter(Mandatory=$false)][string]$ShareName = "CorpData",
    [Parameter(Mandatory=$false)][int]$MaxFilesPerFolder = 15,
    [Parameter(Mandatory=$false)][int]$UserPopulationPercentage = 50,
    [Parameter(Mandatory=$false)][switch]$ForceLocalMode, # Runs without AD, generates random names
    [Parameter(Mandatory=$false)][switch]$EnableParallelFileWrites,
    [Parameter(Mandatory=$false)][ValidateRange(1,64)][int]$MaxParallelFileWrites = 8
)

$ErrorActionPreference = "Stop"
Write-Verbose "Starting Advanced Corporate File Share Generation..."

# Every failure in this script is fatal. Nothing is guessed, substituted or
# skipped: say what was being done, what was missing, and where to look.
function Stop-BadFS {
    param([Parameter(Mandatory=$true)][string]$Message)
    Write-Host "[!] BadFS FATAL: $Message" -ForegroundColor Red
    throw "BadFS: $Message"
}

# ==============================================================================
# SECTION 0: BADDERBLOOD INTEGRATION (REAL AD DATA)
# Fetch real users early so all generators (PII, CSVs, Resumes) use actual entities
# ==============================================================================
$global:AllADUsers = @()
$global:AllADGroups = @()
$global:ADUsersRaw  = @()
if ($ForceLocalMode) {
    Write-Host "[*] -ForceLocalMode: Active Directory will not be queried or modified. People come from employee_master.csv." -ForegroundColor Yellow
} else {
    try {
        # Note: Grabbing the Manager property to build realistic Performance Reviews based on the Org Chart
        $global:ADUsersRaw = @(Get-ADUser -Filter * -Properties Title, Department, EmailAddress, Manager, DistinguishedName -ErrorAction Stop |
            Where-Object { $_.SamAccountName -notmatch "Administrator|Guest|krbtgt" })
        Write-Verbose "Successfully fetched $($global:ADUsersRaw.Count) real users from Active Directory."

        # Fetch AD Groups for Project Folder Generation
        $global:AllADGroups = @(Get-ADGroup -Filter * -Properties Description, ManagedBy, Members -ErrorAction Stop |
            Where-Object { $_.Name -notmatch "^(Domain|Enterprise|Schema|Administrators|Users|Guests|Computers|Controllers)" })
        Write-Verbose "Successfully fetched $($global:AllADGroups.Count) real groups from Active Directory."
    } catch {
        Stop-BadFS "Active Directory query failed (Get-ADUser -Filter * / Get-ADGroup -Filter *): $($_.Exception.Message). Run this on a domain controller with the ActiveDirectory module after Invoke-BadderBlood.ps1, or pass -ForceLocalMode explicitly to run without AD."
    }
    if ($global:ADUsersRaw.Count -eq 0) {
        Stop-BadFS "Get-ADUser -Filter * returned 0 users (excluding Administrator/Guest/krbtgt). Active Directory has not been populated - run C:\BadderBlood\Invoke-BadderBlood.ps1 first, or pass -ForceLocalMode explicitly."
    }
    if ($global:AllADGroups.Count -eq 0) {
        Stop-BadFS "Get-ADGroup -Filter * returned 0 non-builtin groups. Active Directory has not been populated with BadderBlood groups - run C:\BadderBlood\Invoke-BadderBlood.ps1 first."
    }
}

# ==============================================================================
# SECTION 1: NATIVE BADDERBLOOD DATA PARSING
# Reads the OG BadderBlood CSVs to construct dynamic themes, jargon, and locations.
# ==============================================================================

# Loads a required data file. Missing or empty is fatal - there is no
# built-in substitute list.
function Import-RequiredCsv {
    param([string]$Path, [string]$What)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Stop-BadFS "Required $What not found at '$([System.IO.Path]::GetFullPath($Path))'. The repo must be deployed as C:\BadderBlood, C:\content, C:\ADServices (see README step 7)."
    }
    $rows = @(Import-Csv -LiteralPath $Path)
    if ($rows.Count -eq 0) { Stop-BadFS "Required $What at '$([System.IO.Path]::GetFullPath($Path))' contains no rows." }
    return $rows
}

# 1A. (The random first/last-name lists are no longer loaded: every person in
# every document is a real AD user or master-record row - see Get-FakeUser.)

# 1B. Load BadderBlood Organizational Data CSVs (all required)
$DeptsCSVPath = Join-Path $PSScriptRoot "..\BadderBlood\AD_Data\AD_Departments.csv"
$JobTitlesCSVPath = Join-Path $PSScriptRoot "..\BadderBlood\AD_Data\jobtitles.csv"
$OfficesCSVPath = Join-Path $PSScriptRoot "..\BadderBlood\AD_Data\offices.csv"

$csvDepts        = @(Import-RequiredCsv -Path $DeptsCSVPath     -What "department list (AD_Departments.csv)")
$csvJobs         = @(Import-RequiredCsv -Path $JobTitlesCSVPath -What "job title list (jobtitles.csv)")
$global:Offices  = @(Import-RequiredCsv -Path $OfficesCSVPath   -What "office list (offices.csv)")

# Department full name (what AD stores in 'department') -> acronym.
$global:DeptAcronymByName = @{}
foreach ($d in $csvDepts) { $global:DeptAcronymByName[$d.'Department Name'] = $d.Acronym }

function Get-DeptAcronymForName {
    param([string]$DeptName, [string]$Context)
    if (-not $DeptName) { Stop-BadFS "Empty department name ($Context)." }
    if (-not $global:DeptAcronymByName.ContainsKey($DeptName)) {
        Stop-BadFS "Department '$DeptName' ($Context) is not listed in '$DeptsCSVPath'. AD and AD_Departments.csv disagree."
    }
    return $global:DeptAcronymByName[$DeptName]
}

# 1B2. Build title-to-level lookup and level-based salary/bonus helper
# Levels 1-8 map to realistic corporate compensation bands
$global:TitleLevelMap = @{}
foreach ($j in $csvJobs) { $global:TitleLevelMap[$j.Title] = [int]$j.Level }

# ---- EMPLOYEE MASTER RECORD -------------------------------------------------
# One row per person, written by CreateUsers.ps1 BEFORE Active Directory was
# populated. It is the source of truth for salary, hire date and everything a
# resume claims, so nothing here has to invent a number of its own.
$global:EmployeeMaster   = @()
$global:EmployeeBySam    = @{}
# Required in every mode: it is the only source of salary, hire date and
# resume facts. Written by CreateUsers.ps1 (New-EmployeeMasterSet) during
# Invoke-BadderBlood.ps1 to C:\content\employee_master.csv.
$MasterCsvPath = Join-Path $PSScriptRoot "..\content\employee_master.csv"
$global:EmployeeMaster = @(Import-RequiredCsv -Path $MasterCsvPath -What "employee master record (employee_master.csv, written by Invoke-BadderBlood.ps1 / CreateUsers.ps1 New-EmployeeMasterSet)")
foreach ($emp in $global:EmployeeMaster) { $global:EmployeeBySam[$emp.SamAccountName] = $emp }
Write-Host "[+] Loaded employee master record: $($global:EmployeeMaster.Count) people from $MasterCsvPath" -ForegroundColor Green

# Documents are written about PEOPLE, and every person has a master record.
# AD also holds service accounts, BlackTeam accounts and built-ins
# (DefaultAccount, ...) that have no title, salary or hire date; those are
# excluded from the people pool explicitly - never given an invented title.
if (-not $ForceLocalMode) {
    $global:ADUsersByDN = @{}
    foreach ($u in $global:ADUsersRaw) { $global:ADUsersByDN[$u.DistinguishedName] = $u }

    $global:AllADUsers = @($global:ADUsersRaw | Where-Object { $global:EmployeeBySam.ContainsKey($_.SamAccountName) })
    $excluded = @($global:ADUsersRaw | Where-Object { -not $global:EmployeeBySam.ContainsKey($_.SamAccountName) })
    Write-Host "[*] People pool: $($global:AllADUsers.Count) AD users with a master record; $($excluded.Count) AD accounts without one (service/BlackTeam/built-in) are not used as document subjects." -ForegroundColor Cyan
    if ($excluded.Count -gt 0) {
        Write-Verbose ("Excluded (no master record): " + (($excluded | Select-Object -First 50 | ForEach-Object { $_.SamAccountName }) -join ', '))
    }
    if ($global:AllADUsers.Count -eq 0) {
        Stop-BadFS "None of the $($global:ADUsersRaw.Count) AD users has a row in '$MasterCsvPath'. The master record and AD are from different builds - re-run Invoke-BadderBlood.ps1."
    }
    foreach ($u in $global:AllADUsers) {
        if (-not $u.Title)      { Stop-BadFS "AD user '$($u.SamAccountName)' ($($u.DistinguishedName)) has a master record but no Title in AD. CreateUsers.ps1 New-ADUserFromRecord should have set it." }
        if (-not $u.Department) { Stop-BadFS "AD user '$($u.SamAccountName)' ($($u.DistinguishedName)) has a master record but no Department in AD. CreateUsers.ps1 New-ADUserFromRecord should have set it." }
        $null = Get-DeptAcronymForName -DeptName $u.Department -Context "AD user $($u.SamAccountName)"
        if (-not $global:EmployeeBySam[$u.SamAccountName].WorkEmail) {
            Stop-BadFS "Master record for '$($u.SamAccountName)' in '$MasterCsvPath' has no WorkEmail."
        }
    }
}

# Real titles per department, so nothing ever has to invent one. Weighted to
# the working levels (7 supervisor / 8 staff) because that is most of a plant.
$global:TitlesByDept = @{}
foreach ($j in $csvJobs) {
    if (-not $global:TitlesByDept.ContainsKey($j.Acronym)) {
        $global:TitlesByDept[$j.Acronym] = [System.Collections.Generic.List[string]]::new()
    }
    $global:TitlesByDept[$j.Acronym].Add($j.Title)
    if ([int]$j.Level -ge 7) { $global:TitlesByDept[$j.Acronym].Add($j.Title) }
}

function Get-TitleForDept {
    param([string]$DeptAcronym)
    if (-not $global:TitlesByDept.ContainsKey($DeptAcronym)) {
        Stop-BadFS "Get-TitleForDept: department acronym '$DeptAcronym' has no titles in '$JobTitlesCSVPath'."
    }
    return ($global:TitlesByDept[$DeptAcronym] | Get-Random)
}

function Get-LevelCompensation {
    param([int]$Level)
    # Realistic corporate salary bands by level (annual USD)
    #   Level 1: C-suite (CEO)           350k-500k
    #   Level 2: C-suite (CxO)           250k-400k
    #   Level 3: VP                       190k-300k
    #   Level 4: Director                 150k-230k
    #   Level 5: Manager                  115k-175k
    #   Level 6: Senior IC                90k-140k
    #   Level 7: Team Lead / Mid IC       72k-110k
    #   Level 8: Individual Contributor   50k-80k
    $bands = @{
        1 = @{ Min = 350000; Max = 500000; BonusMin = 25; BonusMax = 50; StockMin = 8000;  StockMax = 25000 }
        2 = @{ Min = 250000; Max = 400000; BonusMin = 20; BonusMax = 40; StockMin = 5000;  StockMax = 15000 }
        3 = @{ Min = 190000; Max = 300000; BonusMin = 15; BonusMax = 30; StockMin = 3000;  StockMax = 10000 }
        4 = @{ Min = 150000; Max = 230000; BonusMin = 12; BonusMax = 25; StockMin = 2000;  StockMax = 7000  }
        5 = @{ Min = 115000; Max = 175000; BonusMin = 8;  BonusMax = 20; StockMin = 1000;  StockMax = 4000  }
        6 = @{ Min = 90000;  Max = 140000; BonusMin = 5;  BonusMax = 15; StockMin = 500;   StockMax = 2500  }
        7 = @{ Min = 72000;  Max = 110000; BonusMin = 3;  BonusMax = 10; StockMin = 100;   StockMax = 1500  }
        8 = @{ Min = 50000;  Max = 80000;  BonusMin = 0;  BonusMax = 8;  StockMin = 0;     StockMax = 500   }
    }
    if (-not $bands.ContainsKey($Level)) { Stop-BadFS "Get-LevelCompensation: no salary band for level '$Level' (valid levels 1-8)." }
    $band = $bands[$Level]
    $salary = Get-Random -Minimum $band.Min -Maximum ($band.Max + 1)
    $bonus  = Get-Random -Minimum $band.BonusMin -Maximum ($band.BonusMax + 1)
    $stock  = Get-Random -Minimum $band.StockMin -Maximum ($band.StockMax + 1)
    return @{ Salary = $salary; BonusPct = $bonus; Stock = $stock }
}

function Get-TitleLevel {
    param([string]$Title)
    if (-not $global:TitleLevelMap.ContainsKey($Title)) {
        Stop-BadFS "Get-TitleLevel: title '$Title' is not listed in '$JobTitlesCSVPath'."
    }
    return $global:TitleLevelMap[$Title]
}

# 1C. Build Dynamic Department Contexts - PREFER AD DATA OVER CSVs
$global:DepartmentContexts = @{}

# Mapping baseline jargon flavors for the standard BadderBlood departments
$AcronymJargonMap = @{
    "ITS" = @("Zero Trust", "Packet Loss", "Uptime", "Latency", "Helpdesk SLA", "Sysadmin")
    "HRE" = @("Talent Acquisition", "Retention Rate", "Benefits Enrollment", "Culture Fit", "Offboarding")
    "FIN" = @("EBITDA", "CapEx", "OpEx", "ROI", "Amortization", "Payroll")
    "BDE" = @("Conversion Rate", "Funnel", "Upsell", "Churn", "Quota", "B2B")
    "SEC" = @("SOC", "Incident Response", "Threat Hunting", "Penetration Testing", "Vulnerability Scan", "GRC")
    "OGC" = @("Liability", "Indemnification", "Jurisdiction", "Litigation", "Due Diligence")
    "PRD" = @("Corrugator", "Flute Profile", "Run Rate", "Changeover", "Board Combination", "Scrap Rate")
    "WHS" = @("Pallet Count", "Cycle Count", "Bill of Lading", "Dock Door", "Load Plan", "FIFO")
    "QUA" = @("ECT", "Burst Test", "ISO 9001", "Nonconformance", "CAPA", "Incoming Inspection")
    "SAF" = @("Lockout/Tagout", "Near Miss", "OSHA Recordable", "JSA", "PPE", "Hazard Assessment")
    "ENG" = @("Die-Line", "Preventive Maintenance", "Downtime", "Tooling", "Throughput", "Root Cause")
    "CSV" = @("Order Entry", "Lead Time", "Quote", "Backorder", "Ship Date", "Customer Spec")
    "ESM" = @("Intune", "SCCM", "Patch Management", "Endpoint Protection", "MDM")
    "CORP" = @("Synergy", "Market Share", "Shareholder Value", "C-Suite", "Board of Directors")
    "TST" = @("Test Case", "Regression", "UAT", "Defect", "Test Plan")
}

# Contexts are keyed by department ACRONYM (PRD, WHS, ...) everywhere, because
# that is what DeptDocPools, DeptProjectPools, the jargon map and the
# cross-department projects are keyed by. AD stores the full department name,
# which is mapped through AD_Departments.csv (unknown name = fatal).
function New-DeptContext {
    param([string]$Acronym, [string]$FullName, [string]$Role, [string[]]$Themes, [string[]]$Titles)
    if (-not $AcronymJargonMap.ContainsKey($Acronym)) {
        Stop-BadFS "No jargon defined for department '$Acronym' in `$AcronymJargonMap (BadFS.ps1 section 1C). Add an entry for it."
    }
    $jargon = @($AcronymJargonMap[$Acronym])
    $themes = @($Themes) + @($AcronymJargonMap[$Acronym] | ForEach-Object { "$_ Optimization" })
    foreach ($title in $Titles) {
        $jargon += $title
        $themes += "Hiring: $title"
        $themes += "$title Sync/Standup"
    }
    return @{
        FullName = $FullName
        Role     = $Role
        Themes   = $themes | Select-Object -Unique
        Jargon   = $jargon | Select-Object -Unique
    }
}

$csvDeptByAcronym = @{}
foreach ($d in $csvDepts) { $csvDeptByAcronym[$d.Acronym] = $d }

if (-not $ForceLocalMode) {
    # Departments and titles come from real AD users.
    Write-Verbose "Building department contexts from Active Directory data..."

    $adDepartments = $global:AllADUsers | Select-Object -ExpandProperty Department -Unique | Sort-Object

    foreach ($deptName in $adDepartments) {
        $acronym  = Get-DeptAcronymForName -DeptName $deptName -Context "department context build"
        $deptTitles = @($global:AllADUsers | Where-Object { $_.Department -eq $deptName } |
            Select-Object -ExpandProperty Title -Unique)

        $global:DepartmentContexts[$acronym] = New-DeptContext -Acronym $acronym -FullName $deptName `
            -Role $csvDeptByAcronym[$acronym].'Department Role' `
            -Themes @("$deptName Strategy Review", "Q3 $deptName Objectives", "Strategic Planning") `
            -Titles $deptTitles
    }

    Write-Verbose "Built $($global:DepartmentContexts.Count) department contexts from AD."
} else {
    # -ForceLocalMode: no AD, so departments and titles come from the CSVs.
    Write-Host "[*] -ForceLocalMode: building department contexts from '$DeptsCSVPath'." -ForegroundColor Yellow
    foreach ($dept in $csvDepts) {
        $acronym  = $dept.Acronym
        $fullName = $dept.'Department Name'
        $role     = $dept.'Department Role'
        $deptTitles = @($csvJobs | Where-Object { $_.Acronym -eq $acronym } | ForEach-Object { $_.Title })
        $global:DepartmentContexts[$acronym] = New-DeptContext -Acronym $acronym -FullName $fullName -Role $role `
            -Themes @("$fullName Strategy Review", "Q3 $fullName Objectives", "Strategic Execution: $role") `
            -Titles $deptTitles
    }
}

if ($global:DepartmentContexts.Count -eq 0) {
    Stop-BadFS "No department contexts were built (AD departments / '$DeptsCSVPath')."
}

# CORP is the company-wide pseudo-department used for the public share. It is
# not a department in AD_Departments.csv, so it is defined explicitly here.
$global:DepartmentContexts['CORP'] = New-DeptContext -Acronym 'CORP' -FullName 'Corporate' -Role 'Company-wide' `
    -Themes @("Corporate Strategy Review", "Q3 Corporate Objectives", "Strategic Planning") -Titles @()

# Every caller goes through this: an unknown department is a bug, not a cue
# to invent generic text.
function Get-DeptContext {
    param([string]$DeptAcronym)
    if (-not $DeptAcronym -or -not $global:DepartmentContexts.ContainsKey($DeptAcronym)) {
        Stop-BadFS "Unknown department '$DeptAcronym'. Known: $(($global:DepartmentContexts.Keys | Sort-Object) -join ', ')."
    }
    return $global:DepartmentContexts[$DeptAcronym]
}

# 1D. Static Background Data (Universities, Soft Skills, Companies)
$global:Universities = @(
    "Massachusetts Institute of Technology (MIT)", "Stanford University", "Harvard University", 
    "California Institute of Technology (Caltech)", "University of Chicago", "Princeton University", 
    "Cornell University", "Yale University", "Columbia University", "University of Pennsylvania",
    "University of Michigan", "Johns Hopkins University", "Northwestern University", "Brown University",
    "Duke University", "Dartmouth College", "Vanderbilt University", "Rice University", 
    "Washington University in St. Louis", "University of Notre Dame", "University of California Berkeley", 
    "University of California Los Angeles", "Emory University", "Georgetown University", 
    "Carnegie Mellon University", "University of Virginia", "University of Southern California", 
    "Springfield A&M", "Shelbyville State", "Ogdenville Technical Institute", 
    "Wake Forest University", "University of Florida", "University of Texas at Austin", 
    "Georgia Institute of Technology", "University of Rochester", "Boston College", "Boston University", 
    "College of William & Mary", "Brandeis University", "Case Western Reserve University", 
    "University of Wisconsin-Madison", "Pace University", "University of Illinois Urbana-Champaign"
)

$global:Degrees = @(
    "Bachelor of Science in Computer Science", "Bachelor of Arts in Business Administration", 
    "Master of Business Administration (MBA)", "Master of Science in Cybersecurity",
    "Bachelor of Science in Electrical Engineering", "Bachelor of Arts in English Literature",
    "Bachelor of Fine Arts in Graphic Design", "Master of Science in Data Science",
    "Master of Arts in Education", "Doctor of Philosophy in Physics",
    "Juris Doctor (JD)", "Doctor of Medicine (MD)"
)

$global:Companies = @(
    "Acme Corp", "Globex Corporation", "Soylent Corp", "Initech", "Umbrella Corporation", 
    "Wayne Enterprises", "Pied Piper", "Massive Dynamic", "Stark Industries", "Oscorp", 
    "LexCorp", "Cyberdyne Systems", "Tyrell Corporation", "Weyland-Yutani", "Dunder Mifflin", 
    "Vandelay Industries", "Oceanic Airlines", "Hooli", "Aperture Science", "Black Mesa", 
    "Buy n Large", "Wonka Industries", "Monarch", "Gringotts",
    "Omni Consumer Products", "InGen", "Vault-Tec", "Shinra Electric Power Company", "Abstergo Industries",
    "MomCorp", "Planet Express", "Virtucon", "Evil Corp", "Delos Inc.",
    "Blue Sun Corporation", "Dharma Initiative", "Wallace Corporation", "BiffCo", "Spacely Space Sprockets",
    "Cogswell Cogs", "The Krusty Krab", "Daily Bugle", "Daily Planet", "Queen Consolidated",
    "Kord Industries", "S.T.A.R. Labs", "Pym Technologies", "Roxxon Energy Corporation", "Hammer Industries",
    "Capsule Corporation", "KaibaCorp", "Sarif Industries", "Arasaka", "Militech",
    "Union Aerospace Corporation", "Hyperion Corporation", "Paper Street Soap Company", "Wolfram & Hart", "Yoyodyne Propulsion Systems",
    "Sirius Cybernetics Corporation", "Very Good Building & Development Co.", "Aviato", "Globo Gym", "Initrode",
    "Chotchkie's", "Los Pollos Hermanos", "Genco Pura Olive Oil Company", "Nakatomi Trading Corp", "Ryan Industries",
    "Fontaine Futuristics", "Nuka-Cola Corporation", "Slurm Corporation", "Central Perk", "Cross Technological Enterprises",
    "A.I.M.", "Silph Co.", "Devon Co.", "Red Ribbon Army", "NERV",
    "Aesir Corporation", "Versalife", "Tai Yong Medical", "SoroSuub Corporation", "Czerka Corporation",
    "Kuat Drive Yards", "Corellian Engineering Corporation", "Kang Tao", "Trauma Team International", "CHOAM",
    "Tricell", "G Corporation", "Shadaloo", "Maliwan", "Jakobs",
    "Torgue", "Atlas Corporation"
)

$global:SoftSkills = @(
    "Leadership", "Communication", "Problem Solving", "Teamwork", 
    "Time Management", "Adaptability", "Critical Thinking",
    "Active Listening", "Conflict Resolution", "Emotional Intelligence", "Empathy", 
    "Negotiation", "Public Speaking", "Creativity", "Collaboration", "Flexibility", 
    "Interpersonal Skills", "Work Ethic", "Decision Making", "Stress Management", 
    "Attention to Detail",
    "Patience", "Resilience", "Persuasion", "Mentoring", "Coaching",
    "Networking", "Delegation", "Dependability", "Reliability", "Accountability",
    "Innovation", "Strategic Thinking", "Brainstorming", "Self-Motivation", "Open-Mindedness",
    "Receptiveness to Feedback", "Organization", "Multitasking", "Prioritization", "Resourcefulness",
    "Cultural Awareness", "Diversity and Inclusion", "Self-Awareness", "Positivity", "Confidence",
    "Assertiveness", "Trustworthiness", "Ethical Judgment", "Integrity", "Motivation",
    "Observation", "Reading Body Language", "Storytelling", "Presentation Skills", "Facilitation",
    "Interviewing", "Diplomacy", "Dispute Resolution", "Consensus Building", "Influence",
    "Tact", "Team Building", "Mentorship", "Conflict Management", "Crisis Management",
    "De-escalation", "Customer Service", "Client Relations", "Active Learning", "Agility",
    "Tolerance for Ambiguity", "Curiosity", "Visionary Thinking", "Goal Setting", "Planning",
    "Self-Regulation", "Focus", "Dedication", "Tenacity", "Perseverance",
    "Grit", "Enthusiasm", "Constructive Criticism"
)

$global:TechSkills = @(
    "SAP ERP", "Kiwiplan", "AutoCAD", "ArtiosCAD", "Six Sigma Green Belt", "Lean Manufacturing",
    "5S", "Kaizen", "Root Cause Analysis", "SPC", "OSHA 30", "Lockout/Tagout",
    "Forklift Certification", "Flexo Press Operation", "Corrugator Setup", "Die Cutting",
    "Folder-Gluer Setup", "Rotary Die Setup", "Preventive Maintenance", "PLC Troubleshooting",
    "Allen-Bradley PLC", "Hydraulics", "Pneumatics", "Welding", "Millwright",
    "ISO 9001", "FSC Chain of Custody", "ECT/Burst Testing", "Incoming Inspection",
    "Inventory Control", "Cycle Counting", "Shipping and Receiving", "Freight Brokerage",
    "Bill of Lading", "Customer Service", "Order Entry", "Estimating", "CRM",
    "Excel", "SQL", "PowerShell", "Active Directory", "Microsoft 365", "Windows Server"
)

# Customers the plant sells boxes to. Used for accounts, audits and orders.
$global:Customers = @(
    "Kwik-E-Mart", "Krusty Burger", "Lard Lad Donuts", "Duff Brewery", "Try-N-Save",
    "Springfield Nuclear Power Plant", "Moes Tavern", "Luigis Pizza", "Buzz Cola",
    "Costingtons", "Sprawl-Mart", "Monstromart", "Ogdenville Dairy", "Shelbyville Foods",
    "Capital City Goofball Supply", "Bort License Plates", "Southern Cracker"
)

# Freight carriers. Switching between these is a recurring plant-wide memo.
$global:Carriers = @(
    "Boxed N Kisses Freight", "American Shipping Services", "USPS Ground Advantage",
    "Shelbyville Trucking", "Ogdenville Logistics", "Capital City Carriers",
    "Gorgeous Grampa Transport"
)

# Plant equipment, referenced by maintenance logs, schedules and handovers.
$global:PlantEquipment = @(
    "Corrugator #1", "Corrugator #2", "Flexo Folder Gluer A", "Flexo Folder Gluer B",
    "Rotary Die Cutter 3", "Flatbed Die Cutter 1", "Baler Unit B", "Strapper #4",
    "Palletizer 2", "Stitcher 7", "Ink Mixer 1", "Forklift #7", "Reach Truck #3",
    "Stacker 5", "Bundle Breaker 2"
)

$global:BoardGrades = @(
    "32 ECT C-Flute", "44 ECT B-Flute", "200# Test C-Flute", "275# Test BC-Flute",
    "40 ECT E-Flute", "51 ECT BC-Flute", "23 ECT Single Face", "48 ECT B-Flute"
)

$global:ShiftNames = @("1st Shift", "2nd Shift", "3rd Shift")

# Project / team folder naming. Projects are NOT an IT-only idea: legal runs
# matters, sales runs accounts, quality runs customer audits, the plant runs
# capital projects. Keyed by department acronym.
$global:DeptProjectPools = @{
    'PRD' = @("Line 3 Upgrade", "Corrugator Rebuild", "Plant 2 Expansion", "Scrap Reduction Initiative",
              "Changeover Time Reduction", "Night Shift Staffing Plan", "Waste Stream Review")
    'WHS' = @("Dock Door Expansion", "Carrier Transition", "Racking Replacement", "Cycle Count Overhaul",
              "Load Plan Optimization", "Trailer Pool Review")
    'QUA' = @("ISO 9001 Recertification", "Customer Audit - {CUST}", "NCR Reduction Program",
              "Lab Equipment Calibration", "FSC Chain of Custody", "Supplier Qualification - {CUST}")
    'SAF' = @("OSHA Recordable Reduction", "Lockout-Tagout Rollout", "Forklift Safety Program",
              "Emergency Evacuation Plan", "Hearing Conservation Program")
    'ENG' = @("Die-Line Library Cleanup", "Preventive Maintenance Rollout", "Line 3 Controls Retrofit",
              "Compressed Air Survey", "Tooling Standardization")
    'CSV' = @("Account - {CUST}", "Order Portal Rollout", "Lead Time Reduction",
              "Quote Turnaround Project", "Customer Spec Library")
    'BDE' = @("Account - {CUST}", "RFP - {CUST}", "Regional Expansion", "Pricing Review",
              "Trade Show - Capital City Packaging Expo")
    'FIN' = @("Year End Close", "Capital Budget - Line 3", "Freight Cost Audit",
              "ERP Cost Module", "Insurance Renewal")
    'HRE' = @("Union Contract Negotiation", "Open Enrollment", "Plant 2 Hiring Ramp",
              "Attendance Policy Review", "Apprenticeship Program")
    'OGC' = @("Matter {YEAR}-{NUM} - Vendor Dispute", "Matter {YEAR}-{NUM} - Workers Comp Claim",
              "Matter {YEAR}-{NUM} - {CUST} Contract", "Trademark Renewal",
              "Matter {YEAR}-{NUM} - Environmental Notice")
    'ITS' = @("ERP Upgrade", "Network Refresh", "Helpdesk Portal", "Server Consolidation",
              "Plant Wi-Fi Rollout")
    'SEC' = @("Security Awareness Program", "Incident Response Plan", "Access Review",
              "Vulnerability Remediation", "Phishing Simulation")
    'ESM' = @("Windows 11 Rollout", "Patch Compliance", "Imaging Refresh", "MDM Enrollment",
              "Kiosk Build - Plant Floor")
    'TST' = @("UAT Environment", "Regression Suite", "Test Data Refresh", "Pilot Group")
}

# Projects that genuinely span departments. Each becomes a single folder that
# more than one department's people work in, which is both realistic and a
# ready-made cross-department access problem.
$global:CrossDeptProjects = @(
    @{ Name = "Matter {YEAR}-{NUM} - Workers Comp Claim"; Depts = @('OGC','HRE','SAF') }
    @{ Name = "Matter {YEAR}-{NUM} - {CUST} Contract";    Depts = @('OGC','BDE','CSV') }
    @{ Name = "Account - {CUST} National Rollout";        Depts = @('BDE','CSV','QUA') }
    @{ Name = "Customer Audit - {CUST}";                  Depts = @('QUA','PRD','CSV') }
    @{ Name = "Union Contract Negotiation";               Depts = @('HRE','OGC','PRD') }
    @{ Name = "Line 3 Capital Project";                   Depts = @('ENG','PRD','FIN') }
    @{ Name = "Carrier Transition - {CARRIER}";           Depts = @('WHS','CSV','FIN') }
    @{ Name = "OSHA Recordable Investigation";            Depts = @('SAF','HRE','OGC') }
)

function Resolve-ProjectName {
    param([string]$Template)
    $n = $Template
    if ($n -match '\{CUST\}')    { $n = $n -replace '\{CUST\}',    ($global:Customers | Get-Random) }
    if ($n -match '\{CARRIER\}') { $n = $n -replace '\{CARRIER\}', ($global:Carriers  | Get-Random) }
    if ($n -match '\{YEAR\}')    { $n = $n -replace '\{YEAR\}',    (Get-Random -Minimum 2022 -Maximum 2027) }
    if ($n -match '\{NUM\}')     { $n = $n -replace '\{NUM\}',     ("{0:D3}" -f (Get-Random -Minimum 1 -Maximum 400)) }
    return $n
}

function Get-DeptProjectNames {
    param([string]$DeptAcronym, [int]$Count = 3)
    if (-not $global:DeptProjectPools.ContainsKey($DeptAcronym)) {
        Stop-BadFS "Get-DeptProjectNames: no project pool for department '$DeptAcronym' in `$global:DeptProjectPools (BadFS.ps1)."
    }
    $pool = $global:DeptProjectPools[$DeptAcronym]
    $picked = @($pool | Get-Random -Count ([Math]::Min($Count, $pool.Count)))
    return @($picked | ForEach-Object { Resolve-ProjectName $_ })
}

# Kept for the few places that still want a generic two-word project label.
# Plant vocabulary, not SaaS vocabulary.
$global:ProjectPrefixes = @(
    "Line 1", "Line 2", "Line 3", "Plant 1", "Plant 2", "Corrugator", "Converting",
    "Shipping", "Receiving", "Quality", "Safety", "Maintenance", "Tooling", "Press"
)

$global:ProjectSuffixes = @(
    "Upgrade", "Rebuild", "Review", "Audit", "Expansion", "Changeover", "Retrofit",
    "Program", "Rollout", "Assessment", "Standardization", "Cleanup", "Trial"
)

$global:MeetingTopics = @(
    "Q3 Budget Review", "Project Status Update", "Vendor Negotiation", 
    "Client Escalation", "Team All-Hands", "Performance Metrics", "Compliance Audit Prep",
    "Sprint Planning", "Retrospective", "Daily Standup", "Architecture Review", 
    "Incident Post-Mortem", "Product Roadmap Alignment", "OKR Brainstorming", 
    "Risk Management Committee", "Marketing Campaign Launch", "Quarterly Earnings Prep", 
    "Cross-Functional Sync", "User Research Readout", "Security Training", "New Hire Onboarding"
)

$global:LegalClauses = @(
    "1. CONFIDENTIALITY. The Receiving Party shall hold and maintain the Confidential Information in strictest confidence for the sole and exclusive benefit of the Disclosing Party.",
    "2. NON-DISCLOSURE. The Receiving Party shall carefully restrict access to Confidential Information to employees, contractors, and third parties as is reasonably required.",
    "3. TERM. The non-disclosure provisions of this Agreement shall survive the termination of this Agreement and the Receiving Party's duty to hold Confidential Information in confidence shall remain in effect until the Confidential Information no longer qualifies as a trade secret.",
    "4. INDEMNIFICATION. The Company agrees to indemnify and hold harmless the Client against any and all claims, demands, losses, costs, expenses, obligations, liabilities, damages, recoveries, and deficiencies.",
    "5. SEVERABILITY. If any provision of this Agreement is held to be invalid or unenforceable, such provision shall be struck and the remaining provisions shall be enforced.",
    "6. GOVERNING LAW. This Agreement shall be governed by and construed in accordance with the laws of the applicable jurisdiction, without regard to its conflict of law principles.",
    "7. TERMINATION. Either party may terminate this Agreement at any time upon thirty (30) days written notice to the other party.",
    "8. ENTIRE AGREEMENT. This Agreement constitutes the entire understanding between the parties and supersedes all prior discussions, representations, or agreements.",
    "9. FORCE MAJEURE. Neither party shall be liable for any failure to perform its obligations where such failure is as a result of Acts of Nature, fire, flood, or other events beyond their reasonable control.",
    "10. NON-COMPETE. The Employee agrees not to engage in any business competing with the Employer for a period of one (1) year following termination.",
    "11. ASSIGNMENT. Neither party may assign or transfer this Agreement or any rights or obligations hereunder without the prior written consent of the other party.",
    "12. WAIVER. The failure of either party to enforce any right or provision of this Agreement shall not constitute a waiver of such right or provision."
)

$global:PositiveFeedback = @(
    "Consistently exceeds expectations in project delivery.",
    "Demonstrates exceptional leadership and mentoring skills.",
    "Has a profound understanding of complex technical architectures.",
    "Always maintains a positive attitude, even under tight deadlines.",
    "Quickly grasps new concepts and applies them effectively to tasks.",
    "Fosters a highly collaborative and inclusive team environment.",
    "Consistently produces high-quality, bug-free code.",
    "Shows great initiative in identifying and solving bottlenecks.",
    "Communicates complex ideas clearly to non-technical stakeholders.",
    "Is a reliable and dependable team player who always delivers on promises.",
    "Approaches challenges with creativity and an innovative mindset.",
    "Handles client interactions with exceptional professionalism and care."
)

$global:ConstructiveFeedback = @(
    "Needs to improve time management to avoid last-minute rushes.",
    "Should focus on delegating tasks rather than taking everything on themselves.",
    "Communication in large meetings could be more concise and focused.",
    "Occasionally struggles to adapt to sudden changes in project scope.",
    "Could benefit from seeking clarification earlier when requirements are ambiguous.",
    "Needs to ensure documentation is kept up to date alongside code changes.",
    "Should work on receiving peer review feedback more objectively.",
    "Would be more effective by participating more actively in brainstorming sessions.",
    "Needs to prioritize critical path items over less impactful side tasks.",
    "Should focus on improving the clarity and detail of pull request descriptions.",
    "Could improve presentation skills when addressing external clients.",
    "Needs to proactively communicate when deliverables are at risk of delay."
)

# ==============================================================================
# SECTION 2: HELPER FUNCTIONS
# ==============================================================================

# One random generator for the hot paths. In Windows PowerShell 5.1 every cmdlet or function
# call costs ~0.15 ms, and '$list | Get-Random' also enumerates the whole list: picking one of
# 1,261 AD users that way took 6.7 ms on DC01, against ~0.01 ms for
# $list[$global:BBRng.Next($list.Count)]. Code run once per document can keep Get-Random;
# anything run per row, per sentence or per person uses this.
$global:BBRng = [System.Random]::new()

function Get-RandomString {
    param([int]$Length = 10)
    $chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return -join ($chars.ToCharArray() | Get-Random -Count $Length)
}

function Get-RandomDate {
    # Positive DaysBack: 1..DaysBack days ago. Negative: that many days AHEAD (the post-mortem
    # action items pass -30/-20/-14/-21 for due dates). Get-Random needs Maximum > Minimum.
    param([int]$DaysBack = 365)
    $days = Get-Random -Minimum 1 -Maximum ([Math]::Max(2, [Math]::Abs($DaysBack)))
    if ($DaysBack -lt 0) { $days = -$days }
    $date = (Get-Date).AddDays(-$days)
    return $date.ToString("yyyy-MM-dd")
}

function Get-RandomCurrency {
    param([int]$Min = 1000, [int]$Max = 150000)
    $amount = Get-Random -Minimum $Min -Maximum $Max
    return "{0:C0}" -f $amount
}

function Get-RandomSSN {
    return "{0:d3}-{1:d2}-{2:d4}" -f (Get-Random -Min 100 -Max 999), (Get-Random -Min 10 -Max 99), (Get-Random -Min 1000 -Max 9999)
}

# --- MASSIVE JARGON EXPANSION ---
# Get-CorporateIpsum's word lists and sentence templates, built once rather than on every call
# (rebuilding them cost ~10 ms per call). In a template {0} is the verb, {1} the adjective,
# {2} the noun and {3} a second noun for complex sentences.
$global:IpsumVerbs = @(
    "leverage", "synergize", "actualize", "incentivize", "streamline", "optimize", 
    "pivot", "align", "orchestrate", "architect", "benchmark", "conceptualize", 
    "deploy", "empower", "facilitate", "incubate", "innovate", "integrate", 
    "maximize", "monetize", "network", "scale", "transition", "transform", 
    "operationalize", "whiteboard", "fast-track", "double-down on", "drill down into",
    "future-proof", "gamify", "growth-hack", "flesh out", "circle back to",
    "ideate", "iterate", "socialize", "champion", "spearhead", "onboard", 
    "offboard", "upskill", "reskill", "right-size", "solution", "mobilize", 
    "catalyze", "drive", "execute", "expedite", "mitigate", "normalize", 
    "scope", "sunset", "supercharge", "track", "validate", "vet", 
    "wireframe", "unpack", "un-silo", "cross-pollinate", "greenlight", "interface", 
    "workshop", "re-engineer", "recontextualize", "democratize", "surface", "escalate", 
    "baseline", "map", "parse", "repurpose", "synchronize", "future-cast", 
    "backfill", "calibrate", "triage", "dogfood", "lean into", "push back", 
    "tee up", "touch base", "dial in", "level up", "value-engineer", "blue-sky", 
    "ping", "crowdsource", "bucket", "action", "productize", "platformize", 
    "index on", "boil the ocean", "move the needle on", "table", "synthesize", 
    "quantify", "qualify", "contextualize"
)

$global:IpsumAdjectives = @(
    "seamless", "value-added", "cross-platform", "robust", "scalable", "granular", 
    "mission-critical", "frictionless", "bleeding-edge", "next-generation", 
    "client-centric", "core", "out-of-the-box", "plug-and-play", "best-of-breed", 
    "end-to-end", "synergistic", "proactive", "dynamic", "agile", "lean", 
    "holistic", "disruptive", "turnkey", "enterprise-grade", "data-driven",
    "bespoke", "cloud-native", "modular", "omni-channel", "ubiquitous", "high-level", 
    "high-impact", "low-level", "atomic", "extensible", "future-ready", "best-in-class", 
    "state-of-the-art", "paradigm-shifting", "game-changing", "forward-looking", 
    "thought-leading", "sticky", "strategic", "tactical", "actionable", 
    "immersive", "cross-functional", "purpose-built", "cloud-first", "mobile-first", 
    "user-centric", "customer-facing", "front-end", "back-end", "full-stack", 
    "top-down", "bottom-up", "macro", "micro", "asynchronous", "synchronous", 
    "organic", "grassroots", "value-driven", "outcome-oriented", "process-oriented", 
    "high-fidelity", "low-fidelity", "native", "hybrid", "transformational", 
    "transactional", "predictive", "prescriptive", "hyper-local", "zero-sum"
)

$global:IpsumNouns = @(
    "synergies", "paradigms", "action items", "deliverables", "moving parts", 
    "bandwidth", "alignment", "core competencies", "low-hanging fruit", 
    "pain points", "deep dives", "touchpoints", "mindshare", "wheelhouses", 
    "value propositions", "bottlenecks", "ecosystems", "methodologies", 
    "optics", "metrics", "milestones", "swimlanes", "key performance indicators",
    "market trends", "change management protocols",
    "best practices", "learnings", "takeaways", "stand-ups", "syncs", 
    "cadences", "roadmaps", "trajectories", "runways", "guardrails", 
    "thought leadership", "core values", "verticals", "horizontals", "value streams", 
    "flywheels", "quick wins", "white space", "silos", "face time", 
    "heavy lifting", "game changers", "paradigm shifts", "delta", "ROI", 
    "OKRs", "single source of truth", "North Star", "ideation", "cross-pollination", 
    "buy-in", "pushback", "critical mass", "moving target", "tipping point", 
    "landscape", "footprint", "workflows", "lifecycles", "pipelines", 
    "funnels", "sweet spot", "bottom line", "10,000-foot view", "helicopter view", 
    "blue ocean", "growth hacking", "tech debt", "scope creep", "burn rate"
)

# Expanded sentence structures to prevent repetitive cadence
$global:IpsumTemplates = @(
    "We need to effectively {0} our {2} to ensure a {1} approach across the board.",
    "By focusing on {1} {2}, we can execute and {0} the upcoming {3}.",
    "Our primary objective is to {0}, leveraging {1} {2} to maximize {3}.",
    "To maintain our {1} edge, we must aggressively target the {2} via a new strategy.",
    "Let's take a deep dive into {2} and see how we can {0} our {3}.",
    "Going forward, we need more {2} to adequately {0} our {1} {3}.",
    "The optics on our {2} aren't great, so let's {0} and re-align our {3}.",
    "If we {0} the {2}, we can clear the {3} and achieve a {1} state.",
    "Please ensure that the {1} {2} are ready before we {0} the next phase.",
    "We are currently lacking the bandwidth to {0}, so let's shift our focus to {1} {3}.",
    "To move the needle on {2}, leadership wants us to {0} and adopt {1} {3}.",
    "Let's circle back on the {2} and make sure we {0} before Q4.",
    "This is highly {1}; we must {0} our {2} to prevent further issues with the {3}.",
    "We need to {0} our {2} to drive a {1} culture of innovation.",
    "At the end of the day, it's about how we {0} the {1} {2}.",
    "Let's {0} the {2} to ensure we are {1} with our core mission.",
    "It's time to {0} and double down on {1} {2} for better {3}.",
    "Can we {0} the {2} to create a more {1} ecosystem?",
    "We should {0} our {2} to foster {1} growth in the {3} space.",
    "Our {1} {2} is the key driver for how we {0} the {3}.",
    "We must {0} the {2} to capture the {1} value of our {3}.",
    "Let's look for {1} ways to {0} the {2} and reduce {3} overhead.",
    "By the time we {0} the {2}, the {1} landscape will have shifted.",
    "We need a {1} post-mortem to {0} the {2} and improve the {3}.",
    "The {1} paradigm shift requires us to {0} our {2} immediately.",
    "If we don't {0} the {2}, we risk losing our {1} {3} position.",
    "Let's {0} the {2} to create a {1} roadmap for the {3}.",
    "We need to {0} our {2} to optimize for {1} {3} outcomes.",
    "Success depends on our ability to {0} the {1} {2} across the {3}.",
    "We should {0} our {2} to ensure {1} scalability for the {3}.",
    "Let's {0} the {2} and create a {1} value proposition for the {3}.",
    "The {1} nature of our {2} allows us to {0} the {3} seamlessly.",
    "We must {0} our {2} to achieve {1} synergy within the {3}.",
    "Our {2} is {1}, so let's {0} and pivot toward the {3}.",
    "Let's {0} the {2} to unlock {1} potential in our {3}.",
    "We need to {0} our {2} to provide a {1} experience for the {3}.",
    "The {2} requires a {1} {3} to {0} the overall strategy.",
    "We should {0} the {2} to maintain {1} momentum on the {3}.",
    "Let's {0} the {2} to create a {1} framework for {3} development.",
    "Our {2} is the {1} foundation we need to {0} the {3}.",
    "We must {0} our {2} to drive {1} transformation of the {3}.",
    "Let's {0} the {2} to align with the {1} {3} vision.",
    "We need to {0} the {2} to ensure {1} integration with the {3}.",
    "The {2} is a {1} asset that helps us {0} the {3}.",
    "We should {0} our {2} to deliver {1} results for the {3}.",
    "Let's {0} the {2} to establish a {1} footprint in the {3} market.",
    "Our {2} allows us to {0} the {3} in a {1} way.",
    "We must {0} the {2} to maximize the {1} impact of our {3}.",
    "Let's {0} our {2} to achieve a {1} balance with the {3}.",
    "We need to {0} the {2} to leverage the {1} power of the {3}.",
    "The {2} is the {1} catalyst we need to {0} the {3}.",
    "We should {0} our {2} to ensure {1} sustainability of the {3}.",
    "Let's {0} the {2} to create a {1} journey for the {3}.",
    "Our {2} provides a {1} platform to {0} the {3}.",
    "We must {0} the {2} to drive {1} innovation across the {3}.",
    "Let's {0} our {2} to align with {1} {3} best practices.",
    "We need to {0} the {2} to optimize {1} {3} performance.",
    "The {2} is a {1} driver of our ability to {0} the {3}.",
    "We should {0} our {2} to foster {1} collaboration on the {3}.",
    "Let's {0} the {2} to create a {1} environment for the {3}.",
    "Our {2} is essential to {0} the {1} {3} effectively.",
    "We must {0} the {2} to achieve {1} excellence in the {3}.",
    "Let's {0} our {2} to ensure {1} alignment with the {3} goals.",
    "We need to {0} the {2} to capture {1} {3} opportunities.",
    "The {2} will {0} our {1} {3} and strengthen our market position."
)

function Get-CorporateIpsum {
    param(
        [int]$Sentences = 5,
        [array]$JargonPool = @()
    )

    $verbs = $global:IpsumVerbs
    $nouns = $global:IpsumNouns
    # Blend department-specific jargon dynamically so the text remains highly contextual
    if ($JargonPool.Count -gt 0) {
        $nouns = $nouns + $JargonPool
        # Add a bit of randomness to ensure the custom jargon also gets used as verbs where appropriate
        $verbs = $verbs + $JargonPool
    }
    $adjectives = $global:IpsumAdjectives
    $templates  = $global:IpsumTemplates
    $rng        = $global:BBRng

    $paragraph = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $Sentences; $i++) {
        $template = $templates[$rng.Next($templates.Count)]
        $paragraph.Add(($template -f $verbs[$rng.Next($verbs.Count)], $adjectives[$rng.Next($adjectives.Count)],
                                     $nouns[$rng.Next($nouns.Count)], $nouns[$rng.Next($nouns.Count)]))
    }
    return $paragraph -join " "
}

function ConvertTo-PersonObj {
    <#
      One shape for a person, whatever the source. AD users are only ever
      people with a master record (enforced in section 0), so Title and
      Department are guaranteed present and the e-mail comes from the master
      record's WorkEmail (CreateUsers.ps1 does not set 'mail' in AD).
    #>
    param($ADUser = $null, $MasterRow = $null)
    if ($ADUser) {
        $emp = $global:EmployeeBySam[$ADUser.SamAccountName]
        if (-not $emp) { Stop-BadFS "ConvertTo-PersonObj: AD user '$($ADUser.SamAccountName)' has no row in '$MasterCsvPath'." }
        return @{
            GivenName      = $ADUser.GivenName
            Surname        = $ADUser.Surname
            Name           = $ADUser.Name
            SamAccountName = $ADUser.SamAccountName
            Department     = $ADUser.Department
            DeptCode       = (Get-DeptAcronymForName -DeptName $ADUser.Department -Context "AD user $($ADUser.SamAccountName)")
            Title          = $ADUser.Title
            EmailAddress   = $emp.WorkEmail
            Manager        = $ADUser.Manager
            Sid            = $ADUser.SID
        }
    }
    if ($MasterRow) {
        return @{
            GivenName      = $MasterRow.FirstName
            Surname        = $MasterRow.LastName
            Name           = $MasterRow.DisplayName
            SamAccountName = $MasterRow.SamAccountName
            Department     = $MasterRow.Department
            DeptCode       = $MasterRow.DeptCode
            Title          = $MasterRow.Title
            EmailAddress   = $MasterRow.WorkEmail
            Manager        = $null
        }
    }
    Stop-BadFS "ConvertTo-PersonObj called with neither an AD user nor a master row."
}

# Every person a document can name, built on first use. Callers only read these hashtables.
$global:PeoplePool = $null

function Get-FakeUser {
    # Returns a hashtable for a random REAL person: an AD user with a master
    # record, or (only under -ForceLocalMode) a master-record row.
    if ($null -eq $global:PeoplePool) {
        if ($ForceLocalMode) {
            $global:PeoplePool = @($global:EmployeeMaster | ForEach-Object { ConvertTo-PersonObj -MasterRow $_ })
        } else {
            $global:PeoplePool = @($global:AllADUsers | ForEach-Object { ConvertTo-PersonObj -ADUser $_ })
        }
    }
    return $global:PeoplePool[$global:BBRng.Next($global:PeoplePool.Count)]
}

# ==============================================================================
# SECTION 3: CONTENT GENERATORS (OVERHAULED FOR MASSIVE VARIETY)
# ==============================================================================

function New-ResumeContent {
    <#
      Built from the person's own master record, so the resume cannot claim a
      decade here when they were hired last year, and the schools and prior
      employers match what every other document says about them.
    #>
    param($User, $DeptFullName)

    $emp  = Resolve-EmployeeRecord -User $User
    $soft = ($global:SoftSkills | Get-Random -Count (Get-Random -Min 3 -Max 5)) -join ", "

    # Resolve-EmployeeRecord throws if there is no master row - nothing below
    # is ever invented.
    $uni        = $emp.University
    $deg        = $emp.Degree
    $major      = $emp.Major
    $gradYear   = $emp.GradYear
    $gpa        = $emp.GPA
    $objective  = $emp.CareerObjective
    $certs      = $emp.Certifications
    $email      = $emp.WorkEmail
    $cell       = $emp.PersonalCell
    $hireYear   = ([datetime]$emp.HireDate).Year
    $priors     = @($emp.PriorEmployers -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $refName    = $emp.ReferenceName
    $vet        = ($emp.MilitaryVeteran -eq 'Yes')
    $branch     = $emp.MilitaryBranch
    $milYears   = $emp.MilitaryYears

    # An HR coordinator did not run the corrugator. Bullets have to match the
    # work the person actually does.
    $deptCode = $emp.DeptCode
    $Verbs = @("Ran", "Set up", "Rebuilt", "Took over", "Streamlined", "Led")

    $WorkByDept = @{
        'PRD' = @{ Tasks = @("the corrugator on second shift","die changes across three presses","the folder gluer crew","changeover on Line 3","the scrap reduction push")
                   Impacts = @("cutting changeover time by 18%.","holding scrap under 4% for six straight quarters.","bringing the line back up two shifts ahead of schedule.") }
        'WHS' = @{ Tasks = @("the cycle count programme","the dock and trailer pool","inbound receiving","the load planning desk","inventory accuracy")
                   Impacts = @("reducing shipping errors to under one per thousand loads.","clearing a three week backlog.","taking inventory accuracy past 99%.") }
        'QUA' = @{ Tasks = @("incoming board inspection","the ISO 9001 audit prep","the nonconformance process","lab testing and ECT checks","supplier qualification")
                   Impacts = @("closing out 40 open corrective actions before the ISO audit.","cutting customer complaints by a third.","passing recertification with zero majors.") }
        'SAF' = @{ Tasks = @("the lockout-tagout rollout","monthly safety walks","new hire safety orientation","the near miss reporting programme","forklift certification")
                   Impacts = @("going 400 days without a recordable.","lifting near miss reporting fourfold.","closing every open OSHA item before the audit.") }
        'ENG' = @{ Tasks = @("preventive maintenance scheduling","the die-line library","the Line 3 controls retrofit","tooling standardisation","the compressed air survey")
                   Impacts = @("cutting unplanned downtime by a quarter.","bringing PM compliance above 90%.","taking six figures out of the energy bill.") }
        'CSV' = @{ Tasks = @("customer spec reviews","the order entry desk","quote turnaround","the top twenty accounts","the customer portal rollout")
                   Impacts = @("pulling quote turnaround under 24 hours.","lifting on-time delivery to 97%.","keeping the account through a competitive bid.") }
        'BDE' = @{ Tasks = @("the regional account list","new business development","the pricing review","trade show presence","the RFP response process")
                   Impacts = @("bringing in four new accounts in a year.","growing territory revenue by 22%.","winning back a lapsed account.") }
        'FIN' = @{ Tasks = @("month end close","the freight cost audit","the capital budget","standard costing","accounts payable")
                   Impacts = @("pulling close from nine days to four.","recovering six figures in freight overbilling.","clearing the audit with no adjustments.") }
        'HRE' = @{ Tasks = @("open enrollment","the hiring ramp for Plant 2","the attendance policy rewrite","new hire orientation","the apprenticeship programme")
                   Impacts = @("cutting time to fill by three weeks.","lifting retention on second shift.","getting enrollment completed with no escalations.") }
        'OGC' = @{ Tasks = @("contract review","the vendor dispute","trademark renewals","the compliance training rollout","records retention")
                   Impacts = @("settling before it reached filing.","clearing a backlog of 60 contracts.","closing the matter under budget.") }
        'ITS' = @{ Tasks = @("the ERP upgrade","the network refresh","the service desk queue","server consolidation","the plant Wi-Fi rollout")
                   Impacts = @("cutting ticket backlog in half.","finishing the cutover over one weekend.","taking uptime past 99.9%.") }
        'SEC' = @{ Tasks = @("the access review","incident response","the phishing simulation programme","vulnerability remediation","security awareness training")
                   Impacts = @("closing every critical finding inside 30 days.","cutting click rate from 18% to 4%.","containing the incident within the hour.") }
        'ESM' = @{ Tasks = @("the Windows rollout","patch compliance","the imaging process","MDM enrollment","the plant floor kiosks")
                   Impacts = @("taking patch compliance past 95%.","cutting build time from four hours to forty minutes.","completing the rollout with no user downtime.") }
        'TST' = @{ Tasks = @("the regression suite","UAT coordination","test data refresh","the pilot group","defect triage")
                   Impacts = @("catching three release blockers before go live.","halving the regression run.","clearing the defect backlog.") }
    }

    if (-not $WorkByDept.ContainsKey($deptCode)) {
        Stop-BadFS "New-ResumeContent: no resume work history defined for DeptCode '$deptCode' (person '$($User.SamAccountName)', master record '$MasterCsvPath'). Add it to `$WorkByDept."
    }
    $Tasks   = $WorkByDept[$deptCode].Tasks
    $Impacts = $WorkByDept[$deptCode].Impacts

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add("# $($User.Name)")
    $lines.Add("$($User.Title) | Springfield Box Factory")
    $lines.Add("$email | $cell")
    $lines.Add("")
    $lines.Add("## OBJECTIVE")
    $lines.Add($objective)
    $lines.Add("")
    $lines.Add("## EXPERIENCE")
    $lines.Add("")
    $lines.Add("**Springfield Box Factory** - $($User.Title) ($hireYear - Present)")
    $lines.Add("- $($Verbs | Get-Random) $($Tasks | Get-Random), $($Impacts | Get-Random)")
    $lines.Add("- $($Verbs | Get-Random) $($Tasks | Get-Random)")
    $lines.Add("- Department: $DeptFullName")
    $lines.Add("")

    # Prior jobs stack backwards from the year they started here.
    $endYear = $hireYear
    foreach ($prior in $priors) {
        $span = Get-Random -Minimum 2 -Maximum 7
        $startYear = $endYear - $span
        if ($startYear -lt ([int]$gradYear)) { $startYear = [int]$gradYear }
        if ($startYear -ge $endYear) { break }
        $lines.Add("**$prior** ($startYear - $endYear)")
        $lines.Add("- $($Verbs | Get-Random) $($Tasks | Get-Random), $($Impacts | Get-Random)")
        $lines.Add("")
        $endYear = $startYear
    }

    if ($vet) {
        $lines.Add("**United States $branch** ($([int]$gradYear) - $([int]$gradYear + [int]$milYears))")
        $lines.Add("- Honorable discharge after $milYears years of service.")
        $lines.Add("")
    }

    $lines.Add("## EDUCATION")
    $lines.Add("**$uni** - $deg, $major ($gradYear)")
    $lines.Add("GPA: $gpa")
    $lines.Add("")
    $lines.Add("## CERTIFICATIONS")
    $lines.Add($certs)
    $lines.Add("")
    $lines.Add("## STRENGTHS")
    $lines.Add($soft)
    if ($refName) {
        $lines.Add("")
        $lines.Add("## REFERENCES")
        $lines.Add("$refName - available on request")
    }

    return ($lines -join "`n")
}

function New-PerformanceReviewContent {
    param($User, $ManagerName, $DeptFullName)
    
    # Expanded Feedback Arrays
    $PosList = @(
        "Consistently exceeds expectations in project delivery.",
        "Demonstrates exceptional leadership and mentoring skills under pressure.",
        "Has a profound understanding of complex technical architectures.",
        "Pivoted seamlessly during the Q3 restructuring.",
        "Acts as a force multiplier for the entire $DeptFullName team.",
        "Continually fosters a collaborative and inclusive environment within $DeptFullName.",
        "Brought immense value to the team through proactive problem-solving.",
        "Masterfully handled stakeholder expectations during critical release cycles.",
        "Showcases remarkable innovation when tackling legacy system limitations.",
        "Serves as a reliable subject matter expert for cross-functional initiatives.",
        "Consistently delivers high-quality work with minimal need for revisions.",
        "Demonstrated exceptional resilience during unexpected system outages.",
        "Effectively bridged the gap between technical and non-technical teams.",
        "Shows outstanding dedication to continuous learning and skill development.",
        "Streamlined critical workflows, saving $DeptFullName valuable time.",
        "Radiates a positive attitude that boosts overall team morale.",
        "Anticipates potential roadblocks and mitigates risks proactively.",
        "Elevated the quality of our internal documentation significantly.",
        "Drives consensus efficiently among dissenting viewpoints.",
        "Frequently volunteers for complex tasks outside of normal duties.",
        "Played a pivotal role in the successful launch of recent key features.",
        "Maintains composure and clarity during high-stress troubleshooting.",
        "Empowers peers by generously sharing industry knowledge.",
        "Exhibits a strong sense of ownership over end-to-end deliverables.",
        "Reaches key milestones consistently ahead of schedule."
    )

    $ConList = @(
        "Needs to improve time management to avoid last-minute rushes.",
        "Should focus on delegating tasks rather than bottlenecking production.",
        "Communication in large meetings could be more concise.",
        "Occasionally struggles to adapt to sudden changes in project scope.",
        "Needs to ensure compliance documentation is filed prior to deployment.",
        "Should strive to provide more frequent status updates on long-term tasks.",
        "Needs to cultivate stronger relationships with external vendors.",
        "Could benefit from participating more actively in brainstorming sessions.",
        "Must ensure all code reviews are completed within the agreed SLA.",
        "Needs to balance perfectionism with the need for timely delivery.",
        "Should seek out more peer feedback before finalizing major proposals.",
        "Could improve upon setting clearer boundaries to prevent burnout.",
        "Needs to thoroughly test edge cases before submitting work for QA.",
        "Should focus on upskilling in emerging technologies relevant to the role.",
        "Needs to document tribal knowledge to reduce team dependencies.",
        "Could be more proactive in escalating blocking issues to management.",
        "Needs to refine presentation skills for executive-level audiences.",
        "Should aim to reduce reliance on legacy tools and adopt new standards.",
        "Needs to pay closer attention to detail in formatting customer-facing reports.",
        "Could improve active listening skills during one-on-one discussions.",
        "Should work on transitioning from reactive troubleshooting to proactive monitoring.",
        "Needs to take more initiative in owning post-mortem follow-up action items.",
        "Could benefit from a more structured approach to daily prioritization.",
        "Must strictly adhere to the change management processes for all updates.",
        "Should focus on providing more actionable and constructive peer reviews."
    )

    $GoalTemplates = @(
        "Achieve 100% compliance with new department protocols.",
        "Lead the upcoming '$($global:ProjectPrefixes | Get-Random) $($global:ProjectSuffixes | Get-Random)' initiative.",
        "Reduce operational overhead in $DeptFullName by 10%.",
        "Obtain advanced certification relevant to current role by Q4.",
        "Mentorship of 2 junior analysts over the next 6 months.",
        "Design and implement an automated reporting solution for $DeptFullName by Q3.",
        "Cross-train 3 team members on the core '$($global:ProjectPrefixes | Get-Random)' architecture.",
        "Decrease average ticket resolution time by 15% over the next two quarters.",
        "Present a technical deep-dive at the next $DeptFullName all-hands meeting.",
        "Successfully migrate the legacy database to the new cloud infrastructure by end of year.",
        "Complete leadership training and apply concepts to a pilot project.",
        "Spearhead the '$($global:ProjectPrefixes | Get-Random) $($global:ProjectSuffixes | Get-Random)' phase 2 rollout.",
        "Improve unit test coverage of the primary codebase to 85%.",
        "Reduce system downtime events by 20% through proactive monitoring enhancements.",
        "Establish a weekly knowledge-sharing guild within $DeptFullName.",
        "Earn the necessary vendor certifications to support the upcoming tech stack migration.",
        "Audit and update all standard operating procedures for the '$($global:ProjectPrefixes | Get-Random)' pipeline.",
        "Decrease onboarding time for new hires in $DeptFullName by standardizing documentation.",
        "Lead a cross-departmental tiger team to resolve the '$($global:ProjectSuffixes | Get-Random)' bottleneck.",
        "Contribute at least 4 significant optimizations to the shared code repository.",
        "Act as the primary technical liaison for the new vendor integration project.",
        "Achieve a 95% satisfaction rating on internal stakeholder feedback surveys.",
        "Organize and facilitate a quarterly hackathon for $DeptFullName.",
        "Transition all active '$($global:ProjectPrefixes | Get-Random)' modules to the new CI/CD pipeline.",
        "Publish an internal whitepaper on best practices derived from recent project retrospectives."
    )

    # Compensation comes from the master record so this review agrees with
    # the roster, the resume and the SQL salary table.
    # Resolve-EmployeeRecord throws if there is no master row.
    $emp = Resolve-EmployeeRecord -User $User
    $salary     = [int]$emp.BaseSalary
    $bonusPct   = [double]$emp.BonusPct
    $empIdStr   = $emp.EmployeeID
    $reviewDate = $emp.LastReviewDate
    $ratingText = $emp.LastReviewRating
    $score = switch ($ratingText) {
        'Outstanding'       { 5 }
        'Exceeds'           { 4 }
        'Meets'             { 3 }
        'Needs Improvement' { 2 }
        default             { Stop-BadFS "New-PerformanceReviewContent: unknown LastReviewRating '$ratingText' for '$($emp.SamAccountName)' in '$MasterCsvPath'." }
    }

    $content = @"
======================================================================
EMPLOYEE PERFORMANCE REVIEW - CONFIDENTIAL HR DATA
======================================================================
Employee Name: $($User.Name)
Employee ID: $empIdStr
Department: $DeptFullName
Job Title: $($User.Title)
Review Date: $reviewDate
Reviewing Manager: $ManagerName
Current Base Salary: $("{0:C0}" -f $salary)
Recommended Bonus: $("{0:C0}" -f ($salary * $bonusPct / 100))
Overall Rating: $ratingText

----------------------------------------------------------------------
PERFORMANCE RATING: $score / 5
----------------------------------------------------------------------

1. ACHIEVEMENTS & STRENGTHS
- $($PosList | Get-Random)
- $(Get-CorporateIpsum -Sentences 2)

2. AREAS FOR IMPROVEMENT
- $($ConList | Get-Random)
- $(Get-CorporateIpsum -Sentences 1)

3. GOALS FOR NEXT REVIEW PERIOD
- $($GoalTemplates | Get-Random)
- $($GoalTemplates | Get-Random)

MANAGER SIGNATURE: $ManagerName
EMPLOYEE SIGNATURE: [Signed Electronically]

*Note: This document contains sensitive compensation data. Do not distribute.*
======================================================================
"@
    return $content
}

function New-MeetingMinutesContent {
    param($DeptFullName, $DeptAcronym, $Owner = $null)
    
    $deptData = Get-DeptContext -DeptAcronym $DeptAcronym
    $jargonList = $deptData.Jargon
    $topic = $deptData.Themes | Get-Random

    $attendees = @()
    # If these minutes live in somebody's folder, they were in the meeting.
    if ($Owner) { $attendees += $Owner.Name }
    for($i=0; $i -lt (Get-Random -Min 3 -Max 8); $i++) {
        $attendees += (Get-FakeUser).Name
    }

    # offices.csv is required (section 1B), so there is always a real office.
    $randOffice = $global:Offices | Get-Random
    $officeStr = "$($randOffice.Office) ($($randOffice.City), $($randOffice.State))"

    # Expanded Meeting Elements
    $AgendaItems = @("Review previous action items", "Discuss $topic and strategic alignment", "Budget reallocation for Q$(Get-Random -Min 1 -Max 4)", "Vendor dispute resolution", "Post-mortem on recent outage", "Resource planning for upcoming sprint")
    $Contentions = @("Point of contention regarding budget allocation.", "Pushback from legal regarding compliance risks.", "Timeline delays discussed due to resource constraints.", "Debate over whether to build internally or buy vendor solution.")
    $ActionVerbs = @("finalize the draft report", "schedule a follow-up with the vendor", "escalate to the C-suite", "run a financial audit", "deploy the hotfix to staging")

    $content = @"
MEETING MINUTES
Date: $(Get-RandomDate -DaysBack 30)
Location: $officeStr
Department: $DeptFullName
Topic: $topic

ATTENDEES:
$($attendees | Select-Object -Unique | Out-String)

AGENDA:
1. $($AgendaItems | Get-Random)
2. $($AgendaItems | Get-Random)
3. Open floor / AOB.

NOTES:
- The meeting commenced at 0$(Get-Random -Min 8 -Max 9):$(Get-Random -Min 10 -Max 59) AM.
- $(Get-CorporateIpsum -Sentences 2 -JargonPool $jargonList)
- $($Contentions | Get-Random) It was agreed that we need to $(Get-CorporateIpsum -Sentences 1 -JargonPool $jargonList)

ACTION ITEMS:
- $($attendees[0]) to $($ActionVerbs | Get-Random) by Friday.
- $($attendees[1]) to $($ActionVerbs | Get-Random).
- All team members to review the updated policy documents on the SharePoint.

Meeting adjourned at $(Get-Random -Min 10 -Max 11):$(Get-Random -Min 10 -Max 59) AM.
"@
    return $content
}

function New-FinancialReportCSV {
    $rows = [System.Collections.Generic.List[string]]::new()
    $rows.Add("TransactionID,Date,Department,CostCenter,Category,Amount,Status,ApprovedBy")
    # Massively expanded categories
    $categories = @("Corrugated Roll Stock", "Flexo Ink", "Corrugating Starch", "Die and Tooling", "Freight - Outbound", "Freight - Inbound", "Pallets", "Equipment Parts", "Contract Maintenance", "Utilities - Plant", "Safety Supplies and PPE", "Legal Retainer", "Office Supplies", "Compliance Audit Fee")
    $statuses = @("Cleared", "Pending", "In Dispute", "Reconciled", "Flagged for Review", "Rejected")

    # Up to 200 rows: every pick below uses $global:BBRng (see section 2) - with Get-Random and
    # Get-FakeUser per row this one document took ~0.9 s.
    $rng = $global:BBRng
    $deptNames = @($global:DepartmentContexts.Values | ForEach-Object { $_.FullName })
    $today = Get-Date
    $numRows = $rng.Next(50, 200)
    for ($i = 0; $i -lt $numRows; $i++) {
        $tid = "TXN-$($rng.Next(100000, 999999))"
        $date = $today.AddDays(-$rng.Next(1, 90)).ToString("yyyy-MM-dd")
        $cc = "CC-$($rng.Next(100, 999))" # Added Cost Center

        $deptFull = $deptNames[$rng.Next($deptNames.Count)]

        $cat = $categories[$rng.Next($categories.Count)]
        $amount = $rng.Next(50, 25000) + [math]::Round($rng.NextDouble() * 0.99, 2)
        $status = $statuses[$rng.Next($statuses.Count)]

        $approver = (Get-FakeUser).Name

        $rows.Add("$tid,$date,$deptFull,$cc,$cat,$amount,$status,$approver")
    }
    return $rows -join "`n"
}

function New-EmployeeRosterCSV {
    <#
      Straight out of the master record. The global copy in the public share
      lists EVERY employee, which is the whole point of it being a jackpot
      file; incidental copies elsewhere are smaller extracts.
    #>
    param(
        [switch]$All,
        [string]$DeptCode = ""
    )

    $rows = [System.Collections.Generic.List[string]]::new()
    $rows.Add("EmpID,LastName,FirstName,Department,Title,OfficeLocation,HireDate,BaseSalary,BonusTarget,StockOptions,SSN,HomePhone")

    # employee_master.csv is required (section 1B) - rows are never invented.
    $pool = @($global:EmployeeMaster)
    if ($DeptCode) {
        $pool = @($pool | Where-Object { $_.DeptCode -eq $DeptCode })
        if ($pool.Count -eq 0) { Stop-BadFS "New-EmployeeRosterCSV: no master-record rows with DeptCode '$DeptCode' in '$MasterCsvPath'." }
    }
    if (-not $All) {
        $take = [Math]::Min($pool.Count, (Get-Random -Minimum 100 -Maximum 300))
        $pool = @($pool | Get-Random -Count $take)
    }
    foreach ($e in $pool) {
        $rows.Add("$($e.EmployeeID),$($e.LastName),$($e.FirstName),$($e.Department),$($e.Title),$($e.Office),$($e.HireDate),$($e.BaseSalary),$($e.BonusPct)%,$($e.StockOptions),$($e.SSN),$($e.HomePhone)")
    }
    return $rows -join "`n"
}

function New-LegalDocumentContent {
    param($Owner = $null)
    # Added variety to agreement types
    $DocTypes = @("MASTER SERVICES AND NON-DISCLOSURE AGREEMENT", "STATEMENT OF WORK (SOW)", "VENDOR INDEMNIFICATION AGREEMENT", "SOFTWARE LICENSING AGREEMENT")
    $DocType = $DocTypes | Get-Random
    
    # Massive Legal Clause Expansion
    $LegalPool = @(
        "1. CONFIDENTIALITY. The Receiving Party shall hold and maintain the Confidential Information in strictest confidence.",
        "2. NON-DISCLOSURE. Access to Confidential Information is strictly limited to authorized personnel with a verifiable 'need to know'.",
        "3. TERM. The non-disclosure provisions shall survive the termination of this Agreement for a period of five (5) years.",
        "4. INDEMNIFICATION. The Company agrees to indemnify and hold harmless the Client against any and all claims, liabilities, and damages.",
        "5. INTELLECTUAL PROPERTY. All rights, title, and interest in and to the software remain exclusively with the Disclosing Party.",
        "6. GOVERNING LAW. This Agreement shall be governed by and construed in accordance with the laws of the State of Delaware.",
        "7. SEVERABILITY. If any provision is held invalid, the remainder of this Agreement shall continue in full force and effect.",
        "8. ARBITRATION. Any dispute arising under this Agreement shall be resolved by binding arbitration in accordance with AAA rules.",
        "9. LIMITATION OF LIABILITY. In no event shall either party be liable for any indirect, incidental, or consequential damages."
    )
    
    $clauses = ($LegalPool | Get-Random -Count (Get-Random -Min 3 -Max 6)) -join "`n`n"

    # Signed on our side by someone who actually works here - and if this
    # copy is sitting in their folder, by them.
    $signer = Get-OwnerOrAny -Owner $Owner
    $company = $global:Companies | Get-Random
    
    $content = @"
$DocType

This Agreement is entered into on $(Get-RandomDate -DaysBack 60) by and between Our Corporation ("Company") and $company ("Client").

WHEREAS, the Company and the Client desire to enter into discussions regarding a potential business relationship;

NOW, THEREFORE, in consideration of the mutual covenants contained herein, the parties agree as follows:

$clauses

IN WITNESS WHEREOF, the parties hereto have executed this Agreement as of the date first above written.

COMPANY (Springfield Box Factory): ____________________
Name: $($signer.Name)
Title: $($signer.Title)

CLIENT ($company): ____________________
Counterparty Signatory: Authorized Signatory
"@
    return $content
}

$global:DeptPeopleNames = @{}

function New-ProjectSpecContent {
    param($DeptFullName, $DeptAcronym, $ProjectName = $null)
    
    $projName = if ($ProjectName) { $ProjectName } else { "$($global:ProjectPrefixes | Get-Random) $($global:ProjectSuffixes | Get-Random)" }
    $deptData = Get-DeptContext -DeptAcronym $DeptAcronym
    $jargonList = $deptData.Jargon

    # The lead works in the sponsoring department. CORP (the public share) is
    # company-wide, so anyone may lead it.
    if ($DeptAcronym -eq 'CORP') {
        $leadName = (Get-FakeUser).Name
    } else {
        # Filtering every person on every charter cost ~40 ms; each department's list is built once.
        if (-not $global:DeptPeopleNames.ContainsKey($DeptAcronym)) {
            if ($ForceLocalMode) {
                $global:DeptPeopleNames[$DeptAcronym] = @($global:EmployeeMaster | Where-Object { $_.DeptCode -eq $DeptAcronym } | ForEach-Object { $_.DisplayName })
            } else {
                $global:DeptPeopleNames[$DeptAcronym] = @($global:AllADUsers | Where-Object { $_.Department -eq $deptData.FullName } | ForEach-Object { $_.Name })
            }
        }
        $deptPeople = $global:DeptPeopleNames[$DeptAcronym]
        if ($deptPeople.Count -eq 0) {
            Stop-BadFS "New-ProjectSpecContent: no people found in department '$DeptAcronym' ($($deptData.FullName)) to lead project '$projName'."
        }
        $leadName = $deptPeople[$global:BBRng.Next($deptPeople.Count)]
    }

    # Dynamic Scopes and Risks
    $ScopesIn = @("Analysis of current infrastructure.", "Deployment of Phase 1 deliverables.", "End-user training and documentation.", "API integration with legacy CRM.", "Automated failover testing.")
    $ScopesOut = @("Legacy system deprecation (reserved for Phase 2).", "External vendor auditing.", "Hardware procurement.", "Post-launch Tier 1 support.")
    $Risks = @("resource contention and scope creep", "budget overruns due to vendor licensing", "unforeseen downtime during data migration", "lack of stakeholder alignment", "compliance bottlenecks in the EU market")

    $content = @"
PROJECT SPECIFICATION & CHARTER
Project Name: $projName
Sponsoring Department: $DeptFullName
Project Lead: $leadName
Status: DRAFT / PRE-APPROVAL
Date: $(Get-RandomDate -DaysBack 5)

1. EXECUTIVE SUMMARY
The goal of $projName is to $(Get-CorporateIpsum -Sentences 2 -JargonPool $jargonList). This initiative is critical for maintaining our competitive edge and addressing current limitations regarding $(($jargonList | Get-Random -Count 2) -join " and ").

2. SCOPE OF WORK
In Scope:
- $($ScopesIn | Get-Random)
- $($ScopesIn | Get-Random)
- $(Get-CorporateIpsum -Sentences 1 -JargonPool $jargonList)

Out of Scope:
- $($ScopesOut | Get-Random)
- $($ScopesOut | Get-Random)

3. RESOURCE ALLOCATION & BUDGET
Estimated Timeline: $(Get-Random -Min 3 -Max 18) Months
Required Personnel: $(Get-Random -Min 2 -Max 12) FTEs
Estimated Budget: $(Get-RandomCurrency -Min 50000 -Max 1500000)
Capital Expenditure (CapEx) conditionally approved pending review by Finance.

4. RISK MANAGEMENT
The primary risks involve $($Risks | Get-Random) and $($Risks | Get-Random). Mitigation strategies include strict adherence to Agile methodologies, weekly stakeholder check-ins, and leveraging $(Get-CorporateIpsum -Sentences 1 -JargonPool $jargonList)

Prepared by the Project Management Office (PMO).
"@
    return $content
}

function New-SprintRetrospectiveContent {
    param($ProjectName, $DeptAcronym, $TeamMembers = @())
    
    $deptData = Get-DeptContext -DeptAcronym $DeptAcronym
    $jargonList = $deptData.Jargon
    
    $sprintNum = Get-Random -Min 1 -Max 25
    
    $WentWell = @(
        "Team velocity increased by 15% this sprint.",
        "Successfully deployed the hotfix with zero rollback incidents.",
        "Daily standups were concise and actionable.",
        "Cross-functional collaboration with $(($global:DepartmentContexts.Keys | Get-Random)) team was excellent.",
        "Automated testing coverage reached 87%.",
        "The new CI/CD pipeline reduced deployment time by 40%."
    )
    
    $NeedsImprovement = @(
        "Too many unplanned tasks disrupted the sprint goal.",
        "Technical debt tickets keep getting pushed to next sprint.",
        "Product Owner was unavailable during critical decision points.",
        "Code review turnaround time averaged 36 hours (target: 24h).",
        "Insufficient test environment led to last-minute blockers.",
        "Estimation accuracy was off; we over-committed by 30%."
    )
    
    $ActionItems = @(
        "Refactor the authentication module to reduce cyclomatic complexity.",
        "Schedule a deep-dive session on architectural patterns with the team.",
        "Implement feature flags for gradual rollout of experimental features.",
        "Update runbook documentation for on-call engineers.",
        "Migrate remaining services to container orchestration platform.",
        "Conduct load testing before next production deployment."
    )
    
    $participants = if ($TeamMembers.Count -gt 0) {
        $TeamMembers | ForEach-Object { "- $_" }
    } else {
        1..(Get-Random -Min 4 -Max 8) | ForEach-Object {
            $u = Get-FakeUser
            "- $($u.Name)"
        }
    }
    
    $content = @"
==============================================================================
SPRINT $sprintNum RETROSPECTIVE
==============================================================================
Project: $ProjectName
Date: $(Get-RandomDate -DaysBack 14)
Facilitator: $(if ($TeamMembers.Count -gt 0) { $TeamMembers[0] } else { (Get-FakeUser).Name })

PARTICIPANTS:
$($participants -join "`n")

------------------------------------------------------------------------------
1. WHAT WENT WELL
------------------------------------------------------------------------------
+ $($WentWell | Get-Random)
+ $($WentWell | Get-Random)
+ $(Get-CorporateIpsum -Sentences 1 -JargonPool $jargonList)

------------------------------------------------------------------------------
2. WHAT NEEDS IMPROVEMENT
------------------------------------------------------------------------------
- $($NeedsImprovement | Get-Random)
- $($NeedsImprovement | Get-Random)
- The team expressed concerns about $(($jargonList | Get-Random)) impacting delivery timelines.

------------------------------------------------------------------------------
3. ACTION ITEMS FOR NEXT SPRINT
------------------------------------------------------------------------------
-> $($ActionItems | Get-Random) [Owner: $(if ($TeamMembers.Count -gt 1) { $TeamMembers[1] } else { (Get-FakeUser).Name })]
-> $($ActionItems | Get-Random) [Owner: $(if ($TeamMembers.Count -gt 2) { $TeamMembers[2] } else { (Get-FakeUser).Name })]
-> Review and prioritize technical debt during next grooming session. [Owner: Tech Lead]

------------------------------------------------------------------------------
4. SPRINT METRICS
------------------------------------------------------------------------------
Planned Story Points: $(Get-Random -Min 30 -Max 60)
Completed Story Points: $(Get-Random -Min 25 -Max 55)
Velocity Trend: $(if ((Get-Random -Min 0 -Max 1) -eq 0) { "`u{2191} Improving" } else { "`u{2193} Declining" })
Bugs Found in Production: $(Get-Random -Min 0 -Max 5)
Code Review Cycle Time: $(Get-Random -Min 18 -Max 48) hours

Next retrospective scheduled for Sprint $($sprintNum + 1).
==============================================================================
"@
    return $content
}

function New-StandupNotesContent {
    param($ProjectName, $DeptAcronym, $TeamMembers = @())
    
    $deptData = Get-DeptContext -DeptAcronym $DeptAcronym
    $jargonList = $deptData.Jargon
    
    $Yesterday = @(
        "Completed unit tests for the payment processing module.",
        "Fixed critical P0 bug in production (Ticket #$(Get-Random -Min 1000 -Max 9999)).",
        "Conducted knowledge transfer session with offshore team.",
        "Reviewed and approved 3 pull requests.",
        "Refactored database migration scripts.",
        "Updated API documentation in Confluence."
    )
    
    $Today = @(
        "Working on $(($jargonList | Get-Random)) integration with external vendor API.",
        "Deploying hotfix to staging environment for QA validation.",
        "Attending architecture review board meeting at 2 PM.",
        "Optimizing SQL queries that are causing performance bottlenecks.",
        "Updating Terraform scripts for infrastructure as code.",
        "Pairing with junior dev on TDD best practices."
    )
    
    $Blockers = @(
        "Waiting on security team approval for VPN access.",
        "Third-party API documentation is incomplete.",
        "Test environment is down due to database corruption.",
        "Blocked on design mockups from UX team.",
        "Need clarification from Product Owner on acceptance criteria.",
        "No blockers."
    )
    
    $members = if ($TeamMembers.Count -gt 0) { $TeamMembers } else {
        1..(Get-Random -Min 3 -Max 6) | ForEach-Object { (Get-FakeUser).Name }
    }
    
    $updates = $members | ForEach-Object {
        $memberName = $_
        @"

${memberName}:
  Yesterday: $($Yesterday | Get-Random)
  Today: $($Today | Get-Random)
  Blockers: $($Blockers | Get-Random)
"@
    }
    
    $content = @"
DAILY STANDUP NOTES
Project: $ProjectName
Date: $(Get-RandomDate -DaysBack 3)
Scrum Master: $(if ($TeamMembers.Count -gt 0) { $TeamMembers[0] } else { (Get-FakeUser).Name })

==============================================================================
TEAM UPDATES
==============================================================================
$($updates -join "`n")

==============================================================================
PARKING LOT (For Follow-up)
==============================================================================
- Discuss $(($jargonList | Get-Random)) architecture patterns in next tech sync
- Schedule incident post-mortem for last week's outage
- Review capacity planning for Q$(Get-Random -Min 2 -Max 4)

Next standup: Tomorrow, $(Get-Random -Min 9 -Max 10):$(if ((Get-Random -Min 0 -Max 1) -eq 0) { "00" } else { "30" }) AM
"@
    return $content
}

function New-BugReportContent {
    param($ProjectName, $DeptAcronym)
    
    $deptData = Get-DeptContext -DeptAcronym $DeptAcronym
    $jargonList = $deptData.Jargon
    
    $Severities = @("P0 - Critical", "P1 - High", "P2 - Medium", "P3 - Low")
    $Statuses = @("Open", "In Progress", "Code Review", "QA Testing", "Resolved", "Closed", "Won't Fix")
    $Components = @("Authentication", "Database", "API Gateway", "Frontend UI", "Background Jobs", "Notification Service", "Payment Processing", "User Management")
    
    $ErrorMessages = @(
        "NullPointerException in SessionManager.validateToken()",
        "Database connection pool exhausted after 300 concurrent requests",
        "CORS policy blocking requests from app.corp.local",
        "Memory leak in background worker process consuming 8GB+ RAM",
        "Race condition in distributed cache causing stale data reads",
        "SQL injection vulnerability in search parameter (SQLMap detected)",
        "Unhandled promise rejection in async payment processor"
    )
    
    $ReproSteps = @(
        "1. Navigate to the dashboard as an authenticated user",
        "2. Click on the 'Export Data' button in the upper right",
        "3. Select CSV format and date range of last 90 days",
        "4. Observe that the download fails with 500 Internal Server Error",
        "5. Check browser console for stack trace"
    )
    
    $ticketId = "BUG-$(Get-Random -Min 1000 -Max 9999)"
    $severity = $Severities | Get-Random
    
    $content = @"
==============================================================================
BUG REPORT: $ticketId
==============================================================================
Project: $ProjectName
Reported By: $(Get-FakeUser | ForEach-Object { $_.Name })
Assigned To: $(Get-FakeUser | ForEach-Object { $_.Name })
Date Reported: $(Get-RandomDate -DaysBack 7)
Severity: $severity
Status: $($Statuses | Get-Random)
Component: $($Components | Get-Random)

------------------------------------------------------------------------------
SUMMARY
------------------------------------------------------------------------------
$($ErrorMessages | Get-Random)

------------------------------------------------------------------------------
DESCRIPTION
------------------------------------------------------------------------------
The $(($jargonList | Get-Random)) is failing intermittently under high load conditions.
$(Get-CorporateIpsum -Sentences 2 -JargonPool $jargonList)

Users are reporting degraded performance and frequent timeout errors during peak hours
(9-11 AM EST). This is impacting approximately $(Get-Random -Min 50 -Max 500) concurrent users.

------------------------------------------------------------------------------
STEPS TO REPRODUCE
------------------------------------------------------------------------------
$($ReproSteps | Get-Random)

Expected Result: Operation completes successfully within 2 seconds
Actual Result: Request times out after 30 seconds, returns error code 500

------------------------------------------------------------------------------
ENVIRONMENT
------------------------------------------------------------------------------
OS: Windows Server 2019 / Linux Ubuntu 22.04
Browser: Chrome 110.0.5481.77 (if applicable)
Database: PostgreSQL 14.5 / MS SQL Server 2019
Environment: $(if ((Get-Random -Min 0 -Max 1) -eq 0) { "Production" } else { "Staging" })

------------------------------------------------------------------------------
ROOT CAUSE ANALYSIS (if resolved)
------------------------------------------------------------------------------
$(if (($Statuses | Get-Random) -match "Resolved|Closed") {
    "The issue was caused by missing index on the UserActivity table. Query was performing
table scan on $(Get-Random -Min 5 -Max 50)M+ rows. Added composite index on (userId, timestamp)
columns which reduced query time from 28s to 340ms."
} else {
    "Investigation in progress. Initial analysis suggests $(($jargonList | Get-Random)) may be
misconfigured. Will update after reproducing in dev environment."
})

------------------------------------------------------------------------------
WORKAROUND
------------------------------------------------------------------------------
$(if ((Get-Random -Min 0 -Max 1) -eq 0) {
    "Temporarily increased connection pool size to 200 and reduced timeout to 15s."
} else {
    "None available. Recommend disabling feature until fix is deployed."
})

Related Tickets: BUG-$(Get-Random -Min 1000 -Max 9999), TASK-$(Get-Random -Min 1000 -Max 9999)
"@
    return $content
}

function New-TechnicalDesignDocContent {
    param($ProjectName, $DeptAcronym)
    
    $deptData = Get-DeptContext -DeptAcronym $DeptAcronym
    $jargonList = $deptData.Jargon
    
    $Patterns = @("Microservices", "Event-Driven Architecture", "CQRS with Event Sourcing", "Serverless", "Monolithic (with modular design)", "Layered Architecture")
    $Databases = @("PostgreSQL with read replicas", "MongoDB sharded cluster", "Amazon DynamoDB", "Redis for caching + MySQL for persistence", "Elasticsearch for search + SQL for OLTP")
    $AuthMethods = @("OAuth 2.0 with JWT tokens", "SAML 2.0 federated SSO", "API keys with rate limiting", "mTLS certificate-based authentication", "OpenID Connect (OIDC)")
    
    $content = @"
==============================================================================
TECHNICAL DESIGN DOCUMENT
==============================================================================
Project: $ProjectName
Document Version: $(Get-Random -Min 1 -Max 5).$(Get-Random -Min 0 -Max 9)
Author: $(Get-FakeUser | ForEach-Object { "$($_.Name) ($($_.Title))" })
Last Updated: $(Get-RandomDate -DaysBack 10)
Status: $(if ((Get-Random -Min 0 -Max 1) -eq 0) { "Draft" } else { "Approved" })

==============================================================================
1. OVERVIEW
==============================================================================
This document outlines the technical architecture for $ProjectName. The goal is to
$(Get-CorporateIpsum -Sentences 1 -JargonPool $jargonList) while maintaining scalability,
security, and operational excellence.

Key Objectives:
- Process $(Get-Random -Min 10 -Max 500)K transactions per day with 99.9% uptime
- Reduce latency from current $(Get-Random -Min 500 -Max 2000)ms to under 200ms (p95)
- Support horizontal scaling to handle $(Get-Random -Min 2 -Max 10)x traffic growth
- Implement comprehensive observability and alerting

==============================================================================
2. ARCHITECTURAL APPROACH
==============================================================================
We will adopt a $($Patterns | Get-Random) approach to ensure $(($jargonList | Get-Random)).

High-Level Components:
+-----------------------------------------------------------------+
| Load Balancer (NGINX / Windows NLB)                             |
+------------------+----------------------------------------------+
                   |
        +----------+----------+
        |                     |
  +-----v-----+         +-----v-----+
  |  API       |         |  Web      |
  |  Gateway   |         |  Frontend |
  +-----+------+         +-----------+
        |
  +-----v--------------------+
  |  Core Business Logic     |
  +-----+--------------------+
        |
  +-----v-----+    +----------+    +-------------+
  | Database  |    | Cache    |    | Message     |
  | Cluster   |    | (Redis)  |    | Queue       |
  +-----------+    +----------+    +-------------+

==============================================================================
3. DATA ARCHITECTURE
==============================================================================
Primary Database: $($Databases | Get-Random)

Schema Design Highlights:
- Normalized to 3NF for transactional tables
- Denormalized read models for analytics workloads
- Partitioning strategy: Range-based on timestamp (monthly partitions)
- Retention policy: 7 years for compliance (GDPR, SOX)

Backup & DR:
- Automated daily backups with 7-day retention
- Point-in-time recovery (PITR) enabled
- Cross-region replication for disaster recovery (RTO: 4 hours, RPO: 15 minutes)

==============================================================================
4. SECURITY ARCHITECTURE
==============================================================================
Authentication: $($AuthMethods | Get-Random)

Authorization: Role-Based Access Control (RBAC) with fine-grained permissions

Data Protection:
- Encryption at rest: AES-256
- Encryption in transit: TLS 1.3
- Secrets management: Windows Credential Manager / gMSA
- PII fields encrypted with application-level encryption (field-level)

Compliance: SOC 2 Type II, ISO 27001, HIPAA-ready architecture

==============================================================================
5. SCALABILITY & PERFORMANCE
==============================================================================
- Auto-scaling policies based on CPU (>70%) and request count metrics
- CDN for static assets (CloudFront / Cloudflare)
- Database connection pooling (pgBouncer / HikariCP)
- Asynchronous processing for non-critical workflows
- Circuit breakers to prevent cascade failures

Performance Targets:
- API response time: p50 < 100ms, p95 < 200ms, p99 < 500ms
- Database query time: p95 < 50ms
- Page load time: < 2 seconds (Lighthouse score > 90)

==============================================================================
6. MONITORING & OBSERVABILITY
==============================================================================
- Logging: Centralized logging with ELK stack (Elasticsearch, Logstash, Kibana)
- Metrics: Prometheus + Grafana dashboards
- Tracing: Distributed tracing with Jaeger / OpenTelemetry
- Alerting: PagerDuty integration for critical incidents
- SLIs/SLOs defined for availability, latency, and error rate

==============================================================================
7. DEPLOYMENT STRATEGY
==============================================================================
CI/CD Pipeline:
  GitHub -> Jenkins/GitLab CI -> Docker Build -> Push to ECR -> 
  Deploy to Kubernetes (EKS) -> Automated Smoke Tests -> Gradual Rollout

Deployment Model: Blue-Green deployment with automated rollback on failure

Infrastructure as Code: Terraform for all cloud resources

==============================================================================
8. OPEN QUESTIONS & RISKS
==============================================================================
- Q: Should we cache at CDN level or application level? A: Both (layered caching)
  
- Risk: Third-party payment gateway has 99.5% SLA (lower than our target)
  Mitigation: Implement fallback to secondary provider

- Risk: $(Get-CorporateIpsum -Sentences 1 -JargonPool $jargonList)
  Mitigation: $(Get-CorporateIpsum -Sentences 1 -JargonPool $jargonList)

==============================================================================
9. DECISION LOG
==============================================================================
[$(Get-RandomDate -DaysBack 20)] DECIDED: Use PostgreSQL over MongoDB for stronger 
consistency guarantees. Team voted 5-2 in favor.

[$(Get-RandomDate -DaysBack 15)] DECIDED: Adopt Kubernetes for container orchestration.
Evaluated ECS vs EKS; chose EKS for better ecosystem support.

[$(Get-RandomDate -DaysBack 5)] DECIDED: Defer GraphQL adoption to Phase 2. REST API
sufficient for current requirements.

==============================================================================
APPROVAL SIGNATURES
==============================================================================
Tech Lead: ________________________  Date: $(Get-RandomDate -DaysBack 3)
Engineering Manager: ______________  Date: $(Get-RandomDate -DaysBack 3)
Security Architect: _______________  Date: $(Get-RandomDate -DaysBack 2)
"@
    return $content
}

function New-DeploymentPlanContent {
    param($ProjectName)
    
    $Environments = @("Development", "Staging", "Production")
    $RollbackTriggers = @(
        "Error rate exceeds 1% for 5 consecutive minutes",
        "API response time p95 > 2 seconds",
        "More than 10 user-reported critical bugs within 1 hour",
        "Database connection pool saturation (>95%)",
        "Memory usage exceeds 90% on any instance"
    )
    
    $content = @"
==============================================================================
DEPLOYMENT PLAN & RUNBOOK
==============================================================================
Project: $ProjectName
Release Version: v$(Get-Random -Min 1 -Max 5).$(Get-Random -Min 0 -Max 20).$(Get-Random -Min 0 -Max 100)
Deployment Date: $(Get-RandomDate -DaysBack 2)
Deployment Window: $(Get-Random -Min 1 -Max 3):00 AM - $(Get-Random -Min 4 -Max 6):00 AM EST (Low Traffic Period)
Deployment Lead: $(Get-FakeUser | ForEach-Object { $_.Name })

==============================================================================
PRE-DEPLOYMENT CHECKLIST
==============================================================================
[+] Code freeze initiated 48 hours before deployment
[+] All automated tests passing (unit, integration, E2E)
[+] Security scan completed (no critical vulnerabilities)
[+] Database migration scripts reviewed and tested in staging
[+] Rollback plan documented and tested
[+] Stakeholder notification sent (Slack #deployments channel)
[+] On-call engineer confirmed availability
[+] Feature flags configured for gradual rollout
[+] Backup of production database completed
[ ] Final go/no-go decision from Engineering Manager

==============================================================================
DEPLOYMENT STEPS
==============================================================================

STEP 1: STAGING DEPLOYMENT (T-24 hours)
1.1. Deploy build to staging environment
     Command: kubectl apply -f k8s/staging/deployment.yaml
     
1.2. Run smoke tests and integration test suite
     Expected Duration: 30 minutes
     
1.3. QA team performs manual regression testing
     Test Cases: 47 critical user flows
     
1.4. Performance testing with load simulator (500 concurrent users)
     Target: No degradation compared to previous release

STEP 2: PRODUCTION DEPLOYMENT (T=0)
2.1. Enable maintenance mode (optional, for breaking changes)
     Command: kubectl annotate deployment app maintenance=true
     
2.2. Run database migrations
     Command: flyway migrate -url=jdbc:postgresql://prod-db.corp.local/appdb
     Expected Duration: 5-15 minutes
     WARNING: Migration is reversible via: flyway undo
     
2.3. Deploy application (Blue-Green strategy)
     2.3.1. Deploy to Green environment (inactive)
     2.3.2. Validate health checks on Green pods
     2.3.3. Switch traffic from Blue to Green (50% initially)
     2.3.4. Monitor error rates for 10 minutes
     2.3.5. Gradually increase to 100% traffic on Green
     2.3.6. Keep Blue environment running for 24h (quick rollback)
     
2.4. Disable maintenance mode
     Command: kubectl annotate deployment app maintenance-

2.5. Verify critical workflows
     - User login/logout
     - Payment processing (test transaction)
     - Report generation
     - API health endpoint returns 200 OK

STEP 3: POST-DEPLOYMENT MONITORING (T+1 hour to T+24 hours)
3.1. Monitor Grafana dashboards for anomalies
     - Application metrics: /d/application-overview
     - Database metrics: /d/database-performance
     - Business metrics: /d/revenue-transactions
     
3.2. Review logs for errors in Kibana
     Query: level:ERROR AND timestamp:[now-1h TO now]
     
3.3. Verify PagerDuty is not triggering alerts
     
3.4. Confirm with Product Owner that key features are functional

==============================================================================
ROLLBACK PROCEDURE
==============================================================================
Automatically trigger rollback if any of the following occurs:
- $($RollbackTriggers | Get-Random)
- $($RollbackTriggers | Get-Random)

Manual Rollback Steps:
1. Switch traffic back to Blue environment
   Command: kubectl patch service app -p '{"spec":{"selector":{"version":"blue"}}}'
   
2. Revert database migration (if applicable)
   Command: flyway undo -url=jdbc:postgresql://prod-db.corp.local/appdb
   
3. Notify stakeholders in #incidents Slack channel
   
4. Schedule post-mortem within 48 hours

Expected Rollback Time: < 5 minutes

==============================================================================
COMMUNICATION PLAN
==============================================================================
T-48h: Email to all stakeholders with deployment details
T-24h: Reminder in #engineering Slack channel
T-2h: Final reminder + standby alert for on-call team
T=0: "Deployment in progress" message in #general
T+30m: "Deployment complete, monitoring" update
T+24h: "Deployment successful, Blue environment decommissioned" closure

==============================================================================
CONTACTS
==============================================================================
Deployment Lead: [Name]        Phone: (555) $(Get-Random -Min 100 -Max 999)-$(Get-Random -Min 1000 -Max 9999)
Engineering Manager: [Name]    Phone: (555) $(Get-Random -Min 100 -Max 999)-$(Get-Random -Min 1000 -Max 9999)
Database Admin: [Name]         Phone: (555) $(Get-Random -Min 100 -Max 999)-$(Get-Random -Min 1000 -Max 9999)
Product Owner: [Name]          Phone: (555) $(Get-Random -Min 100 -Max 999)-$(Get-Random -Min 1000 -Max 9999)

War Room (if needed): Zoom link - https://corp.zoom.us/j/$(Get-Random -Min 100000000 -Max 999999999)

==============================================================================
POST-DEPLOYMENT REPORT (To be filled after deployment)
==============================================================================
Actual Deployment Start Time: __________
Actual Deployment End Time: __________
Issues Encountered: __________
Rollback Triggered: Yes / No
Lessons Learned: __________

"@
    return $content
}

function New-IncidentReportContent {
    param($ProjectName, $DeptAcronym, $Owner = $null)

    # Whoever's folder this sits in is the one who raised it.
    $reporter = Get-OwnerOrAny -Owner $Owner
    
    $deptData = Get-DeptContext -DeptAcronym $DeptAcronym
    $jargonList = $deptData.Jargon
    
    $IncidentTypes = @("Service Outage", "Data Breach", "Performance Degradation", "Security Vulnerability", "Data Loss", "Configuration Error")
    $Severities = @("SEV-1 (Critical)", "SEV-2 (High)", "SEV-3 (Medium)")
    
    $RootCauses = @(
        "Misconfigured load balancer caused traffic to route to dead instances",
        "Database ran out of disk space due to uncontrolled log growth",
        "Memory leak in background worker process after 72 hours of uptime",
        "DDoS attack from botnet targeting public API endpoints",
        "Expired SSL certificate not renewed by automated system",
        "Kubernetes pod crashed due to out-of-memory (OOMKilled)",
        "Network partition between availability zones causing split-brain",
        "Third-party API dependency failure (cascading failure)"
    )
    
    $content = @"
==============================================================================
INCIDENT REPORT - POST-MORTEM
==============================================================================
Incident ID: INC-$(Get-Random -Min 10000 -Max 99999)
Project: $ProjectName
Severity: $($Severities | Get-Random)
Type: $($IncidentTypes | Get-Random)
Reported By: $($reporter.Name)
Title: $($reporter.Title)

==============================================================================
TIMELINE (All times in EST)
==============================================================================
$(Get-RandomDate -DaysBack 5) 14:23 - First alert triggered in PagerDuty (API error rate spike)
$(Get-RandomDate -DaysBack 5) 14:25 - On-call engineer acknowledges incident
$(Get-RandomDate -DaysBack 5) 14:27 - War room initiated, Zoom bridge opened
$(Get-RandomDate -DaysBack 5) 14:35 - Root cause identified: $($RootCauses | Get-Random)
$(Get-RandomDate -DaysBack 5) 14:42 - Mitigation deployed (restarted affected pods)
$(Get-RandomDate -DaysBack 5) 14:50 - Service recovery confirmed, error rate normalized
$(Get-RandomDate -DaysBack 5) 15:10 - Incident declared resolved, monitoring continues
$(Get-RandomDate -DaysBack 5) 16:00 - Post-mortem scheduled for $(Get-RandomDate -DaysBack 3)

Total Duration: $(Get-Random -Min 27 -Max 180) minutes
Time to Detect (TTD): $(Get-Random -Min 3 -Max 15) minutes
Time to Mitigate (TTM): $(Get-Random -Min 15 -Max 60) minutes

==============================================================================
IMPACT ASSESSMENT
==============================================================================
Users Affected: Approximately $(Get-Random -Min 500 -Max 50000) active users

Business Impact:
- $(Get-Random -Min 100 -Max 5000) failed transactions (estimated revenue loss: $(Get-RandomCurrency -Min 5000 -Max 500000))
- Customer support received $(Get-Random -Min 20 -Max 200) complaint tickets
- SLA breach: Availability dropped to $(Get-Random -Min 85 -Max 99).$(Get-Random -Min 0 -Max 9)% (target: 99.9%)

Affected Services:
- Primary API Gateway (100% unavailable)
- Web Frontend (degraded performance)
- $(($jargonList | Get-Random)) (partial functionality)

==============================================================================
ROOT CAUSE ANALYSIS
==============================================================================
Primary Root Cause:
$($RootCauses | Get-Random)

Contributing Factors:
- Insufficient monitoring on $(($jargonList | Get-Random)) metrics
- Missing alerting threshold for disk space utilization
- Runbook was outdated (last updated $(Get-Random -Min 6 -Max 24) months ago)
- No automated circuit breaker to prevent cascade failure

Why Did This Happen?
The recent deployment introduced a change to $(($jargonList | Get-Random)) which increased
memory consumption by approximately $(Get-Random -Min 30 -Max 200)%. This was not caught during
load testing because test duration was only 15 minutes (insufficient to trigger the leak).

==============================================================================
RESOLUTION & RECOVERY
==============================================================================
Immediate Mitigation:
1. Restarted all affected application pods via kubectl rollout restart
2. Increased memory limits from $(Get-Random -Min 1 -Max 4)GB to $(Get-Random -Min 2 -Max 8)GB per pod
3. Manually scaled replica count from $(Get-Random -Min 3 -Max 6) to $(Get-Random -Min 10 -Max 20) for redundancy

Long-Term Fix:
1. Fixed memory leak in code (merged PR #$(Get-Random -Min 1000 -Max 9999))
2. Deployed patch to production on $(Get-RandomDate -DaysBack 2)
3. Enhanced monitoring with new alert: "Memory usage trend increasing >10% per hour"

==============================================================================
ACTION ITEMS (Preventive Measures)
==============================================================================
[ASSIGNED: Engineering] Implement automated canary deployments with traffic-based rollback
   Due: $(Get-RandomDate -DaysBack -30)
   
[ASSIGNED: DevOps] Add memory profiling to CI/CD pipeline (heap dump analysis)
   Due: $(Get-RandomDate -DaysBack -20)
   
[ASSIGNED: SRE Team] Update runbooks with incident response procedures
   Due: $(Get-RandomDate -DaysBack -14)
   
[ASSIGNED: Product] Review monitoring coverage gaps and add 10 new critical alerts
   Due: $(Get-RandomDate -DaysBack -21)
   
[ASSIGNED: Engineering Manager] Conduct Game Day exercise simulating similar failure
   Due: $(Get-RandomDate -DaysBack -45)

==============================================================================
LESSONS LEARNED
==============================================================================
What Went Well:
+ Detection was fast (3 minutes from first symptom to alert)
+ War room convened quickly with clear communication
+ Rollback procedure was well-documented and executed successfully

What Went Poorly:
- Load testing duration was insufficient to catch memory leak
- $(Get-CorporateIpsum -Sentences 1 -JargonPool $jargonList)
- Post-deployment monitoring was passive; should have been proactive

Where We Got Lucky:
~ Incident occurred during low-traffic period (2 PM, not peak hours)
~ Database remained healthy; otherwise recovery would have taken hours

==============================================================================
APPROVALS
==============================================================================
Incident Commander: ____________________  Date: $(Get-RandomDate -DaysBack 1)
Engineering Manager: ___________________  Date: $(Get-RandomDate -DaysBack 1)
VP Engineering: ________________________  Date: $(Get-RandomDate -DaysBack 1)

Distribution: Engineering, Product, Customer Support, Executive Leadership
"@
    return $content
}

function New-APIDocumentationContent {
    param($ProjectName, $DeptAcronym)
    
    $Methods = @("GET", "POST", "PUT", "DELETE", "PATCH")
    $StatusCodes = @(
        "200 OK - Request successful",
        "201 Created - Resource created successfully",
        "400 Bad Request - Invalid input parameters",
        "401 Unauthorized - Authentication required",
        "403 Forbidden - Insufficient permissions",
        "404 Not Found - Resource does not exist",
        "429 Too Many Requests - Rate limit exceeded",
        "500 Internal Server Error - Server-side failure"
    )
    
    $content = @"
==============================================================================
API DOCUMENTATION
==============================================================================
Project: $ProjectName
API Version: v$(Get-Random -Min 1 -Max 3)
Base URL: https://api.corp.local/v$(Get-Random -Min 1 -Max 3)
Last Updated: $(Get-RandomDate -DaysBack 5)

==============================================================================
AUTHENTICATION
==============================================================================
All API requests require authentication via Bearer token in the Authorization header.

Example:
  Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...

To obtain a token, POST credentials to /auth/login endpoint.

Rate Limiting: 1000 requests per hour per API key
Exceeding limit returns 429 status code with Retry-After header.

==============================================================================
ENDPOINTS
==============================================================================

---------------------------------------------------------------------------
$($Methods | Get-Random) /users
---------------------------------------------------------------------------
Description: Retrieve list of users with pagination support

Query Parameters:
  - page (integer, optional): Page number (default: 1)
  - limit (integer, optional): Results per page (default: 20, max: 100)
  - sort (string, optional): Sort field (default: "createdAt")
  - order (string, optional): Sort order "asc" or "desc" (default: "desc")

Request Example:
  GET /users?page=2&limit=50&sort=lastName&order=asc

Response (200 OK):
  {
    "data": [
      {
        "id": "usr_$(Get-RandomString -Length 16)",
        "email": "john.doe@corp.local",
        "firstName": "John",
        "lastName": "Doe",
        "role": "admin",
        "createdAt": "$(Get-RandomDate -DaysBack 100)T10:30:00Z"
      },
      ...
    ],
    "pagination": {
      "currentPage": 2,
      "totalPages": 15,
      "totalRecords": 742,
      "hasNext": true,
      "hasPrev": true
    }
  }

Error Responses:
  - $($StatusCodes | Get-Random)
  - $($StatusCodes | Get-Random)

---------------------------------------------------------------------------
$($Methods | Get-Random) /users/{userId}
---------------------------------------------------------------------------
Description: Retrieve specific user by ID

Path Parameters:
  - userId (string, required): Unique user identifier

Response (200 OK):
  {
    "id": "usr_$(Get-RandomString -Length 16)",
    "email": "jane.smith@corp.local",
    "firstName": "Jane",
    "lastName": "Smith",
    "role": "user",
    "department": "Engineering",
    "createdAt": "$(Get-RandomDate -DaysBack 200)T14:22:00Z",
    "lastLogin": "$(Get-RandomDate -DaysBack 1)T09:15:00Z"
  }

---------------------------------------------------------------------------
POST /users
---------------------------------------------------------------------------
Description: Create a new user

Request Body:
  {
    "email": "newuser@corp.local",
    "firstName": "New",
    "lastName": "User",
    "password": "SecureP@ssw0rd!",
    "role": "user",
    "department": "Marketing"
  }

Validation Rules:
  - email: Must be valid email format, unique in system
  - password: Minimum 12 characters, must include upper, lower, number, special char
  - role: Must be one of: ["user", "admin", "superadmin"]

Response (201 Created):
  {
    "id": "usr_$(Get-RandomString -Length 16)",
    "email": "newuser@corp.local",
    "firstName": "New",
    "lastName": "User",
    "role": "user",
    "createdAt": "$(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")"
  }

---------------------------------------------------------------------------
$($Methods | Get-Random) /projects/{projectId}/tasks
---------------------------------------------------------------------------
Description: Retrieve tasks associated with a project

Path Parameters:
  - projectId (string, required): Project identifier

Query Parameters:
  - status (string, optional): Filter by status ["open", "in_progress", "completed"]
  - assignee (string, optional): Filter by assigned user ID

Response (200 OK):
  {
    "projectId": "prj_$(Get-RandomString -Length 16)",
    "tasks": [
      {
        "id": "tsk_$(Get-RandomString -Length 16)",
        "title": "Implement user authentication",
        "description": "Add JWT-based authentication to API",
        "status": "in_progress",
        "priority": "high",
        "assignee": {
          "id": "usr_$(Get-RandomString -Length 16)",
          "name": "John Doe"
        },
        "dueDate": "$(Get-RandomDate -DaysBack -7)",
        "createdAt": "$(Get-RandomDate -DaysBack 30)T10:00:00Z"
      }
    ]
  }

==============================================================================
WEBHOOKS
==============================================================================
The API supports webhooks for real-time event notifications.

Available Events:
  - user.created
  - user.updated
  - user.deleted
  - project.status_changed
  - task.completed

Webhook Payload Example:
  POST to your configured endpoint:
  {
    "event": "user.created",
    "timestamp": "$(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")",
    "data": {
      "userId": "usr_$(Get-RandomString -Length 16)",
      "email": "newuser@corp.local"
    }
  }

==============================================================================
ERROR HANDLING
==============================================================================
All error responses follow this format:
  {
    "error": {
      "code": "VALIDATION_ERROR",
      "message": "Email address is already in use",
      "field": "email",
      "timestamp": "$(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")"
    }
  }

Common Error Codes:
  - VALIDATION_ERROR: Input validation failed
  - AUTHENTICATION_ERROR: Invalid or expired token
  - AUTHORIZATION_ERROR: Insufficient permissions
  - NOT_FOUND: Requested resource does not exist
  - RATE_LIMIT_EXCEEDED: Too many requests
  - INTERNAL_ERROR: Server-side failure

==============================================================================
CODE EXAMPLES
==============================================================================

Python:
  import requests
  
  headers = {"Authorization": "Bearer YOUR_API_KEY"}
  response = requests.get("https://api.corp.local/v1/users", headers=headers)
  users = response.json()

JavaScript (Node.js):
  const axios = require('axios');
  
  const response = await axios.get('https://api.corp.local/v1/users', {
    headers: { 'Authorization': 'Bearer YOUR_API_KEY' }
  });
  console.log(response.data);

cURL:
  curl -X GET https://api.corp.local/v1/users \\
    -H "Authorization: Bearer YOUR_API_KEY"

==============================================================================
SUPPORT
==============================================================================
For API support, contact: api-support@corp.local
Swagger/OpenAPI spec: https://api.corp.local/v1/swagger.json
Status page: https://status.corp.local
"@
    return $content
}

# ==============================================================================
# SECTION 4: FILE WRITING LOGIC
# ==============================================================================

$script:_bbParallelFileWrites = $EnableParallelFileWrites.IsPresent
$script:_bbFileWritePool = $null
$script:_bbFileWriteJobs = [System.Collections.Generic.List[object]]::new()
# ==============================================================================
# DOCUMENT TIMELINE
# ==============================================================================
# Nothing in a real share was created at the same instant. Each folder gets an
# epoch; its documents cluster inside roughly a week of it, on weekday business
# hours, and a document distributed to many folders keeps ONE identity.

$global:DocNow = Get-Date
$script:_bbFolderEpoch = @{}
$script:_bbFolderSpan  = @{}

function Register-FolderTimeline {
    <#
      Give a folder an explicit life: when work on it started, and how long it
      ran. A project folder spans months, because a real Line 3 Upgrade is not
      ten documents written in one afternoon. A home folder cannot start before
      its owner was hired.
    #>
    param(
        [string]$FolderPath,
        [int]$SpanDays = 7,
        [int]$MaxAgeDays = 1100,
        [datetime]$NotBefore = [datetime]::MinValue
    )

    $floor = $global:DocNow.AddDays(-$MaxAgeDays)
    if ($NotBefore -ne [datetime]::MinValue -and $NotBefore -gt $floor) { $floor = $NotBefore }

    # Leave room for the folder's own span so it cannot run into the future.
    $latestStart = $global:DocNow.AddDays(-$SpanDays)
    if ($latestStart -lt $floor) { $latestStart = $floor }

    $window = [int]([math]::Max(1, ($latestStart - $floor).TotalDays))
    $script:_bbFolderEpoch[$FolderPath] = $floor.AddDays((Get-Random -Minimum 0 -Maximum $window))
    $script:_bbFolderSpan[$FolderPath]  = [math]::Max(1, $SpanDays)
}

function Get-FolderEpoch {
    param([string]$FolderPath)
    if (-not $script:_bbFolderEpoch.ContainsKey($FolderPath)) {
        Register-FolderTimeline -FolderPath $FolderPath -SpanDays 14
    }
    return $script:_bbFolderEpoch[$FolderPath]
}

function Get-FolderSpan {
    param([string]$FolderPath)
    if ($script:_bbFolderSpan.ContainsKey($FolderPath)) { return $script:_bbFolderSpan[$FolderPath] }
    return 14
}

function New-DocTimestamp {
    param(
        [string]$FolderPath,
        [int]$ClusterDays = 7,
        [datetime]$Around = [datetime]::MinValue
    )
    $epoch = if ($Around -ne [datetime]::MinValue) { $Around } else { Get-FolderEpoch -FolderPath $FolderPath }

    # A folder registered with its own span uses it; callers can still force a
    # tight cluster (a memo blast) by passing ClusterDays explicitly.
    $span = if ($PSBoundParameters.ContainsKey('ClusterDays')) { $ClusterDays } else { Get-FolderSpan -FolderPath $FolderPath }
    if ($span -lt 1) { $span = 1 }

    # Runs for every file written, so it uses $global:BBRng (section 2) rather than Get-Random.
    $rng = $global:BBRng
    $created = $epoch.AddDays($rng.Next(0, $span))
    $created = $created.Date.AddHours($rng.Next(7, 18)).AddMinutes($rng.Next(0, 60))
    while ($created.DayOfWeek -eq [DayOfWeek]::Saturday -or $created.DayOfWeek -eq [DayOfWeek]::Sunday) {
        $created = $created.AddDays(1)
    }

    # Most documents are written once; a third get revised within a few days.
    $modified = if ($rng.Next(1, 100) -le 35) {
        $created.AddHours($rng.Next(1, 200))
    } else {
        $created
    }

    if ($created  -gt $global:DocNow) { $created  = $global:DocNow.AddDays(-1) }
    if ($modified -gt $global:DocNow) { $modified = $global:DocNow }
    if ($modified -lt $created)       { $modified = $created }

    return @{ Created = $created; Modified = $modified }
}

function Publish-SharedDocument {
    param(
        [string[]]$FolderPaths,
        [string]$FileName,
        [string]$Content,
        [hashtable]$Stamp
    )
    # One document, many places: identical bytes AND identical timestamps.
    foreach ($fp in $FolderPaths) {
        if (-not $fp -or -not (Test-Path -LiteralPath $fp -PathType Container)) {
            Stop-BadFS "Publish-SharedDocument: target folder '$fp' for '$FileName' does not exist."
        }
        Write-GeneratedFile -FilePath (Join-Path $fp $FileName) -Content $Content `
            -Created $Stamp.Created -Modified $Stamp.Modified
    }
}

function Resolve-EmployeeRecord {
    <#
      Find a person's master record. Everything about them - salary, hire
      date, schooling, prior jobs - comes from this one row, so two documents
      about the same person can never disagree.
    #>
    param($User)
    if (-not $User) { Stop-BadFS "Resolve-EmployeeRecord called without a user." }
    $sam = $null
    if ($User -is [hashtable]) { $sam = $User['SamAccountName'] } else { $sam = $User.SamAccountName }
    if (-not $sam) { Stop-BadFS "Resolve-EmployeeRecord: user '$($User.Name)' has no SamAccountName." }
    if (-not $global:EmployeeBySam.ContainsKey($sam)) {
        Stop-BadFS "Resolve-EmployeeRecord: no master record for '$sam' in '$MasterCsvPath'."
    }
    return $global:EmployeeBySam[$sam]
}

function Get-DocPerson {
    # Prefers a real AD user so documents never name someone who does not exist.
    return (Get-FakeUser)
}

function Get-OwnerOrAny {
    <#
      A document sitting in someone's home folder should be about them. An
      overtime form in Alice's folder naming Bob is the kind of detail that
      gives a generated share away. When there is no owner (a department or
      project folder) any employee will do.
    #>
    param($Owner)
    if ($Owner) { return $Owner }
    return (Get-DocPerson)
}

function Format-DocDate {
    param([datetime]$D)
    return $D.ToString('yyyy-MM-dd')
}

# ==============================================================================
# PLANT DOCUMENT GENERATORS
# ==============================================================================

function New-ProductionScheduleContent {
    param([datetime]$DocDate = (Get-Date))
    $rows = [System.Collections.Generic.List[string]]::new()
    $rows.Add("Date,Shift,Line,Customer,Order,BoardGrade,QtyMSF,RunRateSqFtHr,Status")
    # Per-row picks use $global:BBRng (section 2).
    $rng      = $global:BBRng
    $statuses = @("Scheduled","Running","Complete","Held - Material","Held - Tooling")
    $numRows  = $rng.Next(18, 40)
    for ($i = 0; $i -lt $numRows; $i++) {
        $d = $DocDate.AddDays($rng.Next(0, 7))
        $rows.Add(("{0},{1},Line {2},{3},SO-{4},{5},{6},{7},{8}" -f `
            $d.ToString('yyyy-MM-dd'),
            $global:ShiftNames[$rng.Next($global:ShiftNames.Count)],
            $rng.Next(1, 4),
            $global:Customers[$rng.Next($global:Customers.Count)],
            $rng.Next(100000, 999999),
            $global:BoardGrades[$rng.Next($global:BoardGrades.Count)],
            $rng.Next(5, 400),
            $rng.Next(9000, 26000),
            $statuses[$rng.Next($statuses.Count)]))
    }
    return ($rows -join "`n")
}

function New-ShiftHandoverContent {
    param([datetime]$DocDate = (Get-Date), $Owner = $null)
    $out = Get-OwnerOrAny -Owner $Owner
    $inc = Get-DocPerson
    $c = @()
    $c += "SHIFT HANDOVER LOG"
    $c += "=" * 60
    $c += "Date:          $(Format-DocDate $DocDate)"
    $c += "Shift Ending:  $($global:ShiftNames | Get-Random)"
    $c += "Outgoing:      $($out.Name) ($($out.Title))"
    $c += "Incoming:      $($inc.Name) ($($inc.Title))"
    $c += ""
    $c += "EQUIPMENT STATUS"
    $c += "-" * 60
    foreach ($eq in ($global:PlantEquipment | Get-Random -Count 5)) {
        $c += ("  {0,-24} {1}" -f $eq, (@("Running","Running","Down - waiting on parts","Scheduled PM","Running slow - watch glue") | Get-Random))
    }
    $c += ""
    $c += "OPEN ITEMS FOR NEXT SHIFT"
    $c += "-" * 60
    $c += "  - Order SO-$(Get-Random -Minimum 100000 -Maximum 999999) for $($global:Customers | Get-Random) still short $(Get-Random -Minimum 2 -Maximum 40) bundles"
    $c += "  - $($global:PlantEquipment | Get-Random) needs $(@('a glue line check','blade change','ink wash-up','belt tracking adjusted') | Get-Random)"
    $c += "  - Scrap running $(Get-Random -Minimum 3 -Maximum 14)% on Line $(Get-Random -Minimum 1 -Maximum 4), $(@('trim set too wide','warped board','score cracking') | Get-Random)"
    $c += ""
    $c += "Downtime this shift: $(Get-Random -Minimum 0 -Maximum 180) minutes"
    $c += "Signed: $($out.Name)"
    return ($c -join "`n")
}

function New-BillOfLadingContent {
    param([datetime]$DocDate = (Get-Date), [string]$DocId = "", $Owner = $null)
    $cust = $global:Customers | Get-Random
    $clerk = Get-OwnerOrAny -Owner $Owner
    $c = @()
    $c += "STRAIGHT BILL OF LADING - ORIGINAL - NOT NEGOTIABLE"
    $c += "=" * 68
    if (-not $DocId) { $DocId = "BOL-$(Get-Random -Minimum 400000 -Maximum 999999)" }
    $c += "BOL Number:    $DocId"
    $c += "Ship Date:     $(Format-DocDate $DocDate)"
    $c += "Carrier:       $($global:Carriers | Get-Random)"
    $c += "Pro Number:    $(Get-Random -Minimum 10000000 -Maximum 99999999)"
    $c += "Trailer:       $(Get-Random -Minimum 100 -Maximum 999)"
    $c += "Seal Number:   $(Get-Random -Minimum 1000000 -Maximum 9999999)"
    $c += ""
    $c += "SHIP FROM:     Springfield Box Factory, Plant $(Get-Random -Minimum 1 -Maximum 3)"
    $c += "SHIP TO:       $cust"
    $c += ""
    $c += ("{0,-14}{1,-34}{2,8}{3,10}" -f "ITEM", "DESCRIPTION", "PALLETS", "WEIGHT")
    $c += "-" * 68
    $total = 0; $pal = 0
    for ($i = 0; $i -lt (Get-Random -Minimum 2 -Maximum 7); $i++) {
        $w = Get-Random -Minimum 400 -Maximum 4200
        $pc = Get-Random -Minimum 1 -Maximum 12
        $total += $w; $pal += $pc
        $c += ("{0,-14}{1,-34}{2,8}{3,10}" -f ("ITM-" + (Get-Random -Minimum 1000 -Maximum 9999)),
               ("RSC " + ($global:BoardGrades | Get-Random)), $pc, $w)
    }
    $c += "-" * 68
    $c += ("{0,-48}{1,8}{2,10}" -f "TOTALS", $pal, $total)
    $c += ""
    $c += "Freight Charge Terms:  $(@('Prepaid','Collect','Third Party') | Get-Random)"
    $c += "Shipper Signature:     $($clerk.Name)"
    $c += "Title:                 $($clerk.Title)"
    return ($c -join "`n")
}

function New-CycleCountContent {
    param([datetime]$DocDate = (Get-Date), $Owner = $null)
    $rows = [System.Collections.Generic.List[string]]::new()
    $rows.Add("CountDate,Location,SKU,Description,SystemQty,CountedQty,Variance,CountedBy")
    $who = Get-OwnerOrAny -Owner $Owner
    # Per-row picks use $global:BBRng (section 2).
    $rng   = $global:BBRng
    $aisles = @("A","B","C","D")
    $countDate = Format-DocDate $DocDate
    $numRows = $rng.Next(15, 45)
    for ($i = 0; $i -lt $numRows; $i++) {
        $sys = $rng.Next(0, 900)
        $var = if ($rng.Next(1, 100) -le 22) { $rng.Next(-30, 30) } else { 0 }
        $rows.Add(("{0},{1}-{2:D2}-{3:D2},SKU-{4},{5},{6},{7},{8},{9}" -f `
            $countDate,
            $aisles[$rng.Next($aisles.Count)], $rng.Next(1, 40), $rng.Next(1, 8),
            $rng.Next(10000, 99999),
            ("RSC " + $global:BoardGrades[$rng.Next($global:BoardGrades.Count)]),
            $sys, ($sys + $var), $var, $who.Name))
    }
    return ($rows -join "`n")
}

function New-ISOProcedureContent {
    param([datetime]$DocDate = (Get-Date), [string]$DocId = "", $Owner = $null)
    $owner = Get-OwnerOrAny -Owner $Owner
    $num = if ($DocId) { $DocId } else { "QP-{0:D3}" -f (Get-Random -Minimum 1 -Maximum 60) }
    $topic = @("Control of Nonconforming Product","Incoming Material Inspection","Internal Audit",
               "Corrective and Preventive Action","Control of Documented Information",
               "Calibration of Measuring Equipment","Customer Property Handling",
               "Management Review","Training and Competence") | Get-Random
    $c = @()
    $c += "# $num - $topic"
    $c += ""
    $c += "| Field | Value |"
    $c += "| :--- | :--- |"
    $c += "| Document Number | $num |"
    $c += "| Revision | $(Get-Random -Minimum 1 -Maximum 12) |"
    $c += "| Effective Date | $(Format-DocDate $DocDate) |"
    $c += "| Process Owner | $($owner.Name) |"
    $c += "| Title | $($owner.Title) |"
    $c += "| Standard | ISO 9001:2015 Clause $(Get-Random -Minimum 4 -Maximum 11).$(Get-Random -Minimum 1 -Maximum 5) |"
    $c += ""
    $c += "## 1. Purpose"
    $c += "To define the method by which Springfield Box Factory controls $($topic.ToLower())"
    $c += "across both the Springfield and Chicago plants."
    $c += ""
    $c += "## 2. Scope"
    $c += "Applies to all corrugated product manufactured, stored or shipped by the company."
    $c += ""
    $c += "## 3. Responsibilities"
    $c += "- Quality Supervisor: maintains this procedure and the associated records."
    $c += "- Shift Supervisor: ensures the procedure is followed on the floor."
    $c += "- Quality Inspector: performs the inspections and records the results."
    $c += ""
    $c += "## 4. Procedure"
    for ($i = 1; $i -le (Get-Random -Minimum 5 -Maximum 9); $i++) {
        $c += "$i. $(Get-CorporateIpsum -Sentences 1)"
    }
    $c += ""
    $c += "## 5. Records"
    $c += "Retained for 3 years in the Quality share. Audited annually."
    return ($c -join "`n")
}

function New-NonconformanceContent {
    param([datetime]$DocDate = (Get-Date), [string]$DocId = "", $Owner = $null)
    $insp = Get-OwnerOrAny -Owner $Owner
    $disp = Get-DocPerson
    $c = @()
    $c += "NONCONFORMANCE REPORT (NCR)"
    $c += "=" * 64
    if (-not $DocId) { $DocId = "NCR-$($DocDate.Year)-$(Get-Random -Minimum 100 -Maximum 999)" }
    $c += "NCR Number:    $DocId"
    $c += "Raised:        $(Format-DocDate $DocDate)"
    $c += "Customer:      $($global:Customers | Get-Random)"
    $c += "Order:         SO-$(Get-Random -Minimum 100000 -Maximum 999999)"
    $c += "Board Grade:   $($global:BoardGrades | Get-Random)"
    $c += "Quantity Held: $(Get-Random -Minimum 50 -Maximum 9000) pieces"
    $c += ""
    $c += "DEFECT"
    $c += "-" * 64
    $c += "  $(@('Score cracking on fold','Print registration out by 3mm','Glue lap open','Warped board',
                 'Incorrect flute direction','Die cut undersized','Ink colour off standard',
                 'Crushed flutes at feed') | Get-Random)"
    $c += ""
    $c += "DETECTED AT"
    $c += "-" * 64
    $c += "  $(@('Incoming inspection','In-process check','Final audit','Customer return','Press operator') | Get-Random)"
    $c += "  Inspector: $($insp.Name)"
    $c += "  Title: $($insp.Title)"
    $c += ""
    $c += "DISPOSITION"
    $c += "-" * 64
    $c += "  $(@('Scrap','Rework','Use as is - customer concession','Return to supplier','Sort 100%') | Get-Random)"
    $c += "  Approved by: $($disp.Name)"
    $c += ""
    $c += "ROOT CAUSE"
    $c += "-" * 64
    $c += "  $(Get-CorporateIpsum -Sentences 2)"
    $c += ""
    $c += "CORRECTIVE ACTION"
    $c += "-" * 64
    $c += "  $(Get-CorporateIpsum -Sentences 1)"
    $c += "  Due: $(Format-DocDate $DocDate.AddDays((Get-Random -Minimum 7 -Maximum 60)))"
    return ($c -join "`n")
}

function New-SafetyDataSheetContent {
    param([datetime]$DocDate = (Get-Date), [string]$DocId = "")
    $product = @("Flexo Water-Based Ink - Cyan","Flexo Water-Based Ink - Magenta","Corrugating Starch Adhesive",
                 "Hot Melt Adhesive EVA","Press Wash Solvent","Anilox Roll Cleaner",
                 "Hydraulic Oil ISO 46","Chain Lubricant") | Get-Random
    $c = @()
    $c += "SAFETY DATA SHEET"
    $c += "=" * 64
    $c += "Section 1 - Identification"
    $c += "  Product Name:   $product"
    if (-not $DocId) { $DocId = "SDS-$(Get-Random -Minimum 1000 -Maximum 9999)" }
    $c += "  Product Code:   $DocId"
    $c += "  Revision Date:  $(Format-DocDate $DocDate)"
    $c += "  Supplier:       $(@('Ogdenville Chemical','Capital City Industrial','Shelbyville Supply') | Get-Random)"
    $c += "  Emergency:      1-800-555-0$(Get-Random -Minimum 100 -Maximum 999)"
    $c += ""
    $c += "Section 2 - Hazard Identification"
    $c += "  $(@('Causes serious eye irritation','May cause respiratory irritation',
                 'Combustible liquid','Not classified as hazardous','Causes skin irritation') | Get-Random)"
    $c += ""
    $c += "Section 4 - First Aid Measures"
    $c += "  Eyes: Flush with water for 15 minutes. Seek medical attention if irritation persists."
    $c += "  Skin: Wash with soap and water. Remove contaminated clothing."
    $c += "  Inhalation: Move to fresh air."
    $c += ""
    $c += "Section 8 - Exposure Controls / PPE"
    $c += "  Safety glasses with side shields. Nitrile gloves. Adequate ventilation at the press."
    $c += ""
    $c += "Section 13 - Disposal"
    $c += "  Dispose of in accordance with local regulations. Do not pour into the storm drain."
    $c += ""
    $c += "This SDS must be available at every point of use on the plant floor."
    return ($c -join "`n")
}

function New-DieLineSpecContent {
    param([datetime]$DocDate = (Get-Date), [string]$DocId = "", $Owner = $null)
    $eng = Get-OwnerOrAny -Owner $Owner
    $cust = $global:Customers | Get-Random
    $style = @("RSC - Regular Slotted Container","HSC - Half Slotted Container","FOL - Full Overlap",
               "Die Cut Mailer","Five Panel Folder","Tray and Lid","Bliss Box") | Get-Random
    $c = @()
    $c += "DIE-LINE SPECIFICATION"
    $c += "=" * 64
    if (-not $DocId) { $DocId = "DIE-$(Get-Random -Minimum 10000 -Maximum 99999)" }
    $c += "Die Number:    $DocId"
    $c += "Issued:        $(Format-DocDate $DocDate)"
    $c += "Revision:      $(Get-Random -Minimum 1 -Maximum 9)"
    $c += "Customer:      $cust"
    $c += "Style:         $style"
    $c += "Board:         $($global:BoardGrades | Get-Random)"
    $c += ""
    $c += "INTERNAL DIMENSIONS (inches)"
    $c += "-" * 64
    $c += ("  Length {0}   Width {1}   Depth {2}" -f (Get-Random -Minimum 4 -Maximum 48),
            (Get-Random -Minimum 4 -Maximum 40), (Get-Random -Minimum 2 -Maximum 36))
    $c += ""
    $c += "SCORES AND SLOTS"
    $c += "-" * 64
    $c += "  Score allowance: $(Get-Random -Minimum 1 -Maximum 9)/32 in"
    $c += "  Slot width:      $(Get-Random -Minimum 1 -Maximum 5)/8 in"
    $c += "  Joint:           $(@('Glued','Stitched','Taped') | Get-Random)"
    $c += "  Blank size:      $(Get-Random -Minimum 20 -Maximum 120) x $(Get-Random -Minimum 20 -Maximum 90) in"
    $c += ""
    $c += "PRINT"
    $c += "-" * 64
    $c += "  Colours: $(Get-Random -Minimum 0 -Maximum 5)   Plate set: PLT-$(Get-Random -Minimum 1000 -Maximum 9999)"
    $c += "  Coverage: $(Get-Random -Minimum 5 -Maximum 80)%"
    $c += ""
    $c += "Prepared by: $($eng.Name)"
    $c += "Title: $($eng.Title)"
    $c += "CAD file: ArtiosCAD ARD-$(Get-Random -Minimum 10000 -Maximum 99999).ard"
    return ($c -join "`n")
}

function New-MaintenanceLogContent {
    param([datetime]$DocDate = (Get-Date), $Owner = $null)
    $rows = [System.Collections.Generic.List[string]]::new()
    $rows.Add("Date,Equipment,WorkOrder,Type,Technician,DowntimeMin,PartsUsed,Notes")
    # Per-row picks use $global:BBRng (section 2).
    $rng   = $global:BBRng
    $types = @("Preventive","Breakdown","Preventive","Inspection","Calibration")
    $parts = @("Bearing","Belt","Glue nozzle","Anilox roll","Blade","Sensor","None","Chain","Motor")
    $notes = @("Returned to service","Monitoring","Temporary repair - order part","Completed on schedule")
    $numRows = $rng.Next(14, 40)
    for ($i = 0; $i -lt $numRows; $i++) {
        # The log in a technician's own folder is mostly their own work.
        $tech = if ($Owner -and $rng.Next(1, 100) -le 60) { $Owner } else { Get-DocPerson }
        $d = $DocDate.AddDays(-$rng.Next(0, 30))
        $rows.Add(("{0},{1},WO-{2},{3},{4},{5},{6},{7}" -f `
            $d.ToString('yyyy-MM-dd'),
            $global:PlantEquipment[$rng.Next($global:PlantEquipment.Count)],
            $rng.Next(10000, 99999),
            $types[$rng.Next($types.Count)],
            $tech.Name,
            $rng.Next(0, 480),
            $parts[$rng.Next($parts.Count)],
            $notes[$rng.Next($notes.Count)]))
    }
    return ($rows -join "`n")
}

function New-OrderAcknowledgementContent {
    param([datetime]$DocDate = (Get-Date), [string]$DocId = "", $Owner = $null)
    $rep = Get-OwnerOrAny -Owner $Owner
    $cust = $global:Customers | Get-Random
    $c = @()
    $c += "ORDER ACKNOWLEDGEMENT"
    $c += "=" * 64
    $c += "Springfield Box Factory"
    $c += ""
    if (-not $DocId) { $DocId = "ACK-$(Get-Random -Minimum 100000 -Maximum 999999)" }
    $c += "Acknowledgement No: $DocId"
    $c += "Date:               $(Format-DocDate $DocDate)"
    $c += "Customer:           $cust"
    $c += "Customer PO:        PO-$(Get-Random -Minimum 10000 -Maximum 99999)"
    $c += "Sales Order:        SO-$(Get-Random -Minimum 100000 -Maximum 999999)"
    $c += ""
    $c += ("{0,-12}{1,-30}{2,10}{3,12}" -f "ITEM", "DESCRIPTION", "QTY", "UNIT PRICE")
    $c += "-" * 64
    $lines = Get-Random -Minimum 1 -Maximum 5
    for ($i = 0; $i -lt $lines; $i++) {
        $c += ("{0,-12}{1,-30}{2,10}{3,12}" -f ("ITM-" + (Get-Random -Minimum 1000 -Maximum 9999)),
                ($style = "RSC " + ($global:BoardGrades | Get-Random)),
                (Get-Random -Minimum 500 -Maximum 60000),
                ("`$" + ("{0:N3}" -f (Get-Random -Minimum 1 -Maximum 4))))
    }
    $c += "-" * 64
    $c += ""
    $c += "Requested Date:  $(Format-DocDate $DocDate.AddDays((Get-Random -Minimum 10 -Maximum 45)))"
    $c += "Promised Date:   $(Format-DocDate $DocDate.AddDays((Get-Random -Minimum 12 -Maximum 60)))"
    $c += "Lead Time:       $(Get-Random -Minimum 10 -Maximum 35) working days"
    $c += "FOB:             $(@('Origin','Destination') | Get-Random)"
    $c += "Carrier:         $($global:Carriers | Get-Random)"
    $c += ""
    $c += "Your contact for this order:"
    $c += "  $($rep.Name)"
    $c += "  Title: $($rep.Title)"
    return ($c -join "`n")
}

function New-CompanyMemoContent {
    param(
        [datetime]$DocDate = (Get-Date),
        [string]$Subject = "",
        [string]$Audience = "All Employees",
        $Owner = $null
    )
    $from = Get-DocPerson
    if (-not $Subject) { $Subject = "Plant Notice" }
    $c = @()
    $c += "MEMORANDUM"
    $c += "=" * 64
    $c += "TO:      $Audience"
    $c += "FROM:    $($from.Name)"
    $c += "Title:   $($from.Title)"
    $c += "DATE:    $(Format-DocDate $DocDate)"
    $c += "SUBJECT: $Subject"
    $c += "=" * 64
    $c += ""
    $c += (Get-CorporateIpsum -Sentences 3)
    $c += ""
    $c += (Get-CorporateIpsum -Sentences 2)
    $c += ""
    $c += "Questions should go to your supervisor or to $($from.Name)."
    if ($Owner) {
        $c += ""
        $c += "Acknowledged by: $($Owner.Name) ($($Owner.Title))"
    }
    $c += ""
    $c += "Please post a copy on the board in your area."
    return ($c -join "`n")
}

$global:MemoSubjectTemplates = @(
    "Freight carrier change - {CARRIER} effective Monday",
    "Missing pallets in the north yard - report sightings",
    "Overtime authorization for the {CUST} run",
    "Plant shutdown week - maintenance schedule",
    "Parking lot resurfacing - use the south entrance",
    "New badge readers at the dock doors",
    "Annual physical inventory - count teams posted",
    "Scrap bin relocation behind Line 2",
    "Open enrollment closes Friday",
    "Visitor safety briefing now mandatory at reception",
    "Recycling baler downtime - hold OCC bales",
    "Shift bid results posted in the break room",
    "Temporary dock door closure for resurfacing",
    "Updated lockout-tagout procedure in effect"
)

function Resolve-MemoSubject {
    param([string]$Template)
    $t = $Template
    $t = $t -replace '\{CARRIER\}', ($global:Carriers  | Get-Random)
    $t = $t -replace '\{CUST\}',    ($global:Customers | Get-Random)
    return $t
}

function Get-MemoSubject {
    param([string]$DeptAcronym = "")
    return (Resolve-MemoSubject ($global:MemoSubjectTemplates | Get-Random))
}

function New-OvertimeAuthContent {
    param([datetime]$DocDate = (Get-Date), $Owner = $null)
    # This form is ABOUT one employee. In their own folder it must be them.
    $emp = Get-OwnerOrAny -Owner $Owner
    $sup = Get-DocPerson
    $c = @()
    $c += "OVERTIME AUTHORIZATION"
    $c += "=" * 60
    $c += "Form OT-$(Get-Random -Minimum 1000 -Maximum 9999)"
    $c += "Week Ending:   $(Format-DocDate $DocDate)"
    $c += ""
    $c += "Employee:      $($emp.Name)"
    $c += "Title:         $($emp.Title)"
    $c += "Department:    $($emp.Department)"
    $c += "Shift:         $($global:ShiftNames | Get-Random)"
    $c += ""
    $c += ("{0,-14}{1,-30}{2,10}" -f "DATE", "REASON", "HOURS")
    $c += "-" * 60
    $total = 0
    for ($i = 0; $i -lt (Get-Random -Minimum 1 -Maximum 5); $i++) {
        $h = Get-Random -Minimum 2 -Maximum 12
        $total += $h
        $c += ("{0,-14}{1,-30}{2,10}" -f (Format-DocDate $DocDate.AddDays(-$i)),
               (@("Customer rush order","Equipment breakdown recovery","Short staffed",
                  "Inventory count","Changeover overrun","Trailer loading") | Get-Random), $h)
    }
    $c += "-" * 60
    $c += ("{0,-44}{1,10}" -f "TOTAL OVERTIME HOURS", $total)
    $c += ""
    $c += "Approved by:   $($sup.Name)"
    $c += "Title:         $($sup.Title)"
    $c += "Cost Center:   CC-$(Get-Random -Minimum 1000 -Maximum 9999)"
    return ($c -join "`n")
}

$script:_bbFileWriteWorker = {
    param(
        [string]$FilePath,
        [string]$Content,
        [bool]$UseFsutil,
        [long]$SizeInBytes,
        [long]$CreatedTicks,
        [long]$ModifiedTicks
    )
    # Runs in a separate runspace: make every error terminating so EndInvoke
    # surfaces it (see Complete-FileWritePipeline).
    $ErrorActionPreference = 'Stop'

    if ($UseFsutil) {
        # A zero-filled file of the given size, as 'fsutil file createnew' makes, in-process.
        $fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
        try { $fs.SetLength($SizeInBytes) } finally { $fs.Dispose() }
    } else {
        [System.IO.File]::WriteAllText($FilePath, $Content, [System.Text.Encoding]::UTF8)
    }

    # Backdate the file so the share reads as years of work, not one instant.
    $c = [datetime]::new($CreatedTicks)
    $m = [datetime]::new($ModifiedTicks)
    [System.IO.File]::SetCreationTime($FilePath, $c)
    [System.IO.File]::SetLastWriteTime($FilePath, $m)
    [System.IO.File]::SetLastAccessTime($FilePath, $m)
}

function Initialize-FileWritePipeline {
    param([int]$MaxConcurrency = 8)

    if (-not $script:_bbParallelFileWrites) { return }
    if ($script:_bbFileWritePool) { return }

    $script:_bbFileWritePool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, $MaxConcurrency)
    $script:_bbFileWritePool.Open()
}

function Write-GeneratedFile {
    param(
        [string]$FilePath,
        [string]$Content,
        [bool]$UseFsutil = $false,
        [long]$SizeInBytes = 0,
        [datetime]$Created = [datetime]::MinValue,
        [datetime]$Modified = [datetime]::MinValue
    )

    if ($UseFsutil) {
        if ($SizeInBytes -le 0) { Stop-BadFS "Write-GeneratedFile: -UseFsutil requested for '$FilePath' with invalid size $SizeInBytes." }
    } elseif ([string]::IsNullOrEmpty($Content)) {
        Stop-BadFS "Write-GeneratedFile: generator produced no content for '$FilePath'."
    }

    # A file with no explicit date still gets a plausible one from its folder,
    # so nothing in the share is stamped with the moment BadFS happened to run.
    if ($Created -eq [datetime]::MinValue) {
        $stamp    = New-DocTimestamp -FolderPath (Split-Path $FilePath -Parent)
        $Created  = $stamp.Created
        $Modified = $stamp.Modified
    }
    if ($Modified -eq [datetime]::MinValue) { $Modified = $Created }
    $createdTicks  = $Created.Ticks
    $modifiedTicks = $Modified.Ticks

    if ($script:_bbParallelFileWrites -and $script:_bbFileWritePool) {
        $ps = [PowerShell]::Create()
        $ps.RunspacePool = $script:_bbFileWritePool
        $null = $ps.AddScript($script:_bbFileWriteWorker.ToString())
        $null = $ps.AddArgument($FilePath)
        $null = $ps.AddArgument($Content)
        $null = $ps.AddArgument($UseFsutil)
        $null = $ps.AddArgument($SizeInBytes)
        $null = $ps.AddArgument($createdTicks)
        $null = $ps.AddArgument($modifiedTicks)
        $handle = $ps.BeginInvoke()
        $script:_bbFileWriteJobs.Add([PSCustomObject]@{ PowerShell = $ps; Handle = $handle; Path = $FilePath })
        return
    }

    try {
        if ($UseFsutil) {
            # A zero-filled file of the given size, as 'fsutil file createnew' makes, without
            # starting a process per file (~20 ms each on DC01).
            $fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
            try { $fs.SetLength($SizeInBytes) } finally { $fs.Dispose() }
        } else {
            [System.IO.File]::WriteAllText($FilePath, $Content, [System.Text.Encoding]::UTF8)
        }

        [System.IO.File]::SetCreationTime($FilePath, $Created)
        [System.IO.File]::SetLastWriteTime($FilePath, $Modified)
        [System.IO.File]::SetLastAccessTime($FilePath, $Modified)
    } catch {
        Stop-BadFS "Writing '$FilePath' failed: $($_.Exception.Message)"
    }
}

function Complete-FileWritePipeline {
    if ($null -eq $script:_bbFileWriteJobs -or $script:_bbFileWriteJobs.Count -eq 0) {
        if ($script:_bbFileWritePool) {
            $script:_bbFileWritePool.Close()
            $script:_bbFileWritePool.Dispose()
            $script:_bbFileWritePool = $null
        }
        return
    }

    # Collect every failure first so the runspaces are all cleaned up, then
    # fail with the full list.
    $failures = [System.Collections.Generic.List[string]]::new()
    foreach ($job in $script:_bbFileWriteJobs) {
        try {
            $null = $job.PowerShell.EndInvoke($job.Handle)
            if ($job.PowerShell.Streams.Error.Count -gt 0) {
                $failures.Add("$($job.Path): $(($job.PowerShell.Streams.Error | ForEach-Object { $_.ToString() }) -join '; ')")
            }
        } catch {
            $failures.Add("$($job.Path): $($_.Exception.Message)")
        } finally {
            $job.PowerShell.Dispose()
        }
    }

    $script:_bbFileWriteJobs.Clear()

    if ($script:_bbFileWritePool) {
        $script:_bbFileWritePool.Close()
        $script:_bbFileWritePool.Dispose()
        $script:_bbFileWritePool = $null
    }

    if ($failures.Count -gt 0) {
        $shown = ($failures | Select-Object -First 20) -join "`n  "
        Stop-BadFS "$($failures.Count) parallel file write(s) failed:`n  $shown"
    }
}

# ==============================================================================
# DOCUMENT ROUTING
# ==============================================================================
# What a department produces is what lands in its share. Sprint retrospectives
# and API documentation belong to the IT departments; the plant floor gets
# production schedules, die-lines and bills of lading. Memos and overtime
# forms are the two things genuinely everyone generates.

$global:DeptDocPools = @{
    'PRD' = @('ProductionSchedule','ProductionSchedule','ShiftHandover','ShiftHandover','Memo','OvertimeAuth','MeetingMinutes','IncidentReport')
    'WHS' = @('BillOfLading','BillOfLading','CycleCount','Memo','OvertimeAuth','MeetingMinutes','ProjectSpec')
    'QUA' = @('ISOProcedure','Nonconformance','Nonconformance','MeetingMinutes','Memo','ProjectSpec')
    'SAF' = @('SafetyDataSheet','IncidentReport','IncidentReport','Memo','MeetingMinutes','OvertimeAuth')
    'ENG' = @('DieLineSpec','DieLineSpec','MaintenanceLog','MaintenanceLog','ProjectSpec','MeetingMinutes','Memo')
    'CSV' = @('OrderAck','OrderAck','Memo','MeetingMinutes','ProjectSpec','Financial')
    'BDE' = @('OrderAck','ProjectSpec','MeetingMinutes','Financial','Memo','Legal')
    'FIN' = @('Financial','Financial','EmployeeRoster','MeetingMinutes','Memo','ProjectSpec')
    'HRE' = @('Resume','PerfReview','EmployeeRoster','Memo','OvertimeAuth','MeetingMinutes')
    'OGC' = @('Legal','Legal','MeetingMinutes','Memo','ProjectSpec')
    'ITS' = @('SprintRetro','Standup','BugReport','TechnicalDesign','DeploymentPlan','IncidentReport','APIDoc','ProjectSpec','MeetingMinutes')
    'SEC' = @('IncidentReport','TechnicalDesign','BugReport','MeetingMinutes','ProjectSpec','DeploymentPlan')
    'ESM' = @('DeploymentPlan','TechnicalDesign','Standup','BugReport','MeetingMinutes','ProjectSpec')
    'TST' = @('BugReport','SprintRetro','Standup','TechnicalDesign','MeetingMinutes')
    # Company-wide public share.
    'CORP' = @('MeetingMinutes','Memo','ProjectSpec','Financial','OvertimeAuth')
}

# Everything a person keeps in their own home folder, whatever they do.
$global:PersonalDocPool = @('Resume','PerfReview','Memo','OvertimeAuth','MeetingMinutes','Legal','Financial')

function Get-DeptDocPool {
    param([string]$DeptAcronym)
    if (-not $global:DeptDocPools.ContainsKey($DeptAcronym)) {
        Stop-BadFS "Get-DeptDocPool: no document pool for department '$DeptAcronym' in `$global:DeptDocPools (BadFS.ps1)."
    }
    return $global:DeptDocPools[$DeptAcronym]
}

function New-TypedDocument {
    <#
      Builds one document of the named type. Returns a hashtable describing the
      file so the caller can write it with a single consistent timestamp.
    #>
    param(
        [string]$Type,
        [string]$DeptAcronym = "General",
        [string]$ProjectName = "",
        [array]$TeamMembers = @(),
        [hashtable]$UserObj = $null,
        [datetime]$DocDate = (Get-Date)
    )

    $DeptFull = (Get-DeptContext -DeptAcronym $DeptAcronym).FullName
    $stampName = Format-DocDate $DocDate
    $safeProj  = if ($ProjectName) { ($ProjectName -replace '[^\w\-]', '_') } else { "General" }

    switch ($Type) {
        'ProductionSchedule' { return @{ Name = "Production_Schedule_$stampName"; Ext = ".csv"; Content = (New-ProductionScheduleContent -DocDate $DocDate) } }
        'ShiftHandover'      { return @{ Name = "Shift_Handover_$stampName";      Ext = ".txt"; Content = (New-ShiftHandoverContent      -DocDate $DocDate -Owner $UserObj) } }
        'BillOfLading'       { $id = "BOL-$(Get-Random -Minimum 400000 -Maximum 999999)"; return @{ Name = "${id}_$stampName"; Ext = ".txt"; Content = (New-BillOfLadingContent -DocDate $DocDate -DocId $id -Owner $UserObj) } }
        'CycleCount'         { return @{ Name = "Cycle_Count_$stampName";         Ext = ".csv"; Content = (New-CycleCountContent         -DocDate $DocDate -Owner $UserObj) } }
        'ISOProcedure'       { $id = "QP-$('{0:D3}' -f (Get-Random -Minimum 1 -Maximum 60))"; return @{ Name = "${id}_Procedure"; Ext = ".md"; Content = (New-ISOProcedureContent -DocDate $DocDate -DocId $id -Owner $UserObj) } }
        'Nonconformance'     { $id = "NCR-$($DocDate.Year)-$(Get-Random -Minimum 100 -Maximum 999)"; return @{ Name = $id; Ext = ".txt"; Content = (New-NonconformanceContent -DocDate $DocDate -DocId $id -Owner $UserObj) } }
        'SafetyDataSheet'    { $id = "SDS-$(Get-Random -Minimum 1000 -Maximum 9999)"; return @{ Name = $id; Ext = ".txt"; Content = (New-SafetyDataSheetContent -DocDate $DocDate -DocId $id) } }
        'DieLineSpec'        { $id = "DIE-$(Get-Random -Minimum 10000 -Maximum 99999)"; return @{ Name = "${id}_Spec"; Ext = ".txt"; Content = (New-DieLineSpecContent -DocDate $DocDate -DocId $id -Owner $UserObj) } }
        'MaintenanceLog'     { return @{ Name = "Maintenance_Log_$stampName";     Ext = ".csv"; Content = (New-MaintenanceLogContent     -DocDate $DocDate -Owner $UserObj) } }
        'OrderAck'           { $id = "ACK-$(Get-Random -Minimum 100000 -Maximum 999999)"; return @{ Name = $id; Ext = ".txt"; Content = (New-OrderAcknowledgementContent -DocDate $DocDate -DocId $id -Owner $UserObj) } }
        'OvertimeAuth'       { return @{ Name = "OT_Authorization_$stampName";    Ext = ".txt"; Content = (New-OvertimeAuthContent       -DocDate $DocDate -Owner $UserObj) } }
        'Memo'               { return @{ Name = "Memo_$stampName";                Ext = ".txt"; Content = (New-CompanyMemoContent -DocDate $DocDate -Subject (Get-MemoSubject -DeptAcronym $DeptAcronym) -Audience "$DeptFull Team" -Owner $UserObj) } }

        'MeetingMinutes'     { return @{ Name = "Minutes_${stampName}_$DeptAcronym"; Ext = ".txt"; Content = (New-MeetingMinutesContent -DeptFullName $DeptFull -DeptAcronym $DeptAcronym -Owner $UserObj) } }
        'ProjectSpec'        { return @{ Name = "Project_Charter_$safeProj";      Ext = ".docx.md"; Content = (New-ProjectSpecContent -DeptFullName $DeptFull -DeptAcronym $DeptAcronym -ProjectName $ProjectName) } }
        'Financial'          { return @{ Name = "Q$(Get-Random -Minimum 1 -Maximum 5)_Ledger_Extract_$(Get-Random -Minimum 1000 -Maximum 9999)"; Ext = ".csv"; Content = (New-FinancialReportCSV) } }
        'EmployeeRoster'     { return @{ Name = "CONFIDENTIAL_Employee_Roster_Salaries"; Ext = ".csv"; Content = (New-EmployeeRosterCSV) } }
        'Legal'              { return @{ Name = "Signed_NDA_$(($global:Companies | Get-Random) -replace '\s','_')"; Ext = ".pdf.txt"; Content = (New-LegalDocumentContent -Owner $UserObj) } }

        'Resume' {
            $t = if ($UserObj) { $UserObj } else { Get-DocPerson }
            return @{ Name = "Resume_$($t.GivenName)_$($t.Surname)_$($DocDate.Year)"; Ext = ".md"; Content = (New-ResumeContent -User $t -DeptFullName $DeptFull) }
        }
        'PerfReview' {
            $t = if ($UserObj) { $UserObj } else { Get-DocPerson }
            if ($t.Manager) {
                # A manager set in AD must resolve to a real AD account.
                if (-not $global:ADUsersByDN.ContainsKey($t.Manager)) {
                    Stop-BadFS "PerfReview: manager DN '$($t.Manager)' of '$($t.SamAccountName)' is not an AD user returned by Get-ADUser -Filter *."
                }
                $mgr = $global:ADUsersByDN[$t.Manager].Name
            } else {
                # No manager on record (top of the org chart, or -ForceLocalMode
                # where there is no AD): by design another employee signs it.
                $mgr = (Get-DocPerson).Name
            }
            return @{ Name = "PerfReview_$($t.SamAccountName)_CONFIDENTIAL"; Ext = ".txt"; Content = (New-PerformanceReviewContent -User $t -ManagerName $mgr -DeptFullName $DeptFull) }
        }

        'SprintRetro'     { return @{ Name = "Sprint_$(Get-Random -Minimum 1 -Maximum 30)_Retrospective_$stampName"; Ext = ".txt"; Content = (New-SprintRetrospectiveContent -ProjectName $ProjectName -DeptAcronym $DeptAcronym -TeamMembers $TeamMembers) } }
        'Standup'         { return @{ Name = "Standup_Notes_$stampName"; Ext = ".txt"; Content = (New-StandupNotesContent -ProjectName $ProjectName -DeptAcronym $DeptAcronym -TeamMembers $TeamMembers) } }
        'BugReport'       { return @{ Name = "BUG-$(Get-Random -Minimum 1000 -Maximum 9999)_$stampName"; Ext = ".md"; Content = (New-BugReportContent -ProjectName $ProjectName -DeptAcronym $DeptAcronym) } }
        'TechnicalDesign' { return @{ Name = "Technical_Design_${safeProj}_v$(Get-Random -Minimum 1 -Maximum 5)"; Ext = ".md"; Content = (New-TechnicalDesignDocContent -ProjectName $ProjectName -DeptAcronym $DeptAcronym) } }
        'DeploymentPlan'  { return @{ Name = "Deployment_Runbook_v$(Get-Random -Minimum 1 -Maximum 20)"; Ext = ".txt"; Content = (New-DeploymentPlanContent -ProjectName $ProjectName) } }
        'IncidentReport'  { return @{ Name = "INCIDENT_INC-$(Get-Random -Minimum 10000 -Maximum 99999)_PostMortem"; Ext = ".md"; Content = (New-IncidentReportContent -ProjectName $ProjectName -DeptAcronym $DeptAcronym -Owner $UserObj) } }
        'APIDoc'          { return @{ Name = "API_Documentation_$safeProj"; Ext = ".md"; Content = (New-APIDocumentationContent -ProjectName $ProjectName -DeptAcronym $DeptAcronym) } }
        default { Stop-BadFS "New-TypedDocument: unknown document type '$Type' (department '$DeptAcronym')." }
    }
}

function New-ProjectFile {
    param(
        [string]$FolderPath,
        [string]$ProjectName,
        [string]$DepartmentAcronym = "General",
        [array]$TeamMembers = @()
    )

    $stamp = New-DocTimestamp -FolderPath $FolderPath

    # A small share of project artifacts are binaries (drawings, decks, scans).
    if ((Get-Random -Minimum 1 -Maximum 100) -le 8) {
        $ext  = @('.pdf', '.pptx', '.xlsx', '.zip', '.vsdx', '.ard') | Get-Random
        $name = "$(($ProjectName -replace '[^\w\-]','_'))_Artifact_$(Get-RandomString -Length 8)"
        Write-GeneratedFile -FilePath (Join-Path $FolderPath ($name + $ext)) -UseFsutil $true `
            -SizeInBytes (Get-Random -Minimum 524288 -Maximum 10485760) `
            -Created $stamp.Created -Modified $stamp.Modified
        return
    }

    $type = Get-DeptDocPool -DeptAcronym $DepartmentAcronym | Get-Random
    $doc  = New-TypedDocument -Type $type -DeptAcronym $DepartmentAcronym -ProjectName $ProjectName `
                              -TeamMembers $TeamMembers -DocDate $stamp.Created

    Write-GeneratedFile -FilePath (Join-Path $FolderPath ($doc.Name + $doc.Ext)) -Content $doc.Content `
        -Created $stamp.Created -Modified $stamp.Modified
}

function New-DynamicFile {
    param(
        [string]$FolderPath,
        [string]$DepartmentAcronym = "General",
        [hashtable]$UserObj = $null
    )

    $stamp = New-DocTimestamp -FolderPath $FolderPath

    if ((Get-Random -Minimum 1 -Maximum 100) -le 10) {
        $ext  = @('.pdf', '.pptx', '.xlsx', '.zip') | Get-Random
        Write-GeneratedFile -FilePath (Join-Path $FolderPath ("Archive_Data_$(Get-RandomString -Length 8)" + $ext)) `
            -UseFsutil $true -SizeInBytes (Get-Random -Minimum 1048576 -Maximum 15728640) `
            -Created $stamp.Created -Modified $stamp.Modified
        return
    }

    # A home folder holds personal paperwork plus whatever that person's
    # department actually produces. Resumes are excluded here: every user is
    # already given exactly one guaranteed My_Resume_Updated.md, and a second
    # copy in the same folder is the sort of thing nobody's filesystem has.
    $pool = @($global:PersonalDocPool) + @(Get-DeptDocPool -DeptAcronym $DepartmentAcronym)
    if ($UserObj) { $pool = @($pool | Where-Object { $_ -ne 'Resume' }) }
    $type = $pool | Get-Random
    $doc  = New-TypedDocument -Type $type -DeptAcronym $DepartmentAcronym -UserObj $UserObj -DocDate $stamp.Created

    Write-GeneratedFile -FilePath (Join-Path $FolderPath ($doc.Name + $doc.Ext)) -Content $doc.Content `
        -Created $stamp.Created -Modified $stamp.Modified
}

# ==============================================================================
# SECTION 5: MAIN EXECUTION & DIRECTORY CRAWLING
# ==============================================================================

Write-Host "[*] Initializing Base Directories..." -ForegroundColor Cyan
if (-not (Test-Path $BaseSharePath)) {
    New-Item -Path $BaseSharePath -ItemType Directory -Force | Out-Null
}

function Format-BBProgressDuration {
    param([TimeSpan]$Duration)
    if ($Duration.TotalHours -ge 1) {
        return ('{0:00}:{1:00}:{2:00}' -f [int]$Duration.TotalHours, $Duration.Minutes, $Duration.Seconds)
    }
    return ('{0:00}:{1:00}' -f [int]$Duration.TotalMinutes, $Duration.Seconds)
}

# Explicit existence check: list shares (errors are real errors) and filter.
try {
    $existingShare = @(Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -eq $ShareName })
} catch {
    Stop-BadFS "Get-SmbShare failed while checking for share '$ShareName': $($_.Exception.Message)"
}
$wantPath = [System.IO.Path]::GetFullPath($BaseSharePath).TrimEnd('\')
if ($existingShare.Count -gt 0) {
    $havePath = ([string]$existingShare[0].Path).TrimEnd('\')
    if ($havePath -ne $wantPath) {
        Stop-BadFS "SMB share '$ShareName' already exists but points at '$havePath', not '$wantPath'. Remove it (Remove-SmbShare -Name $ShareName) or pass -BaseSharePath '$havePath'."
    }
    Write-Host "[=] SMB share \\$env:COMPUTERNAME\$ShareName already exists at $havePath - not recreated." -ForegroundColor Gray
} else {
    try {
        New-SmbShare -Name $ShareName -Path $BaseSharePath -FullAccess "Everyone" -ErrorAction Stop | Out-Null
        Write-Host "[+] SMB Share Created: \\$env:COMPUTERNAME\$ShareName" -ForegroundColor Green
    } catch {
        Stop-BadFS "New-SmbShare -Name '$ShareName' -Path '$BaseSharePath' failed: $($_.Exception.Message). Nothing would be reachable at \\$env:COMPUTERNAME\$ShareName."
    }
}

$DepartmentsPath = Join-Path $BaseSharePath "Departments"
$UsersPath = Join-Path $BaseSharePath "Users"
$PublicPath = Join-Path $BaseSharePath "Public_Company_Data"
New-Item -Path $DepartmentsPath, $UsersPath, $PublicPath -ItemType Directory -Force | Out-Null
Initialize-FileWritePipeline -MaxConcurrency $MaxParallelFileWrites

# --- POPULATE PUBLIC SHARES ---
Write-Host "[*] Populating Public Company Data Share..." -ForegroundColor Cyan
$publicStartTime = Get-Date
$publicTotal = 10
for ($i=0; $i -lt 10; $i++) {
    New-DynamicFile -FolderPath $PublicPath -DepartmentAcronym "CORP"
    $completedPublic = $i + 1
    $elapsed = (Get-Date) - $publicStartTime
    $avgSeconds = $elapsed.TotalSeconds / [Math]::Max(1, $completedPublic)
    $remaining = [Math]::Max(0, $publicTotal - $completedPublic)
    $eta = [TimeSpan]::FromSeconds($avgSeconds * $remaining)
    $status = "Public files ($completedPublic/$publicTotal) | Elapsed $(Format-BBProgressDuration $elapsed) | ETA $(Format-BBProgressDuration $eta)"
    Write-Progress -Activity "BadFS: Public Company Data" -Status $status -PercentComplete (($completedPublic / $publicTotal) * 100)
}
Write-Progress -Activity "BadFS: Public Company Data" -Status "Public files complete" -Completed
# Guarantee a massive sensitive CSV in the public share
$PublicRosterPath = Join-Path $PublicPath "GLOBAL_ROSTER_WITH_COMPENSATION_DO_NOT_SHARE.csv"
Write-GeneratedFile -FilePath $PublicRosterPath -Content (New-EmployeeRosterCSV -All)

# --- POPULATE DEPARTMENT SHARES ---
Write-Host "[*] Generating Department File Shares..." -ForegroundColor Cyan
# CORP is the company-wide pseudo-department (public share only) - it does
# not get a Departments\ folder of its own.
$Departments = @($global:DepartmentContexts.Keys | Where-Object { $_ -ne 'CORP' })
$deptStartTime = Get-Date
$deptTotal = $Departments.Count
$deptProgress = 0
$script:_bbDeptPaths = @{}
foreach ($DeptAcronym in $Departments) {
    # Name the folder using the Full Department Name for realism
    $DeptFull   = $global:DepartmentContexts[$DeptAcronym].FullName
    $FolderName = $DeptFull -replace '[<>:"/\\|?*]', ''
    $DeptPath = Join-Path $DepartmentsPath $FolderName
    New-Item -Path $DeptPath -ItemType Directory -Force | Out-Null
    $script:_bbDeptPaths[$DeptAcronym] = $DeptPath
    
    # Generate files directly in the department root
    $NumFiles = Get-Random -Minimum ($MaxFilesPerFolder/2) -Maximum $MaxFilesPerFolder
    for ($i=0; $i -lt $NumFiles; $i++) {
        New-DynamicFile -FolderPath $DeptPath -DepartmentAcronym $DeptAcronym
    }
    
    # --- POPULATE PROJECT FOLDERS BASED ON AD GROUPS ---
    Write-Host "[*] Creating Project Folders for Department: $FolderName" -ForegroundColor Cyan
    
    # Find groups that match this department (by name or description)
    # (Matched on the full department name - the value AD stores - exactly as
    # before contexts were keyed by acronym.) Under -ForceLocalMode there are
    # no AD groups, so every department uses the named project pool below.
    $DeptGroups = @($global:AllADGroups | Where-Object { 
        $_.Name -match $DeptFull -or 
        $_.Description -match $DeptFull -or
        $_.Description -match $FolderName
    })
    
    # By design, a department with no matching AD group gets project folders
    # named from its own project pool.
    if ($DeptGroups.Count -eq 0) {
        Write-Host "    [=] No AD groups match '$DeptFull' - using named projects from the $DeptAcronym project pool." -ForegroundColor Gray
        # Projects are named for what the department actually runs: legal
        # matters, sales accounts, quality audits, plant capital projects.
        $ProjectNames = Get-DeptProjectNames -DeptAcronym $DeptAcronym -Count 3
        foreach ($ProjName in $ProjectNames) {
            $SafeProjName = $ProjName -replace '[<>:"/\\|?*]', '_'
            $ProjectPath = Join-Path $DeptPath $SafeProjName
            New-Item -Path $ProjectPath -ItemType Directory -Force | Out-Null
            # Projects run for months. Charter early, minutes throughout,
            # closeout late - not ten files inside one week.
            Register-FolderTimeline -FolderPath $ProjectPath -SpanDays (Get-Random -Minimum 60 -Maximum 540)
            
            # Generate synthetic team members for the project
            $SyntheticTeam = @()
            for ($t=0; $t -lt (Get-Random -Min 3 -Max 7); $t++) {
                $SyntheticTeam += (Get-FakeUser).Name
            }
            
            $NumProjFiles = Get-Random -Minimum 8 -Maximum $MaxFilesPerFolder
            for ($j=0; $j -lt $NumProjFiles; $j++) {
                New-ProjectFile -FolderPath $ProjectPath -ProjectName $SafeProjName -DepartmentAcronym $DeptAcronym -TeamMembers $SyntheticTeam
            }
        }
    } else {
        # Create project folders based on actual AD groups
        foreach ($Group in $DeptGroups) {
            $SafeGroupName = $Group.Name -replace '[<>:"/\\|?*]', '_'
            $ProjectPath = Join-Path $DeptPath $SafeGroupName
            New-Item -Path $ProjectPath -ItemType Directory -Force | Out-Null
            Register-FolderTimeline -FolderPath $ProjectPath -SpanDays (Get-Random -Minimum 60 -Maximum 540)
            Write-Verbose "Created project folder: $SafeGroupName"
            
            # Get actual team members from the group: its Members attribute (read with the
            # groups in section 0) against the AD users already loaded. Get-ADGroupMember and a
            # Get-ADUser per member cost ~0.1 s per group on DC01. Members that are not loaded
            # users (nested groups, computers, built-ins) are read one by one.
            $TeamMemberNames = @()
            $GroupMembers = @()
            foreach ($memberDn in @($Group.Members)) {
                if ($global:ADUsersByDN.ContainsKey($memberDn)) { $GroupMembers += $global:ADUsersByDN[$memberDn]; continue }
                try {
                    $GroupMembers += Get-ADObject -Identity $memberDn -Properties sAMAccountName -ErrorAction Stop
                } catch {
                    Stop-BadFS "Get-ADObject -Identity '$memberDn' (member of '$($Group.Name)', $($Group.DistinguishedName)) failed: $($_.Exception.Message)"
                }
            }
            if ($GroupMembers.Count -eq 0) {
                Write-Verbose "Group '$($Group.Name)' has no members - no team roster written for $ProjectPath."
            } else {
                    $TeamMemberNames = $GroupMembers | ForEach-Object { $_.Name }
                    
                    # Create a detailed group roster/membership file
                    $RosterContent = @("=" * 78)
                    $RosterContent += "PROJECT TEAM ROSTER"
                    $RosterContent += "=" * 78
                    $RosterContent += "Group: $($Group.Name)"
                    $RosterContent += "Description: $($Group.Description)"
                    $RosterContent += "Created: $(Get-RandomDate -DaysBack 365)"
                    # ManagedBy can be a user, group or contact, so resolve it
                    # as a generic AD object. Unset = genuinely not assigned.
                    $mgrName = "Not Assigned"
                    if ($Group.ManagedBy) {
                        try {
                            $mgrName = (Get-ADObject -Identity $Group.ManagedBy -ErrorAction Stop).Name
                        } catch {
                            Stop-BadFS "Group '$($Group.Name)' ManagedBy '$($Group.ManagedBy)' could not be resolved: $($_.Exception.Message)"
                        }
                    }
                    $RosterContent += "Manager: $mgrName"
                    $RosterContent += ""
                    $RosterContent += "TEAM MEMBERS (Total: $($GroupMembers.Count))"
                    $RosterContent += "-" * 78
                    
                    foreach ($Member in $GroupMembers) {
                        # Nested groups and computers are listed by name; user
                        # members get their full details.
                        if ($Member.objectClass -ne 'user') {
                            $RosterContent += "- $($Member.Name) ($($Member.SamAccountName))"
                            continue
                        }
                        # Loaded users already carry Title, Department and EmailAddress (section 0).
                        if ($global:ADUsersByDN.ContainsKey($Member.DistinguishedName)) {
                            $UserDetails = $Member
                        } else {
                            try {
                                $UserDetails = Get-ADUser -Identity $Member.DistinguishedName -Properties Title, Department, EmailAddress -ErrorAction Stop
                            } catch {
                                Stop-BadFS "Get-ADUser -Identity '$($Member.DistinguishedName)' (member of '$($Group.Name)') failed: $($_.Exception.Message)"
                            }
                        }
                        $RosterContent += "Name: $($UserDetails.Name)"
                        $RosterContent += "  Title: $($UserDetails.Title)"
                        $RosterContent += "  Department: $($UserDetails.Department)"
                        $RosterContent += "  Email: $($UserDetails.EmailAddress)"
                        $RosterContent += "  Username: $($UserDetails.SamAccountName)"
                        $RosterContent += ""
                    }
                    
                    $RosterContent += "=" * 78
                    $RosterContent += "RESPONSIBILITIES & ROLES"
                    $RosterContent += "=" * 78
                    $RosterContent += "This project team is responsible for $(Get-CorporateIpsum -Sentences 2)"
                    $RosterContent += ""
                    $RosterContent += "Key Deliverables:"
                    $RosterContent += "- $($global:ProjectSuffixes | Get-Random) for $DeptFull"
                    $RosterContent += "- $($global:ProjectSuffixes | Get-Random) as part of Q$(Get-Random -Min 1 -Max 4) roadmap"
                    $RosterContent += "- Regular stakeholder updates and progress reports"
                    
                    $RosterPath = Join-Path $ProjectPath "Team_Roster_$SafeGroupName.txt"
                    Write-GeneratedFile -FilePath $RosterPath -Content ($RosterContent -join "`n")
            }
            
            # Generate project-specific files using the new function
            $NumProjFiles = Get-Random -Minimum 8 -Maximum ($MaxFilesPerFolder + 5)
            for ($j=0; $j -lt $NumProjFiles; $j++) {
                New-ProjectFile -FolderPath $ProjectPath -ProjectName $SafeGroupName -DepartmentAcronym $DeptAcronym -TeamMembers $TeamMemberNames
            }
        }
    }

    $deptProgress++
    $elapsed = (Get-Date) - $deptStartTime
    $avgSeconds = $elapsed.TotalSeconds / [Math]::Max(1, $deptProgress)
    $remaining = [Math]::Max(0, $deptTotal - $deptProgress)
    $eta = [TimeSpan]::FromSeconds($avgSeconds * $remaining)
    $status = "Departments ($deptProgress/$deptTotal) - $FolderName | Elapsed $(Format-BBProgressDuration $elapsed) | ETA $(Format-BBProgressDuration $eta)"
    Write-Progress -Activity "BadFS: Department Shares" -Status $status -PercentComplete (($deptProgress / $deptTotal) * 100)
}
Write-Progress -Activity "BadFS: Department Shares" -Status "Department shares complete" -Completed

# --- POPULATE USER HOME DIRECTORIES ---
Write-Host "[*] Selecting Target Users for Home Directories..." -ForegroundColor Cyan

# Each target is a person hashtable (see ConvertTo-PersonObj).
$TargetUsers = @()
if ($ForceLocalMode) {
    # -ForceLocalMode: draw from the master record so a local run exercises
    # the real tenure, salary and department data.
    $sampleCount = [Math]::Min($global:EmployeeMaster.Count, 50)
    foreach ($emp in ($global:EmployeeMaster | Get-Random -Count $sampleCount)) {
        $TargetUsers += ConvertTo-PersonObj -MasterRow $emp
    }
    Write-Host "[+] -ForceLocalMode: using $sampleCount people from the employee master record." -ForegroundColor Green
} else {
    $SubsetCount = [math]::Max(1, [math]::Round($global:AllADUsers.Count * ($UserPopulationPercentage / 100)))
    foreach ($adUser in ($global:AllADUsers | Get-Random -Count $SubsetCount)) {
        $TargetUsers += ConvertTo-PersonObj -ADUser $adUser
    }
    Write-Host "[+] Found $($TargetUsers.Count) real AD users to populate home directories for." -ForegroundColor Green
}

$progress = 0
$TotalUsers = $TargetUsers.Count
$userHomesStartTime = Get-Date

if (-not $script:_bbUserPaths) { $script:_bbUserPaths = [System.Collections.Generic.List[string]]::new() }
foreach ($User in $TargetUsers) {
    $progress++
    if ($progress % 10 -eq 0 -or $progress -eq 1 -or $progress -eq $TotalUsers) {
        $elapsed = (Get-Date) - $userHomesStartTime
        $avgSeconds = $elapsed.TotalSeconds / [Math]::Max(1, $progress)
        $remaining = [Math]::Max(0, $TotalUsers - $progress)
        $eta = [TimeSpan]::FromSeconds($avgSeconds * $remaining)
        $status = "Users ($progress/$TotalUsers) | Elapsed $(Format-BBProgressDuration $elapsed) | ETA $(Format-BBProgressDuration $eta)"
        Write-Progress -Activity "Creating User Home Directories and Data" -Status $status -PercentComplete (($progress / $TotalUsers) * 100)
    }
    
    $UserDirPath = Join-Path $UsersPath $User.SamAccountName
    New-Item -Path $UserDirPath -ItemType Directory -Force | Out-Null
    $script:_bbUserPaths.Add($UserDirPath)

    # A home folder belongs to its user: Modify on it and everything later written into it. Without
    # this only the inherited BUILTIN\Users read applied and nobody could edit their own H: files.
    if (-not $ForceLocalMode) {
        # The SID came with the user from the Get-ADUser -Filter * read in section 0.
        $homeSid = $User.Sid
        if (-not $homeSid) { Stop-BadFS "AD user '$($User.SamAccountName)' has no SID in the Get-ADUser -Filter * results (section 0); cannot grant Modify on '$UserDirPath'." }
        try {
            $homeAcl = Get-Acl -LiteralPath $UserDirPath
            $homeAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($homeSid, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
            Set-Acl -LiteralPath $UserDirPath -AclObject $homeAcl -ErrorAction Stop
        } catch {
            Stop-BadFS "Granting '$($User.SamAccountName)' Modify on their home folder '$UserDirPath' failed: $($_.Exception.Message)"
        }
    }

    # Nothing in someone's home folder can predate the day they were hired.
    # Tenure also sets how far back their files spread: a twenty-year veteran
    # has two decades of clutter, a new starter has a fortnight of it.
    $empRec    = Resolve-EmployeeRecord -User $User
    if (-not $empRec.HireDate) { Stop-BadFS "Master record for '$($User.SamAccountName)' in '$MasterCsvPath' has no HireDate." }
    try {
        $hiredOn = [datetime]$empRec.HireDate
    } catch {
        Stop-BadFS "Master record for '$($User.SamAccountName)' in '$MasterCsvPath' has an unparseable HireDate '$($empRec.HireDate)': $($_.Exception.Message)"
    }
    $tenureDays = [int]([math]::Max(14, ($global:DocNow - $hiredOn).TotalDays))
    $spreadDays = [math]::Min($tenureDays, 2200)
    Register-FolderTimeline -FolderPath $UserDirPath -SpanDays $spreadDays -MaxAgeDays 4000 -NotBefore $hiredOn
    if (-not $script:_bbHireByPath) { $script:_bbHireByPath = @{} }
    $script:_bbHireByPath[$UserDirPath] = $hiredOn

    # Set AD home folder, profile path, and logon script on the user now that the directory exists.
    # HomeDrive H: maps to \\SERVER\CorpData\Users\<sam>
    # ProfilePath points to \\SERVER\CorpData\Users\<sam>\Profile (roaming profile)
    # ScriptPath is relative to NETLOGON share (logon.bat)
    $homeUNC     = "\\$env:COMPUTERNAME\$ShareName\Users\$($User.SamAccountName)"
    $profileUNC  = "$homeUNC\Profile"
    if (-not $ForceLocalMode) {
        try {
            Set-ADUser -Identity $User.SamAccountName `
                -HomeDirectory $homeUNC `
                -HomeDrive     'H:' `
                -ProfilePath   $profileUNC `
                -ScriptPath    'logon.bat' `
                -ErrorAction Stop
        } catch {
            Stop-BadFS "Set-ADUser -Identity '$($User.SamAccountName)' (HomeDirectory '$homeUNC', HomeDrive H:, ProfilePath '$profileUNC', ScriptPath logon.bat) failed: $($_.Exception.Message)"
        }
    }

    # $User is already a complete person hashtable (ConvertTo-PersonObj).
    $UserObj = $User
    
    # Guarantee at least one resume per user in their home dir
    $ResumePath = Join-Path $UserDirPath "My_Resume_Updated.md"
    $DeptFull = (Get-DeptContext -DeptAcronym $UserObj.DeptCode).FullName
    Write-GeneratedFile -FilePath $ResumePath -Content (New-ResumeContent -User $UserObj -DeptFullName $DeptFull)

    $NumFiles = Get-Random -Minimum 2 -Maximum $MaxFilesPerFolder
    for ($i=0; $i -lt $NumFiles; $i++) {
        New-DynamicFile -FolderPath $UserDirPath -DepartmentAcronym $UserObj.DeptCode -UserObj $UserObj
    }
}
Write-Progress -Activity "Creating User Home Directories and Data" -Completed

# --- CROSS-DEPARTMENT PROJECTS ---
# A lawsuit is not a legal-only folder: HR and Safety work the same claim, and
# a customer account pulls in sales, customer service and quality. These sit in
# their own tree so one folder is genuinely shared between departments, which
# is both realistic and a ready-made cross-department access problem.
Write-Host "[*] Creating Cross-Department Project Folders..." -ForegroundColor Cyan
$CrossPath = Join-Path $BaseSharePath "Projects"
New-Item -Path $CrossPath -ItemType Directory -Force | Out-Null

foreach ($proj in $global:CrossDeptProjects) {
    $pname = Resolve-ProjectName $proj.Name
    $safe  = $pname -replace '[<>:"/\\|?*]', '_'
    $ppath = Join-Path $CrossPath $safe
    New-Item -Path $ppath -ItemType Directory -Force | Out-Null
    # Cross-department work runs longest of all: a lawsuit or a capital
    # project is measured in quarters.
    Register-FolderTimeline -FolderPath $ppath -SpanDays (Get-Random -Minimum 180 -Maximum 900)

    $stamp  = New-DocTimestamp -FolderPath $ppath
    $readme = @()
    $readme += "PROJECT: $pname"
    $readme += "=" * 70
    $readme += "Opened: $(Format-DocDate $stamp.Created)"
    $readme += ""
    $readme += "PARTICIPATING DEPARTMENTS"
    $readme += "-" * 70
    foreach ($d in $proj.Depts) {
        $dn = (Get-DeptContext -DeptAcronym $d).FullName
        $readme += ("  {0,-6}{1}" -f $d, $dn)
    }
    $readme += ""
    $readme += "Everyone in the departments listed above works out of this folder."
    Write-GeneratedFile -FilePath (Join-Path $ppath "_README_Access.txt") -Content ($readme -join "`n") `
        -Created $stamp.Created -Modified $stamp.Modified

    # Each participating department contributes its own kind of paperwork.
    foreach ($d in $proj.Depts) {
        for ($i = 0; $i -lt (Get-Random -Minimum 2 -Maximum 6); $i++) {
            New-ProjectFile -FolderPath $ppath -ProjectName $pname -DepartmentAcronym $d
        }
    }
}

# --- PLANT-WIDE MEMOS: one document, many folders ---
# A memo sent to the whole plant is ONE document. Every copy is byte-identical
# and carries the same created/modified stamp, the way a real distributed file
# does, rather than looking like 20 unrelated documents.
Write-Host "[*] Distributing Plant-Wide Memos..." -ForegroundColor Cyan
$memoTargets = [System.Collections.Generic.List[string]]::new()
foreach ($dp in $script:_bbDeptPaths.Values) { $memoTargets.Add($dp) }
if ($script:_bbUserPaths -and $script:_bbUserPaths.Count -gt 0) {
    $sampleCount = [Math]::Min($script:_bbUserPaths.Count, 40)
    foreach ($up in ($script:_bbUserPaths | Get-Random -Count $sampleCount)) { $memoTargets.Add($up) }
}
$memoTargets.Add($PublicPath)

$memoCount    = 6
$memoSubjects = @($global:MemoSubjectTemplates | Get-Random -Count $memoCount)
for ($m = 0; $m -lt $memoCount; $m++) {
    $subject = Resolve-MemoSubject $memoSubjects[$m]
    $stamp   = New-DocTimestamp -FolderPath $PublicPath -ClusterDays 2
    $content = New-CompanyMemoContent -DocDate $stamp.Created -Subject $subject -Audience "All Employees"

    $base = "MEMO_$(Format-DocDate $stamp.Created)_$($subject -replace '[^\w]','_')"
    if ($base.Length -gt 80) { $base = $base.Substring(0, 80) }

    # Only people who already worked here on the day it went out can have a
    # copy. A 2024 memo in a 2026 starter's folder is the exact kind of thing
    # that gives a seeded lab away.
    $eligible = [System.Collections.Generic.List[string]]::new()
    foreach ($t in $memoTargets) {
        $hired = if ($script:_bbHireByPath -and $script:_bbHireByPath.ContainsKey($t)) { $script:_bbHireByPath[$t] } else { [datetime]::MinValue }
        if ($hired -ne [datetime]::MinValue -and $hired -gt $stamp.Created) { continue }
        $eligible.Add($t)
    }
    if ($eligible.Count -eq 0) {
        Write-Host "    [=] Memo '$subject' dated $(Format-DocDate $stamp.Created) has no eligible target folder (all owners hired later) - not distributed." -ForegroundColor Gray
        continue
    }

    $spreadCount = [Math]::Min($eligible.Count, (Get-Random -Minimum 8 -Maximum 25))
    $spread = @($eligible | Get-Random -Count $spreadCount)
    Publish-SharedDocument -FolderPaths $spread -FileName ($base + ".txt") -Content $content -Stamp $stamp
}

Complete-FileWritePipeline

# --- LOGON SCRIPTS: drop logon.bat + Set-Wallpaper.ps1 into NETLOGON ---
# logon.bat maps H: and calls the wallpaper script.
# Set-Wallpaper.ps1 composites user info (name, domain, IP, computer) onto
# Background.png using System.Drawing and sets it as the user's wallpaper.
# Both files are world-readable from \\DOMAIN\NETLOGON - intentional for the lab.
if ($ForceLocalMode) {
    Write-Host "[=] -ForceLocalMode: NETLOGON logon scripts and AD ScriptPath are NOT deployed (no AD)." -ForegroundColor Yellow
} else {
try {
    $dnsRoot = (Get-ADDomain -ErrorAction Stop).DNSRoot
} catch {
    Stop-BadFS "Get-ADDomain failed while locating NETLOGON: $($_.Exception.Message)"
}
$netlogonPath = "$env:SystemRoot\SYSVOL\sysvol\$dnsRoot\scripts"
$bgSrc = Join-Path $PSScriptRoot "..\BadderBlood\AD_Data\Background.png"
# Normalise to an absolute path regardless of how PSScriptRoot resolves
$bgSrc = [System.IO.Path]::GetFullPath($bgSrc)

if (-not (Test-Path -LiteralPath $netlogonPath -PathType Container)) {
    Stop-BadFS "NETLOGON scripts path not found at '$netlogonPath' - this must run on a domain controller (SYSVOL\sysvol\<domain>\scripts)."
}
if (-not (Test-Path -LiteralPath $bgSrc -PathType Leaf)) {
    Stop-BadFS "Wallpaper source image not found at '$bgSrc' (BadderBlood\AD_Data\Background.png)."
}

    # Copy background image into NETLOGON so the wallpaper script can reach it via UNC
    $bgNetlogon = Join-Path $netlogonPath 'Background.png'
    if (Test-Path -LiteralPath $bgNetlogon) {
        Write-Host "[=] Background.png already in NETLOGON ($bgNetlogon) - not overwritten." -ForegroundColor Gray
    } else {
        Copy-Item -LiteralPath $bgSrc -Destination $bgNetlogon -Force -ErrorAction Stop
        Write-Host "[+] Background.png copied to NETLOGON" -ForegroundColor Green
    }

    # Set-Wallpaper.ps1 - composites live session info onto the base image
    $wallpaperPs1 = Join-Path $netlogonPath 'Set-Wallpaper.ps1'
    if (Test-Path -LiteralPath $wallpaperPs1) {
        Write-Host "[=] Set-Wallpaper.ps1 already in NETLOGON ($wallpaperPs1) - not overwritten, ACL not re-applied." -ForegroundColor Gray
    } else {
        Set-Content -Path $wallpaperPs1 -Encoding UTF8 -Value @'
# Set-Wallpaper.ps1 - deployed via BadderBlood/BadFS
# Runs at logon (called from logon.bat). Composites session info onto the
# corporate wallpaper and sets it as the current user's desktop background.
# System.Drawing renders text directly onto a copy of Background.png.

# No fallbacks: any failure is written in full to the log below and the script
# exits 1. Logon scripts run hidden, so the log is where failures are visible.
$ErrorActionPreference = 'Stop'
$outDir  = "$env:APPDATA\Microsoft\Wallpaper"
$outFile = "$outDir\desktop.bmp"
$logFile = "$outDir\Set-Wallpaper.log"
New-Item -Path $outDir -ItemType Directory -Force | Out-Null

function Fail([string]$Message) {
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') ERROR [$env:COMPUTERNAME\$env:USERNAME] $Message"
    Add-Content -Path $logFile -Value $line
    [Console]::Error.WriteLine($line)
    exit 1
}

try {
    Add-Type -AssemblyName System.Drawing

    # LOGONSERVER is the DC that authenticated this logon (\\DCNAME). It is required.
    if (-not $env:LOGONSERVER) { Fail "LOGONSERVER is not set, so the NETLOGON share cannot be located." }
    $logonSrv = $env:LOGONSERVER.TrimStart('\')
    $netlogon = "\\$logonSrv\NETLOGON"
    $bgSource = "$netlogon\Background.png"
    if (-not (Test-Path $bgSource)) { Fail "Base wallpaper '$bgSource' not found." }

    # Collect session info
    $username   = $env:USERNAME
    $domain     = $env:USERDOMAIN
    $computer   = $env:COMPUTERNAME
    $dnsDomain  = $env:USERDNSDOMAIN
    # Adapters named BLACKTEAM* (e.g. BLACKTEAM-Management) are competition infrastructure,
    # not company network: their addresses never go on the wallpaper.
    $ipAddrs    = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
                   Where-Object { $_.InterfaceAlias -notmatch 'Loopback' -and $_.InterfaceAlias -notlike 'BLACKTEAM*' } |
                   Select-Object -ExpandProperty IPAddress) -join ', '
    if (-not $ipAddrs) { Fail "Get-NetIPAddress returned no IPv4 address outside loopback and BLACKTEAM* adapters (IPv4 adapters: $((Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { $_.InterfaceAlias }) -join ', '))." }

    $displayName = $username
    $title       = ''
    $dept        = ''
    # Look the user up on the authenticating DC. A failed lookup or a missing account
    # is an error. displayName/title/department are optional attributes (built-in
    # accounts such as Administrator have none), so absent ones are simply not shown.
    $root = [ADSI]"LDAP://$logonSrv/RootDSE"
    $base = $root.defaultNamingContext
    if (-not $base) { Fail "Could not read defaultNamingContext from LDAP://$logonSrv/RootDSE." }
    $searcher = New-Object DirectoryServices.DirectorySearcher(
        [ADSI]"LDAP://$logonSrv/$base",
        "(&(objectClass=user)(sAMAccountName=$username))",
        @('displayName','title','department'),
        [System.DirectoryServices.SearchScope]::Subtree
    )
    $result = $searcher.FindOne()
    if (-not $result) { Fail "No user '$username' found in '$base' on $logonSrv." }
    $p = $result.Properties
    if ($p['displayName'])  { $displayName = $p['displayName'][0] }
    if ($p['title'])        { $title       = $p['title'][0] }
    if ($p['department'])   { $dept        = $p['department'][0] }

    $lines = @(
        "User:        $displayName ($username)"
        "Domain:      $domain$(if($dnsDomain -and $dnsDomain -ne $domain){" ($dnsDomain)"})"
        "Computer:    $computer"
        "IP Address:  $ipAddrs"
    )
    if ($title) { $lines += "Title:       $title" }
    if ($dept)  { $lines += "Department:  $dept" }
    $lines += "Logon:       $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"

    $src = [System.Drawing.Image]::FromFile($bgSource)
    $bmp = New-Object System.Drawing.Bitmap($src.Width, $src.Height, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g   = [System.Drawing.Graphics]::FromImage($bmp)
    $g.DrawImage($src, 0, 0, $src.Width, $src.Height)
    $src.Dispose()

    # Semi-transparent dark panel bottom-left
    $panelH = 36 + ($lines.Count * 28)
    $panelW = 520
    $panelX = 48
    $panelY = $bmp.Height - $panelH - 48
    $panel  = New-Object System.Drawing.RectangleF($panelX, $panelY, $panelW, $panelH)
    $brush  = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(180, 0, 0, 0))
    $g.FillRectangle($brush, $panel)
    $brush.Dispose()

    # Header line
    $hFont  = New-Object System.Drawing.Font('Segoe UI', 13, [System.Drawing.FontStyle]::Bold)
    $hBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 0, 180, 255))
    $g.DrawString('Springfield Box Factory', $hFont, $hBrush,
        [System.Drawing.PointF]::new($panelX + 16, $panelY + 10))
    $hFont.Dispose(); $hBrush.Dispose()

    # Info lines
    $font  = New-Object System.Drawing.Font('Consolas', 11, [System.Drawing.FontStyle]::Regular)
    $white = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::White)
    $y = $panelY + 38
    foreach ($line in $lines) {
        $g.DrawString($line, $font, $white, [System.Drawing.PointF]::new($panelX + 16, $y))
        $y += 28
    }
    $font.Dispose(); $white.Dispose()
    $g.Dispose()

    $bmp.Save($outFile, [System.Drawing.Imaging.ImageFormat]::Bmp)
    $bmp.Dispose()

    # Apply wallpaper via registry + SystemParametersInfo
    Set-ItemProperty -Path 'HKCU:\Control Panel\Desktop' -Name Wallpaper      -Value $outFile
    Set-ItemProperty -Path 'HKCU:\Control Panel\Desktop' -Name WallpaperStyle -Value '2'
    Set-ItemProperty -Path 'HKCU:\Control Panel\Desktop' -Name TileWallpaper  -Value '0'

    Add-Type @"
using System;
using System.Runtime.InteropServices;
public class Wallpaper {
    [DllImport("user32.dll", CharSet=CharSet.Auto)]
    public static extern int SystemParametersInfo(int uAction, int uParam, string lpvParam, int fuWinIni);
}
"@
    if ([Wallpaper]::SystemParametersInfo(20, 0, $outFile, 3) -eq 0) {
        Fail "SystemParametersInfo(SPI_SETDESKWALLPAPER) returned 0 for '$outFile'."
    }

} catch {
    Fail "Set-Wallpaper failed: $($_.Exception.Message) (at line $($_.InvocationInfo.ScriptLineNumber))"
}
'@
        Write-Host "[+] Set-Wallpaper.ps1 deployed to NETLOGON" -ForegroundColor Green

        # MISCONFIG: every workstation runs this script at every logon, and
        # Domain Users can rewrite it. That is domain-wide code execution in
        # other people's sessions. NETLOGON being READABLE is normal and is
        # not a finding; being WRITABLE is.
        try {
            $wpAcl  = Get-Acl -Path $wallpaperPs1
            $wpRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                "Domain Users", "Modify", "Allow")
            $wpAcl.AddAccessRule($wpRule)
            Set-Acl -Path $wallpaperPs1 -AclObject $wpAcl
            Write-Host "[!] Domain Users granted Modify on Set-Wallpaper.ps1 (intentional misconfiguration)" -ForegroundColor Yellow
        } catch {
            Stop-BadFS "Granting 'Domain Users' Modify on '$wallpaperPs1' failed: $($_.Exception.Message)"
        }
    }

    # logon.bat - maps H: then calls the wallpaper script
    $logonBat = Join-Path $netlogonPath 'logon.bat'
    $logonContent = @'
@echo off
:: No fallbacks: every failure is appended to %LOCALAPPDATA%\BadderBlood\logon.log
:: with the exact command and exit code, and the script exits non-zero.
set "LOGDIR=%LOCALAPPDATA%\BadderBlood"
if not exist "%LOGDIR%" mkdir "%LOGDIR%"
set "LOG=%LOGDIR%\logon.log"

:: LOGONSERVER (\\DCNAME) is the DC that authenticated this logon. It is required.
if "%LOGONSERVER%"=="" (
    echo %DATE% %TIME% ERROR LOGONSERVER is not set - cannot locate NETLOGON or CorpData.>>"%LOG%"
    exit /b 1
)
set "LOGONSRV=%LOGONSERVER:~2%"

net use H: \\%LOGONSRV%\CorpData\Users\%USERNAME% /persistent:yes >>"%LOG%" 2>&1
if errorlevel 1 (
    echo %DATE% %TIME% ERROR net use H: \\%LOGONSRV%\CorpData\Users\%USERNAME% failed with exit code %ERRORLEVEL%.>>"%LOG%"
    exit /b 1
)
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "\\%LOGONSRV%\NETLOGON\Set-Wallpaper.ps1" >>"%LOG%" 2>&1
if errorlevel 1 (
    echo %DATE% %TIME% ERROR Set-Wallpaper.ps1 failed with exit code %ERRORLEVEL% - see %APPDATA%\Microsoft\Wallpaper\Set-Wallpaper.log.>>"%LOG%"
    exit /b 1
)
'@
    Set-Content -Path $logonBat -Value $logonContent -Encoding ASCII
    Write-Host "[+] logon.bat deployed to NETLOGON" -ForegroundColor Green

    # Set ScriptPath on built-in accounts excluded from the user loop (Administrator, etc.)
    # so they also get the personalised wallpaper on logon.
    foreach ($builtIn in @('Administrator')) {
        try {
            Set-ADUser -Identity $builtIn -ScriptPath 'logon.bat' -ErrorAction Stop
            Write-Host "[+] ScriptPath set on $builtIn" -ForegroundColor Green
        } catch {
            Stop-BadFS "Set-ADUser -Identity '$builtIn' -ScriptPath logon.bat failed: $($_.Exception.Message)"
        }
    }
}

Write-Host "==========================================================================" -ForegroundColor Green
Write-Host "[+] ADVANCED DATA GENERATION COMPLETE!" -ForegroundColor Green
Write-Host "    Files are located at: \\$env:COMPUTERNAME\$ShareName" -ForegroundColor Green
Write-Host "    Simulated unstructured PII, financials, and project specs generated." -ForegroundColor Green
Write-Host "==========================================================================" -ForegroundColor Green