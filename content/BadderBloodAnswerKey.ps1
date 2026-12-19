#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    BadderBlood Domain Cleanup Answer Key Generator (v3 - Modularized)
.DESCRIPTION
    Audits an Active Directory domain after BadderBlood has been run and generates
    a comprehensive answer key showing:
      - Every violation found (what's wrong)
      - WHY it's a problem (attack scenario / security principle)
      - The user's OU/department context
      - The expected clean state (what students should fix it to)
      - Severity ratings for grading

    Designed for instructors running BadderBlood (or original BadBlood)
    in a lab environment.

    This script orchestrates modular audit sections located in AnswerKey_Sections\.

.NOTES
    Run this on a Domain Controller or a machine with RSAT installed.
    Must be run as a Domain Admin or equivalent.

.PARAMETER OutputPath
    Directory for all output files. Defaults to timestamped folder.
.PARAMETER IncludeGPOAnalysis
    Include GPO registry/SYSVOL analysis (requires GroupPolicy module).
.PARAMETER IncludeGPORemediation
    Run GPO remediation in report-only mode after analysis.
.PARAMETER ApplyGPORemediation
    Actually apply GPO remediation fixes (use with caution).
.PARAMETER DeleteInsecureGPOs
    Delete known insecure GPOs entirely instead of fixing in-place.
.PARAMETER BackupGPOs
    Backup all GPOs before applying remediation.
.PARAMETER ExportCSVs
    Export detailed user/group inventory CSVs.
.PARAMETER Quiet
    Suppress status messages.

.EXAMPLE
    .\BadderBloodAnswerKey.ps1
    .\BadderBloodAnswerKey.ps1 -OutputPath "C:\AnswerKeys" -IncludeGPOAnalysis
    .\BadderBloodAnswerKey.ps1 -IncludeGPOAnalysis -IncludeGPORemediation
    .\BadderBloodAnswerKey.ps1 -IncludeGPOAnalysis -IncludeGPORemediation -ApplyGPORemediation -BackupGPOs
#>

[CmdletBinding()]
param(
    [string]$OutputPath = ".\BadderBlood_AnswerKey_$(Get-Date -Format 'yyyyMMdd_HHmmss')",
    [bool]$IncludeGPOAnalysis = $true,
    [bool]$IncludeGPORemediation = $true,
    [switch]$ApplyGPORemediation,
    [switch]$DeleteInsecureGPOs,
    [switch]$BackupGPOs,
    [switch]$ExportCSVs,
    [switch]$Quiet,
    [switch]$SkipOrgChart,
    [string]$OrgChartCompanyName = "Springfield Box Factory",
    # Department codes to emit an extra, readable chart for. A 1200-person
    # company-wide chart is a wall; the per-department ones are the usable
    # artifacts. Empty means every department found in jobtitles.csv.
    [string[]]$OrgChartDepartments = @(),
    [int]$OrgChartMaxDepth = 0,
    [switch]$OrgChartSkipOrphans
)

# ============================================================================
# DOT-SOURCE ALL MODULAR SECTIONS
# ============================================================================
# Every failure is fatal. A partial answer key that silently skipped a section
# is worse than no answer key.
$ErrorActionPreference = 'Stop'

$SectionsPath = Join-Path $PSScriptRoot "AnswerKey_Sections"

$SectionFiles = @(
    "AK_SharedConfig.ps1"
    "AK_OrgChart.ps1"
    "AK_IdentifyObjects.ps1"
    "AK_PrivilegedGroups.ps1"
    "AK_AccountSettings.ps1"
    "AK_OUDrift.ps1"
    "AK_NestedGroups.ps1"
    "AK_OUStructure.ps1"
    "AK_ACLAnalysis.ps1"
    "AK_GPOAnalysis.ps1"
    "AK_SIDHistory.ps1"
    "AK_Computers.ps1"
    "AK_RBCD.ps1"
    "AK_ShadowCredentials.ps1"
    "AK_ADCS.ps1"
    "AK_GMSA.ps1"
    "AK_ADIDNS.ps1"
    "AK_LAPSBypass.ps1"
    "AK_GPORemediation.ps1"
    "AK_ReportGeneration.ps1"
)
$missingSections = @($SectionFiles | Where-Object { -not (Test-Path -LiteralPath (Join-Path $SectionsPath $_) -PathType Leaf) })
if ($missingSections.Count -gt 0) {
    Write-Host "[!] Answer key section file(s) missing from ${SectionsPath}: $($missingSections -join ', ')" -ForegroundColor Red
    exit 1
}
foreach ($sectionFile in $SectionFiles) {
    . (Join-Path $SectionsPath $sectionFile)
}

# ============================================================================
# SETUP
# ============================================================================

Write-Host @"
===============================================================================
   BadderBlood Domain Cleanup - Answer Key Generator (v3 Modular)
   $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
===============================================================================
"@ -ForegroundColor Yellow

# Resolve to an absolute filesystem path before any AD provider changes make
# relative paths resolve under //RootDSE/ (Set-Location AD: in sub-functions).
$OutputPath = [System.IO.Path]::GetFullPath($OutputPath)
# The GPO sections read SYSVOL over \\domain\SYSVOL; with the location on AD: that UNC path goes to
# the AD provider and Test-Path says False, so they return here first.
$akFileSystemLocation = (Get-Location -PSProvider FileSystem).Path

# Create output directory
if (-not (Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

$DomainInfo = Get-ADDomain
$ForestInfo = Get-ADForest
$DomainDN   = $DomainInfo.DistinguishedName
$DomainName = $DomainInfo.DNSRoot
$SetDC      = ($DomainInfo.PDCEmulator)

Write-Status "Auditing domain: $DomainName"
Write-Status "Domain DN: $DomainDN"
Write-Status "Output directory: $OutputPath"

$AllFindings = [System.Collections.Generic.List[PSObject]]::new()

# ============================================================================
# SECTION 1: IDENTIFY ALL BADBLOOD-CREATED OBJECTS
# ============================================================================
Write-Status "SECTION 1: Identifying all BadderBlood-created objects..."

$AllUsers = Get-ADUser -Filter * -Properties Description, MemberOf, Enabled, `
    PasswordNeverExpires, PasswordNotRequired, DoesNotRequirePreAuth, `
    TrustedForDelegation, TrustedToAuthForDelegation, AdminCount, `
    SIDHistory, ServicePrincipalName, CanonicalName, WhenCreated, `
    AllowReversiblePasswordEncryption, AccountNotDelegated, `
    msDS-cloudExtensionAttribute3, `
    Title, Department, departmentNumber, Manager, DisplayName, Office, OfficePhone

$AllGroups = Get-ADGroup -Filter * -Properties Description, Members, MemberOf, CanonicalName, WhenCreated, SIDHistory, msDS-cloudExtensionAttribute3, adminDescription

$identifyResult = Invoke-AKIdentifyObjects -AllUsers $AllUsers -AllGroups $AllGroups
$BadderBloodUsers  = $identifyResult.BadderBloodUsers
$BadderBloodGroups = $identifyResult.BadderBloodGroups
$UserContextMap    = $identifyResult.UserContextMap

Write-Status "Found $($BadderBloodUsers.Count) BadderBlood-created users" "Green"
Write-Status "Found $($BadderBloodGroups.Count) BadderBlood-created security groups" "Green"

# ============================================================================
# SECTION 2: PRIVILEGED GROUP MEMBERSHIP VIOLATIONS
# ============================================================================
Write-Status "SECTION 2: Auditing privileged group memberships..."

$privResult = Invoke-AKPrivilegedGroupAudit -AllUsers $AllUsers -BadderBloodUsers $BadderBloodUsers -UserContextMap $UserContextMap
foreach ($f in @($privResult.Findings)) { $AllFindings.Add($f) }
$PrivGroupReport = $privResult.PrivGroupReport

# ============================================================================
# SECTION 3: DANGEROUS USER ACCOUNT SETTINGS
# ============================================================================
Write-Status "SECTION 3: Checking dangerous account settings..."

$acctFindings = Invoke-AKAccountSettingsAudit -AllUsers $AllUsers -BadderBloodUsers $BadderBloodUsers
foreach ($f in @($acctFindings)) { $AllFindings.Add($f) }

# ============================================================================
# SECTION 3b: OU DRIFT DETECTION
# ============================================================================
Write-Status "SECTION 3b: Checking for OU drift (users in wrong department OUs)..."

$driftFindings = Invoke-AKOUDriftAudit -DomainDN $DomainDN -SetDC $SetDC
foreach ($f in @($driftFindings)) { $AllFindings.Add($f) }

# ============================================================================
# SECTION 4: NESTED GROUP MEMBERSHIP CHAINS
# ============================================================================
Write-Status "SECTION 4: Checking for nested group privilege escalation..."

$nestedFindings = Invoke-AKNestedGroupAudit
foreach ($f in @($nestedFindings)) { $AllFindings.Add($f) }

# ============================================================================
# SECTION 5: OU STRUCTURE ANALYSIS
# ============================================================================
Write-Status "SECTION 5: Analyzing OU structure..."

$ouFindings = Invoke-AKOUStructureAudit -BadderBloodUsers $BadderBloodUsers
foreach ($f in @($ouFindings)) { $AllFindings.Add($f) }

# ============================================================================
# SECTION 6: ACL / DELEGATION ANALYSIS
# ============================================================================
Write-Status "SECTION 6: Analyzing ACL delegations on OUs and objects..."

$AllOUs = Get-ADOrganizationalUnit -Filter * -Properties DistinguishedName
$aclFindings = Invoke-AKACLAudit -DomainDN $DomainDN -AllOUs $AllOUs -AllUsers $AllUsers -AllGroups $AllGroups -BadderBloodUsers $BadderBloodUsers -BadderBloodGroups $BadderBloodGroups
foreach ($f in @($aclFindings)) { $AllFindings.Add($f) }

# ============================================================================
# SECTION 7: GPO ANALYSIS (Optional)
# ============================================================================
if ($IncludeGPOAnalysis) {
    Write-Status "SECTION 7: Running comprehensive GPO analysis..."
    Set-Location -LiteralPath $akFileSystemLocation

    $gpoFindings = Invoke-AKGPOAudit -DomainDN $DomainDN -DomainDNS $DomainName -BadderBloodUsers $BadderBloodUsers -BadderBloodGroups $BadderBloodGroups
    foreach ($f in @($gpoFindings)) { $AllFindings.Add($f) }
} else {
    Write-Status "SECTION 7: GPO analysis skipped (use -IncludeGPOAnalysis to enable)" "Gray"
}

# ============================================================================
# SECTION 7b: SID HISTORY ON GROUPS
# ============================================================================
Write-Status "SECTION 7b: Checking SID History on groups..."

$sidFindings = Invoke-AKSIDHistoryAudit
foreach ($f in @($sidFindings)) { $AllFindings.Add($f) }

# ============================================================================
# SECTION 8: COMPUTER OBJECT ANALYSIS
# ============================================================================
Write-Status "SECTION 8: Analyzing computer objects..."

$compResult = Invoke-AKComputerAudit -BadderBloodGroups $BadderBloodGroups
foreach ($f in @($compResult.Findings)) { $AllFindings.Add($f) }
$Computers = $compResult.Computers

# ============================================================================
# SECTION 9: RBCD MISCONFIGURATION DETECTION
# ============================================================================
Write-Status "SECTION 9: Checking for RBCD misconfigurations..."

$rbcdResult = Invoke-AKRBCDAudit
foreach ($f in @($rbcdResult.Findings)) { $AllFindings.Add($f) }
$AllComputers = $rbcdResult.AllComputers

# ============================================================================
# SECTION 10: SHADOW CREDENTIALS DETECTION
# ============================================================================
Write-Status "SECTION 10: Checking for Shadow Credentials ACLs..."

$shadowFindings = Invoke-AKShadowCredentialsAudit -AllUsers $AllUsers
foreach ($f in @($shadowFindings)) { $AllFindings.Add($f) }

# ============================================================================
# SECTION 11: ADCS MISCONFIGURATION DETECTION
# ============================================================================
Write-Status "SECTION 11: Checking ADCS certificate template misconfigurations..."

$adcsFindings = Invoke-AKADCSAudit -BadderBloodUsers $BadderBloodUsers -BadderBloodGroups $BadderBloodGroups
foreach ($f in @($adcsFindings)) { $AllFindings.Add($f) }

# ============================================================================
# SECTION 12: gMSA MISCONFIGURATION DETECTION
# ============================================================================
Write-Status "SECTION 12: Checking gMSA misconfigurations..."

$gmsaFindings = Invoke-AKGMSAAudit
foreach ($f in @($gmsaFindings)) { $AllFindings.Add($f) }

# ============================================================================
# SECTION 13: ADIDNS MISCONFIGURATION DETECTION
# ============================================================================
Write-Status "SECTION 13: Checking ADIDNS misconfigurations..."

$adidnsFindings = Invoke-AKADIDNSAudit -DomainDN $DomainDN -DomainDNS $DomainName -BadderBloodUsers $BadderBloodUsers -BadderBloodGroups $BadderBloodGroups
foreach ($f in @($adidnsFindings)) { $AllFindings.Add($f) }

# ============================================================================
# SECTION 14: LAPS BYPASS DETECTION
# ============================================================================
Write-Status "SECTION 14: Checking for LAPS bypass opportunities..."

$lapsFindings = Invoke-AKLAPSBypassAudit -DomainDN $DomainDN -AllComputers $AllComputers -BadderBloodUsers $BadderBloodUsers -BadderBloodGroups $BadderBloodGroups
foreach ($f in @($lapsFindings)) { $AllFindings.Add($f) }

# ============================================================================
# GPO REMEDIATION (Optional)
# ============================================================================
if ($IncludeGPORemediation) {
    Write-Status "Running GPO Remediation..."
    Set-Location -LiteralPath $akFileSystemLocation

    $remResult = Invoke-AKGPORemediation `
        -Apply:$ApplyGPORemediation `
        -DeleteInsecureGPOs:$DeleteInsecureGPOs `
        -BackupFirst:$BackupGPOs `
        -OutputPath $OutputPath `
        -DomainDN $DomainDN `
        -DomainDNS $DomainName
}

# ============================================================================
# ORG CHART ARTIFACTS
# ============================================================================
# Produces artifacts rather than findings, so it runs after the audit and
# contributes nothing to $AllFindings.
if (-not $SkipOrgChart) {
    Write-Status "Generating org charts from the users already queried..."

    # Company-wide chart.
    $orgChartFile = New-AKOrgChart `
        -Users $AllUsers `
        -OutputFile (Join-Path $OutputPath "OrgChart_Company.drawio") `
        -CompanyName $OrgChartCompanyName `
        -MaxDepth $OrgChartMaxDepth `
        -SkipOrphans:$OrgChartSkipOrphans
    Write-Status "  Org chart: $(Split-Path $orgChartFile -Leaf)" "Green"

    # Per-department charts. The company-wide one is too dense to read at
    # 1200 people; these are the ones an instructor actually opens.
    $chartDepts = $OrgChartDepartments
    if (-not $chartDepts -or $chartDepts.Count -eq 0) {
        $chartDepts = @($AllUsers |
            Where-Object { $_.departmentNumber } |
            Select-Object -ExpandProperty departmentNumber -Unique |
            Sort-Object)
    }

    foreach ($dept in $chartDepts) {
        $deptFile = New-AKOrgChart `
            -Users $AllUsers `
            -OutputFile (Join-Path $OutputPath "OrgChart_$dept.drawio") `
            -Department $dept `
            -CompanyName $OrgChartCompanyName `
            -MaxDepth $OrgChartMaxDepth `
            -SkipOrphans:$OrgChartSkipOrphans
        Write-Status "  Org chart: $(Split-Path $deptFile -Leaf)" "Green"
    }
}

# ============================================================================
# GENERATE REPORTS
# ============================================================================
Invoke-AKReportGeneration `
    -AllFindings $AllFindings `
    -PrivGroupReport $PrivGroupReport `
    -BadderBloodUsers $BadderBloodUsers `
    -BadderBloodGroups $BadderBloodGroups `
    -Computers $Computers `
    -AllComputers $AllComputers `
    -DomainName $DomainName `
    -DomainDN $DomainDN `
    -OutputPath $OutputPath `
    -ExportCSVs:$ExportCSVs
