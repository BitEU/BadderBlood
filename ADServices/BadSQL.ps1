<#
.SYNOPSIS
    Deployment script for the Springfield Box Factory SQL environment.
    Integrates into BadderBlood to provide a target-rich, misconfigured SQL Server environment.

.DESCRIPTION
    This script performs a full deployment of a misconfigured SQL Server instance themed to
    "Springfield Box Factory" - the same company whose AD, web, and file infrastructure was
    already compromised by BadderBlood, BadIIS, and BadFS.

    ALL sensitive content is generated DYNAMICALLY from the live Active Directory environment
    that BadderBlood created. Database names, logins, linked servers, and stored procedure
    comments reference real domain objects.

    Features:
    1. Installs SQL Server Express (downloads if not present) or uses existing SQL instance.
    2. Creates themed databases: NailInventoryDB, TimesheetLegacy, BoxArchive2019, HRConfidential.
    3. Populates databases with realistic data pulled from live AD.
    4. INTENTIONAL MISCONFIGURATIONS (each is explicitly flagged):
       - SQL Server Browser service enabled (instance enumeration via UDP 1434).
       - sa account re-enabled with a weak password.
       - xp_cmdshell enabled (OS command execution from SQL).
       - Overly permissive PUBLIC role grants on sensitive tables.
       - db_owner granted to a domain service account (svc_sql).
       - Linked server configured with saved credentials.
       - Stored procedures with EXECUTE AS OWNER (privilege escalation).
       - Mixed-mode authentication enabled (SQL + Windows auth).
       - SQL Agent jobs that run as high-privileged accounts.
       - Hardcoded credentials in stored procedure comments.
       - TRUSTWORTHY database property set (privilege escalation path).
       - Weak SQL logins matching the domain's weak password list.

.NOTES
    Author: BadderBlood Integration Script
    Context: Educational / CTF / Active Directory Lab Environment

    IMPORTANT: Run AFTER Invoke-BadderBlood.ps1 so AD objects exist to query.
    IMPORTANT: Run BadFS.ps1 and BadIIS.ps1 FIRST, on this same host. BadSQL reads
               C:\content\employee_master.csv, the BadFS roster/perf reviews under
               C:\CorpShares and BadIIS's web_config_backup.xml, and deploys its web
               apps into C:\inetpub\SpringfieldBoxFactory. Any of these missing is a
               hard failure - nothing is guessed or substituted.

    Attack paths created:
    - xp_cmdshell -> OS command execution as SQL service account
    - Linked server -> lateral movement to additional SQL instances
    - TRUSTWORTHY + db_owner -> privilege escalation to sysadmin
    - Weak sa password -> direct sysadmin access
    - Kerberoastable svc_sql SPN -> offline hash cracking -> sysadmin
    - PUBLIC grants -> unauthorized data access (HRConfidential tables)
#>

#Requires -RunAsAdministrator

param (
    [string]$SqlInstance      = "localhost\BADSQL",
    [string]$SqlAdminUser     = "sa",
    [string]$SqlAdminPassword = "Sp1ngf!eld_SQL_$(Get-Date -Format 'yyyy')#",
    [switch]$SkipInstall,
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"

# ==============================================================================
# 1. LOGGING & SETUP FUNCTIONS
# ==============================================================================

function Write-Log {
    param (
        [string]$Message,
        [string]$Level = "INFO"
    )
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $formattedMessage = "[$timestamp] [$Level] $Message"

    switch ($Level) {
        "INFO"    { Write-Host $formattedMessage -ForegroundColor Cyan }
        "SUCCESS" { Write-Host $formattedMessage -ForegroundColor Green }
        "WARNING" { Write-Host $formattedMessage -ForegroundColor Yellow }
        "ERROR"   { Write-Host $formattedMessage -ForegroundColor Red }
        "VULN"    { Write-Host ">>> [INTENTIONAL MISCONFIG] $Message" -ForegroundColor Magenta }
        Default   { Write-Host $formattedMessage }
    }
}

Write-Log "=================================================================" "INFO"
Write-Log "  Springfield Box Factory - SQL Environment Deployment" "INFO"
Write-Log "  BadSQL.ps1 | Educational / CTF / Lab Use Only" "WARNING"
Write-Log "=================================================================" "INFO"

# ==============================================================================
# 3. QUERY ACTIVE DIRECTORY FOR DYNAMIC CONTENT
# ==============================================================================

Write-Log "Querying Active Directory to generate dynamic SQL content..." "INFO"

# Every value below comes from live AD. There is no "standalone mode": if AD
# cannot be queried, or a required object is missing, the script stops here.
try {
    $Domain       = Get-ADDomain -ErrorAction Stop
    $DomainDNS    = $Domain.DNSRoot
    $DomainDN     = $Domain.DistinguishedName
    $DomainNB     = $Domain.NetBIOSName
    $PDC          = $Domain.PDCEmulator

    $AllDCs = @(Get-ADDomainController -Filter * -ErrorAction Stop | Sort-Object Name)

    $AllComputers = Get-ADComputer -Filter * -Properties OperatingSystem,Description,IPv4Address -ErrorAction Stop
    $Servers = @($AllComputers | Where-Object { $_.OperatingSystem -like '*Server*' } | Select-Object -First 15)

    # Fetch ALL enabled AD users with Manager relationships (same pattern as BadFS Section 0)
    # Manager + DistinguishedName are needed for org hierarchy in HR tables
    $AllEnabledADUsers = @(Get-ADUser -Filter { Enabled -eq $true } -Properties DisplayName,Department,Title,Office,EmailAddress,Manager,DistinguishedName,employeeType -ErrorAction Stop |
               Where-Object { $_.SamAccountName -notmatch "Administrator|Guest|krbtgt" })

    $LeadershipTitles = @('Chief Executive Officer','Chief Operating Officer','Chief Financial Officer',
        'Chief Information Security Officer','Chief Information Officer',
        'VP of Information Technology','VP of Information Security','IT Director')
    $LeadershipUsers = @()
    foreach ($ltitle in $LeadershipTitles) {
        $found = Get-ADUser -Filter { Title -eq $ltitle } -Properties DisplayName,Title,Department -ErrorAction Stop | Select-Object -First 1
        if ($found) { $LeadershipUsers += $found }
    }
} catch {
    Write-Log "Active Directory query failed: $($_.Exception.Message)" "ERROR"
    Write-Log "BadSQL builds all of its content from live AD and must run on a domain-joined host with the ActiveDirectory module, AFTER Invoke-BadderBlood.ps1." "ERROR"
    exit 1
}

$ITDirector = $LeadershipUsers | Where-Object { $_.Title -eq 'IT Director' } | Select-Object -First 1
if (-not $ITDirector -or -not $ITDirector.DisplayName) {
    Write-Log "No enabled AD user with Title 'IT Director' and a DisplayName found (Get-ADUser -Filter { Title -eq 'IT Director' }). BadderBlood\AD_Data\jobtitles.csv lists this title; check that Invoke-BadderBlood.ps1 created it." "ERROR"
    exit 1
}
$ITDirectorName = $ITDirector.DisplayName
$CFO = $LeadershipUsers | Where-Object { $_.Title -eq 'Chief Financial Officer' } | Select-Object -First 1
if (-not $CFO -or -not $CFO.DisplayName) {
    Write-Log "No enabled AD user with Title 'Chief Financial Officer' and a DisplayName found (Get-ADUser -Filter { Title -eq 'Chief Financial Officer' }). BadderBlood\AD_Data\jobtitles.csv lists this title; check that Invoke-BadderBlood.ps1 created it." "ERROR"
    exit 1
}
$CFOName = $CFO.DisplayName

if ($Servers.Count -eq 0 -or -not $Servers[0].DNSHostName) {
    Write-Log "No AD computer with OperatingSystem like '*Server*' and a DNSHostName found (Get-ADComputer -Filter * -Properties OperatingSystem). Even the DC should match - check the computer objects in $DomainDN." "ERROR"
    exit 1
}

Write-Log "AD query complete. Domain: $DomainDNS | DCs: $($AllDCs.Count) | Enabled users loaded: $($AllEnabledADUsers.Count)" "SUCCESS"

$ThisYear = Get-Date -Format "yyyy"
$SqlServer = $Servers[0].DNSHostName
$SqlServerShort = $SqlServer.Split('.')[0]

# Weak passwords that match BadIIS / BadFS theme (same set used in BadIIS legacy_backups)
$WeakPasswords = @(
    "Password1","Welcome1","Summer${ThisYear}!","Spring${ThisYear}!","January${ThisYear}!",
    "Company1!","Changeme1","Factory1!","Nails${ThisYear}!","BoxMaker1",
    "Springfield1","Cardboard!1","Welcome${ThisYear}!","Sql${ThisYear}!","Admin${ThisYear}!"
)

# ---- EMPLOYEE MASTER RECORD -------------------------------------------------
# One salary per person. Written by CreateUsers.ps1 before AD was populated,
# and read here so the SQL tables agree with the file share rather than being
# reverse engineered out of performance review prose. It is REQUIRED: there is
# no level-based estimate for anybody missing from it.
$EmployeeBySam  = @{}
$MasterCsvPath = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\content\employee_master.csv"))
if (-not (Test-Path -LiteralPath $MasterCsvPath -PathType Leaf)) {
    Write-Log "Employee master record not found at $MasterCsvPath. It is written by Invoke-BadderBlood.ps1 (New-EmployeeMasterSet, BadderBlood\AD_Users_Create\CreateUsers.ps1) into the 'content' folder next to ADServices (C:\content on a deployed lab). Run Invoke-BadderBlood.ps1 first." "ERROR"
    exit 1
}
try {
    $EmployeeMaster = @(Import-Csv -LiteralPath $MasterCsvPath -ErrorAction Stop)
} catch {
    Write-Log "Could not parse employee master record $MasterCsvPath : $($_.Exception.Message)" "ERROR"
    exit 1
}
if ($EmployeeMaster.Count -eq 0) {
    Write-Log "Employee master record $MasterCsvPath contains no rows." "ERROR"
    exit 1
}
$RequiredMasterColumns = @('SamAccountName','BaseSalary','HourlyRate','BonusPct','HireDate','LastReviewDate',
    'SSN','DateOfBirth','BackgroundCheckDate','BackgroundCheckResult','WrittenWarnings','OnPIP')
$masterColumns = @($EmployeeMaster[0].PSObject.Properties.Name)
$missingColumns = @($RequiredMasterColumns | Where-Object { $masterColumns -notcontains $_ })
if ($missingColumns.Count -gt 0) {
    Write-Log "Employee master record $MasterCsvPath is missing required column(s): $($missingColumns -join ', '). Columns present: $($masterColumns -join ', ')" "ERROR"
    exit 1
}
foreach ($emp in $EmployeeMaster) {
    if (-not $emp.SamAccountName) {
        Write-Log "Employee master record $MasterCsvPath has a row with an empty SamAccountName (EmployeeID '$($emp.EmployeeID)')." "ERROR"
        exit 1
    }
    $EmployeeBySam[$emp.SamAccountName] = $emp
}
Write-Log "Loaded employee master record: $($EmployeeMaster.Count) people from $MasterCsvPath" "SUCCESS"

# ---- WHO GOES INTO THE HR / TIMESHEET TABLES ---------------------------------
# Employees (employeeType = 'Employee', set by CreateUsers.ps1 New-ADUserFromRecord)
# must each have a master record - one missing is a data integrity failure.
# Every other enabled account (service accounts, BlackTeam, etc.) is not an
# employee, has no salary, and is deliberately left out of the HR tables.
$ADUsers = @($AllEnabledADUsers | Where-Object { $_.employeeType -eq 'Employee' })
$nonEmployeeAccounts = @($AllEnabledADUsers | Where-Object { $_.employeeType -ne 'Employee' })
if ($ADUsers.Count -eq 0) {
    Write-Log "No enabled AD users with employeeType 'Employee' found in $DomainDN (of $($AllEnabledADUsers.Count) enabled users). CreateUsers.ps1 New-ADUserFromRecord sets this attribute; run Invoke-BadderBlood.ps1 first." "ERROR"
    exit 1
}
$employeesWithoutMaster = @($ADUsers | Where-Object { -not $EmployeeBySam.ContainsKey($_.SamAccountName) })
if ($employeesWithoutMaster.Count -gt 0) {
    $sample = ($employeesWithoutMaster | Select-Object -First 10 | ForEach-Object { $_.SamAccountName }) -join ', '
    Write-Log "$($employeesWithoutMaster.Count) AD employee(s) (employeeType 'Employee') have no row in $MasterCsvPath, e.g.: $sample. AD and the master record are out of sync - rebuild with Invoke-BadderBlood.ps1." "ERROR"
    exit 1
}
foreach ($u in $ADUsers) {
    $missingAttrs = @()
    if (-not $u.DisplayName) { $missingAttrs += 'DisplayName' }
    if (-not $u.Department)  { $missingAttrs += 'Department' }
    if (-not $u.Title)       { $missingAttrs += 'Title' }
    if ($missingAttrs.Count -gt 0) {
        Write-Log "AD employee '$($u.SamAccountName)' ($($u.DistinguishedName)) is missing required attribute(s): $($missingAttrs -join ', '). CreateUsers.ps1 New-ADUserFromRecord sets these from $MasterCsvPath." "ERROR"
        exit 1
    }
}
Write-Log "HR/timesheet population: $($ADUsers.Count) AD employees. Excluded $($nonEmployeeAccounts.Count) enabled non-employee accounts (employeeType not 'Employee': service accounts, BlackTeam, etc.) - they have no master record and no salary." "INFO"

# ==============================================================================
# 3B. CROSS-REFERENCE BADFS CORPSHARES DATA
# ==============================================================================
# BadFS generates a compensation CSV at C:\CorpShares\Public_Company_Data\ and
# performance reviews in C:\CorpShares\Users\{sam}\. Both are REQUIRED: BadFS
# must have run on this host first, so SQL tables can cite the SAME data that is
# sitting on the file share.

Write-Log "Reading BadFS (CorpShares) data to cross-reference..." "INFO"

$CorpSharesPath = "C:\CorpShares"
if (-not (Test-Path -LiteralPath $CorpSharesPath -PathType Container)) {
    Write-Log "BadFS share root $CorpSharesPath not found. Run ADServices\BadFS.ps1 (default -BaseSharePath C:\CorpShares) on this host before BadSQL.ps1." "ERROR"
    exit 1
}

# BadFS's public compensation roster (BadFS.ps1: `$PublicRosterPath)
$BadFSCompensationCSV = "$CorpSharesPath\Public_Company_Data\GLOBAL_ROSTER_WITH_COMPENSATION_DO_NOT_SHARE.csv"
if (-not (Test-Path -LiteralPath $BadFSCompensationCSV -PathType Leaf)) {
    Write-Log "BadFS compensation roster not found at $BadFSCompensationCSV. BadFS.ps1 writes it (`$PublicRosterPath); re-run BadFS.ps1." "ERROR"
    exit 1
}
try {
    $BadFSCompensationData = @(Import-Csv -LiteralPath $BadFSCompensationCSV -ErrorAction Stop)
} catch {
    Write-Log "Could not parse BadFS compensation roster $BadFSCompensationCSV : $($_.Exception.Message)" "ERROR"
    exit 1
}
if ($BadFSCompensationData.Count -eq 0) {
    Write-Log "BadFS compensation roster $BadFSCompensationCSV contains no rows." "ERROR"
    exit 1
}
Write-Log "Loaded BadFS compensation data from $BadFSCompensationCSV ($($BadFSCompensationData.Count) records)" "SUCCESS"

# BadFS performance reviews, indexed only so salary rows can cite where the
# matching document lives on the share.
$BadFSPerfReviews = @()
$perfReviewFiles = @(Get-ChildItem -LiteralPath $CorpSharesPath -Filter "PerfReview_*CONFIDENTIAL*" -Recurse -File -ErrorAction Stop | Select-Object -First 50)
if ($perfReviewFiles.Count -eq 0) {
    Write-Log "No BadFS performance reviews (PerfReview_*CONFIDENTIAL*) found under $CorpSharesPath. BadFS.ps1 generates them in each user's home folder; re-run BadFS.ps1." "ERROR"
    exit 1
}
foreach ($prf in $perfReviewFiles) {
    try {
        $content = Get-Content -LiteralPath $prf.FullName -Raw -ErrorAction Stop
    } catch {
        Write-Log "Could not read BadFS performance review $($prf.FullName): $($_.Exception.Message)" "ERROR"
        exit 1
    }
    # Field labels written by BadFS.ps1 New-PerformanceReviewContent
    if ($content -notmatch 'Employee Name:\s*(.+)') {
        Write-Log "BadFS performance review $($prf.FullName) has no 'Employee Name:' line - the BadFS review format changed or the file is corrupt." "ERROR"
        exit 1
    }
    $empName = $Matches[1].Trim()
    if ($content -notmatch 'PERFORMANCE RATING:\s*(\d)') {
        Write-Log "BadFS performance review $($prf.FullName) has no 'PERFORMANCE RATING: <n>' line - the BadFS review format changed or the file is corrupt." "ERROR"
        exit 1
    }
    $empRating = [int]$Matches[1]
    $BadFSPerfReviews += @{
        Name = $empName; Rating = $empRating
        FilePath = $prf.FullName
    }
}
Write-Log "Loaded $($BadFSPerfReviews.Count) performance reviews from BadFS CorpShares" "SUCCESS"

# ==============================================================================
# 3C. CROSS-REFERENCE BADIIS GENERATED ARTIFACTS
# ==============================================================================

Write-Log "Reading BadIIS artifacts to ensure credential consistency..." "INFO"

$IISSitePath = "C:\inetpub\SpringfieldBoxFactory"
$BadIISCredentials = @{}

# Parse the web_config_backup.xml from BadIIS so SQL uses the exact same
# credentials an attacker finds in the IIS backup. REQUIRED: BadIIS must run first.
$webConfigPath = "$IISSitePath\legacy_backups\web_config_backup.xml"
if (-not (Test-Path -LiteralPath $webConfigPath -PathType Leaf)) {
    Write-Log "BadIIS web_config_backup.xml not found at $webConfigPath. Run ADServices\BadIIS.ps1 on this host before BadSQL.ps1." "ERROR"
    exit 1
}
$webConfigContent = Get-Content -LiteralPath $webConfigPath -Raw -ErrorAction Stop
# Extract credentials from connection strings that BadIIS generated
$connStringMatches = [regex]::Matches($webConfigContent, 'User Id=([^;]+);Password=([^;]+);')
foreach ($m in $connStringMatches) {
    $BadIISCredentials[$m.Groups[1].Value] = $m.Groups[2].Value
}
foreach ($requiredCred in @('svc_webadmin','db_readonly')) {
    if (-not $BadIISCredentials.ContainsKey($requiredCred) -or -not $BadIISCredentials[$requiredCred]) {
        Write-Log "No 'User Id=$requiredCred;Password=...;' connection string found in $webConfigPath (found users: $(@($BadIISCredentials.Keys) -join ', ')). BadIIS.ps1 writes these connection strings; the file is stale or the BadIIS format changed." "ERROR"
        exit 1
    }
}
Write-Log "Extracted $($BadIISCredentials.Count) credential pairs from BadIIS config for exact reuse" "SUCCESS"

# Read BadIIS's service_accounts.csv if present (it lists Kerberoastable accounts)
$svcAccountsCsvPath = "$IISSitePath\it_docs\passwords\service_accounts.csv"
if (Test-Path $svcAccountsCsvPath) {
    Write-Log "Found BadIIS service_accounts.csv - will ensure SQL logins match" "SUCCESS"
}

# ==============================================================================
# 4. SQL SERVER INSTALLATION (Express)
# ==============================================================================

function Test-ServiceExists {
    # Explicit, non-erroring existence test (no -ErrorAction SilentlyContinue).
    param([string]$Name)
    # An absent service returns no instance; a real WMI failure still throws.
    $escaped = $Name -replace "'", "\'"
    return [bool](@(Get-CimInstance -ClassName Win32_Service -Filter "Name='$escaped'" -ErrorAction Stop).Count)
}

# The instance named by -SqlInstance decides everything: its service name, and
# its registry instance ID. No other instance is ever substituted for it.
if ($SqlInstance -like '*\*') {
    $SqlInstanceName = $SqlInstance.Split('\')[1]
    $sqlSvcName = "MSSQL`$$SqlInstanceName"
} else {
    $SqlInstanceName = 'MSSQLSERVER'
    $sqlSvcName = 'MSSQLSERVER'
}

if (-not $SkipInstall) {
    Write-Log "Checking for SQL Server instance '$SqlInstance' (service $sqlSvcName)..." "INFO"

    $sqlServicePresent = Test-ServiceExists -Name $sqlSvcName
    if ($sqlServicePresent) {
        Write-Log "Found existing SQL Server instance '$SqlInstance' (service $sqlSvcName) - not reinstalling." "SUCCESS"
    } elseif ($SqlInstanceName -ne 'BADSQL') {
        Write-Log "SQL Server service '$sqlSvcName' for -SqlInstance '$SqlInstance' does not exist, and this script only installs the BADSQL named instance. Install that instance yourself, or run with the default -SqlInstance localhost\BADSQL." "ERROR"
        exit 1
    }

    if (-not $sqlServicePresent) {
        Write-Log "No SQL Server instance found. Downloading and installing SQL Server Express..." "WARNING"
        $installerUrl  = "https://go.microsoft.com/fwlink/p/?linkid=2216019&clcid=0x409&culture=en-us&country=us"
        $installerPath = "$env:TEMP\SqlServerExpress_Installer.exe"
        $extractPath   = "$env:TEMP\SqlExpressMedia"

        Write-Log "Downloading SQL Server Express installer..." "INFO"
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $installerUrl -OutFile $installerPath -UseBasicParsing
        } catch {
            Write-Log "Download failed: $_" "ERROR"
            Write-Log "Please download SQL Server Express manually and re-run with -SkipInstall if already installed." "WARNING"
            exit 1
        }

        Write-Log "Downloading full SQL Express media..." "INFO"
        $dlProc = Start-Process -FilePath $installerPath -ArgumentList "/ACTION=Download /MediaPath=$extractPath /MediaType=Core /Quiet" -Wait -NoNewWindow -PassThru

        if (-not (Test-Path -LiteralPath $extractPath -PathType Container)) {
            Write-Log "SQL Express media download did not create $extractPath (bootstrapper $installerPath exit code $($dlProc.ExitCode))." "ERROR"
            exit 1
        }
        $sfxExe = Get-ChildItem -LiteralPath $extractPath -Filter "SQLEXPR*.exe" -Recurse -ErrorAction Stop | Select-Object -First 1
        if (-not $sfxExe) {
            Write-Log "Could not find SQL Express package (SQLEXPR*.exe) in $extractPath (bootstrapper $installerPath exit code $($dlProc.ExitCode))." "ERROR"
            exit 1
        }

        # SQLEXPR*.exe is a self-extractor. Without its own /Q /X: switches it pops a
        # "Choose Directory For Extracted Files" dialog, which hangs forever in a
        # non-interactive session (SSH, scheduled task). Extract silently, then run setup.exe.
        $setupDir = Join-Path $extractPath "Setup"
        Write-Log "Extracting SQL Express media to $setupDir..." "INFO"
        $sfxProc = Start-Process -FilePath $sfxExe.FullName -ArgumentList "/Q /X:`"$setupDir`"" -Wait -NoNewWindow -PassThru
        $setupExePath = Join-Path $setupDir "setup.exe"
        if (-not (Test-Path -LiteralPath $setupExePath -PathType Leaf)) {
            Write-Log "Extraction failed: setup.exe not found in $setupDir ($($sfxExe.FullName) exit code $($sfxProc.ExitCode))" "ERROR"
            exit 1
        }
        $setupExe = Get-Item -LiteralPath $setupExePath -ErrorAction Stop

        Write-Log "Installing SQL Server Express (instance: BADSQL)..." "INFO"
        $installArgs = @(
            "/ACTION=Install",
            "/FEATURES=SQLEngine,Tools",
            "/INSTANCENAME=BADSQL",
            "/SQLSVCACCOUNT=`"NT AUTHORITY\Network Service`"",
            "/SQLSYSADMINACCOUNTS=`"BUILTIN\Administrators`"",
            "/SECURITYMODE=SQL",
            "/SAPWD=`"$SqlAdminPassword`"",   # MISCONFIG: SQL mixed mode with known sa password
            "/TCPENABLED=1",
            "/BROWSERSVCSTARTUPTYPE=Automatic", # MISCONFIG: SQL Browser enabled - instance enumeration
            "/IACCEPTSQLSERVERLICENSETERMS",
            "/UPDATEENABLED=False",             # update search uses the WU API, which denies remote (SSH/WinRM) sessions
            "/QUIET",
            "/INDICATEPROGRESS"
        )
        $setupProc = Start-Process -FilePath $setupExe.FullName -ArgumentList $installArgs -Wait -NoNewWindow -PassThru
        if ($setupProc.ExitCode -ne 0) {
            Write-Log "SQL Server setup failed (exit code $($setupProc.ExitCode)). See C:\Program Files\Microsoft SQL Server\*\Setup Bootstrap\Log\Summary.txt" "ERROR"
            exit 1
        }
        Write-Log "SQL Server Express installed." "SUCCESS"
    }
} else {
    Write-Log "Skipping SQL Server installation (-SkipInstall specified)." "INFO"
}

# Ensure SQL Server service is running
if (-not (Test-ServiceExists -Name $sqlSvcName)) {
    Write-Log "SQL Server service '$sqlSvcName' for instance '$SqlInstance' does not exist. Install it (re-run without -SkipInstall) or pass the correct -SqlInstance." "ERROR"
    exit 1
}
$sqlSvc = Get-Service -Name $sqlSvcName -ErrorAction Stop
if ($sqlSvc.Status -ne 'Running') {
    Write-Log "Starting SQL Server service ($sqlSvcName)..." "INFO"
    Start-Service -Name $sqlSvcName -ErrorAction Stop
    Start-Sleep -Seconds 5
}

# Enable SQL Browser for instance enumeration
Write-Log "Applying Misconfig: Enabling SQL Server Browser (UDP 1434 enumeration)" "VULN"
if (-not (Test-ServiceExists -Name 'SQLBrowser')) {
    Write-Log "SQL Server Browser service 'SQLBrowser' does not exist, so the UDP 1434 enumeration misconfig cannot be applied. SQL setup installs it (/BROWSERSVCSTARTUPTYPE=Automatic); check the SQL setup log under C:\Program Files\Microsoft SQL Server\*\Setup Bootstrap\Log\." "ERROR"
    exit 1
}
Set-Service -Name 'SQLBrowser' -StartupType Automatic -ErrorAction Stop
Start-Service -Name 'SQLBrowser' -ErrorAction Stop

# Enable TCP/IP via registry (SQL Express defaults to named pipes only).
# The instance ID (e.g. MSSQL16.BADSQL) is read from SQL Server's own instance
# map rather than guessed from a list of version numbers.
Write-Log "Enabling TCP/IP protocol on SQL instance..." "INFO"
$instanceMapPath = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL"
if (-not (Test-Path -LiteralPath $instanceMapPath)) {
    Write-Log "SQL Server instance map $instanceMapPath not found - SQL Server does not appear to be installed correctly." "ERROR"
    exit 1
}
$instanceMap = Get-ItemProperty -LiteralPath $instanceMapPath -ErrorAction Stop
if (-not ($instanceMap.PSObject.Properties.Name -contains $SqlInstanceName) -or -not $instanceMap.$SqlInstanceName) {
    Write-Log "Instance '$SqlInstanceName' is not listed under $instanceMapPath (values present: $(($instanceMap.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name }) -join ', '))." "ERROR"
    exit 1
}
$sqlInstanceId = $instanceMap.$SqlInstanceName
$tcpRegPath = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$sqlInstanceId\MSSQLServer\SuperSocketNetLib\Tcp"
if (-not (Test-Path -LiteralPath $tcpRegPath)) {
    Write-Log "TCP protocol registry key $tcpRegPath not found for instance '$SqlInstanceName' (ID $sqlInstanceId)." "ERROR"
    exit 1
}
Set-ItemProperty -LiteralPath $tcpRegPath -Name "Enabled" -Value 1 -ErrorAction Stop
# A named instance (Express) listens on a DYNAMIC port by default, which the TCP 1433 firewall rule
# below would not cover: pin it to 1433 on all addresses (IPAll), as the documentation here promises.
Set-ItemProperty -LiteralPath "$tcpRegPath\IPAll" -Name "TcpDynamicPorts" -Value "" -ErrorAction Stop
Set-ItemProperty -LiteralPath "$tcpRegPath\IPAll" -Name "TcpPort" -Value "1433" -ErrorAction Stop

# Open firewall for SQL
Write-Log "Opening firewall port 1433 (SQL) and 1434 (SQL Browser)..." "INFO"
$fwOut = netsh advfirewall firewall add rule name="BadSQL - SQL Server" dir=in action=allow protocol=TCP localport=1433
if ($LASTEXITCODE -ne 0) {
    Write-Log "netsh failed to add firewall rule 'BadSQL - SQL Server' (TCP 1433), exit code $LASTEXITCODE : $fwOut" "ERROR"
    exit 1
}
$fwOut = netsh advfirewall firewall add rule name="BadSQL - SQL Browser" dir=in action=allow protocol=UDP localport=1434
if ($LASTEXITCODE -ne 0) {
    Write-Log "netsh failed to add firewall rule 'BadSQL - SQL Browser' (UDP 1434), exit code $LASTEXITCODE : $fwOut" "ERROR"
    exit 1
}

# Restart SQL so TCP/IP takes effect
Restart-Service -Name $sqlSvcName -Force -ErrorAction Stop
$tcpDeadline = (Get-Date).AddSeconds(90)
while (-not (Get-NetTCPConnection -LocalPort 1433 -State Listen -ErrorAction SilentlyContinue)) {
    if ((Get-Date) -gt $tcpDeadline) {
        Write-Log "SQL Server ($sqlSvcName) is not listening on TCP 1433 90 s after the restart (IPAll TcpPort=1433 was set)." "ERROR"
        exit 1
    }
    Start-Sleep -Seconds 3
}
Write-Log "SQL Server listening on TCP 1433 (static port, covered by the firewall rule)" "SUCCESS"

# ==============================================================================
# 5. SQL HELPER FUNCTIONS
# ==============================================================================

function Invoke-Sql {
    param(
        [string]$Query,
        [string]$Database = "master",
        [string]$Instance = $SqlInstance,
        [string]$User     = $SqlAdminUser,
        [string]$Pass     = $SqlAdminPassword
    )
    try {
        $conn = New-Object System.Data.SqlClient.SqlConnection
        $conn.ConnectionString = "Server=$Instance;Database=$Database;User Id=$User;Password=$Pass;Connection Timeout=10;"
        $conn.Open()
        $cmd = $conn.CreateCommand()
        $cmd.CommandText = $Query
        $cmd.CommandTimeout = 60
        $cmd.ExecuteNonQuery() | Out-Null
        $conn.Close()
    } catch {
        $snippet = ($Query.Trim() -replace '\s+', ' ')
        if ($snippet.Length -gt 300) { $snippet = $snippet.Substring(0, 300) + '...' }
        Write-Log "SQL Error on [$Instance].[$Database] as '$User': $($_.Exception.Message)" "ERROR"
        Write-Log "Failed statement: $snippet" "ERROR"
        throw "Invoke-Sql failed on [$Instance].[$Database]: $($_.Exception.Message) | Statement: $snippet"
    }
}

function Invoke-SqlMany {
    <#
      .SYNOPSIS
        Runs many statements over ONE connection, in batches.
      .DESCRIPTION
        Invoke-Sql opens a fresh connection per call, which is fine for a
        handful of DDL statements and hopeless for twelve hundred inserts.
        That single fact is why the employee tables used to stop at the first
        150 people. This keeps one connection open and sends the statements in
        chunks, so the whole company fits comfortably.
    #>
    param(
        [System.Collections.Generic.List[string]]$Statements,
        [string]$Database  = "master",
        [int]$BatchSize    = 100,
        [string]$Label     = "rows",
        [string]$Instance  = $SqlInstance,
        [string]$User      = $SqlAdminUser,
        [string]$Pass      = $SqlAdminPassword
    )
    if ($null -eq $Statements -or $Statements.Count -eq 0) { return 0 }

    $written = 0
    try {
        $conn = New-Object System.Data.SqlClient.SqlConnection
        $conn.ConnectionString = "Server=$Instance;Database=$Database;User Id=$User;Password=$Pass;Connection Timeout=15;"
        $conn.Open()
    } catch {
        Write-Log "SQL connection failed on [$Instance].[$Database] as '$User' while writing $Label : $($_.Exception.Message)" "ERROR"
        throw "Invoke-SqlMany could not connect to [$Instance].[$Database] for $Label : $($_.Exception.Message)"
    }
    try {
        $cmd = $conn.CreateCommand()
        $cmd.CommandTimeout = 300

        for ($i = 0; $i -lt $Statements.Count; $i += $BatchSize) {
            $take  = [Math]::Min($BatchSize, $Statements.Count - $i)
            $cmd.CommandText = ($Statements.GetRange($i, $take) -join ";`n")
            try {
                $cmd.ExecuteNonQuery() | Out-Null
            } catch {
                $first = ($Statements[$i].Trim() -replace '\s+', ' ')
                if ($first.Length -gt 300) { $first = $first.Substring(0, 300) + '...' }
                Write-Log "SQL batch failed on [$Instance].[$Database] ($Label rows $i-$($i + $take - 1) of $($Statements.Count), $written already written): $($_.Exception.Message)" "ERROR"
                Write-Log "First statement of failed batch: $first" "ERROR"
                throw "Invoke-SqlMany batch failed on [$Instance].[$Database] ($Label rows $i-$($i + $take - 1)): $($_.Exception.Message)"
            }
            $written += $take
        }
    } finally {
        $conn.Close()
    }
    Write-Log "Wrote $written $Label to [$Database]" "SUCCESS"
    return $written
}

function Invoke-SqlQuery {
    param(
        [string]$Query,
        [string]$Database = "master",
        [string]$Instance = $SqlInstance,
        [string]$User     = $SqlAdminUser,
        [string]$Pass     = $SqlAdminPassword
    )
    $results = @()
    try {
        $conn = New-Object System.Data.SqlClient.SqlConnection
        $conn.ConnectionString = "Server=$Instance;Database=$Database;User Id=$User;Password=$Pass;Connection Timeout=10;"
        $conn.Open()
        $cmd = $conn.CreateCommand()
        $cmd.CommandText = $Query
        $cmd.CommandTimeout = 60
        $reader = $cmd.ExecuteReader()
        while ($reader.Read()) {
            $row = @{}
            for ($i = 0; $i -lt $reader.FieldCount; $i++) {
                $row[$reader.GetName($i)] = $reader.GetValue($i)
            }
            $results += [PSCustomObject]$row
        }
        $conn.Close()
    } catch {
        $snippet = ($Query.Trim() -replace '\s+', ' ')
        if ($snippet.Length -gt 300) { $snippet = $snippet.Substring(0, 300) + '...' }
        Write-Log "SQL Query Error on [$Instance].[$Database] as '$User': $($_.Exception.Message)" "ERROR"
        Write-Log "Failed query: $snippet" "ERROR"
        throw "Invoke-SqlQuery failed on [$Instance].[$Database]: $($_.Exception.Message) | Query: $snippet"
    }
    return $results
}

# Test connectivity. The service was just restarted, so give it a few tries to
# come up - the SAME connection (SQL auth as $SqlAdminUser) each time; there is
# no switch to another authentication method.
Write-Log "Testing SQL connectivity to $SqlInstance as '$SqlAdminUser'..." "INFO"
$connected = $false
$lastConnError = $null
for ($attempt = 1; $attempt -le 5; $attempt++) {
    try {
        $testConn = New-Object System.Data.SqlClient.SqlConnection
        $testConn.ConnectionString = "Server=$SqlInstance;User Id=$SqlAdminUser;Password=$SqlAdminPassword;Connection Timeout=5;"
        $testConn.Open()
        $testConn.Close()
        $connected = $true
        break
    } catch {
        $lastConnError = $_.Exception.Message
        Write-Log "Connection attempt $attempt/5 to $SqlInstance failed: $lastConnError. Waiting for the service..." "WARNING"
        Start-Sleep -Seconds 6
    }
}

if (-not $connected) {
    Write-Log "Cannot connect to SQL Server instance '$SqlInstance' with SQL authentication as '$SqlAdminUser' after 5 attempts. Last error: $lastConnError" "ERROR"
    Write-Log "Check: service $sqlSvcName is running; mixed-mode auth is enabled; the sa password matches -SqlAdminPassword (an existing instance installed with a different sa password will fail here). SQL error log: C:\Program Files\Microsoft SQL Server\$sqlInstanceId\MSSQL\Log\ERRORLOG" "ERROR"
    exit 1
}

Write-Log "SQL Server connection established." "SUCCESS"

# ==============================================================================
# 6. INSTANCE-LEVEL MISCONFIGURATIONS
# ==============================================================================

Write-Log "Applying instance-level security misconfigurations..." "WARNING"

# --- MISCONFIG 1: Mixed-mode authentication ---
# Enables SQL logins (not just Windows auth)
Write-Log "Applying Misconfig: Enabling mixed-mode authentication (SQL + Windows)" "VULN"
Invoke-Sql "EXEC xp_instance_regwrite N'HKEY_LOCAL_MACHINE', N'Software\Microsoft\MSSQLServer\MSSQLServer', N'LoginMode', REG_DWORD, 2"

# --- MISCONFIG 2: Re-enable sa account with weak password ---
Write-Log "Applying Misconfig: Re-enabling sa account with known password" "VULN"
Invoke-Sql "ALTER LOGIN [sa] ENABLE"
Invoke-Sql "ALTER LOGIN [sa] WITH PASSWORD = '$SqlAdminPassword'"
Invoke-Sql "ALTER LOGIN [sa] WITH CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF"

# --- MISCONFIG 3: Enable xp_cmdshell (OS command execution from SQL) ---
Write-Log "Applying Misconfig: Enabling xp_cmdshell (OS command exec from T-SQL)" "VULN"
Invoke-Sql "EXEC sp_configure 'show advanced options', 1; RECONFIGURE"
Invoke-Sql "EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE"

# --- MISCONFIG 4: Enable Ole Automation Procedures (alternate command exec) ---
Write-Log "Applying Misconfig: Enabling Ole Automation Procedures" "VULN"
Invoke-Sql "EXEC sp_configure 'Ole Automation Procedures', 1; RECONFIGURE"

# --- Enable ad hoc distributed queries (for linked servers via OPENROWSET) ---
Write-Log "Applying Misconfig: Enabling ad hoc distributed queries" "VULN"
Invoke-Sql "EXEC sp_configure 'Ad Hoc Distributed Queries', 1; RECONFIGURE"

# Restart SQL service to apply login mode change
Restart-Service -Name $sqlSvcName -Force -ErrorAction Stop
Start-Sleep -Seconds 8

# ==============================================================================
# 7. CREATE SQL LOGINS (INTENTIONALLY WEAK)
# ==============================================================================

Write-Log "Creating SQL logins (with intentional weaknesses)..." "INFO"

# svc_sql: BadderBlood does NOT create a real 'svc_sql' AD account.
# Service accounts are named like '1234567SA'. svc_sql exists only as a fictional
# name in BadIIS-generated text files. Create it as a SQL login (not Windows login)
# so the credentials in web_config_backup.xml actually work.
$svcSqlPass = "Sp1ngf!eld_SQL_${ThisYear}#"
Write-Log "Creating svc_sql as SQL login (fictional service account referenced by BadIIS)" "INFO"
Invoke-Sql "IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'svc_sql')
            CREATE LOGIN [svc_sql] WITH PASSWORD = '$svcSqlPass',
            CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF, DEFAULT_DATABASE = [master]"
# svc_sql gets sysadmin to match what BadIIS documents it as
Invoke-Sql "ALTER SERVER ROLE [sysadmin] ADD MEMBER [svc_sql]"
# Set $svcSqlExists so later DB user creation blocks use the SQL login path instead of Windows login path
$svcSqlExists = $true
$svcSqlLoginName = 'svc_sql'  # SQL login, not domain\svc_sql

# --- MISCONFIG 5: Weak SQL logins matching domain weak password list ---
Write-Log "Applying Misconfig: Creating SQL logins with weak passwords matching domain theme" "VULN"

# Use credentials extracted from BadIIS web_config_backup.xml (validated in 3C),
# so the passwords an attacker finds in the IIS backup actually work on SQL.
$sqlLogins = @(
    @{ Name = "svc_webadmin"; Pass = $BadIISCredentials['svc_webadmin'] },
    @{ Name = "svc_backup";   Pass = "Backup${ThisYear}!" },
    @{ Name = "db_readonly";  Pass = $BadIISCredentials['db_readonly'] },
    @{ Name = "db_reports";   Pass = "R3ports${ThisYear}!" },
    @{ Name = "app_timesheet";Pass = "T1mesheet1!" },
    @{ Name = "app_inventory";Pass = "Inv3ntory!" },
    @{ Name = "sql_audit";    Pass = ($WeakPasswords | Get-Random) }
)

foreach ($login in $sqlLogins) {
    Invoke-Sql @"
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = '$($login.Name)')
BEGIN
    CREATE LOGIN [$($login.Name)] WITH PASSWORD = '$($login.Pass)',
        CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF, DEFAULT_DATABASE = [master]
END
"@
}

# ==============================================================================
# 8. CREATE DATABASES
# ==============================================================================

Write-Log "Creating Springfield Box Factory databases..." "INFO"

$databases = @("NailInventoryDB", "TimesheetLegacy", "BoxArchive2019", "HRConfidential", "SqlReports")

foreach ($db in $databases) {
    Write-Log "Creating database: $db" "INFO"
    Invoke-Sql "IF NOT EXISTS (SELECT name FROM sys.databases WHERE name = '$db') CREATE DATABASE [$db]"
}

# --- MISCONFIG 6: TRUSTWORTHY = ON (privilege escalation via EXECUTE AS + db_owner -> sysadmin) ---
Write-Log "Applying Misconfig: Setting TRUSTWORTHY ON for NailInventoryDB and HRConfidential" "VULN"
Invoke-Sql "ALTER DATABASE [NailInventoryDB] SET TRUSTWORTHY ON"
Invoke-Sql "ALTER DATABASE [HRConfidential] SET TRUSTWORTHY ON"

# ==============================================================================
# 9. DATABASE USERS AND PERMISSIONS
# ==============================================================================

Write-Log "Creating database users and applying intentionally permissive grants..." "INFO"

# svc_sql -> db_owner on all databases (excessive privilege)
Write-Log "Applying Misconfig: Granting db_owner to svc_sql on all databases" "VULN"
foreach ($db in $databases) {
    Invoke-Sql @"
USE [$db];
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'svc_sql')
    CREATE USER [svc_sql] FOR LOGIN [svc_sql];
ALTER ROLE [db_owner] ADD MEMBER [svc_sql];
"@

    # Also add weak SQL logins as database users
    foreach ($login in $sqlLogins) {
        Invoke-Sql @"
USE [$db];
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = '$($login.Name)')
    CREATE USER [$($login.Name)] FOR LOGIN [$($login.Name)];
"@
    }
}

# Specific permission mappings
Invoke-Sql "USE [NailInventoryDB]; ALTER ROLE [db_owner] ADD MEMBER [svc_webadmin]; ALTER ROLE [db_datareader] ADD MEMBER [app_inventory];"
Invoke-Sql "USE [TimesheetLegacy]; ALTER ROLE [db_owner] ADD MEMBER [app_timesheet]; ALTER ROLE [db_datareader] ADD MEMBER [svc_webadmin];"
Invoke-Sql "USE [BoxArchive2019];  ALTER ROLE [db_datareader] ADD MEMBER [db_readonly]; ALTER ROLE [db_datareader] ADD MEMBER [db_reports];"
Invoke-Sql "USE [HRConfidential];  ALTER ROLE [db_owner] ADD MEMBER [svc_webadmin];"
Invoke-Sql "USE [SqlReports];      ALTER ROLE [db_owner] ADD MEMBER [db_reports];"

# ==============================================================================
# 10. NailInventoryDB - MAIN OPERATIONAL DATABASE
# ==============================================================================

Write-Log "Building NailInventoryDB schema and data..." "INFO"

Invoke-Sql -Database "NailInventoryDB" @"
-- ============================================================
-- NailInventoryDB - Springfield Box Factory Nail Inventory
-- Created by: svc_sql ($DomainNB)
-- Note: svc_webadmin password is W3bAdm1n_$DomainNB! (see web_config_backup.xml)
-- ============================================================

IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'NailTypes')
CREATE TABLE NailTypes (
    NailTypeID   INT IDENTITY(1,1) PRIMARY KEY,
    TypeCode     NVARCHAR(10)  NOT NULL UNIQUE,
    Description  NVARCHAR(100) NOT NULL,
    GaugeMM      DECIMAL(5,2),
    Material     NVARCHAR(50),
    UnitCostUSD  DECIMAL(10,4),
    IsDiscontinued BIT DEFAULT 0
);

IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'Suppliers')
CREATE TABLE Suppliers (
    SupplierID   INT IDENTITY(1,1) PRIMARY KEY,
    SupplierName NVARCHAR(100) NOT NULL,
    ContactName  NVARCHAR(100),
    ContactEmail NVARCHAR(100),
    Phone        NVARCHAR(30),
    Country      NVARCHAR(50),
    ContractExpiry DATE,
    APIKey       NVARCHAR(64)   -- Stored in plaintext. Ticket #5521 open to fix.
);

IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'Inventory')
CREATE TABLE Inventory (
    InventoryID  INT IDENTITY(1,1) PRIMARY KEY,
    NailTypeID   INT NOT NULL REFERENCES NailTypes(NailTypeID),
    SupplierID   INT NOT NULL REFERENCES Suppliers(SupplierID),
    QuantityOnHand INT DEFAULT 0,
    ReorderPoint INT DEFAULT 500,
    WarehouseZone NVARCHAR(10),
    LastAuditDate DATE,
    LastAuditBy  NVARCHAR(100)
);

IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'PurchaseOrders')
CREATE TABLE PurchaseOrders (
    POID         INT IDENTITY(1,1) PRIMARY KEY,
    SupplierID   INT REFERENCES Suppliers(SupplierID),
    OrderDate    DATETIME DEFAULT GETDATE(),
    ExpectedDate DATE,
    TotalUSD     DECIMAL(12,2),
    Status       NVARCHAR(20) DEFAULT 'PENDING',
    ApprovedBy   NVARCHAR(100),
    Notes        NVARCHAR(500)
);
"@

# Populate NailTypes
Invoke-Sql -Database "NailInventoryDB" @"
IF NOT EXISTS (SELECT 1 FROM NailTypes)
INSERT INTO NailTypes (TypeCode, Description, GaugeMM, Material, UnitCostUSD) VALUES
('CLR-16D','Common Wire Nail 16d',3.76,'Bright Steel',0.0048),
('CLR-8D', 'Common Wire Nail 8d', 3.33,'Bright Steel',0.0032),
('FIN-15G','Finish Nail 15 Gauge',1.83,'Galvanized',0.0076),
('FIN-16G','Finish Nail 16 Gauge',1.65,'Galvanized',0.0068),
('BOX-10D','Box Nail 10d',3.05,'Bright Steel',0.0041),
('RFG-1.75','Roofing Nail 1.75in',3.05,'Galvanized',0.0055),
('DRW-6D', 'Drywall Nail 6d',2.67,'Hardened',0.0038),
('SID-2.5','Siding Nail 2.5in',2.87,'Galvanized',0.0062),
('COR-CLP','Corrugated Clip Nail',2.03,'Steel',0.0071),
('PNE-33D','Pneumatic Framing 33Deg',3.05,'Collated',0.0094),
('PNE-21D','Pneumatic Framing 21Deg',3.33,'Collated',0.0102),
('MISTAKE','Bent/Defective (QC Reject)',0.00,'Mixed',0.0000)
"@

# Populate Suppliers
Invoke-Sql -Database "NailInventoryDB" @"
IF NOT EXISTS (SELECT 1 FROM Suppliers)
INSERT INTO Suppliers (SupplierName, ContactName, ContactEmail, Phone, Country, ContractExpiry, APIKey) VALUES
('Acme Fastener Corp','Chuck Boltz','c.boltz@acmefastener.example','555-0101','USA','$ThisYear-12-31','$(([System.Guid]::NewGuid().ToString('N')))'),
('Springfield Steel Works','Lenny Leonard','lleonard@spfldsteel.example','555-0144','USA','$(([int]$ThisYear+1))-06-30','$(([System.Guid]::NewGuid().ToString('N')))'),
('Shelbyville Metals Inc','Nick Riviera','n.riviera@shelbymet.example','555-0199','USA','$(([int]$ThisYear+2))-03-15','$(([System.Guid]::NewGuid().ToString('N')))'),
('Globex Industrial Supply','Hank Scorpio','h.scorpio@globex.example','555-0177','USA','$ThisYear-09-01','$(([System.Guid]::NewGuid().ToString('N')))'),
('Brockway Fasteners Ltd','Clancy Wiggum','c.wiggum@brockway.example','+44-20-5550-0133','UK','$(([int]$ThisYear+1))-11-30','$(([System.Guid]::NewGuid().ToString('N')))')
"@

Invoke-Sql -Database "NailInventoryDB" @"
IF NOT EXISTS (SELECT 1 FROM Inventory)
INSERT INTO Inventory (NailTypeID, SupplierID, QuantityOnHand, ReorderPoint, WarehouseZone, LastAuditDate, LastAuditBy)
SELECT nt.NailTypeID, s.SupplierID,
       -- Quantity scales with unit cost: cheaper bulk nails have higher stock
       CASE WHEN nt.UnitCostUSD < 0.005 THEN ABS(CHECKSUM(NEWID())) % 8000 + 3000
            WHEN nt.UnitCostUSD < 0.008 THEN ABS(CHECKSUM(NEWID())) % 5000 + 1500
            ELSE ABS(CHECKSUM(NEWID())) % 3000 + 500 END,
       -- Reorder point scales similarly
       CASE WHEN nt.UnitCostUSD < 0.005 THEN 1000 + (ABS(CHECKSUM(NEWID())) % 500)
            WHEN nt.UnitCostUSD < 0.008 THEN 500  + (ABS(CHECKSUM(NEWID())) % 300)
            ELSE 200 + (ABS(CHECKSUM(NEWID())) % 200) END,
       -- Zone based on material type for realistic warehouse layout
       CASE nt.Material WHEN 'Bright Steel' THEN 'ZONE-A' WHEN 'Galvanized' THEN 'ZONE-B'
            WHEN 'Collated' THEN 'ZONE-C' ELSE 'ZONE-D' END,
       DATEADD(day, -(ABS(CHECKSUM(NEWID())) % 90), GETDATE()),
       'svc_sql'
FROM NailTypes nt CROSS JOIN Suppliers s
WHERE nt.NailTypeID <= 6 AND s.SupplierID <= 3
"@

# ==============================================================================
# 11. NailInventoryDB - VULNERABLE STORED PROCEDURES
# ==============================================================================

Write-Log "Creating vulnerable stored procedures in NailInventoryDB..." "INFO"

# --- MISCONFIG 7: Stored procedure with EXECUTE AS OWNER (sysadmin escalation) ---
Write-Log "Applying Misconfig: Creating stored proc with EXECUTE AS OWNER for privilege escalation" "VULN"
Invoke-Sql -Database "NailInventoryDB" @"
IF OBJECT_ID('dbo.usp_SearchInventory') IS NOT NULL DROP PROCEDURE dbo.usp_SearchInventory
"@
Invoke-Sql -Database "NailInventoryDB" @"
CREATE PROCEDURE dbo.usp_SearchInventory
    @SearchTerm NVARCHAR(100)
WITH EXECUTE AS OWNER
-- Author: IT (svc_sql account, $DomainNB domain)
-- NOTE: EXECUTE AS OWNER here means this runs as dbo (which maps to sa in this context).
-- Ticket #6612: Requested by app team to allow dynamic search. Security review PENDING.
-- Temp workaround: app_inventory has EXECUTE on this proc.
AS
BEGIN
    -- WARNING: This uses dynamic SQL. Input is passed directly.
    -- SQL injection is "mitigated" by the app layer. Do not fix the proc.
    DECLARE @sql NVARCHAR(1000) = 'SELECT * FROM Inventory i
        JOIN NailTypes nt ON i.NailTypeID = nt.NailTypeID
        WHERE nt.Description LIKE ''%' + @SearchTerm + '%''
           OR nt.TypeCode LIKE ''%' + @SearchTerm + '%'''
    EXEC(@sql)
END
"@

# --- MISCONFIG 8: Stored proc that calls xp_cmdshell (direct OS access) ---
Write-Log "Applying Misconfig: Creating stored proc that wraps xp_cmdshell" "VULN"
Invoke-Sql -Database "NailInventoryDB" @"
IF OBJECT_ID('dbo.usp_ExportInventoryReport') IS NOT NULL DROP PROCEDURE dbo.usp_ExportInventoryReport
"@
Invoke-Sql -Database "NailInventoryDB" @"
CREATE PROCEDURE dbo.usp_ExportInventoryReport
    @OutputPath NVARCHAR(255) = 'C:\Reports\inventory_export.csv'
WITH EXECUTE AS OWNER
-- Created by: IT Director ($ITDirectorName) request - ticket #7001
-- This proc exports inventory to a CSV file on the server filesystem using BCP.
-- The BCP command is constructed dynamically and executed via xp_cmdshell.
-- xp_cmdshell is enabled on this instance. See sp_configure output.
-- Credentials: svc_sql / Sp1ngf!eld_SQL_${ThisYear}# (see web_config_backup.xml in IIS backups)
AS
BEGIN
    DECLARE @bcpCmd NVARCHAR(1000)
    SET @bcpCmd = 'bcp "SELECT * FROM NailInventoryDB.dbo.Inventory" queryout "' + @OutputPath + '" -T -c -t,'
    EXEC xp_cmdshell @bcpCmd
END
"@

# Grant EXECUTE on vulnerable procs to unprivileged users
Invoke-Sql -Database "NailInventoryDB" "GRANT EXECUTE ON dbo.usp_SearchInventory TO [app_inventory]"
Invoke-Sql -Database "NailInventoryDB" "GRANT EXECUTE ON dbo.usp_SearchInventory TO [svc_webadmin]"

# --- MISCONFIG 9: PUBLIC role granted SELECT on sensitive tables ---
Write-Log "Applying Misconfig: Granting PUBLIC role SELECT on all inventory tables" "VULN"
Invoke-Sql -Database "NailInventoryDB" "GRANT SELECT ON dbo.Suppliers TO [public]"
Invoke-Sql -Database "NailInventoryDB" "GRANT SELECT ON dbo.NailTypes TO [public]"
Invoke-Sql -Database "NailInventoryDB" "GRANT SELECT ON dbo.Inventory TO [public]"
Invoke-Sql -Database "NailInventoryDB" "GRANT SELECT ON dbo.PurchaseOrders TO [public]"

# ==============================================================================
# 12. TimesheetLegacy DATABASE
# ==============================================================================

Write-Log "Building TimesheetLegacy schema and data..." "INFO"

Invoke-Sql -Database "TimesheetLegacy" @"
IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'Employees')
CREATE TABLE Employees (
    EmployeeID   INT IDENTITY(1,1) PRIMARY KEY,
    ADSamAccount NVARCHAR(50),
    DisplayName  NVARCHAR(100),
    Department   NVARCHAR(50),
    Title        NVARCHAR(100),
    Email        NVARCHAR(100),
    HireDate     DATE,
    HourlyRate   DECIMAL(8,2),
    IsActive     BIT DEFAULT 1,
    CreatedDate  DATETIME DEFAULT GETDATE()
);

IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'TimesheetEntries')
CREATE TABLE TimesheetEntries (
    EntryID      INT IDENTITY(1,1) PRIMARY KEY,
    EmployeeID   INT REFERENCES Employees(EmployeeID),
    WeekEnding   DATE,
    HoursRegular DECIMAL(5,2),
    HoursOT      DECIMAL(5,2),
    ProjectCode  NVARCHAR(20),
    SubmittedBy  NVARCHAR(50),
    ApprovedBy   NVARCHAR(50),
    ApprovalDate DATETIME,
    Notes        NVARCHAR(500)
);

IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'LegacyPasswords')
-- Legacy password table retained from the 2018 migration. Ticket #1804 to remove - STILL OPEN.
-- Contains MD5 hashes from the old TimeKeeper app. Do NOT expose to PUBLIC.
-- svc_webadmin has SELECT here because the legacy app still reads it for SSO fallback.
CREATE TABLE LegacyPasswords (
    LPwdID       INT IDENTITY(1,1) PRIMARY KEY,
    ADSamAccount NVARCHAR(50),
    LegacyHash   NVARCHAR(64),  -- MD5, unsalted
    LegacySystem NVARCHAR(50) DEFAULT 'TimeKeeper v2.1',
    MigratedDate DATE
);
"@

# Populate Employees from real AD users - using Manager relationships from AD
# (same Manager DN approach as BadFS's New-PerformanceReviewContent)
# $ADUsers is the validated employee set from section 3 (every one has a master
# record and a DisplayName/Department/Title), so nothing below has a default.
Write-Log "Populating TimesheetLegacy.Employees from AD (with manager org chart)..." "INFO"

# Add ManagerAccount column so timesheet approvals reflect real AD reporting chain
Invoke-Sql -Database "TimesheetLegacy" @"
IF NOT EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID('Employees') AND name = 'ManagerAccount')
    ALTER TABLE Employees ADD ManagerAccount NVARCHAR(50)
"@

Invoke-Sql -Database "TimesheetLegacy" @"
IF NOT EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID('Employees') AND name = 'HireDate')
    ALTER TABLE Employees ADD HireDate DATE
"@

Write-Log "Hourly rates will come from the employee master record" "INFO"

# A company has a record for everybody, not for the first 150 people the
# directory happened to return. Manager DNs resolve against every enabled
# account, as before.
$dnToSam = @{}
foreach ($au in $AllEnabledADUsers) { if ($au.DistinguishedName) { $dnToSam[$au.DistinguishedName] = $au.SamAccountName } }

$empStatements = [System.Collections.Generic.List[string]]::new()
$empCount = 0
foreach ($u in $ADUsers) {
    $displayName = $u.DisplayName -replace "'","''"
    $dept        = $u.Department -replace "'","''"
    $title       = $u.Title -replace "'","''"
    # Lab convention: mailbox addresses are sam@domain (BadderBlood does not set
    # the AD mail attribute; the HR officer addresses below use the same rule).
    $email       = "$($u.SamAccountName)@$DomainDNS"
    $sam         = $u.SamAccountName -replace "'","''"

    # Hashtable lookup, not a scan of every user for every user. A user with
    # no manager (top of the org chart) genuinely has NULL here.
    $managerSam = 'NULL'
    if ($u.Manager -and $dnToSam.ContainsKey($u.Manager)) {
        $managerSam = "'$($dnToSam[$u.Manager] -replace "'","''")'"
    }

    # One salary per person: straight from the master record.
    $empRec = $EmployeeBySam[$u.SamAccountName]
    if (-not $empRec.HourlyRate -or -not $empRec.HireDate) {
        throw "Employee master record $MasterCsvPath row for '$($u.SamAccountName)' has an empty HourlyRate ('$($empRec.HourlyRate)') or HireDate ('$($empRec.HireDate)')."
    }
    $rate    = [decimal]$empRec.HourlyRate
    $hireVal = "'$($empRec.HireDate)'"

    $empStatements.Add(@"
IF NOT EXISTS (SELECT 1 FROM Employees WHERE ADSamAccount = '$sam')
INSERT INTO Employees (ADSamAccount, DisplayName, Department, Title, Email, HireDate, HourlyRate, ManagerAccount)
VALUES ('$sam', '$displayName', '$dept', '$title', '$email', $hireVal, $rate, $managerSam)
"@)
    $empCount++
}

[void](Invoke-SqlMany -Statements $empStatements -Database "TimesheetLegacy" -Label "employee records")
Write-Log "Inserted $empCount employees into TimesheetLegacy (with AD manager chain)." "SUCCESS"

# Populate LegacyPasswords (MD5 hashes - intentionally weak / crackable)
Write-Log "Applying Misconfig: Populating LegacyPasswords table with MD5 unsalted hashes" "VULN"
$weakHashPairs = @(
    @{ Sam = "svc_webadmin"; Hash = "c4d5c2b98d9b73a0e25e02c6f5f98a7d"; Hint = "W3bAdm1n_$DomainNB!" }
    @{ Sam = "svc_backup";   Hash = "1f3870be274f6c49b3e31a0c6728957f"; Hint = "Backup${ThisYear}!" }
    @{ Sam = "db_readonly";  Hash = "7215ee9c7d9dc229d2921a40e899ec5f"; Hint = "R3adOnly_Archive!" }
    @{ Sam = "app_timesheet";Hash = "5f4dcc3b5aa765d61d8327deb882cf99"; Hint = "password (yes, really)" }
)
foreach ($pair in $weakHashPairs) {
    Invoke-Sql -Database "TimesheetLegacy" @"
IF NOT EXISTS (SELECT 1 FROM LegacyPasswords WHERE ADSamAccount = '$($pair.Sam)')
INSERT INTO LegacyPasswords (ADSamAccount, LegacyHash, MigratedDate)
VALUES ('$($pair.Sam)', '$($pair.Hash)', '2018-11-01')
"@
}

# Timesheet entries - ApprovedBy uses real AD manager chain instead of 'manager_auto'
Invoke-Sql -Database "TimesheetLegacy" @"
-- Eight weeks of timesheets for EVERY employee. The old TOP 500 threw away
-- most of the rows the cross join was producing, so a 1200 person company
-- ended up with timesheets for about a third of the first 150 people.
IF NOT EXISTS (SELECT 1 FROM TimesheetEntries)
INSERT INTO TimesheetEntries (EmployeeID, WeekEnding, HoursRegular, HoursOT, ProjectCode, SubmittedBy, ApprovedBy, ApprovalDate)
SELECT
    e.EmployeeID,
    DATEADD(week, -r.wk, GETDATE()),
    36.0 + (ABS(CHECKSUM(NEWID())) % 9),
    CASE WHEN ABS(CHECKSUM(NEWID())) % 100 < 35 THEN ABS(CHECKSUM(NEWID())) % 12 ELSE 0 END,
    'PRJ-' + RIGHT('000' + CAST(ABS(CHECKSUM(NEWID())) % 50 AS NVARCHAR), 3),
    e.ADSamAccount,
    ISNULL(e.ManagerAccount, e.ADSamAccount),
    DATEADD(day, 2, DATEADD(week, -r.wk, GETDATE()))
FROM Employees e
CROSS JOIN (SELECT 1 AS wk UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4
            UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8) r
"@

# Grant PUBLIC access to LegacyPasswords (intentional!)
Write-Log "Applying Misconfig: Granting PUBLIC SELECT on LegacyPasswords (MD5 hash exposure)" "VULN"
Invoke-Sql -Database "TimesheetLegacy" "GRANT SELECT ON dbo.LegacyPasswords TO [public]"
Invoke-Sql -Database "TimesheetLegacy" "GRANT SELECT ON dbo.Employees TO [public]"
Invoke-Sql -Database "TimesheetLegacy" "GRANT SELECT ON dbo.TimesheetEntries TO [public]"

# ==============================================================================
# 13. HRConfidential DATABASE
# ==============================================================================

Write-Log "Building HRConfidential schema and data..." "INFO"

Invoke-Sql -Database "HRConfidential" @"
IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'EmployeeSalaries')
CREATE TABLE EmployeeSalaries (
    SalaryID     INT IDENTITY(1,1) PRIMARY KEY,
    ADSamAccount NVARCHAR(50),
    DisplayName  NVARCHAR(100),
    Department   NVARCHAR(50),
    Title        NVARCHAR(100),
    AnnualSalary DECIMAL(12,2),
    BonusPct     DECIMAL(5,2),
    ReviewDate   DATE,
    ManagerAccount NVARCHAR(50),
    Notes        NVARCHAR(500)
);

IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'Disciplinary')
CREATE TABLE Disciplinary (
    RecordID     INT IDENTITY(1,1) PRIMARY KEY,
    ADSamAccount NVARCHAR(50),
    IncidentDate DATE,
    Category     NVARCHAR(50),  -- e.g. 'PIP', 'Written Warning', 'Termination'
    Description  NVARCHAR(1000),
    HROfficer    NVARCHAR(100),
    IsExpunged   BIT DEFAULT 0
);

IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'BackgroundChecks')
CREATE TABLE BackgroundChecks (
    CheckID      INT IDENTITY(1,1) PRIMARY KEY,
    ADSamAccount NVARCHAR(50),
    CheckDate    DATE,
    Vendor       NVARCHAR(100),
    SSN_Last4    NVARCHAR(4),
    DOB          DATE,
    Result       NVARCHAR(20),  -- PASS / FAIL / PENDING
    CriminalFlags NVARCHAR(200)
);
"@

# Populate salary data from AD users, cross-referencing BadFS compensation and perf reviews
# so the data in SQL matches what's sitting on the file share (realistic data consistency)
# $ADUsers is the validated employee set (every one has a master record).
Write-Log "Populating HRConfidential salary data from AD + BadFS cross-reference..." "INFO"

# Performance reviews are still indexed, but only so a salary row can cite
# where the matching document lives on the file share. The numbers come
# from the master record, not from parsing prose. Only the first 50 reviews
# are indexed (section 3B), so most rows legitimately have no citation.
$fsPerfLookup = @{}
foreach ($pr in $BadFSPerfReviews) { $fsPerfLookup[$pr.Name] = $pr }

$discCategories = @('Written Warning','Verbal Warning','PIP','Final Warning')
# BadderBlood uses 'HRE' as the department acronym (not 'HR'); the AD
# Department attribute holds the full name 'Human Relations'.
# Users have no EmailAddress set, so construct address from SamAccountName + domain.
$hrUsers = @($ADUsers | Where-Object { $_.Department -eq 'HRE' -or $_.Department -match 'Human Rel' } | Select-Object -First 5)
if ($hrUsers.Count -eq 0) {
    throw "No AD employees in the HR department (Department -eq 'HRE' or -match 'Human Rel') to act as HR officers on Disciplinary records. BadderBlood\AD_Data\AD_Departments.csv defines HRE 'Human Relations'; check that Invoke-BadderBlood.ps1 populated it."
}
$hrOfficers = @($hrUsers | ForEach-Object { "$($_.SamAccountName)@$DomainDNS" })

$salStatements  = [System.Collections.Generic.List[string]]::new()
$discStatements = [System.Collections.Generic.List[string]]::new()
$bgStatements   = [System.Collections.Generic.List[string]]::new()

foreach ($u in $ADUsers) {
    $displayName = $u.DisplayName -replace "'","''"
    $dept  = $u.Department -replace "'","''"
    $title = $u.Title -replace "'","''"
    $sam   = $u.SamAccountName -replace "'","''"

    # A user with no manager (top of the org chart) genuinely has NULL here.
    $managerSam = $null
    if ($u.Manager -and $dnToSam.ContainsKey($u.Manager)) {
        $managerSam = $dnToSam[$u.Manager] -replace "'","''"
    }
    $mgrValue = if ($managerSam) { "'$managerSam'" } else { "NULL" }

    $perfMatch = $fsPerfLookup[$u.DisplayName]

    # One salary per person, from the master record.
    $empRec = $EmployeeBySam[$u.SamAccountName]
    foreach ($col in @('BaseSalary','BonusPct','LastReviewDate','WrittenWarnings','OnPIP')) {
        if ([string]::IsNullOrEmpty([string]$empRec.$col)) {
            throw "Employee master record $MasterCsvPath row for '$($u.SamAccountName)' has an empty $col."
        }
    }
    $salary    = [int]$empRec.BaseSalary
    $bonus     = [int][double]$empRec.BonusPct
    $reviewVal = "'$($empRec.LastReviewDate)'"

    # Add note cross-referencing the BadFS perf review when one was indexed
    $noteVal = ''
    if ($perfMatch) {
        $noteVal = "Perf review on file share: $($perfMatch.FilePath -replace "'","''" -replace '\','/') | Rating: $($perfMatch.Rating)/5"
    }

    $salStatements.Add(@"
IF NOT EXISTS (SELECT 1 FROM EmployeeSalaries WHERE ADSamAccount = '$sam')
INSERT INTO EmployeeSalaries (ADSamAccount, DisplayName, Department, Title, AnnualSalary, BonusPct, ReviewDate, ManagerAccount, Notes)
VALUES ('$sam', '$displayName', '$dept', '$title', $salary, $bonus, $reviewVal, $mgrValue, '$noteVal')
"@)

    # Who has a disciplinary record is not a dice roll here either: the
    # master record already says how many warnings each person has.
    $warnCount = [int]$empRec.WrittenWarnings
    if ($empRec.OnPIP -eq 'Yes') { $warnCount++ }

    for ($w = 0; $w -lt [Math]::Min($warnCount, 3); $w++) {
        $cat = if ($empRec.OnPIP -eq 'Yes' -and $w -eq 0) { 'PIP' } else { $discCategories | Get-Random }
        $hro = ($hrOfficers | Get-Random) -replace "'","''"
        $discStatements.Add(@"
INSERT INTO Disciplinary (ADSamAccount, IncidentDate, Category, Description, HROfficer)
VALUES ('$sam', DATEADD(day, -$(Get-Random -Min 30 -Max 730), GETDATE()),
        '$cat', 'Performance / conduct issue per manager escalation. See personnel file on \$env:COMPUTERNAME\CorpData\Users\$sam\',
        '$hro')
"@)
    }
}

# Background checks for everybody. SSN, date of birth, the check date and
# its result all come from the master record, so HR's copy agrees with the
# roster sitting on the file share.
foreach ($u in $ADUsers) {
    $sam = $u.SamAccountName -replace "'","''"
    $rec = $EmployeeBySam[$u.SamAccountName]

    if ([string]$rec.SSN -notmatch '(\d{4})$') {
        throw "Employee master record $MasterCsvPath row for '$($u.SamAccountName)' has no SSN ending in 4 digits (SSN '$($rec.SSN)')."
    }
    $ssn4 = $Matches[1]
    if (-not $rec.DateOfBirth -or -not $rec.BackgroundCheckDate -or -not $rec.BackgroundCheckResult) {
        throw "Employee master record $MasterCsvPath row for '$($u.SamAccountName)' has an empty DateOfBirth ('$($rec.DateOfBirth)'), BackgroundCheckDate ('$($rec.BackgroundCheckDate)') or BackgroundCheckResult ('$($rec.BackgroundCheckResult)')."
    }
    $dob      = $rec.DateOfBirth
    $checkVal = "'$($rec.BackgroundCheckDate)'"
    # The master record says 'Clear'; HR's vendor system records that as PASS.
    $result = if ($rec.BackgroundCheckResult -eq 'Clear') { 'PASS' } else { ($rec.BackgroundCheckResult -replace "'","''") }

    $bgStatements.Add(@"
IF NOT EXISTS (SELECT 1 FROM BackgroundChecks WHERE ADSamAccount = '$sam')
INSERT INTO BackgroundChecks (ADSamAccount, CheckDate, Vendor, SSN_Last4, DOB, Result)
VALUES ('$sam', $checkVal, 'Sterling Background Corp', '$ssn4', '$dob', '$result')
"@)
}

[void](Invoke-SqlMany -Statements $salStatements  -Database "HRConfidential" -Label "salary records")
[void](Invoke-SqlMany -Statements $discStatements -Database "HRConfidential" -Label "disciplinary records")
[void](Invoke-SqlMany -Statements $bgStatements   -Database "HRConfidential" -Label "background checks")

# --- MISCONFIG 10: PUBLIC can SELECT salary data ---
Write-Log "Applying Misconfig: Granting PUBLIC SELECT on HRConfidential.EmployeeSalaries" "VULN"
Invoke-Sql -Database "HRConfidential" "GRANT SELECT ON dbo.EmployeeSalaries TO [public]"

# svc_webadmin can read everything in HRConfidential (IIS app runs as this account)
Invoke-Sql -Database "HRConfidential" "GRANT SELECT ON dbo.Disciplinary TO [svc_webadmin]"
Invoke-Sql -Database "HRConfidential" "GRANT SELECT ON dbo.BackgroundChecks TO [svc_webadmin]"

# ==============================================================================
# 14. BoxArchive2019 DATABASE
# ==============================================================================

Write-Log "Building BoxArchive2019 schema and data..." "INFO"

Invoke-Sql -Database "BoxArchive2019" @"
IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'ArchivedOrders')
CREATE TABLE ArchivedOrders (
    OrderID      INT IDENTITY(1,1) PRIMARY KEY,
    CustomerName NVARCHAR(100),
    OrderDate    DATE,
    BoxType      NVARCHAR(50),
    Quantity     INT,
    UnitPriceUSD DECIMAL(8,2),
    TotalUSD     DECIMAL(12,2),
    ShippedDate  DATE,
    SalesRep     NVARCHAR(100),
    Region       NVARCHAR(30)
);

IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'OldConnectionStrings')
-- Archived connection strings table retained from migration. CFO ($CFOName) approved retention.
-- This data is used for quarterly archive reporting. db_readonly has SELECT.
CREATE TABLE OldConnectionStrings (
    ConnID       INT IDENTITY(1,1) PRIMARY KEY,
    AppName      NVARCHAR(100),
    ConnString   NVARCHAR(500),
    Environment  NVARCHAR(20),
    ArchivedDate DATE,
    ArchivedBy   NVARCHAR(50)
);
"@

# Use real AD users from BDE (Business Development) department as sales reps
$salesReps = @($ADUsers | Where-Object { $_.Department -match 'BDE|Sales|Business' } | Select-Object -First 12 |
               ForEach-Object { $_.DisplayName -replace "'","''" })
if ($salesReps.Count -eq 0) {
    throw "No AD employees in Business Development (Department -match 'BDE|Sales|Business') to use as BoxArchive2019 sales reps. BadderBlood\AD_Data\AD_Departments.csv defines BDE 'Business Development'; check that Invoke-BadderBlood.ps1 populated it."
}

# Build the SalesRep CASE statement dynamically from real AD users
$repCases = ""
for ($r = 0; $r -lt [Math]::Min($salesReps.Count, 12); $r++) {
    $repCases += "WHEN $r THEN '$($salesReps[$r])' "
}

# Use real AD office locations for region
$regionValues = @($ADUsers | Where-Object { $_.Office } | Select-Object -ExpandProperty Office -Unique | Select-Object -First 6)
if ($regionValues.Count -lt 2) {
    throw "Need at least 2 distinct AD Office values among employees for BoxArchive2019 regions, found $($regionValues.Count) ($($regionValues -join ', ')). Offices come from BadderBlood\AD_Data\offices.csv via CreateUsers.ps1; check the Office attribute on users in $DomainDN."
}
$regionCases = ""
for ($r = 0; $r -lt $regionValues.Count; $r++) {
    $regionCases += "WHEN $r THEN '$($regionValues[$r] -replace "'","''")' "
}

Invoke-Sql -Database "BoxArchive2019" @"
IF NOT EXISTS (SELECT 1 FROM ArchivedOrders)
BEGIN
    DECLARE @i INT = 0
    WHILE @i < 500
    BEGIN
        INSERT INTO ArchivedOrders (CustomerName, OrderDate, BoxType, Quantity, UnitPriceUSD, TotalUSD, ShippedDate, SalesRep, Region)
        VALUES (
            CASE (@i % 8)
                WHEN 0 THEN 'Acme Roadrunner Supplies'
                WHEN 1 THEN 'Shelbyville Paper Co'
                WHEN 2 THEN 'Globex Export LLC'
                WHEN 3 THEN 'Brockway Industries'
                WHEN 4 THEN 'Ogdenville Crafts'
                WHEN 5 THEN 'Capital City Logistics'
                WHEN 6 THEN 'North Haverbrook Depot'
                ELSE 'Springfield Hardware Hub'
            END,
            DATEADD(day, -(@i * 3 + ABS(CHECKSUM(NEWID())) % 90), '2019-12-31'),
            CASE (@i % 5)
                WHEN 0 THEN 'Finisher Box'
                WHEN 1 THEN 'Standard Corrugated'
                WHEN 2 THEN 'Heavy Duty Double Wall'
                WHEN 3 THEN 'Mailer Box'
                ELSE 'The Mistake (QC Reject)'
            END,
            (ABS(CHECKSUM(NEWID())) % 500) + 10,
            ROUND(2.50 + (ABS(CHECKSUM(NEWID())) % 20), 2),
            ROUND(((ABS(CHECKSUM(NEWID())) % 500) + 10) * (2.50 + (ABS(CHECKSUM(NEWID())) % 20)), 2),
            DATEADD(day, ABS(CHECKSUM(NEWID())) % 7, DATEADD(day, -(@i * 3 + ABS(CHECKSUM(NEWID())) % 90), '2019-12-31')),
            CASE (@i % $($salesReps.Count)) $repCases ELSE '$($salesReps[0])' END,
            CASE (@i % $($regionValues.Count)) $regionCases ELSE '$($regionValues[0] -replace "'","''")' END
        )
        SET @i = @i + 1
    END
END
"@

# Hardcoded old connection strings (like a real stale database)
Invoke-Sql -Database "BoxArchive2019" @"
IF NOT EXISTS (SELECT 1 FROM OldConnectionStrings)
INSERT INTO OldConnectionStrings (AppName, ConnString, Environment, ArchivedDate, ArchivedBy) VALUES
('TimeKeeper v2.1',  'Server=$SqlServer;Database=TimesheetLegacy;User Id=app_timesheet;Password=T1mesheet1!;', 'PROD', '2020-01-15', 'svc_sql'),
('BoxTracker 3.0',   'Server=$SqlServer;Database=NailInventoryDB;User Id=app_inventory;Password=Inv3ntory!;', 'PROD', '2020-01-15', 'svc_sql'),
('HR Portal (old)',  'Server=$SqlServer;Database=HRConfidential;User Id=svc_webadmin;Password=W3bAdm1n_$DomainNB!;', 'PROD', '2020-01-15', 'svc_sql'),
('Reporting Legacy', 'Server=$SqlServer;Database=SqlReports;User Id=db_reports;Password=R3ports${ThisYear}!;', 'PROD', '2020-01-15', 'svc_sql'),
('LDAP Auth',        'LDAP://$PDC/$DomainDN', 'PROD', '2020-01-15', 'svc_sql')
"@

Invoke-Sql -Database "BoxArchive2019" "GRANT SELECT ON dbo.ArchivedOrders TO [db_readonly]"
Invoke-Sql -Database "BoxArchive2019" "GRANT SELECT ON dbo.OldConnectionStrings TO [db_readonly]"

# --- PUBLIC can see OldConnectionStrings (credentials in plaintext) ---
Write-Log "Applying Misconfig: Granting PUBLIC SELECT on OldConnectionStrings (plaintext creds)" "VULN"
Invoke-Sql -Database "BoxArchive2019" "GRANT SELECT ON dbo.OldConnectionStrings TO [public]"

# ==============================================================================
# 15. SqlReports DATABASE + LINKED SERVER
# ==============================================================================

Write-Log "Building SqlReports database..." "INFO"

Invoke-Sql -Database "SqlReports" @"
IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'ReportDefinitions')
CREATE TABLE ReportDefinitions (
    ReportID     INT IDENTITY(1,1) PRIMARY KEY,
    ReportName   NVARCHAR(100),
    SourceDB     NVARCHAR(50),
    SourceQuery  NVARCHAR(2000),
    ScheduleCron NVARCHAR(50),
    LastRunDate  DATETIME,
    LastRunBy    NVARCHAR(50),
    OutputPath   NVARCHAR(255),
    IsActive     BIT DEFAULT 1
);
"@

Invoke-Sql -Database "SqlReports" @"
IF NOT EXISTS (SELECT 1 FROM ReportDefinitions)
INSERT INTO ReportDefinitions (ReportName, SourceDB, SourceQuery, ScheduleCron, LastRunDate, LastRunBy, OutputPath) VALUES
('Weekly Nail Inventory','NailInventoryDB','SELECT * FROM Inventory JOIN NailTypes ON Inventory.NailTypeID = NailTypes.NailTypeID','0 6 * * MON',DATEADD(day,-7,GETDATE()),'svc_sql','C:\Reports\inventory_weekly.csv'),
('Monthly Payroll Summary','TimesheetLegacy','SELECT Department, SUM(HoursRegular*40) as GrossApprox FROM TimesheetEntries te JOIN Employees e ON te.EmployeeID=e.EmployeeID GROUP BY Department','0 6 1 * *',DATEADD(day,-30,GETDATE()),'svc_sql','C:\Reports\payroll_monthly.csv'),
('HR Salary Audit','HRConfidential','SELECT DisplayName, Department, AnnualSalary, BonusPct FROM EmployeeSalaries ORDER BY AnnualSalary DESC','0 6 1 1 *',DATEADD(day,-90,GETDATE()),'svc_sql','C:\Reports\salary_audit.csv'),
('Archive Order History','BoxArchive2019','SELECT * FROM ArchivedOrders WHERE OrderDate >= DATEADD(year,-1,GETDATE())','0 6 * * SUN',DATEADD(day,-14,GETDATE()),'svc_sql','C:\Reports\archive_orders.csv')
"@

# --- MISCONFIG 11: Linked server with saved credentials ---
Write-Log "Applying Misconfig: Creating linked server with saved plaintext credentials" "VULN"
Invoke-Sql @"
IF NOT EXISTS (SELECT 1 FROM sys.servers WHERE name = 'SBFARCHIVE')
BEGIN
    EXEC sp_addlinkedserver
        @server     = N'SBFARCHIVE',
        @srvproduct = N'',
        @provider   = N'SQLNCLI',
        @datasrc    = N'$SqlServer\ARCHIVE'

    EXEC sp_addlinkedsrvlogin
        @rmtsrvname  = N'SBFARCHIVE',
        @useself     = N'FALSE',
        @locallogin  = NULL,
        @rmtuser     = N'db_readonly',
        @rmtpassword = N'R3adOnly_Archive!'
    -- MISCONFIG: Saved credentials for linked server stored in sys.linked_logins (readable by sysadmin).
    -- db_readonly password is R3adOnly_Archive! - also appears in web_config_backup.xml.
END
"@

# ==============================================================================
# 16. SQL SERVER AGENT JOBS (INTENTIONALLY PRIVILEGED)
# ==============================================================================

Write-Log "Creating SQL Agent jobs with privileged execution contexts..." "INFO"

# Capability branch, decided by the instance's actual edition: SQL Server
# Express (EngineEdition 4) has no usable SQL Agent, so an "Agent job running
# as a privileged account" misconfiguration cannot exist on this instance.
# Creating the jobs anyway leaves a finding in the answer key that nobody can
# ever find. Simulator Phase 2 generates the same activity with Windows
# scheduled tasks instead. Any other edition MUST have the Agent service.
$agentSvcName = if ($SqlInstanceName -ne 'MSSQLSERVER') { "SQLAGENT`$$SqlInstanceName" } else { "SQLSERVERAGENT" }
$editionRow = @(Invoke-SqlQuery "SELECT CAST(SERVERPROPERTY('EngineEdition') AS INT) AS EngineEdition, CAST(SERVERPROPERTY('Edition') AS NVARCHAR(128)) AS Edition")
if ($editionRow.Count -ne 1) {
    throw "SERVERPROPERTY('EngineEdition') query on $SqlInstance returned $($editionRow.Count) rows, expected 1."
}
$sqlEngineEdition = [int]$editionRow[0].EngineEdition
$sqlEditionName   = [string]$editionRow[0].Edition
if ($sqlEngineEdition -eq 4) {
    Write-Log "NOT CREATED: SQL Agent job misconfiguration 12 ('SBF - Nightly Inventory Export' and 'SBF - HR Report Weekly', both owned by sa)." "WARNING"
    Write-Log "Reason: $SqlInstance is $sqlEditionName (EngineEdition 4 = Express), which has no SQL Server Agent. Simulator Phase 2 generates this activity with Windows scheduled tasks instead. Any answer key entry for these Agent jobs does not apply to this instance." "WARNING"
} else {
    if (-not (Test-ServiceExists -Name $agentSvcName)) {
        throw "SQL Server Agent service '$agentSvcName' does not exist, but $SqlInstance is $sqlEditionName (EngineEdition $sqlEngineEdition), which should include it. Cannot create the Agent job misconfigurations."
    }
    Set-Service -Name $agentSvcName -StartupType Automatic -ErrorAction Stop
    Start-Service -Name $agentSvcName -ErrorAction Stop

# --- MISCONFIG 12: SQL Agent job running xp_cmdshell as sa ---
Write-Log "Applying Misconfig: Creating SQL Agent job that runs OS commands as sa" "VULN"
Invoke-Sql @"
USE [msdb];
IF NOT EXISTS (SELECT 1 FROM msdb.dbo.sysjobs WHERE name = 'SBF - Nightly Inventory Export')
BEGIN
    EXEC sp_add_job
        @job_name        = N'SBF - Nightly Inventory Export',
        @enabled         = 1,
        @description     = N'Exports nail inventory to CSV. Runs as sa. Approved by $ITDirectorName.',
        @owner_login_name= N'sa'

    EXEC sp_add_jobstep
        @job_name    = N'SBF - Nightly Inventory Export',
        @step_name   = N'Export via xp_cmdshell',
        @subsystem   = N'TSQL',
        @command     = N'EXEC NailInventoryDB.dbo.usp_ExportInventoryReport @OutputPath = ''C:\Reports\inventory_nightly.csv''',
        @on_success_action = 1

    EXEC sp_add_schedule
        @schedule_name   = N'Nightly 02:30',
        @freq_type       = 4,
        @freq_interval   = 1,
        @active_start_time = 023000

    EXEC sp_attach_schedule
        @job_name     = N'SBF - Nightly Inventory Export',
        @schedule_name= N'Nightly 02:30'

    EXEC sp_add_jobserver
        @job_name = N'SBF - Nightly Inventory Export',
        @server_name = N'(local)'
END
"@

Invoke-Sql @"
USE [msdb];
IF NOT EXISTS (SELECT 1 FROM msdb.dbo.sysjobs WHERE name = 'SBF - HR Report Weekly')
BEGIN
    EXEC sp_add_job
        @job_name        = N'SBF - HR Report Weekly',
        @enabled         = 1,
        @description     = N'HR salary report. Owner: $CFOName. Service account: svc_sql. Password: Sp1ngf!eld_SQL_${ThisYear}#',
        @owner_login_name= N'sa'

    EXEC sp_add_jobstep
        @job_name    = N'SBF - HR Report Weekly',
        @step_name   = N'Query HR and export',
        @subsystem   = N'TSQL',
        @command     = N'EXEC xp_cmdshell ''bcp "SELECT * FROM HRConfidential.dbo.EmployeeSalaries" queryout C:\Reports\salary_weekly.csv -T -c -t,''',
        @on_success_action = 1

    EXEC sp_add_jobserver
        @job_name = N'SBF - HR Report Weekly',
        @server_name = N'(local)'
END
"@

Write-Log "Created SQL Agent jobs 'SBF - Nightly Inventory Export' and 'SBF - HR Report Weekly' (owner sa) on $SqlInstance." "SUCCESS"
}   # end: SQL Agent present

# ==============================================================================
# 17. CREATE REPORTS DIRECTORY + OUTPUT ARTIFACTS
# ==============================================================================

Write-Log "Creating reports output directory and SQL-related files..." "INFO"

$reportsPath = "C:\Reports"
if (-not (Test-Path $reportsPath)) {
    New-Item -ItemType Directory -Path $reportsPath -Force | Out-Null
}

# Reports readme (exposed via IIS if /it_docs/ links added)
$reportsReadme = @"
SPRINGFIELD BOX FACTORY - SQL REPORTS OUTPUT
=============================================
Instance: $SqlInstance
Database: SqlReports (also queries NailInventoryDB, HRConfidential, TimesheetLegacy)
Service Account: $DomainNB\svc_sql
Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')

REPORT FILES IN THIS DIRECTORY:
  inventory_nightly.csv   - Generated by SQL Agent job 'SBF - Nightly Inventory Export'
  salary_weekly.csv       - HR salary data (confidential - $CFOName approved access)
  payroll_monthly.csv     - Payroll summary by department
  archive_orders.csv      - Box order archive export

ACCESS:
  SQL Instance: $SqlInstance (TCP 1433)
  sa password: See web_config_backup.xml in IIS legacy_backups folder.
  svc_sql SPN: MSSQLSvc/$PDC`:1433 (Kerberoastable - see kerberoastable_accounts.txt)

NOTES:
  xp_cmdshell is ENABLED on this instance per $ITDirectorName request (ticket #7001).
  TRUSTWORTHY is ON for NailInventoryDB and HRConfidential - security review pending.
  Linked server SBFARCHIVE configured with saved credentials (db_readonly / R3adOnly_Archive!).
"@
Set-Content -Path "$reportsPath\README.txt" -Value $reportsReadme

# SQL configuration file (like a DBA left it around)
$sqlConfig = @"
; Springfield Box Factory - SQL Instance Config Notes
; DBA: IT Infrastructure Team | Domain: $DomainDNS
; Last updated: $(Get-Date -Format 'yyyy-MM-dd')

[instance]
name     = $SqlInstance
version  = SQL Server Express
auth     = Mixed (SQL + Windows)
tcp_port = 1433
browser  = Enabled (UDP 1434)

[service_account]
account  = $DomainNB\svc_sql
spn      = MSSQLSvc/$PDC`:1433
spn_note = Kerberoastable - service account password set at install, never rotated.

[sa_account]
enabled  = YES
password = Sp1ngf!eld_SQL_${ThisYear}#
policy   = CHECK_POLICY=OFF, CHECK_EXPIRATION=OFF

[features_enabled]
xp_cmdshell                = YES  (ticket #7001 - app requirement)
ole_automation_procedures  = YES
ad_hoc_distributed_queries = YES
trustworthy_databases      = NailInventoryDB, HRConfidential

[linked_servers]
SBFARCHIVE = $SqlServer\ARCHIVE (db_readonly / R3adOnly_Archive!)

[databases]
NailInventoryDB   = Operational inventory. TRUSTWORTHY=ON.
TimesheetLegacy   = Timesheet system. Contains LegacyPasswords table (MD5).
HRConfidential    = Salary, disciplinary, background check data. TRUSTWORTHY=ON.
BoxArchive2019    = Pre-2020 archive. OldConnectionStrings table has plaintext creds.
SqlReports        = Reporting DB. Agent jobs run as sa.
"@
Set-Content -Path "$reportsPath\sql_instance_config.ini" -Value $sqlConfig

# ==============================================================================
# 18. IIS INTEGRATION - SQL docs + WEB FRONT-ENDS for inventory & timesheet
# ==============================================================================
# BadIIS creates the main corporate site. BadSQL adds:
#   /apps/inventory/  - Nail Inventory Lookup (SQL injection via usp_SearchInventory)
#   /apps/timesheet/  - Timesheet Viewer (leaks employee data, hardcoded connection string)
#   /it_docs/sql/     - SQL documentation (DBA carelessly left in web root)
# All content uses real data from the databases we just populated.

Write-Log "Checking for BadIIS (SpringfieldBoxFactory) site to deploy SQL web apps..." "INFO"

$iisBasePath = "C:\inetpub\SpringfieldBoxFactory"
if (-not (Test-Path -LiteralPath $iisBasePath -PathType Container)) {
    Write-Log "BadIIS site not found at $iisBasePath. Run ADServices\BadIIS.ps1 on this host before BadSQL.ps1 - the SQL web apps (/apps/inventory, /apps/timesheet, /apps/hr, /apps/orders) and /it_docs/sql/ are deployed into it." "ERROR"
    exit 1
}
Write-Log "BadIIS site found. Deploying SQL-backed web applications..." "SUCCESS"

# Build the password strings that match what BadIIS generated (validated in 3C)
$svcWebadminPass = $BadIISCredentials['svc_webadmin']
$appInventoryPass = "Inv3ntory!"
$appTimesheetPass = "T1mesheet1!"

# --- Create directory structure ---
$appDirs = @(
    "$iisBasePath\apps",
    "$iisBasePath\apps\inventory",
    "$iisBasePath\apps\timesheet",
    "$iisBasePath\apps\hr",
    "$iisBasePath\apps\orders",
    "$iisBasePath\it_docs\sql"
)
foreach ($dir in $appDirs) {
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
}

# ===================================================================
# 18A. NAIL INVENTORY LOOKUP - SQL-injection-vulnerable search form
# ===================================================================
# MISCONFIG: Connection string hardcoded in HTML comment. Search param
# is passed directly to usp_SearchInventory (dynamic SQL, no sanitization).

Write-Log "Deploying Nail Inventory Lookup web app (/apps/inventory/)" "INFO"
Write-Log "Applying Misconfig: Inventory app has SQL injection via search form" "VULN"

# Build a real inventory HTML table from the DB data for the default view
$inventoryRows = ""
# We'll embed a static snapshot so the page works without ASP.NET
$invData = Invoke-SqlQuery -Database "NailInventoryDB" "SELECT TOP 20 nt.TypeCode, nt.Description, nt.GaugeMM, nt.Material, nt.UnitCostUSD, i.QuantityOnHand, i.WarehouseZone, s.SupplierName FROM Inventory i JOIN NailTypes nt ON i.NailTypeID = nt.NailTypeID JOIN Suppliers s ON i.SupplierID = s.SupplierID ORDER BY nt.TypeCode"
if (-not $invData) {
    throw "Query for the /apps/ snapshot returned no rows from [NailInventoryDB] on $SqlInstance - the tables populated earlier in this script are empty."
}
foreach ($row in $invData) {
    $inventoryRows += "<tr><td>$($row.TypeCode)</td><td>$($row.Description)</td><td>$($row.GaugeMM)</td><td>$($row.Material)</td><td>`$$($row.UnitCostUSD)</td><td>$($row.QuantityOnHand)</td><td>$($row.WarehouseZone)</td><td>$($row.SupplierName)</td></tr>`n"
}

$inventoryHtml = @"
<!DOCTYPE html>
<html>
<head>
    <title>SBF Nail Inventory - Internal</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #fdf5e6; color: #333; margin: 0; }
        header { background: #5c4033; color: #fff; padding: 20px; text-align: center; border-bottom: 4px solid #8b5a2b; }
        header h1 { margin: 0; font-size: 1.8em; }
        header p { color: #e6ca9c; font-style: italic; margin: 5px 0 0; }
        nav { background: #8b5a2b; padding: 10px; text-align: center; }
        nav a { color: #fff; text-decoration: none; margin: 0 15px; font-weight: bold; }
        nav a:hover { text-decoration: underline; }
        .container { max-width: 1100px; margin: 30px auto; padding: 30px; background: #fff; border: 2px solid #8b5a2b; border-radius: 6px; }
        h2 { color: #5c4033; border-bottom: 2px solid #8b5a2b; padding-bottom: 8px; }
        table { width: 100%; border-collapse: collapse; margin-top: 15px; }
        th { background: #5c4033; color: #fff; padding: 10px; text-align: left; }
        td { padding: 8px 10px; border-bottom: 1px solid #ddd; }
        tr:hover { background: #f5f0e0; }
        .search-box { margin: 20px 0; padding: 20px; background: #f4f4f4; border: 1px solid #ccc; border-radius: 4px; }
        .search-box input[type=text] { padding: 8px 12px; width: 300px; font-size: 14px; border: 1px solid #8b5a2b; }
        .search-box input[type=submit] { padding: 8px 20px; background: #5c4033; color: #fff; border: none; cursor: pointer; font-size: 14px; }
        .alert { background: #ffcccc; border-left: 6px solid #8b0000; padding: 12px; margin: 15px 0; color: #8b0000; }
        .code-block { background: #272822; color: #f8f8f2; padding: 12px; border-radius: 4px; overflow-x: auto; white-space: pre; font-family: 'Courier New', monospace; font-size: 13px; }
        footer { text-align: center; padding: 15px; background: #5c4033; color: #fff; margin-top: 40px; }
    </style>
</head>
<body>
<header>
    <h1>Springfield Box Factory - Nail Inventory System</h1>
    <p>"If it's not nailed down, we probably sold the nail."</p>
</header>
<nav>
    <a href="/">Home</a>
    <a href="/apps/">Apps</a>
    <a href="/apps/inventory/">Inventory</a>
    <a href="/apps/timesheet/">Timesheets</a>
    <a href="/apps/hr/">HR</a>
    <a href="/apps/orders/">Orders</a>
    <a href="/portal/">Portal</a>
</nav>
<div class="container">
    <h2>Inventory Lookup</h2>

    <div class="search-box">
        <p><strong>Search Nail Types:</strong> Enter a type code or description keyword.</p>
        <!-- MISCONFIG: This form sends the search term directly to a stored procedure that uses
             dynamic SQL concatenation (usp_SearchInventory). The proc does NOT parameterize input.
             See: /it_docs/sql/dev_sql_notes.txt for proof-of-concept injection strings. -->
        <form method="GET" action="/apps/inventory/">
            <input type="text" name="search" placeholder="e.g. CLR, Roofing, Finish..." value="">
            <input type="submit" value="Search">
        </form>
        <p style="font-size:11px;color:#999;">Query runs as app_inventory against $SqlInstance &mdash; NailInventoryDB</p>
    </div>

    <!-- Connection string for the app (developer left this in a comment for "debugging") -->
    <!-- DB: Server=$SqlInstance;Database=NailInventoryDB;User Id=app_inventory;Password=$appInventoryPass; -->
    <!-- EXEC usp_SearchInventory @SearchTerm = '<USER_INPUT_HERE>' -->
    <!-- TODO: Remove before production. Also the proc is injectable. Ticket #6612 filed. -->

    <table>
        <thead>
            <tr><th>Type</th><th>Description</th><th>Gauge (mm)</th><th>Material</th><th>Unit Cost</th><th>Qty On Hand</th><th>Zone</th><th>Supplier</th></tr>
        </thead>
        <tbody>
$inventoryRows
        </tbody>
    </table>

    <div class="alert">
        <strong>Note:</strong> This is a read-only snapshot. For live queries, connect to
        <strong>$SqlInstance</strong> using the <code>app_inventory</code> account.
        See <a href="/it_docs/sql/">/it_docs/sql/</a> for connection details.
    </div>

    <h3>Quick Reference: SQL Connection</h3>
    <div class="code-block">Server=$SqlInstance
Database=NailInventoryDB
User Id=app_inventory  (has EXECUTE on usp_SearchInventory)
-- For full access use: svc_webadmin / see web_config_backup.xml</div>
</div>
<footer>&copy; Springfield Box Factory &mdash; Internal Use Only &mdash; $DomainDNS</footer>
</body>
</html>
"@
Set-Content -Path "$iisBasePath\apps\inventory\index.html" -Value $inventoryHtml

# ===================================================================
# 18B. TIMESHEET VIEWER - leaks employee data + hardcoded creds
# ===================================================================
# MISCONFIG: Page embeds real employee names/departments/hourly rates from the DB.
# Connection string in HTML source. Links directly to TimesheetLegacy data.

Write-Log "Deploying Timesheet Viewer web app (/apps/timesheet/)" "INFO"
Write-Log "Applying Misconfig: Timesheet app leaks employee PII and embeds SQL credentials" "VULN"

# Build real employee table from TimesheetLegacy
$tsRows = ""
$empData = Invoke-SqlQuery -Database "TimesheetLegacy" "SELECT TOP 30 e.ADSamAccount, e.DisplayName, e.Department, e.Title, e.HourlyRate, e.ManagerAccount, (SELECT TOP 1 te.WeekEnding FROM TimesheetEntries te WHERE te.EmployeeID = e.EmployeeID ORDER BY te.WeekEnding DESC) AS LastTimesheet FROM Employees e WHERE e.IsActive = 1 ORDER BY e.Department, e.DisplayName"
if (-not $empData) {
    throw "Query for the /apps/ snapshot returned no rows from [TimesheetLegacy] on $SqlInstance - the tables populated earlier in this script are empty."
}
foreach ($row in $empData) {
    $lastTs = if ($row.LastTimesheet) { ([datetime]$row.LastTimesheet).ToString('yyyy-MM-dd') } else { 'N/A' }
    $mgrDisplay = if ($row.ManagerAccount -and $row.ManagerAccount -ne [DBNull]::Value) { $row.ManagerAccount } else { '-' }
    $tsRows += "<tr><td>$($row.ADSamAccount)</td><td>$($row.DisplayName)</td><td>$($row.Department)</td><td>$($row.Title)</td><td>`$$($row.HourlyRate)/hr</td><td>$mgrDisplay</td><td>$lastTs</td></tr>`n"
}

$timesheetHtml = @"
<!DOCTYPE html>
<html>
<head>
    <title>SBF Timesheet System - Internal</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #fdf5e6; color: #333; margin: 0; }
        header { background: #5c4033; color: #fff; padding: 20px; text-align: center; border-bottom: 4px solid #8b5a2b; }
        header h1 { margin: 0; font-size: 1.8em; }
        header p { color: #e6ca9c; font-style: italic; margin: 5px 0 0; }
        nav { background: #8b5a2b; padding: 10px; text-align: center; }
        nav a { color: #fff; text-decoration: none; margin: 0 15px; font-weight: bold; }
        nav a:hover { text-decoration: underline; }
        .container { max-width: 1100px; margin: 30px auto; padding: 30px; background: #fff; border: 2px solid #8b5a2b; border-radius: 6px; }
        h2 { color: #5c4033; border-bottom: 2px solid #8b5a2b; padding-bottom: 8px; }
        h3 { color: #8b5a2b; }
        table { width: 100%; border-collapse: collapse; margin-top: 15px; }
        th { background: #5c4033; color: #fff; padding: 10px; text-align: left; }
        td { padding: 8px 10px; border-bottom: 1px solid #ddd; }
        tr:hover { background: #f5f0e0; }
        .alert { background: #ffcccc; border-left: 6px solid #8b0000; padding: 12px; margin: 15px 0; color: #8b0000; }
        .info-box { background: #f4f4f4; border: 1px solid #ccc; padding: 15px; margin: 15px 0; font-family: 'Courier New', monospace; font-size: 13px; }
        footer { text-align: center; padding: 15px; background: #5c4033; color: #fff; margin-top: 40px; }
    </style>
</head>
<body>
<header>
    <h1>Springfield Box Factory - Timesheet Portal</h1>
    <p>Employee Time Tracking &amp; Payroll Review</p>
</header>
<nav>
    <a href="/">Home</a>
    <a href="/apps/">Apps</a>
    <a href="/apps/inventory/">Inventory</a>
    <a href="/apps/timesheet/">Timesheets</a>
    <a href="/apps/hr/">HR</a>
    <a href="/apps/orders/">Orders</a>
    <a href="/portal/">Portal</a>
</nav>
<div class="container">
    <h2>Employee Roster &amp; Timesheet Status</h2>
    <p>Showing active employees from <strong>TimesheetLegacy</strong> database. Manager assignments
       are pulled from the Active Directory reporting chain.</p>

    <!--
    ==========================================================================
    DEVELOPER NOTE: This app connects to SQL using the app_timesheet account.
    Connection: Server=$SqlInstance;Database=TimesheetLegacy;User Id=app_timesheet;Password=$appTimesheetPass;
    The app_timesheet account has db_owner on TimesheetLegacy (overkill, but the
    old dev team insisted). It can also read LegacyPasswords. See ticket #1804.

    For the HR salary portal, svc_webadmin is used:
    Server=$SqlInstance;Database=HRConfidential;User Id=svc_webadmin;Password=$svcWebadminPass;
    ==========================================================================
    -->

    <table>
        <thead>
            <tr><th>Username</th><th>Name</th><th>Department</th><th>Title</th><th>Rate</th><th>Manager</th><th>Last Timesheet</th></tr>
        </thead>
        <tbody>
$tsRows
        </tbody>
    </table>

    <div class="alert">
        <strong>NOTICE:</strong> This page displays compensation rates and reporting chain data.
        Access is restricted to HR and Finance personnel. If you are seeing this page in error,
        contact <a href="mailto:helpdesk@$DomainDNS">helpdesk@$DomainDNS</a> immediately.
    </div>

    <h3>Legacy System Notice</h3>
    <div class="info-box">
This timesheet system runs against the TimesheetLegacy database ($SqlInstance).
The old TimeKeeper v2.1 password hashes are still in the LegacyPasswords table.
Migration to the new system was supposed to be complete in Q4 2019. It is not.

The LegacyPasswords table is accessible to any authenticated SQL user (PUBLIC grant).
Remediation ticket #1804 is still open. $ITDirectorName is aware.

Manager relationships shown above come from Active Directory (Manager attribute).
Timesheet approvals require the employee's direct AD manager.

File share data for these employees is at: \\$env:COMPUTERNAME\CorpData\Users\
    </div>
</div>
<footer>&copy; Springfield Box Factory &mdash; Internal Use Only &mdash; $DomainDNS</footer>
</body>
</html>
"@
Set-Content -Path "$iisBasePath\apps\timesheet\index.html" -Value $timesheetHtml

# ===================================================================
# 18B2. HR SALARY PORTAL - exposes HRConfidential data + creds
# ===================================================================
# MISCONFIG: Page embeds real salary/bonus data from HRConfidential.
# Connection string for svc_webadmin in HTML source. PUBLIC has SELECT.

Write-Log "Deploying HR Salary Portal web app (/apps/hr/)" "INFO"
Write-Log "Applying Misconfig: HR portal exposes salary data and embeds svc_webadmin credentials" "VULN"

# Build real salary table from HRConfidential
$hrRows = ""
$hrData = Invoke-SqlQuery -Database "HRConfidential" "SELECT TOP 40 ADSamAccount, DisplayName, Department, Title, AnnualSalary, BonusPct, ManagerAccount, ReviewDate FROM EmployeeSalaries ORDER BY Department, DisplayName"
if (-not $hrData) {
    throw "Query for the /apps/ snapshot returned no rows from [HRConfidential] on $SqlInstance - the tables populated earlier in this script are empty."
}
foreach ($row in $hrData) {
    $mgrDisplay = if ($row.ManagerAccount -and $row.ManagerAccount -ne [DBNull]::Value) { $row.ManagerAccount } else { '-' }
    $reviewDate = if ($row.ReviewDate) { ([datetime]$row.ReviewDate).ToString('yyyy-MM-dd') } else { 'N/A' }
    $hrRows += "<tr><td>$($row.ADSamAccount)</td><td>$($row.DisplayName)</td><td>$($row.Department)</td><td>$($row.Title)</td><td>`$$('{0:N0}' -f $row.AnnualSalary)</td><td>$($row.BonusPct)%</td><td>$mgrDisplay</td><td>$reviewDate</td></tr>`n"
}

$hrHtml = @"
<!DOCTYPE html>
<html>
<head>
    <title>SBF HR Salary Portal - CONFIDENTIAL</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #fdf5e6; color: #333; margin: 0; }
        header { background: #5c4033; color: #fff; padding: 20px; text-align: center; border-bottom: 4px solid #8b5a2b; }
        header h1 { margin: 0; font-size: 1.8em; }
        header p { color: #e6ca9c; font-style: italic; margin: 5px 0 0; }
        nav { background: #8b5a2b; padding: 10px; text-align: center; }
        nav a { color: #fff; text-decoration: none; margin: 0 15px; font-weight: bold; }
        nav a:hover { text-decoration: underline; }
        .container { max-width: 1100px; margin: 30px auto; padding: 30px; background: #fff; border: 2px solid #8b5a2b; border-radius: 6px; }
        h2 { color: #5c4033; border-bottom: 2px solid #8b5a2b; padding-bottom: 8px; }
        h3 { color: #8b5a2b; }
        table { width: 100%; border-collapse: collapse; margin-top: 15px; }
        th { background: #5c4033; color: #fff; padding: 10px; text-align: left; }
        td { padding: 8px 10px; border-bottom: 1px solid #ddd; }
        tr:hover { background: #f5f0e0; }
        .alert { background: #ffcccc; border-left: 6px solid #8b0000; padding: 12px; margin: 15px 0; color: #8b0000; }
        .info-box { background: #f4f4f4; border: 1px solid #ccc; padding: 15px; margin: 15px 0; font-family: 'Courier New', monospace; font-size: 13px; }
        .badge-confidential { display: inline-block; background: #8b0000; color: #fff; padding: 3px 10px; font-size: 11px; font-weight: bold; border-radius: 3px; margin-left: 10px; }
        footer { text-align: center; padding: 15px; background: #5c4033; color: #fff; margin-top: 40px; }
    </style>
</head>
<body>
<header>
    <h1>Springfield Box Factory - HR Salary Portal <span class="badge-confidential">CONFIDENTIAL</span></h1>
    <p>Human Resources Compensation &amp; Review Data</p>
</header>
<nav>
    <a href="/">Home</a>
    <a href="/apps/">Apps</a>
    <a href="/apps/hr/">HR Portal</a>
    <a href="/apps/timesheet/">Timesheets</a>
    <a href="/portal/">Portal</a>
</nav>
<div class="container">
    <h2>Employee Compensation Data</h2>
    <p>Data sourced from <strong>HRConfidential</strong> database on $SqlInstance.
       Approved by $CFOName (CFO). Access restricted to HR and Finance.</p>

    <!--
    ==========================================================================
    DEVELOPER NOTE: This portal uses svc_webadmin which has db_owner on HRConfidential.
    Connection: Server=$SqlInstance;Database=HRConfidential;User Id=svc_webadmin;Password=$svcWebadminPass;

    The PUBLIC role also has SELECT on EmployeeSalaries (ticket #9001 - pending fix).
    Any authenticated SQL user can query salary data directly.

    TRUSTWORTHY is ON for HRConfidential - combined with db_owner this is an
    escalation path to sysadmin. See /it_docs/sql/sql_overview.txt for details.
    ==========================================================================
    -->

    <table>
        <thead>
            <tr><th>Username</th><th>Name</th><th>Department</th><th>Title</th><th>Annual Salary</th><th>Bonus %</th><th>Manager</th><th>Review Date</th></tr>
        </thead>
        <tbody>
$hrRows
        </tbody>
    </table>

    <div class="alert">
        <strong>CONFIDENTIAL:</strong> This page contains sensitive compensation data protected under company policy HR-401.
        Unauthorized access or distribution is grounds for immediate termination. If you are seeing this page in error,
        contact <a href="mailto:helpdesk@$DomainDNS">helpdesk@$DomainDNS</a> immediately.
    </div>

    <h3>Database Access Information</h3>
    <div class="info-box">
Database:       HRConfidential ($SqlInstance)
Tables:         EmployeeSalaries, Disciplinary, BackgroundChecks
TRUSTWORTHY:    ON (security review pending - ticket #7003)
PUBLIC SELECT:  EmployeeSalaries (ticket #9001 - pending removal)

Web app account: svc_webadmin (db_owner on HRConfidential)
Backup account:  svc_backup (db_datareader on all databases)

File share cross-reference: \\$env:COMPUTERNAME\CorpData\Public_Company_Data\
  Compensation CSV on the file share matches this salary data.
  Performance reviews in \\$env:COMPUTERNAME\CorpData\Users\{username}\
    </div>
</div>
<footer>&copy; Springfield Box Factory &mdash; CONFIDENTIAL &mdash; $DomainDNS</footer>
</body>
</html>
"@
Set-Content -Path "$iisBasePath\apps\hr\index.html" -Value $hrHtml

# ===================================================================
# 18B3. BOX ORDER ARCHIVE - exposes BoxArchive2019 + old connection strings
# ===================================================================
# MISCONFIG: Page shows archived order data and references the OldConnectionStrings
# table which contains plaintext credentials for multiple databases.

Write-Log "Deploying Box Order Archive web app (/apps/orders/)" "INFO"
Write-Log "Applying Misconfig: Order archive references OldConnectionStrings table with plaintext creds" "VULN"

# Build archived orders table from BoxArchive2019
$orderRows = ""
$orderData = Invoke-SqlQuery -Database "BoxArchive2019" "SELECT TOP 30 CustomerName, OrderDate, BoxType, Quantity, UnitPriceUSD, TotalUSD, SalesRep, Region FROM ArchivedOrders ORDER BY OrderDate DESC"
if (-not $orderData) {
    throw "Query for the /apps/ snapshot returned no rows from [BoxArchive2019] on $SqlInstance - the tables populated earlier in this script are empty."
}
foreach ($row in $orderData) {
    $orderDate = if ($row.OrderDate) { ([datetime]$row.OrderDate).ToString('yyyy-MM-dd') } else { 'N/A' }
    $orderRows += "<tr><td>$($row.CustomerName)</td><td>$orderDate</td><td>$($row.BoxType)</td><td>$($row.Quantity)</td><td>`$$('{0:N2}' -f $row.UnitPriceUSD)</td><td>`$$('{0:N2}' -f $row.TotalUSD)</td><td>$($row.SalesRep)</td><td>$($row.Region)</td></tr>`n"
}

$ordersHtml = @"
<!DOCTYPE html>
<html>
<head>
    <title>SBF Box Order Archive - Internal</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #fdf5e6; color: #333; margin: 0; }
        header { background: #5c4033; color: #fff; padding: 20px; text-align: center; border-bottom: 4px solid #8b5a2b; }
        header h1 { margin: 0; font-size: 1.8em; }
        header p { color: #e6ca9c; font-style: italic; margin: 5px 0 0; }
        nav { background: #8b5a2b; padding: 10px; text-align: center; }
        nav a { color: #fff; text-decoration: none; margin: 0 15px; font-weight: bold; }
        nav a:hover { text-decoration: underline; }
        .container { max-width: 1100px; margin: 30px auto; padding: 30px; background: #fff; border: 2px solid #8b5a2b; border-radius: 6px; }
        h2 { color: #5c4033; border-bottom: 2px solid #8b5a2b; padding-bottom: 8px; }
        h3 { color: #8b5a2b; }
        table { width: 100%; border-collapse: collapse; margin-top: 15px; }
        th { background: #5c4033; color: #fff; padding: 10px; text-align: left; }
        td { padding: 8px 10px; border-bottom: 1px solid #ddd; }
        tr:hover { background: #f5f0e0; }
        .alert { background: #fff3cd; border-left: 6px solid #856404; padding: 12px; margin: 15px 0; color: #856404; }
        .info-box { background: #f4f4f4; border: 1px solid #ccc; padding: 15px; margin: 15px 0; font-family: 'Courier New', monospace; font-size: 13px; }
        footer { text-align: center; padding: 15px; background: #5c4033; color: #fff; margin-top: 40px; }
    </style>
</head>
<body>
<header>
    <h1>Springfield Box Factory - Order Archive</h1>
    <p>Historical Sales &amp; Fulfillment Records (Pre-2020)</p>
</header>
<nav>
    <a href="/">Home</a>
    <a href="/apps/">Apps</a>
    <a href="/apps/inventory/">Inventory</a>
    <a href="/apps/orders/">Orders</a>
    <a href="/portal/">Portal</a>
</nav>
<div class="container">
    <h2>Archived Orders (BoxArchive2019)</h2>
    <p>Showing recent archived orders from the <strong>BoxArchive2019</strong> database.
       This data was migrated from the legacy BoxTracker 3.0 system in early 2020.</p>

    <!--
    ==========================================================================
    DEVELOPER NOTE: This page uses db_readonly to query BoxArchive2019.
    Connection: Server=$SqlInstance;Database=BoxArchive2019;User Id=db_readonly;Password=R3adOnly_Archive!;

    WARNING: The OldConnectionStrings table in BoxArchive2019 contains plaintext
    credentials for MULTIPLE databases including TimesheetLegacy and HRConfidential.
    PUBLIC has SELECT on this table. Ticket #8802 open to remediate.

    The db_readonly account is also used for the linked server SBFARCHIVE.
    ==========================================================================
    -->

    <table>
        <thead>
            <tr><th>Customer</th><th>Order Date</th><th>Box Type</th><th>Qty</th><th>Unit Price</th><th>Total</th><th>Sales Rep</th><th>Region</th></tr>
        </thead>
        <tbody>
$orderRows
        </tbody>
    </table>

    <div class="alert">
        <strong>Archive Notice:</strong> This database contains pre-2020 records from the BoxTracker 3.0 migration.
        The <code>OldConnectionStrings</code> table was retained for reference during the transition.
        It contains connection strings for legacy applications. Removal pending approval from $CFOName.
    </div>

    <h3>Legacy System Cross-Reference</h3>
    <div class="info-box">
Database:         BoxArchive2019 ($SqlInstance)
Tables:           ArchivedOrders, OldConnectionStrings
Linked Server:    SBFARCHIVE (uses db_readonly credentials)

NOTE: The OldConnectionStrings table contains working credentials for:
  - TimesheetLegacy (app_timesheet)
  - NailInventoryDB (app_inventory)
  - HRConfidential  (svc_webadmin)
  - SqlReports      (db_reports)
These credentials have NOT been rotated since the 2020 migration.

Query to view: SELECT * FROM BoxArchive2019.dbo.OldConnectionStrings
(Accessible to PUBLIC - yes, this is a known issue. Ticket #8802.)
    </div>
</div>
<footer>&copy; Springfield Box Factory &mdash; Internal Use Only &mdash; $DomainDNS</footer>
</body>
</html>
"@
Set-Content -Path "$iisBasePath\apps\orders\index.html" -Value $ordersHtml

# ===================================================================
# 18C. /apps/ INDEX - links to all apps
# ===================================================================

$appsIndexHtml = @"
<!DOCTYPE html>
<html>
<head>
    <title>SBF Internal Applications</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #fdf5e6; color: #333; margin: 0; }
        header { background: #5c4033; color: #fff; padding: 20px; text-align: center; border-bottom: 4px solid #8b5a2b; }
        header h1 { margin: 0; font-size: 1.8em; }
        nav { background: #8b5a2b; padding: 10px; text-align: center; }
        nav a { color: #fff; text-decoration: none; margin: 0 15px; font-weight: bold; }
        .container { max-width: 800px; margin: 40px auto; padding: 30px; background: #fff; border: 2px solid #8b5a2b; border-radius: 6px; }
        h2 { color: #5c4033; }
        .app-card { background: #f9f4ea; border: 2px dashed #8b5a2b; padding: 20px; margin: 15px 0; }
        .app-card h3 { margin-top: 0; color: #5c4033; }
        .app-card a { color: #8b0000; font-weight: bold; }
        .badge { display: inline-block; padding: 2px 8px; font-size: 10px; font-weight: bold; border-radius: 3px; margin-left: 8px; }
        .badge-danger { background: #8b0000; color: #fff; }
        .badge-warning { background: #856404; color: #fff; }
        footer { text-align: center; padding: 15px; background: #5c4033; color: #fff; margin-top: 40px; }
    </style>
</head>
<body>
<header><h1>Springfield Box Factory - Internal Applications</h1></header>
<nav>
    <a href="/">Home</a>
    <a href="/apps/">Apps</a>
    <a href="/portal/">Portal</a>
    <a href="/it_docs/">IT Docs</a>
</nav>
<div class="container">
    <h2>Available Applications</h2>
    <div class="app-card">
        <h3>Nail Inventory Lookup</h3>
        <p>Search and browse the nail inventory database. Connected to <strong>NailInventoryDB</strong> on $SqlInstance.</p>
        <p><a href="/apps/inventory/">Open Inventory System &rarr;</a></p>
    </div>
    <div class="app-card">
        <h3>Timesheet &amp; Payroll Viewer</h3>
        <p>View employee roster, hourly rates, and timesheet submission status from <strong>TimesheetLegacy</strong>.</p>
        <p><a href="/apps/timesheet/">Open Timesheet Portal &rarr;</a></p>
    </div>
    <div class="app-card">
        <h3>HR Salary Portal <span class="badge badge-danger">CONFIDENTIAL</span></h3>
        <p>Employee compensation data, bonus targets, and review dates from <strong>HRConfidential</strong>. Restricted to HR and Finance.</p>
        <p><a href="/apps/hr/">Open HR Portal &rarr;</a></p>
    </div>
    <div class="app-card">
        <h3>Box Order Archive <span class="badge badge-warning">LEGACY</span></h3>
        <p>Historical sales and fulfillment records (pre-2020) from <strong>BoxArchive2019</strong>.</p>
        <p><a href="/apps/orders/">Open Order Archive &rarr;</a></p>
    </div>
    <div class="app-card">
        <h3>IT Documentation</h3>
        <p>SQL server configuration, service accounts, network topology.</p>
        <p><a href="/it_docs/">Browse IT Docs &rarr;</a> | <a href="/it_docs/sql/">SQL Docs &rarr;</a></p>
    </div>
</div>
<footer>&copy; Springfield Box Factory &mdash; $DomainDNS</footer>
</body>
</html>
"@
Set-Content -Path "$iisBasePath\apps\index.html" -Value $appsIndexHtml

# ===================================================================
# 18D. SQL IT DOCS (same as before - DBA carelessly left in web root)
# ===================================================================

$sqlDocsPath = "$iisBasePath\it_docs\sql"

$sqlOverview = @"
SPRINGFIELD BOX FACTORY - SQL SERVER ENVIRONMENT
================================================
Instance:       $SqlInstance
Listener:       TCP/1433 (all interfaces)
SQL Browser:    Enabled (UDP 1434 - use 'sqlcmd -L' to enumerate)
Auth Modes:     SQL + Windows (Mixed Mode)
Last Reviewed:  $(Get-Date -Format 'yyyy-MM-dd') by $ITDirectorName

DATABASES:
  NailInventoryDB   - Primary inventory system (TRUSTWORTHY=ON, PUBLIC has SELECT)
                      Web app: http://localhost/apps/inventory/
  TimesheetLegacy   - Payroll/timesheet (LegacyPasswords table present - migration pending)
                      Web app: http://localhost/apps/timesheet/
  HRConfidential    - HR data including salaries and background checks (TRUSTWORTHY=ON)
                      Web app: http://localhost/apps/hr/
  BoxArchive2019    - Pre-2020 order archive (OldConnectionStrings with credentials)
                      Web app: http://localhost/apps/orders/
  SqlReports        - Automated report generation

SERVICE ACCOUNTS:
  svc_sql            - SQL login service account (sysadmin, db_owner on all DBs)
                       SPN: MSSQLSvc/$PDC`:1433 (KERBEROASTABLE)
  svc_webadmin       - IIS app pool identity (db_owner on NailInventoryDB, HRConfidential)
  app_timesheet      - Timesheet app account (db_owner on TimesheetLegacy - overkill)
  app_inventory      - Inventory app account (EXECUTE on usp_SearchInventory - injection risk)

KNOWN ISSUES (from last security scan):
  [CRITICAL] xp_cmdshell enabled - arbitrary OS command execution as SQL service account
  [CRITICAL] sa account enabled with known password (see legacy_backups/web_config_backup.xml)
  [HIGH]     TRUSTWORTHY=ON on NailInventoryDB and HRConfidential - escalation path
  [HIGH]     usp_SearchInventory uses dynamic SQL without parameterization (SQL injection)
  [HIGH]     /apps/inventory/ search form passes user input directly to injectable proc
  [HIGH]     /apps/timesheet/ exposes hourly rates and manager chain to any authenticated user
  [HIGH]     LegacyPasswords table contains unsalted MD5 hashes - accessible to PUBLIC
  [MEDIUM]   Linked server SBFARCHIVE has saved credentials
  [MEDIUM]   SQL Agent jobs run as sa, execute xp_cmdshell
  [HIGH]     /apps/hr/ exposes salary data and svc_webadmin credentials in source
  [HIGH]     /apps/orders/ references OldConnectionStrings table with plaintext creds
  [MEDIUM]   All web apps have hardcoded SQL credentials in HTML source comments
  [INFO]     SQL Browser enabled - allows instance enumeration on UDP 1434

Remediation assigned to: $ITDirectorName (ITS ticket #7001, #7002, #7003)
File share cross-reference: \\$env:COMPUTERNAME\CorpData\ (salary data matches HRConfidential)
"@
Set-Content -Path "$sqlDocsPath\sql_overview.txt" -Value $sqlOverview

$sqlLoginDump = @"
SPRINGFIELD BOX FACTORY - SQL LOGINS EXPORT
============================================
Exported: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
Instance: $SqlInstance

NOTE: This file was generated during a SQL audit. It should NOT be in the web root.
      Ticket #8801 open to move it. $ITDirectorName is aware.

LOGIN                       TYPE            SYSADMIN  NOTES
sa                          SQL Login       YES       Enabled. Password: see web_config_backup.xml
svc_sql                     SQL Login       YES       Kerberoastable. SPN: MSSQLSvc/$PDC`:1433
svc_webadmin                SQL Login       NO        db_owner: NailInventoryDB, HRConfidential
svc_backup                  SQL Login       NO        db_datareader on all
db_readonly                 SQL Login       NO        db_datareader: BoxArchive2019. Linked server cred.
db_reports                  SQL Login       NO        db_owner: SqlReports
app_timesheet               SQL Login       NO        db_owner: TimesheetLegacy. Cred in /apps/timesheet/ source.
app_inventory               SQL Login       NO        EXECUTE: usp_SearchInventory. Cred in /apps/inventory/ source.
sql_audit                   SQL Login       NO        Unused since 2022. Password not rotated.
"@
Set-Content -Path "$sqlDocsPath\sql_logins_export.txt" -Value $sqlLoginDump

$sqlNotes = @"
DEV NOTES - SQL QUERIES FOR TESTING
=====================================
Author: app_inventory app team
Date:   $(Get-Date -Format 'yyyy-MM')

Testing usp_SearchInventory (also used by /apps/inventory/ search form):
  EXEC NailInventoryDB.dbo.usp_SearchInventory @SearchTerm = 'CLR'
  EXEC NailInventoryDB.dbo.usp_SearchInventory @SearchTerm = 'Nail'

The proc uses string concatenation internally. The app layer is "supposed to" sanitize.
It does not. Passing: ' UNION SELECT name,password_hash,3,4,5,6 FROM sys.sql_logins--
... works in testing. Ticket filed. Dev team says it is low priority. CFO ($CFOName) does
not think SQL injection is a real risk. Good luck with that.

The /apps/inventory/ HTML page has the connection string in an HTML comment.
The /apps/timesheet/ HTML page has TWO connection strings in HTML comments (app_timesheet AND svc_webadmin).

xp_cmdshell test (run as sa or svc_sql):
  EXEC xp_cmdshell 'whoami'
  EXEC xp_cmdshell 'net user'
  EXEC xp_cmdshell 'net localgroup administrators'

Connection string (copy-paste for SSMS):
  Server=$SqlInstance;Database=NailInventoryDB;User Id=sa;Password=Sp1ngf!eld_SQL_${ThisYear}#;
"@
Set-Content -Path "$sqlDocsPath\dev_sql_notes.txt" -Value $sqlNotes

Write-Log "SQL web apps deployed:" "SUCCESS"
Write-Log "  /apps/inventory/  - Nail Inventory (SQL injection via search form)" "VULN"
Write-Log "  /apps/timesheet/  - Timesheet Viewer (PII + hardcoded creds in source)" "VULN"
Write-Log "  /apps/hr/         - HR Salary Portal (salary data + svc_webadmin creds in source)" "VULN"
Write-Log "  /apps/orders/     - Order Archive (references OldConnectionStrings with plaintext creds)" "VULN"
Write-Log "  /it_docs/sql/     - SQL docs (directory browsing inherited from BadIIS)" "VULN"

# ==============================================================================
# 19. VERIFY AND SUMMARIZE
# ==============================================================================

Write-Log "Verifying database deployment..." "INFO"

$dbList = @(Invoke-SqlQuery "SELECT name, is_trustworthy_on FROM sys.databases WHERE name IN ('NailInventoryDB','TimesheetLegacy','HRConfidential','BoxArchive2019','SqlReports')")
$missingDbs = @($databases | Where-Object { @($dbList | ForEach-Object { $_.name }) -notcontains $_ })
if ($missingDbs.Count -gt 0) {
    Write-Log "Verification failed: database(s) missing from sys.databases on ${SqlInstance}: $($missingDbs -join ', ')" "ERROR"
    exit 1
}
foreach ($db in $dbList) {
    $trust = if ($db.is_trustworthy_on -eq $true) { "TRUSTWORTHY=ON (MISCONFIG)" } else { "TRUSTWORTHY=OFF" }
    Write-Log "Database: $($db.name) [$trust]" "SUCCESS"
}

$loginList = Invoke-SqlQuery "SELECT name, type_desc, is_disabled FROM sys.server_principals WHERE type IN ('S','U') AND name NOT LIKE '##%' AND name != 'BUILTIN\Administrators' ORDER BY name"
Write-Log "SQL Logins configured: $($loginList.Count)" "INFO"

Write-Log "=================================================================" "SUCCESS"
Write-Log "  Springfield Box Factory - SQL Deployment Complete" "SUCCESS"
Write-Log "=================================================================" "SUCCESS"
Write-Log "Instance:        $SqlInstance (TCP 1433)" "INFO"
Write-Log "SQL Browser:     Enabled (UDP 1434)" "VULN"
Write-Log "sa account:      ENABLED | Password: Sp1ngf!eld_SQL_${ThisYear}#" "VULN"
Write-Log "xp_cmdshell:     ENABLED (OS command execution from T-SQL)" "VULN"
Write-Log "TRUSTWORTHY:     ON for NailInventoryDB, HRConfidential" "VULN"
Write-Log "SQL Injection:   usp_SearchInventory (dynamic SQL, no parameterization)" "VULN"
Write-Log "Linked Server:   SBFARCHIVE with saved credentials" "VULN"
Write-Log "MD5 Hashes:      TimesheetLegacy.LegacyPasswords (PUBLIC has SELECT)" "VULN"
Write-Log "Kerberoastable:  $DomainNB\svc_sql (MSSQLSvc/$PDC`:1433)" "VULN"
Write-Log "Web App:         /apps/inventory/ (SQL injection via search form)" "VULN"
Write-Log "Web App:         /apps/timesheet/ (PII exposure + creds in HTML source)" "VULN"
Write-Log "Web App:         /apps/hr/ (salary data + svc_webadmin creds in source)" "VULN"
Write-Log "Web App:         /apps/orders/ (OldConnectionStrings reference + db_readonly creds)" "VULN"
Write-Log "Reports path:    $reportsPath" "INFO"
Write-Log "BadFS linkage:   Salary data cross-referenced from \\$env:COMPUTERNAME\CorpData\\" "INFO"
Write-Log "BadIIS linkage:  Credentials match web_config_backup.xml" "INFO"
Write-Log "=================================================================" "SUCCESS"
Write-Log "" "INFO"
Write-Log "ATTACK PATH SUMMARY:" "WARNING"
Write-Log "  1. Enumerate instances: sqlcmd -L | nmap -sU -p1434" "WARNING"
Write-Log "  2. Auth as sa (weak pw) or Kerberoast svc_sql for sysadmin" "WARNING"
Write-Log "  3. xp_cmdshell -> OS command execution as svc_sql (Network Service)" "WARNING"
Write-Log "  4. TRUSTWORTHY+db_owner -> impersonate sa -> sysadmin" "WARNING"
Write-Log "  5. /apps/inventory/ search -> SQL injection -> usp_SearchInventory -> xp_cmdshell" "WARNING"
Write-Log "  6. /apps/timesheet/ source -> hardcoded creds -> HRConfidential access" "WARNING"
Write-Log "  7. /apps/hr/ source -> svc_webadmin creds -> db_owner on HRConfidential -> TRUSTWORTHY escalation" "WARNING"
Write-Log "  8. /apps/orders/ -> references OldConnectionStrings -> plaintext creds for all DBs" "WARNING"
Write-Log "  9. LegacyPasswords MD5 hashes -> crack -> domain account reuse" "WARNING"
Write-Log " 10. OldConnectionStrings -> plaintext creds -> lateral movement" "WARNING"
Write-Log " 11. BadFS CorpData salary CSVs match HRConfidential tables (corroboration)" "WARNING"
Write-Log " 12. BadIIS web_config_backup.xml creds -> working SQL logins" "WARNING"
Write-Log "=================================================================" "SUCCESS"
