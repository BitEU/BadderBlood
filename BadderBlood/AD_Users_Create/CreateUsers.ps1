# =====================================================================
# CreateUsers.ps1 - BadderBlood employee generator
#
# The employee master record is built FIRST, in memory, for the whole
# company at once. Active Directory is then populated FROM that record,
# and BadFS / BadSQL / BadIIS read the same file afterwards. That ordering
# is deliberate: it is the only way one person's salary, hire date, resume
# and tenure can never contradict each other.
#
#   New-EmployeeMasterSet   ->  C:\content\employee_master.csv
#   New-ADUserFromRecord    ->  one AD account per row
#   New-BBServiceAccount    ->  non-human service accounts
#
# Hire dates go back to the 1994 founding and are correlated with level.
# whenCreated cannot be backdated (it is systemOnly in the AD schema), so
# the authoritative hire date lives in msDS-cloudExtensionAttribute1 and
# in the master record. See the README for the forest-rebuild backstory.
# =====================================================================

. (Join-Path $PSScriptRoot 'EmployeePersona.ps1')

# =====================================================================
# ONE-TIME CACHES
# =====================================================================
if (-not $script:_bbNamesCached) {
    $script:_bbNamesCached        = $false
    $script:_bbFamilyNames        = $null
    $script:_bbFemaleNames        = $null
    $script:_bbMaleNames          = $null
    $script:_bbWeightedDepts      = $null
    $script:_bbHierarchyMap       = $null   # Title -> ReportsTo
    $script:_bbTitleLevelMap      = $null   # Title -> Level (int)
    $script:_bbDeptMap            = $null   # Acronym -> Department Name
    $script:_bbTitlesByDept       = $null   # DeptCode -> @(title objects)
    $script:_bbLocalTitleCounts   = @{}     # Title -> running count for capped roles
    $script:_bbPasswordExportPath = $null
    $script:_bbPasswordExportRows = [System.Collections.Generic.List[string]]::new()
}

function Initialize-BBPasswordExportBuffer {
    param([string]$BasePath)
    if (-not $script:_bbPasswordExportPath) {
        $script:_bbPasswordExportPath = Join-Path $BasePath "all_user_passwords.csv"
    }
    if ($null -eq $script:_bbPasswordExportRows) {
        $script:_bbPasswordExportRows = [System.Collections.Generic.List[string]]::new()
    }
}

function Flush-BBPasswordExport {
    if ([string]::IsNullOrWhiteSpace($script:_bbPasswordExportPath)) { return }
    if ($null -eq $script:_bbPasswordExportRows -or $script:_bbPasswordExportRows.Count -eq 0) { return }

    $encoding = [System.Text.Encoding]::UTF8
    $header = "SamAccountName,DisplayName,Department,Password,Domain,HomeDirectory,ShareHost"

    if (-not (Test-Path $script:_bbPasswordExportPath)) {
        $lines = [System.Collections.Generic.List[string]]::new($script:_bbPasswordExportRows.Count + 1)
        $lines.Add($header)
        foreach ($row in $script:_bbPasswordExportRows) { $lines.Add($row) }
        [System.IO.File]::WriteAllLines($script:_bbPasswordExportPath, $lines, $encoding)
    } else {
        [System.IO.File]::AppendAllLines($script:_bbPasswordExportPath, $script:_bbPasswordExportRows, $encoding)
    }
    $script:_bbPasswordExportRows.Clear()
}

# =====================================================================
# SMALL GENERATORS
# =====================================================================
function New-SWRandomPassword {
    param([int]$MinPasswordLength = 8, [int]$MaxPasswordLength = 12)
    $length = Get-Random -Minimum $MinPasswordLength -Maximum ($MaxPasswordLength + 1)
    $charSets = @(
        'abcdefghijkmnpqrstuvwxyz',
        'ABCEFGHJKLMNPQRSTUVWXYZ',
        '23456789',
        '!@#$%^&*'
    )
    $chars = [System.Collections.Generic.List[char]]::new()
    foreach ($set in $charSets) { $chars.Add($set[(Get-Random -Minimum 0 -Maximum $set.Length)]) }
    $all = -join $charSets
    while ($chars.Count -lt $length) { $chars.Add($all[(Get-Random -Minimum 0 -Maximum $all.Length)]) }
    return -join ($chars | Sort-Object { Get-Random })
}

function New-PhoneNumber {
    param([string]$AreaCode = "215")
    return "$AreaCode-$((Get-Random -Minimum 200 -Maximum 999))-$((Get-Random -Minimum 1000 -Maximum 9999))"
}

function New-EmployeeID {
    return "E$((Get-Random -Minimum 100000 -Maximum 999999))"
}

# =====================================================================
# CACHE BUILD
# =====================================================================
function Initialize-BBGeneratorCaches {
    param(
        [string]$ScriptPath,
        [Object[]]$DepartmentList,
        [Object[]]$JobTitleList
    )
    if ($script:_bbNamesCached) { return }

    $script:_bbFamilyNames = @(Get-Content ("$ScriptPath\Names\familynames-usa-top1000.txt"))
    $script:_bbFemaleNames = @(Get-Content ("$ScriptPath\Names\femalenames-usa-top1000.txt"))
    $script:_bbMaleNames   = @(Get-Content ("$ScriptPath\Names\malenames-usa-top1000.txt"))

    # Box plant headcount: ~42% of the company is on the floor
    # (production + warehouse); corporate functions stay small.
    $deptWeights = @{
        'PRD' = 31; 'WHS' = 11; 'ENG' = 8;  'CSV' = 8;  'QUA' = 5
        'SAF' = 3;  'BDE' = 8;  'FIN' = 6;  'HRE' = 4;  'OGC' = 2
        'ITS' = 6;  'SEC' = 3;  'ESM' = 3;  'TST' = 2
    }
    $wd = [System.Collections.Generic.List[string]]::new(100)
    foreach ($d in $deptWeights.Keys) {
        for ($w = 0; $w -lt $deptWeights[$d]; $w++) { $wd.Add($d) }
    }
    $script:_bbWeightedDepts = $wd.ToArray()

    $script:_bbHierarchyMap  = @{}
    $script:_bbTitleLevelMap = @{}
    foreach ($t in $JobTitleList) {
        $script:_bbHierarchyMap[$t.Title]  = $t.ReportsTo
        $script:_bbTitleLevelMap[$t.Title] = [int]$t.Level
    }

    $script:_bbDeptMap = @{}
    foreach ($d in $DepartmentList) { $script:_bbDeptMap[$d.Acronym] = $d.'Department Name' }

    $script:_bbTitlesByDept = @{}
    foreach ($t in $JobTitleList) {
        $key = $t.Acronym
        if (-not $script:_bbTitlesByDept.ContainsKey($key)) {
            $script:_bbTitlesByDept[$key] = [System.Collections.Generic.List[object]]::new()
        }
        $script:_bbTitlesByDept[$key].Add($t)
    }

    $script:_bbNamesCached = $true
}

# =====================================================================
# TITLE SELECTION (singleton caps enforced by a running tally)
# =====================================================================
function Select-BBOffice {
    <#
      People sit where their work is: warehouse staff at the shipping end,
      maintenance in the maintenance shop, office functions in HQ. Roughly one
      person in ten works at the much smaller Chicago plant.
    #>
    param([string]$DeptCode, [Object[]]$OfficeList)

    if ((Get-Random -Minimum 1 -Maximum 101) -le 10) {
        $chi = @($OfficeList | Where-Object { $_.City -eq 'Chicago' })
        if ($chi.Count -gt 0) { return ($chi | Get-Random) }
    }

    $preferred = switch ($DeptCode) {
        'WHS'   { 'Springfield-Shipping' }
        'ENG'   { 'Springfield-Maintenance' }
        'PRD'   { 'Springfield-Plant' }
        'QUA'   { 'Springfield-Plant' }
        'SAF'   { 'Springfield-Plant' }
        default { 'Springfield-HQ' }
    }
    $o = @($OfficeList | Where-Object { $_.Office -eq $preferred })
    if ($o.Count -gt 0) { return $o[0] }
    return ($OfficeList | Get-Random)
}

function Select-BBTitle {
    param([string]$DeptCode)

    $deptTitles = @()
    if ($script:_bbTitlesByDept.ContainsKey($DeptCode)) { $deptTitles += $script:_bbTitlesByDept[$DeptCode] }
    if ($script:_bbTitlesByDept.ContainsKey('CORP'))    { $deptTitles += $script:_bbTitlesByDept['CORP'] }

    $eligible = @()
    foreach ($t in $deptTitles) {
        $cap = [int]$t.MaxCount
        if ($cap -eq 0) {
            # Uncapped roles are L7 supervisors and L8 staff. Aim for roughly
            # one supervisor per nine staff so the org comes out a pyramid.
            $levelShare  = if ([int]$t.Level -ge 8) { 90 } else { 10 }
            $levelTitles = @($script:_bbTitlesByDept[$t.Acronym] | Where-Object { $_.MaxCount -eq '0' -and $_.Level -eq $t.Level }).Count
            $icWeight    = [math]::Max(1, [math]::Round($levelShare / [math]::Max(1, $levelTitles)))
            for ($w = 0; $w -lt $icWeight; $w++) { $eligible += $t }
        } else {
            $existing = if ($script:_bbLocalTitleCounts.ContainsKey($t.Title)) { $script:_bbLocalTitleCounts[$t.Title] } else { 0 }
            if ($existing -lt $cap) {
                $capWeight = [math]::Max(1, 6 - [int]$t.Level)
                for ($w = 0; $w -lt $capWeight; $w++) { $eligible += $t }
            }
        }
    }

    if ($eligible.Count -eq 0 -and $script:_bbTitlesByDept.ContainsKey($DeptCode)) {
        $eligible = @($script:_bbTitlesByDept[$DeptCode] | Where-Object { $_.MaxCount -eq '0' })
    }
    if ($eligible.Count -eq 0 -and $script:_bbTitlesByDept.ContainsKey($DeptCode)) {
        $eligible = @($script:_bbTitlesByDept[$DeptCode])
    }

    $selected = $eligible | Get-Random
    if ([int]$selected.MaxCount -gt 0) {
        if ($script:_bbLocalTitleCounts.ContainsKey($selected.Title)) { $script:_bbLocalTitleCounts[$selected.Title]++ }
        else { $script:_bbLocalTitleCounts[$selected.Title] = 1 }
    }
    return $selected
}

# =====================================================================
# MASTER SET
# =====================================================================
function New-EmployeeMasterSet {
    <#
      .SYNOPSIS
        Builds the whole company in memory and writes the master record.
      .DESCRIPTION
        Touches no Active Directory. Everything AD needs is decided here so
        the directory can be rebuilt from this file at any time.
    #>
    param(
        [int]$Count = 1200,
        [Object[]]$DepartmentList,
        [Object[]]$JobTitleList,
        [Object[]]$OfficeList,
        [string]$ScriptPath,
        [string]$DomainDN      = "DC=spboxfactory,DC=com",
        [string]$DomainDnsRoot = "spboxfactory.com",
        [ValidateRange(0,100)][int]$DriftPercent = 8,
        [string]$OutputPath    = "C:\content\employee_master.csv",
        [datetime]$AsOf        = (Get-Date)
    )

    Initialize-BBGeneratorCaches -ScriptPath $ScriptPath -DepartmentList $DepartmentList -JobTitleList $JobTitleList

    $records  = [System.Collections.Generic.List[object]]::new($Count)
    $usedSams = [System.Collections.Generic.HashSet[string]]::new()

    for ($i = 0; $i -lt $Count; $i++) {
        # ---- name ----
        $surname = $script:_bbFamilyNames | Get-Random
        $givenname = if ((0, 1 | Get-Random) -eq 0) { $script:_bbFemaleNames | Get-Random } else { $script:_bbMaleNames | Get-Random }
        $givenname = (Get-Culture).TextInfo.ToTitleCase($givenname.Trim().ToLower())
        $surname   = (Get-Culture).TextInfo.ToTitleCase($surname.Trim().ToLower())

        $sam = $givenname + "_" + $surname
        if ($sam.Length -gt 20) { $sam = $sam.Substring(0, 20) }
        if ($usedSams.Contains($sam)) {
            $suffix = Get-Random -Minimum 2 -Maximum 99
            $trim = [math]::Min($sam.Length, 20 - ([string]$suffix).Length)
            $sam = $sam.Substring(0, $trim) + $suffix
            if ($usedSams.Contains($sam)) { continue }
        }
        [void]$usedSams.Add($sam)

        # ---- department and title ----
        $deptCode = $script:_bbWeightedDepts | Get-Random
        $selected = Select-BBTitle -DeptCode $deptCode
        $title    = $selected.Title
        $level    = [int]$selected.Level

        # CORP-titled people (CEO and friends) sit in an operating OU
        if ($selected.Acronym -eq 'CORP') { $deptCode = 'ITS' }
        $deptName = $script:_bbDeptMap[$deptCode]

        # ---- office ----
        $office = Select-BBOffice -DeptCode $deptCode -OfficeList $OfficeList

        # ---- OU, with drift ----
        $targetOU = "OU=$deptCode,OU=People,$DomainDN"
        if ((Get-Random -Minimum 1 -Maximum 101) -le $DriftPercent) {
            $driftType = Get-Random -Minimum 1 -Maximum 101
            if ($driftType -le 40) {
                $wrongDept = ($DepartmentList | Where-Object { $_.Acronym -ne $deptCode -and $_.Acronym -notin @('TST','CORP') } | Get-Random).Acronym
                $targetOU = "OU=$wrongDept,OU=People,$DomainDN"
            } elseif ($driftType -le 60) {
                $targetOU = "OU=$deptCode,OU=Stage,$DomainDN"
            } elseif ($driftType -le 80) {
                $tierChoice = @('Tier 1', 'Tier 2') | Get-Random
                $subOU = @('ServiceAccounts', 'Groups', 'Devices') | Get-Random
                $targetOU = "OU=$subOU,OU=$deptCode,OU=$tierChoice,$DomainDN"
            } else {
                $targetOU = "OU=Unassociated,OU=People,$DomainDN"
            }
        }

        $core = @{
            SamAccountName    = $sam
            EmployeeID        = New-EmployeeID
            FirstName         = $givenname
            LastName          = $surname
            DisplayName       = "$givenname $surname"
            UserPrincipalName = "$sam@$DomainDnsRoot"
            WorkEmail         = "$sam@$DomainDnsRoot"
            DeptCode          = $deptCode
            Department        = $deptName
            Title             = $title
            Level             = $level
            Office            = $office.Office
            OfficeCity        = $office.City
            OfficeState       = $office.State
            WorkPhone         = (New-PhoneNumber -AreaCode $office.AreaCode)
            TargetOU          = $targetOU
            EmployeeType      = 'Employee'
        }

        $records.Add((New-EmployeePersona -Core $core -AsOf $AsOf))
    }

    # =================================================================
    # SECOND PASS - things that can only be decided once everyone exists
    # =================================================================
    $byTitle = @{}
    foreach ($r in $records) {
        if (-not $byTitle.ContainsKey($r.Title)) { $byTitle[$r.Title] = [System.Collections.Generic.List[object]]::new() }
        $byTitle[$r.Title].Add($r)
    }

    foreach ($r in $records) {
        # ---- manager: walk up the title hierarchy until somebody exists ----
        $current = $r.Title
        for ($depth = 0; $depth -lt 6; $depth++) {
            if (-not $script:_bbHierarchyMap.ContainsKey($current)) { break }
            $parent = $script:_bbHierarchyMap[$current]
            if ([string]::IsNullOrEmpty($parent)) { break }
            if ($byTitle.ContainsKey($parent)) {
                $cands = @($byTitle[$parent] | Where-Object { $_.SamAccountName -ne $r.SamAccountName })
                if ($cands.Count -gt 0) {
                    $mgr = $cands | Get-Random
                    $r.ManagerSam  = $mgr.SamAccountName
                    $r.ManagerName = $mgr.DisplayName
                    break
                }
            }
            $current = $parent
        }

        # ---- professional reference: a coworker who would actually vouch ----
        $refPool = @($records | Where-Object { $_.DeptCode -eq $r.DeptCode -and $_.SamAccountName -ne $r.SamAccountName })
        if ($refPool.Count -gt 0) { $r.ReferenceName = ($refPool | Get-Random).DisplayName }
    }

    # ---- seniority rank within each department (1 = longest serving) ----
    foreach ($grp in ($records | Group-Object DeptCode)) {
        $rank = 1
        foreach ($r in ($grp.Group | Sort-Object { [datetime]$_.HireDate })) {
            $r.SeniorityRank = $rank
            $rank++
        }
    }

    # ---- carpools: same town, same shift, roughly one in five ----
    foreach ($grp in ($records | Group-Object HomeCity)) {
        $pool = @($grp.Group)
        foreach ($r in $pool) {
            if ($r.CarpoolPartner) { continue }
            if ((Get-Random -Minimum 1 -Maximum 100) -gt 20) { continue }
            $cands = @($pool | Where-Object { $_.SamAccountName -ne $r.SamAccountName -and -not $_.CarpoolPartner -and $_.Shift -eq $r.Shift })
            if ($cands.Count -eq 0) { continue }
            $buddy = $cands | Get-Random
            $r.CarpoolPartner     = $buddy.DisplayName
            $buddy.CarpoolPartner = $r.DisplayName
        }
    }

    # =================================================================
    # WRITE THE MASTER RECORD
    # =================================================================
    $outDir = Split-Path $OutputPath -Parent
    if ($outDir -and -not (Test-Path $outDir)) { New-Item -Path $outDir -ItemType Directory -Force | Out-Null }

    $objects = foreach ($r in $records) { [PSCustomObject]$r }
    $objects | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8

    Write-Host "    [master] $($records.Count) employees, $($records[0].Keys.Count) fields each -> $OutputPath" -ForegroundColor DarkGray
    return $records
}

# =====================================================================
# AD POPULATION - from the master record, never the other way round
# =====================================================================
function New-ADUserFromRecord {
    param(
        [Parameter(Mandatory = $true)]$Record,
        [Parameter(Mandatory = $true)][string]$SetDC,
        [Parameter(Mandatory = $true)][string]$DomainDN,
        [Parameter(Mandatory = $true)][string]$DnsRoot,
        [Object[]]$OfficeList
    )

    $sam = $Record.SamAccountName
    $safeSam = $sam.Replace("'", "''")
    if (Get-ADUser -Filter "SamAccountName -eq '$safeSam'" -Server $SetDC) { return }

    # The OU was chosen during generation; fall back if it does not exist.
    $targetOU = $Record.TargetOU
    $safeTargetDn = $targetOU.Replace("'", "''")
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$safeTargetDn'" -Server $SetDC)) {
        $targetOU = "OU=People,$DomainDN"
        $safePeopleDn = $targetOU.Replace("'", "''")
        if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$safePeopleDn'" -Server $SetDC)) {
            $targetOU = $DomainDN
        }
    }

    $office = $null
    if ($OfficeList) { $office = $OfficeList | Where-Object { $_.Office -eq $Record.Office } | Select-Object -First 1 }

    $plainPassword = New-SWRandomPassword -MinPasswordLength 8 -MaxPasswordLength 12

    # Objects are identified by msDS-cloudExtensionAttribute3, not by a
    # give-away Description, so these can read like a real admin wrote them.
    # Most accounts in a real directory have no description at all.
    $descPool = @(
        "", "", "", "", "",
        "$($Record.Title)",
        "$($Record.Department)",
        "$($Record.Department) - $($Record.Office)",
        "Badge $($Record.BadgeNumber)",
        "Starter $($Record.HireDate)",
        "Shift: $($Record.Shift)",
        "Do not disable - payroll",
        "Transferred from $($Record.Department)"
    )
    # Pick by index: piping "" into Get-Random throws a binding error per empty
    # element and never returns one, so blanks would never be chosen.
    $description = $descPool[(Get-Random -Maximum $descPool.Count)]
    if (-not $description) { $description = $null }

    # Classic lazy-admin tell, kept on purpose: ~1% of accounts leak the
    # password in the description.
    if ((Get-Random -Minimum 1 -Maximum 1001) -le 10) {
        $description = "Just so I dont forget my password is $plainPassword"
    }

    # whenCreated is systemOnly and cannot be backdated, so the real hire
    # date lives here instead. msDS-cloudExtensionAttribute1 is base AD DS
    # schema (Server 2012+), unlike extensionAttribute1 which needs Exchange.
    $other = @{
        'departmentNumber'              = $Record.DeptCode
        'employeeType'                  = 'Employee'
        'msDS-cloudExtensionAttribute1' = [string]$Record.HireDate
        'msDS-cloudExtensionAttribute2' = [string]$Record.EmployeeID
        'msDS-cloudExtensionAttribute3' = 'BadderBlood'
    }

    try {
        $splat = @{
            Server          = $SetDC
            Name            = $sam
            DisplayName     = $Record.DisplayName
            GivenName       = $Record.FirstName
            Surname         = $Record.LastName
            SamAccountName  = $sam
            Description     = $description
            Department      = $Record.Department
            Title           = $Record.Title
            Company         = "Springfield Box Factory"
            EmployeeID      = $Record.EmployeeID
            Enabled         = $true
            Path            = $targetOU
            AccountPassword = (ConvertTo-SecureString $plainPassword -AsPlainText -Force)
            OtherAttributes = $other
        }
        if ($office) {
            $splat.Office        = $office.Office
            $splat.StreetAddress = $office.StreetAddress
            $splat.City          = $office.City
            $splat.State         = $office.State
            $splat.PostalCode    = $office.PostalCode
            $splat.Country       = $office.Country
        }
        $splat.OfficePhone = $Record.WorkPhone
        if (-not $splat.Description) { $splat.Remove('Description') }   # no description at all, not ""
        New-ADUser @splat
    } catch {
        try {
            New-ADUser -Server $SetDC -Name $sam -DisplayName $Record.DisplayName `
                -GivenName $Record.FirstName -Surname $Record.LastName -SamAccountName $sam `
                -Description $description -Department $Record.Department -Title $Record.Title `
                -Enabled $true -Path $targetOU `
                -AccountPassword (ConvertTo-SecureString $plainPassword -AsPlainText -Force)
        } catch { return }
    }

    # UPN, home folder (H:), roaming profile and logon script. BadFS creates
    # the actual directory at \\SERVER\CorpData\Users\<sam>.
    $upn     = $Record.UserPrincipalName
    $homeUNC = "\\$SetDC\CorpData\Users\$sam"
    try {
        Set-ADUser -Identity $sam -UserPrincipalName $upn `
            -HomeDirectory $homeUNC -HomeDrive 'H:' `
            -ProfilePath "$homeUNC\Profile" `
            -ScriptPath 'logon.bat' -Server $SetDC
    } catch {
        try { Set-ADUser -Identity $sam -UserPrincipalName $upn -Server $SetDC } catch {}
    }

    Initialize-BBPasswordExportBuffer -BasePath (Split-Path (Split-Path $PSScriptRoot -Parent))
    $script:_bbPasswordExportRows.Add("$sam,$($Record.DisplayName),$($Record.Department),$plainPassword,$DnsRoot,$homeUNC,$SetDC")
    $plainPassword = ''
}

function Set-ADManagersFromRecords {
    <#
      Managers are linked after every account exists, because a manager DN
      has to resolve. The relationships themselves were decided in memory.
    #>
    param(
        [Parameter(Mandatory = $true)]$Records,
        [Parameter(Mandatory = $true)][string]$SetDC
    )
    $linked = 0
    foreach ($r in $Records) {
        if (-not $r.ManagerSam) { continue }
        try {
            $mgr = Get-ADUser -Identity $r.ManagerSam -Server $SetDC -ErrorAction Stop
            Set-ADUser -Identity $r.SamAccountName -Manager $mgr.DistinguishedName -Server $SetDC -ErrorAction Stop
            $linked++
        } catch { }
    }
    return $linked
}

# =====================================================================
# SERVICE ACCOUNTS - not people, so they get no master record
# =====================================================================
function New-BBServiceAccount {
    param(
        [Parameter(Mandatory = $true)][string]$SetDC,
        [Parameter(Mandatory = $true)][string]$DomainDN,
        [Parameter(Mandatory = $true)][string]$DnsRoot,
        [Object[]]$DepartmentList
    )

    $name = "" + (Get-Random -Minimum 100 -Maximum 9999999999) + "SA"
    if ($name.Length -gt 20) { $name = $name.Substring(0, 20) }

    $tier = @('Tier 1', 'Tier 2') | Get-Random
    $dept = ($DepartmentList | Where-Object { $_.Acronym -notin @('TST','CORP') } | Get-Random).Acronym
    $targetOU = "OU=ServiceAccounts,OU=$dept,OU=$tier,$DomainDN"

    try { Get-ADOrganizationalUnit $targetOU -Server $SetDC | Out-Null }
    catch { $targetOU = "OU=$tier,$DomainDN" }

    $plainPassword = New-SWRandomPassword -MinPasswordLength 8 -MaxPasswordLength 12
    $description = @(
        "Service account - $dept",
        "$dept application service account",
        "svc - $dept - do not disable",
        "Automation account for $dept"
    ) | Get-Random
    if ((Get-Random -Minimum 1 -Maximum 101) -le 5) {
        $description = "Service Account - $dept - pwd: $plainPassword"
    }

    $safeSam = $name.Replace("'", "''")
    if (Get-ADUser -Filter "SamAccountName -eq '$safeSam'" -Server $SetDC) { return }

    try {
        New-ADUser -Server $SetDC -Description $description -DisplayName $name -Name $name `
            -SamAccountName $name -Enabled $true -Path $targetOU `
            -AccountPassword (ConvertTo-SecureString $plainPassword -AsPlainText -Force) `
            -OtherAttributes @{
                'employeeType'                  = 'Service'
                'departmentNumber'              = $dept
                'department'                    = $script:_bbDeptMap[$dept]
                'msDS-cloudExtensionAttribute3' = 'BadderBlood'
            }
        try { Set-ADUser -Identity $name -UserPrincipalName "$name@$DnsRoot" -Server $SetDC } catch {}
    } catch { return }

    Initialize-BBPasswordExportBuffer -BasePath (Split-Path (Split-Path $PSScriptRoot -Parent))
    $script:_bbPasswordExportRows.Add("$name,$name,$($script:_bbDeptMap[$dept]),$plainPassword,$DnsRoot,,$SetDC")
    $plainPassword = ''
}
