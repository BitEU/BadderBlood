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
    # -Avoid takes the account's sAMAccountName and displayName. Windows complexity also rejects a
    # password containing the sAMAccountName or any displayName token of 3+ characters (split on
    # , . - _ # space tab), case-insensitively: a draw containing 'rEx' fails for Rex_Melendez.
    param([int]$MinPasswordLength = 8, [int]$MaxPasswordLength = 12, [string[]]$Avoid = @())
    $tokens = @($Avoid | Where-Object { $_ } | ForEach-Object { $_; $_ -split '[,.\-_#\s]' } | Where-Object { $_.Length -ge 3 })
    $charSets = @(
        'abcdefghijkmnpqrstuvwxyz',
        'ABCEFGHJKLMNPQRSTUVWXYZ',
        '23456789',
        '!@#$%^&*'
    )
    $all = -join $charSets
    do {
        $length = Get-Random -Minimum $MinPasswordLength -Maximum ($MaxPasswordLength + 1)
        $chars = [System.Collections.Generic.List[char]]::new()
        foreach ($set in $charSets) { $chars.Add($set[(Get-Random -Minimum 0 -Maximum $set.Length)]) }
        while ($chars.Count -lt $length) { $chars.Add($all[(Get-Random -Minimum 0 -Maximum $all.Length)]) }
        $password = -join ($chars | Sort-Object { Get-Random })
    } while (@($tokens | Where-Object { $password.IndexOf($_, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0)
    return $password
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

    $script:_bbFamilyNames = @(Get-Content ("$ScriptPath\Names\familynames-usa-top1000.txt") -ErrorAction Stop)
    $script:_bbFemaleNames = @(Get-Content ("$ScriptPath\Names\femalenames-usa-top1000.txt") -ErrorAction Stop)
    $script:_bbMaleNames   = @(Get-Content ("$ScriptPath\Names\malenames-usa-top1000.txt") -ErrorAction Stop)
    foreach ($pair in @(@('familynames', $script:_bbFamilyNames), @('femalenames', $script:_bbFemaleNames), @('malenames', $script:_bbMaleNames))) {
        if ($pair[1].Count -eq 0) {
            throw "Initialize-BBGeneratorCaches: name list '$ScriptPath\Names\$($pair[0])-usa-top1000.txt' is empty."
        }
    }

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
        if ($chi.Count -eq 0) {
            throw "Select-BBOffice: no office with City='Chicago' in the office list (AD_Data\Offices.csv). ~10% of staff are placed at the Chicago plant and need that row."
        }
        return ($chi | Get-Random)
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
    if ($o.Count -eq 0) {
        throw "Select-BBOffice: office '$preferred' (required for department '$DeptCode') is not in the office list (AD_Data\Offices.csv)."
    }
    return $o[0]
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

    if (-not $script:_bbTitlesByDept.ContainsKey($DeptCode)) {
        throw "Select-BBTitle: department '$DeptCode' has no titles in AD_Data\JobTitles.csv (Acronym column)."
    }
    if ($eligible.Count -eq 0) {
        # Uncapped titles are always eligible, so this means the department has
        # none and every capped title is full. Exceeding a cap is not an option.
        throw "Select-BBTitle: no eligible title for department '$DeptCode' - it has no uncapped (MaxCount=0) titles in AD_Data\JobTitles.csv and every capped title is at its MaxCount."
    }

    $selected = $eligible | Get-Random
    if ([int]$selected.MaxCount -gt 0) {
        if ($script:_bbLocalTitleCounts.ContainsKey($selected.Title)) { $script:_bbLocalTitleCounts[$selected.Title]++ }
        else { $script:_bbLocalTitleCounts[$selected.Title] = 1 }
    }
    return $selected
}

# =====================================================================
# ONE PERSON - shared by the random draw and the manager-seat fill
# =====================================================================
function New-BBEmployeeName {
    <#
      Returns @{ GivenName; Surname; Sam } and reserves the SamAccountName in
      UsedSams, or $null when the name and its numbered variant both collide.
    #>
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.Generic.HashSet[string]]$UsedSams)

    $surname = $script:_bbFamilyNames | Get-Random
    $givenname = if ((0, 1 | Get-Random) -eq 0) { $script:_bbFemaleNames | Get-Random } else { $script:_bbMaleNames | Get-Random }
    $givenname = (Get-Culture).TextInfo.ToTitleCase($givenname.Trim().ToLower())
    $surname   = (Get-Culture).TextInfo.ToTitleCase($surname.Trim().ToLower())

    $sam = $givenname + "_" + $surname
    if ($sam.Length -gt 20) { $sam = $sam.Substring(0, 20) }
    if ($UsedSams.Contains($sam)) {
        $suffix = Get-Random -Minimum 2 -Maximum 99
        $trim = [math]::Min($sam.Length, 20 - ([string]$suffix).Length)
        $sam = $sam.Substring(0, $trim) + $suffix
        if ($UsedSams.Contains($sam)) { return $null }
    }
    [void]$UsedSams.Add($sam)
    return @{ GivenName = $givenname; Surname = $surname; Sam = $sam }
}

function New-BBEmployeeRecord {
    <#
      Builds one full persona record for a person holding TitleRow (a row of
      AD_Data\JobTitles.csv). Department is the title's Acronym, except that
      CORP-titled people (CEO and friends) sit in an operating OU (ITS).
    #>
    param(
        [Parameter(Mandatory = $true)][hashtable]$Name,
        [Parameter(Mandatory = $true)]$TitleRow,
        [Object[]]$DepartmentList,
        [Object[]]$OfficeList,
        [string]$DomainDN,
        [string]$DomainDnsRoot,
        [int]$DriftPercent,
        [datetime]$AsOf
    )

    $givenname = $Name.GivenName
    $surname   = $Name.Surname
    $sam       = $Name.Sam
    $title     = $TitleRow.Title
    $level     = [int]$TitleRow.Level

    $deptCode = if ($TitleRow.Acronym -eq 'CORP') { 'ITS' } else { [string]$TitleRow.Acronym }
    $deptName = $script:_bbDeptMap[$deptCode]
    if (-not $deptName) {
        throw "New-BBEmployeeRecord: department code '$deptCode' (title '$title') has no 'Department Name' in AD_Data\AD_Departments.csv."
    }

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

    return (New-EmployeePersona -Core $core -AsOf $AsOf)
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

    # The master set is the whole company, so capped-title tallies start at
    # zero for every build (a second call in the same session must not
    # inherit the first call's counts).
    $script:_bbLocalTitleCounts = @{}

    $titleRowByName = @{}
    foreach ($t in $JobTitleList) { $titleRowByName[$t.Title] = $t }

    $records  = [System.Collections.Generic.List[object]]::new($Count)
    $usedSams = [System.Collections.Generic.HashSet[string]]::new()
    $recordArgs = @{
        DepartmentList = $DepartmentList
        OfficeList     = $OfficeList
        DomainDN       = $DomainDN
        DomainDnsRoot  = $DomainDnsRoot
        DriftPercent   = $DriftPercent
        AsOf           = $AsOf
    }

    for ($i = 0; $i -lt $Count; $i++) {
        # ---- name ----
        $name = New-BBEmployeeName -UsedSams $usedSams
        if ($null -eq $name) {
            Write-Host "    [skip] Generated SamAccountName collided twice - record $i not generated (master set will hold fewer than $Count randomly drawn rows)." -ForegroundColor DarkGray
            continue
        }

        # ---- department and title ----
        $deptCode = $script:_bbWeightedDepts | Get-Random
        $selected = Select-BBTitle -DeptCode $deptCode

        $records.Add((New-BBEmployeeRecord -Name $name -TitleRow $selected @recordArgs))
    }
    $drawnCount = $records.Count

    # =================================================================
    # MANAGER SEATS - every title somebody reports to must be held.
    # Titles are drawn at random, so e.g. a 'Sales Supervisor' can be drawn
    # while nobody drew 'Sales Manager'. Each such vacant seat gets a person
    # of its own (built exactly like everyone else). A new manager can
    # himself report to a vacant title, so repeat until nothing is vacant.
    # =================================================================
    $filledSeats = [System.Collections.Generic.List[string]]::new()
    $filledTitles = [System.Collections.Generic.HashSet[string]]::new()
    $pass = 0
    while ($true) {
        $pass++
        if ($pass -gt ($JobTitleList.Count + 1)) {
            throw "New-EmployeeMasterSet: manager-seat fill did not settle after $($pass - 1) passes over $($JobTitleList.Count) titles - the ReportsTo chain in AD_Data\JobTitles.csv must contain a cycle. Seats filled so far: $($filledSeats -join ', ')"
        }

        $held = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($r in $records) { [void]$held.Add([string]$r.Title) }

        $vacant = [System.Collections.Generic.List[string]]::new()
        $vacantSeen = [System.Collections.Generic.HashSet[string]]::new()
        # The full executive team (every level 1-3 title: CEO, C-suite, VPs) is always
        # seated - a 1200-person company has all of them, and BadIIS's leadership page
        # requires each one - even when nobody happens to report to a given exec.
        # 'IT Director' (level 4) is also required: BadIIS's site content is written around that person.
        foreach ($t in $JobTitleList) {
            $required = ([int]$t.Level -le 3) -or ([string]$t.Title -eq 'IT Director')
            if ($required -and -not $held.Contains([string]$t.Title) -and $vacantSeen.Add([string]$t.Title)) {
                $vacant.Add([string]$t.Title)
            }
        }
        foreach ($r in $records) {
            if (-not $script:_bbHierarchyMap.ContainsKey([string]$r.Title)) {
                throw "New-EmployeeMasterSet: '$($r.SamAccountName)' has title '$($r.Title)', which is not in AD_Data\JobTitles.csv."
            }
            $parent = [string]$script:_bbHierarchyMap[[string]$r.Title]
            if ([string]::IsNullOrEmpty($parent)) { continue }
            if ($held.Contains($parent)) { continue }
            if ($vacantSeen.Add($parent)) { $vacant.Add($parent) }
        }
        if ($vacant.Count -eq 0) { break }

        foreach ($seat in $vacant) {
            if (-not $titleRowByName.ContainsKey($seat)) {
                throw "New-EmployeeMasterSet: title '$seat' is named in the ReportsTo column of AD_Data\JobTitles.csv but has no row of its own, so nobody can be created to fill it."
            }
            if (-not $filledTitles.Add($seat)) {
                throw "New-EmployeeMasterSet: manager seat '$seat' is vacant again after it was already filled once - the fill is broken."
            }
            $row = $titleRowByName[$seat]
            $cap = [int]$row.MaxCount
            $existing = if ($script:_bbLocalTitleCounts.ContainsKey($seat)) { [int]$script:_bbLocalTitleCounts[$seat] } else { 0 }
            if ($cap -gt 0 -and $existing -ge $cap) {
                throw "New-EmployeeMasterSet: manager seat '$seat' has no holder in the master set but its capped-title tally is already $existing (MaxCount $cap) - the tally and the records disagree."
            }

            $name = New-BBEmployeeName -UsedSams $usedSams
            if ($null -eq $name) {
                throw "New-EmployeeMasterSet: could not generate a unique SamAccountName (collided twice) for the person filling vacant manager seat '$seat' ($($row.Acronym)). Re-run the build."
            }
            $rec = New-BBEmployeeRecord -Name $name -TitleRow $row @recordArgs
            $records.Add($rec)
            if ($cap -gt 0) { $script:_bbLocalTitleCounts[$seat] = $existing + 1 }
            $filledSeats.Add("$seat ($($rec.DeptCode))")
        }
    }

    if ($filledSeats.Count -gt 0) {
        Write-Host "    [master] filled $($filledSeats.Count) vacant manager seats: $($filledSeats -join ', ')" -ForegroundColor DarkGray
    } else {
        Write-Host "    [master] filled 0 vacant manager seats (every ReportsTo title was already held)" -ForegroundColor DarkGray
    }
    $skippedCount = $Count - $drawnCount
    $skipText = if ($skippedCount -gt 0) { " - $skippedCount skipped (SamAccountName collisions)" } else { '' }
    Write-Host "    [master] $Count requested$skipText + $($filledSeats.Count) manager seats = $($records.Count) people" -ForegroundColor DarkGray

    # =================================================================
    # SECOND PASS - things that can only be decided once everyone exists
    # =================================================================
    $byTitle = @{}
    foreach ($r in $records) {
        if (-not $byTitle.ContainsKey($r.Title)) { $byTitle[$r.Title] = [System.Collections.Generic.List[object]]::new() }
        $byTitle[$r.Title].Add($r)
    }

    foreach ($r in $records) {
        # ---- manager: a holder of EXACTLY the ReportsTo title ----
        # No walking up to a more senior title: the seat fill above
        # guarantees every ReportsTo title is held.
        $parent = [string]$script:_bbHierarchyMap[[string]$r.Title]
        if (-not [string]::IsNullOrEmpty($parent)) {
            $cands = @()
            if ($byTitle.ContainsKey($parent)) {
                $cands = @($byTitle[$parent] | Where-Object { $_.SamAccountName -ne $r.SamAccountName })
            }
            if ($cands.Count -eq 0) {
                throw "New-EmployeeMasterSet: '$($r.SamAccountName)' ($($r.Title)) reports to '$parent', but nobody else in the master set holds that title. The manager-seat fill should have created one - this is a bug."
            }
            $mgr = $cands | Get-Random
            $r.ManagerSam  = $mgr.SamAccountName
            $r.ManagerName = $mgr.DisplayName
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
    $existingUser = Get-ADUser -Filter "SamAccountName -eq '$safeSam'" -Server $SetDC -ErrorAction Stop
    if ($existingUser) {
        Write-Host "    [skip] User '$sam' already exists ($($existingUser.DistinguishedName)) - not created again." -ForegroundColor DarkGray
        return
    }

    # The OU was chosen during generation and is required. CreateOUStructure.ps1
    # builds every OU the generator can pick; a missing one means that phase failed.
    $targetOU = $Record.TargetOU
    if ([string]::IsNullOrWhiteSpace($targetOU)) {
        throw "New-ADUserFromRecord: master record for '$sam' has no TargetOU."
    }
    $safeTargetDn = $targetOU.Replace("'", "''")
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$safeTargetDn'" -Server $SetDC -ErrorAction Stop)) {
        throw "New-ADUserFromRecord: target OU '$targetOU' for user '$sam' does not exist on $SetDC. It should have been created by AD_OU_CreateStructure\CreateOUStructure.ps1 (department OUs come from AD_OU_CreateStructure\3lettercodes.csv)."
    }

    $office = $null
    if ($OfficeList) {
        $office = $OfficeList | Where-Object { $_.Office -eq $Record.Office } | Select-Object -First 1
        if (-not $office) {
            throw "New-ADUserFromRecord: office '$($Record.Office)' on the master record for '$sam' is not in the office list (AD_Data\Offices.csv)."
        }
    }

    $plainPassword = New-SWRandomPassword -MinPasswordLength 8 -MaxPasswordLength 12 -Avoid @($sam, $Record.DisplayName)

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
        New-ADUser @splat -ErrorAction Stop
    } catch {
        # One attempt, all attributes. A failure stops the build - a retry with
        # fewer attributes used to produce untagged accounts and hide the error.
        throw "New-ADUserFromRecord: New-ADUser failed for '$sam' (Path='$targetOU', Title='$($Record.Title)', Department='$($Record.Department)', tag msDS-cloudExtensionAttribute3='BadderBlood') on ${SetDC}: $($_.Exception.Message)"
    }

    # UPN, home folder (H:), roaming profile and logon script. BadFS creates
    # the actual directory at \\SERVER\CorpData\Users\<sam>.
    $upn     = $Record.UserPrincipalName
    $homeUNC = "\\$SetDC\CorpData\Users\$sam"
    try {
        Set-ADUser -Identity $sam -UserPrincipalName $upn `
            -HomeDirectory $homeUNC -HomeDrive 'H:' `
            -ProfilePath "$homeUNC\Profile" `
            -ScriptPath 'logon.bat' -Server $SetDC -ErrorAction Stop
    } catch {
        throw "New-ADUserFromRecord: Set-ADUser failed for '$sam' (UPN='$upn', HomeDirectory='$homeUNC', HomeDrive=H:, ProfilePath='$homeUNC\Profile', ScriptPath=logon.bat) on ${SetDC}: $($_.Exception.Message)"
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
    # One query for every manager's DN instead of a Get-ADUser per person.
    $dnBySam = @{}
    Get-ADUser -LDAPFilter "(msDS-cloudExtensionAttribute3=BadderBlood)" -Server $SetDC -ResultSetSize $null -ErrorAction Stop |
        ForEach-Object { $dnBySam[$_.SamAccountName] = $_.DistinguishedName }

    $toLink = @($Records | Where-Object { $_.ManagerSam })
    $start  = Get-Date
    $linked = 0
    foreach ($r in $toLink) {
        $mgrDn = $dnBySam[[string]$r.ManagerSam]
        if (-not $mgrDn) {
            throw "Set-ADManagersFromRecords: manager '$($r.ManagerSam)' of '$($r.SamAccountName)' (from the master record) has no tagged AD account on ${SetDC}."
        }
        try {
            Set-ADUser -Identity $r.SamAccountName -Manager $mgrDn -Server $SetDC -ErrorAction Stop
        } catch {
            throw "Set-ADManagersFromRecords: linking '$($r.SamAccountName)' to manager '$($r.ManagerSam)' ($mgrDn) failed on ${SetDC}: $($_.Exception.Message)"
        }
        $linked++
        if ($linked % 100 -eq 0 -or $linked -eq $toLink.Count) {
            $elapsed = (Get-Date) - $start
            $eta = [TimeSpan]::FromSeconds(($elapsed.TotalSeconds / $linked) * ($toLink.Count - $linked))
            Write-Host ("    managers linked: {0}/{1} | elapsed {2:mm\:ss} | ETA {3:mm\:ss}" -f $linked, $toLink.Count, $elapsed, $eta) -ForegroundColor DarkGray
        }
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

    $safeTargetDn = $targetOU.Replace("'", "''")
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$safeTargetDn'" -Server $SetDC -ErrorAction Stop)) {
        throw "New-BBServiceAccount: target OU '$targetOU' for service account '$name' does not exist on $SetDC. It should have been created by AD_OU_CreateStructure\CreateOUStructure.ps1 (department '$dept' must be in AD_OU_CreateStructure\3lettercodes.csv)."
    }

    $plainPassword = New-SWRandomPassword -MinPasswordLength 8 -MaxPasswordLength 12 -Avoid @($name)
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
    $existingUser = Get-ADUser -Filter "SamAccountName -eq '$safeSam'" -Server $SetDC -ErrorAction Stop
    if ($existingUser) {
        Write-Host "    [skip] Service account '$name' already exists ($($existingUser.DistinguishedName)) - not created again." -ForegroundColor DarkGray
        return
    }
    if (-not $script:_bbDeptMap[$dept]) {
        throw "New-BBServiceAccount: department code '$dept' has no 'Department Name' (generator caches not initialised, or the code is missing from AD_Data\AD_Departments.csv)."
    }

    try {
        New-ADUser -Server $SetDC -Description $description -DisplayName $name -Name $name `
            -SamAccountName $name -Enabled $true -Path $targetOU `
            -AccountPassword (ConvertTo-SecureString $plainPassword -AsPlainText -Force) `
            -OtherAttributes @{
                'employeeType'                  = 'Service'
                'departmentNumber'              = $dept
                'department'                    = $script:_bbDeptMap[$dept]
                'msDS-cloudExtensionAttribute3' = 'BadderBlood'
            } -ErrorAction Stop
    } catch {
        throw "New-BBServiceAccount: New-ADUser failed for service account '$name' (Path='$targetOU', department='$dept', tag msDS-cloudExtensionAttribute3='BadderBlood') on ${SetDC}: $($_.Exception.Message)"
    }
    try {
        Set-ADUser -Identity $name -UserPrincipalName "$name@$DnsRoot" -Server $SetDC -ErrorAction Stop
    } catch {
        throw "New-BBServiceAccount: setting UPN '$name@$DnsRoot' on service account '$name' failed on ${SetDC}: $($_.Exception.Message)"
    }

    Initialize-BBPasswordExportBuffer -BasePath (Split-Path (Split-Path $PSScriptRoot -Parent))
    $script:_bbPasswordExportRows.Add("$name,$name,$($script:_bbDeptMap[$dept]),$plainPassword,$DnsRoot,,$SetDC")
    $plainPassword = ''
}
