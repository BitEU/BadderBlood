################################
# AK_ACLAnalysis.ps1 - Section 6: ACL / Delegation Analysis
# Dot-sourced by BadderBloodAnswerKey.ps1
################################

# Get-AKParentDN and Get-AKAceScopeText live in AK_SharedConfig.ps1.

# Name of an ACE ObjectType / InheritedObjectType GUID. Empty GUID -> $null
# (the ACE is not limited to one property / right / class). A GUID that is in
# neither the schema nor the extended rights is shown raw, never guessed.
function Resolve-AKAceGuid {
    param(
        [Parameter(Mandatory)][guid]$Guid,
        [Parameter(Mandatory)][hashtable]$GuidNames
    )
    if ($Guid -eq [guid]::Empty) { return $null }
    $key = $Guid.ToString()
    if ($GuidNames.ContainsKey($key)) { return $GuidNames[$key] }
    "{$key} (GUID not in the schema or extended rights)"
}

# The explicit (non-inherited) Allow ACEs in one object's ACL that give a
# BadderBlood user/group a dangerous right. Inherited ACEs are skipped on
# purpose: they are copies of an explicit ACE on an ancestor, and that
# ancestor is itself audited, so the grant is reported exactly once, on the
# object where it is actually set.
function Get-AKDangerousExplicitAces {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Access,
        [Parameter(Mandatory)][string]$TargetKind,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.HashSet[string]]$BBUserSams,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.HashSet[string]]$BBGroupSams,
        [Parameter(Mandatory)][hashtable]$GuidNames
    )
    # WriteProperty 0x20 | Self 0x8 | ExtendedRight 0x100 | WriteDacl 0x40000 |
    # WriteOwner 0x80000. GenericAll and GenericWrite contain these bits, so a
    # bitwise test also catches combined masks such as "ReadProperty, WriteProperty".
    $dangerMask = 0x20 -bor 0x8 -bor 0x100 -bor 0x40000 -bor 0x80000

    foreach ($ace in $Access) {
        if ($ace.IsInherited) { continue }
        if ("$($ace.AccessControlType)" -ne 'Allow') { continue }

        $identity = $ace.IdentityReference.ToString()
        # Skip built-in/expected identities
        if ($identity -match "^(NT AUTHORITY|BUILTIN|S-1-5)" -or
            $identity -match "(Domain Admins|Enterprise Admins|SYSTEM|Administrators)$") {
            continue
        }

        $samName = $identity -replace "^.*\\"
        if ($BBUserSams.Contains($samName)) { $trusteeType = 'User' }
        elseif ($BBGroupSams.Contains($samName)) { $trusteeType = 'Group' }
        else { continue }

        $rightsInt = [int]$ace.ActiveDirectoryRights
        if (($rightsInt -band $dangerMask) -eq 0) { continue }

        $rights = "$($ace.ActiveDirectoryRights)"
        $objectTypeName = Resolve-AKAceGuid -Guid $ace.ObjectType -GuidNames $GuidNames

        # Section 10 (AK_ShadowCredentials.ps1) reports WriteProperty on
        # msDS-KeyCredentialLink on every user, for any non-admin trustee.
        # Reporting the same ACE here would count it twice.
        if ($TargetKind -eq 'User' -and $objectTypeName -eq 'msDS-KeyCredentialLink' -and $rights -match 'WriteProperty') {
            continue
        }

        [PSCustomObject]@{
            Identity                = $identity
            SamName                 = $samName
            TrusteeType             = $trusteeType
            Rights                  = $rights
            ObjectTypeName          = $objectTypeName
            InheritanceType         = "$($ace.InheritanceType)"
            InheritedObjectTypeName = Resolve-AKAceGuid -Guid $ace.InheritedObjectType -GuidNames $GuidNames
            Signature               = "$identity|$rightsInt|$($ace.ObjectType)|$($ace.InheritedObjectType)"
        }
    }
}

function Invoke-AKACLAudit {
    <#
        .SYNOPSIS
            Analyzes explicit ACL delegations on every container, OU, group,
            user and computer in the domain for dangerous BadderBlood grants.
        .PARAMETER DomainDN
            Domain distinguished name.
        .PARAMETER AllOUs
            All organizational units.
        .PARAMETER AllUsers
            All users in the domain (needs AdminCount).
        .PARAMETER AllGroups
            All groups in the domain.
        .PARAMETER BadderBloodUsers
            Users created by BadderBlood.
        .PARAMETER BadderBloodGroups
            Groups created by BadderBlood.
        .OUTPUTS
            List of findings. One finding per (object, trustee) where the
            dangerous ACE is explicitly set; inherited copies are not findings.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$DomainDN,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$AllOUs,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$AllUsers,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$AllGroups,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$BadderBloodUsers,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$BadderBloodGroups
    )

    Write-Status "SECTION 6: Analyzing ACL delegations on OUs and objects..."

    $Findings = [System.Collections.Generic.List[PSObject]]::new()

    # ---- Trustee lookups: O(1) per ACE instead of a Where-Object scan ------
    $bbUserSams  = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $bbGroupSams = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($u in $BadderBloodUsers)  { [void]$bbUserSams.Add([string]$u.SamAccountName) }
    foreach ($g in $BadderBloodGroups) { [void]$bbGroupSams.Add([string]$g.SamAccountName) }

    # ---- GUID -> name map for ObjectType / InheritedObjectType -------------
    try {
        $rootDSE = Get-ADRootDSE -ErrorAction Stop
    } catch {
        throw "ACL audit: Get-ADRootDSE failed, so schema/extended-right GUIDs cannot be named: $($_.Exception.Message)"
    }
    $guidNames = @{}
    try {
        foreach ($s in @(Get-ADObject -SearchBase $rootDSE.SchemaNamingContext -LDAPFilter '(schemaIDGUID=*)' -Properties lDAPDisplayName, schemaIDGUID -ErrorAction Stop)) {
            $guidNames[([System.Guid]$s.schemaIDGUID).ToString()] = [string]$s.lDAPDisplayName
        }
    } catch {
        throw "ACL audit: schema GUID query under '$($rootDSE.SchemaNamingContext)' failed: $($_.Exception.Message)"
    }
    if ($guidNames.Count -eq 0) {
        throw "ACL audit: the schema GUID query under '$($rootDSE.SchemaNamingContext)' returned 0 objects - the schema is never empty, so the query is broken."
    }
    $extRightsDN = "CN=Extended-Rights,$($rootDSE.ConfigurationNamingContext)"
    try {
        foreach ($r in @(Get-ADObject -SearchBase $extRightsDN -LDAPFilter '(&(objectClass=controlAccessRight)(rightsGuid=*))' -Properties displayName, rightsGuid -ErrorAction Stop)) {
            $key = ([System.Guid]$r.rightsGuid).ToString()
            # A schema attribute and a property set never share a GUID with a
            # control access right, but keep the schema name if they ever do.
            if (-not $guidNames.ContainsKey($key)) { $guidNames[$key] = [string]$r.displayName }
        }
    } catch {
        throw "ACL audit: extended-rights query under '$extRightsDN' failed: $($_.Exception.Message)"
    }

    # ---- Every object to audit ---------------------------------------------
    # No cap and no sampling: domain root, AdminSDHolder, every OU, every
    # top-level container, every group (built-in, privileged and all
    # BadderBlood groups), every user, every computer, and every container
    # that holds one of those objects.
    $targets     = [System.Collections.Generic.List[PSObject]]::new()
    $targetIndex = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $addTarget = {
        param([string]$Dn, [string]$Kind)
        if ([string]::IsNullOrEmpty($Dn)) {
            throw "ACL audit: an object of kind '$Kind' has an empty DistinguishedName - the object query that produced it is broken."
        }
        if ($targetIndex.Add($Dn)) { $targets.Add([PSCustomObject]@{ DN = $Dn; Kind = $Kind }) }
    }

    $adminSDHolderDN = "CN=AdminSDHolder,CN=System,$DomainDN"
    & $addTarget $DomainDN 'Domain'
    & $addTarget $adminSDHolderDN 'AdminSDHolder'
    foreach ($ou in $AllOUs) { & $addTarget $ou.DistinguishedName 'OU' }

    try {
        $topLevel = @(Get-ADObject -SearchBase $DomainDN -SearchScope OneLevel -Filter * -ErrorAction Stop)
    } catch {
        throw "ACL audit: listing the top-level containers under '$DomainDN' failed: $($_.Exception.Message)"
    }
    foreach ($o in $topLevel) {
        $kind = if ($o.ObjectClass -eq 'organizationalUnit') { 'OU' } else { 'Container' }
        & $addTarget $o.DistinguishedName $kind
    }

    foreach ($g in $AllGroups) { & $addTarget $g.DistinguishedName 'Group' }
    foreach ($u in $AllUsers)  { & $addTarget $u.DistinguishedName 'User' }

    try {
        $allComputers = @(Get-ADComputer -Filter * -ErrorAction Stop)
    } catch {
        throw "ACL audit: Get-ADComputer -Filter * failed: $($_.Exception.Message)"
    }
    foreach ($c in $allComputers) { & $addTarget $c.DistinguishedName 'Computer' }

    # Containers that hold audited objects (CN=Users, CN=Computers, nested
    # non-OU containers, ...). Snapshot first - $targets grows inside the loop.
    foreach ($t in @($targets.ToArray())) {
        $p = Get-AKParentDN -DistinguishedName $t.DN
        while ($p -and $p -ine $DomainDN -and $p -like "*,$DomainDN") {
            & $addTarget $p 'Container'
            $p = Get-AKParentDN -DistinguishedName $p
        }
    }

    # ---- Severity: objects whose compromise is domain compromise ------------
    $criticalDNs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    [void]$criticalDNs.Add($DomainDN)
    [void]$criticalDNs.Add($adminSDHolderDN)
    [void]$criticalDNs.Add("OU=Domain Controllers,$DomainDN")
    foreach ($pgName in $PrivilegedGroups) {
        try { [void]$criticalDNs.Add((Get-ADGroup $pgName -ErrorAction Stop).DistinguishedName) }
        catch { throw "ACL audit: could not look up privileged group '$pgName': $($_.Exception.Message)" }
    }
    foreach ($u in $AllUsers) {
        if ($u.AdminCount -eq 1) { [void]$criticalDNs.Add($u.DistinguishedName) }
    }
    foreach ($c in $allComputers) {
        if ($c.DistinguishedName -like "*,OU=Domain Controllers,$DomainDN") { [void]$criticalDNs.Add($c.DistinguishedName) }
    }

    # ---- How many audited objects each inheritable ACE reaches --------------
    $belowCount = @{}   # "<dn>|*" and "<dn>|<Kind>" -> objects anywhere below
    $childCount = @{}   # same keys -> immediate children only
    foreach ($t in $targets) {
        $p = Get-AKParentDN -DistinguishedName $t.DN
        $isFirst = $true
        while ($p) {
            foreach ($k in @("$p|*", "$p|$($t.Kind)")) {
                $belowCount[$k] = 1 + [int]$belowCount[$k]
                if ($isFirst) { $childCount[$k] = 1 + [int]$childCount[$k] }
            }
            $isFirst = $false
            if ($p -ieq $DomainDN) { break }
            $p = Get-AKParentDN -DistinguishedName $p
        }
    }
    $classToKind = @{ user = 'User'; group = 'Group'; computer = 'Computer'; organizationalUnit = 'OU'; container = 'Container' }
    $kindLabel   = @{ Domain = 'domain root'; AdminSDHolder = 'AdminSDHolder'; OU = 'OU'; Container = 'container'; Group = 'group'; User = 'user'; Computer = 'computer' }

    $getReach = {
        param([string]$Dn, $AceRec)
        $scope = Get-AKAceScopeText -InheritanceType $AceRec.InheritanceType -InheritedObjectTypeName $AceRec.InheritedObjectTypeName
        if ($AceRec.InheritanceType -eq 'None') { return $scope }
        $kindKey = '*'
        if ($AceRec.InheritedObjectTypeName) {
            if (-not $classToKind.ContainsKey($AceRec.InheritedObjectTypeName)) { return $scope }
            $kindKey = $classToKind[$AceRec.InheritedObjectTypeName]
        }
        $map = if ($AceRec.InheritanceType -eq 'Children' -or $AceRec.InheritanceType -eq 'SelfAndChildren') { $childCount } else { $belowCount }
        "$scope - currently $([int]$map["$Dn|$kindKey"]) audited object(s) in that scope"
    }

    Write-Status "Checking explicit ACEs on $($targets.Count) objects (domain root, AdminSDHolder, $(@($AllOUs).Count) OUs, containers, $(@($AllGroups).Count) groups, $(@($AllUsers).Count) users, $($allComputers.Count) computers)..."

    # AdminSDHolder ACE signature -> its finding, plus the protected objects
    # SDProp stamped the same ACE onto (as an explicit copy).
    $sdhBySig = @{}

    $checkedCount = 0
    foreach ($t in $targets) {
        $checkedCount++
        if ($checkedCount % 100 -eq 0) {
            Write-Status "  ACL check progress: $checkedCount / $($targets.Count)"
        }
        $objDN = $t.DN

        try {
            $acl = Get-Acl -Path "AD:\$objDN" -ErrorAction Stop
        } catch {
            throw "ACL audit: failed to read the ACL on $($kindLabel[$t.Kind]) 'AD:\$objDN': $($_.Exception.Message)"
        }

        $aces = @(Get-AKDangerousExplicitAces -Access @($acl.Access) -TargetKind $t.Kind `
            -BBUserSams $bbUserSams -BBGroupSams $bbGroupSams -GuidNames $guidNames)
        if ($aces.Count -eq 0) { continue }

        # SDProp copies AdminSDHolder's ACL onto every protected object (whose
        # inheritance is disabled) as explicit ACEs. Those copies are the
        # AdminSDHolder grant, not separate grants: record them on the
        # AdminSDHolder finding instead of reporting each one again.
        if ($t.Kind -ne 'AdminSDHolder' -and $acl.AreAccessRulesProtected -and $sdhBySig.Count -gt 0) {
            $own = [System.Collections.Generic.List[PSObject]]::new()
            foreach ($a in $aces) {
                if ($sdhBySig.ContainsKey($a.Signature)) { $sdhBySig[$a.Signature].Stamped.Add($objDN) }
                else { $own.Add($a) }
            }
            $aces = @($own)
            if ($aces.Count -eq 0) { continue }
        }

        $sev = if ($criticalDNs.Contains($objDN)) { "CRITICAL" } else { "HIGH" }

        # One finding per trustee on this object (e.g. a helpdesk delegation's
        # reset-password and unlock ACEs on the same OU are one finding).
        $byTrustee = [ordered]@{}
        foreach ($a in $aces) {
            if (-not $byTrustee.Contains($a.Identity)) { $byTrustee[$a.Identity] = [System.Collections.Generic.List[PSObject]]::new() }
            $byTrustee[$a.Identity].Add($a)
        }

        foreach ($identity in $byTrustee.Keys) {
            $recs = $byTrustee[$identity]
            $first = $recs[0]

            $rightsSummary = ($recs | ForEach-Object {
                if ($_.ObjectTypeName) { "$($_.Rights) ($($_.ObjectTypeName))" } else { $_.Rights }
            }) -join '; '
            $reaches = @($recs | ForEach-Object { & $getReach $objDN $_ } | Select-Object -Unique)
            $aceDetail = ($recs | ForEach-Object {
                $ot = if ($_.ObjectTypeName) { $_.ObjectTypeName } else { 'all properties/rights' }
                "Allow $($_.Rights) | ObjectType: $ot | InheritanceType: $($_.InheritanceType) | Applies to: $(& $getReach $objDN $_) | IsInherited: False (set explicitly on this object)"
            }) -join ' || '
            $propagates = @($recs | Where-Object { $_.InheritanceType -ne 'None' }).Count -gt 0
            $expected = "REMOVE the explicit ACE(s) for '$identity' on '$objDN' - a BadderBlood-created $($first.TrusteeType.ToLower()) should not hold these rights."
            if ($propagates) {
                $expected += " Removing it here also removes every inherited copy on the objects below; those copies are not listed separately."
            }

            $finding = Write-Finding -Category "Dangerous ACL" `
                -Severity $sev `
                -Finding "$($first.TrusteeType) '$($first.SamName)' has explicit '$rightsSummary' on $($kindLabel[$t.Kind]) '$objDN' - reach: $($reaches -join ' / ')" `
                -CurrentState $aceDetail `
                -ExpectedState $expected `
                -ObjectDN $objDN
            $Findings.Add($finding)

            if ($t.Kind -eq 'AdminSDHolder') {
                foreach ($a in $recs) {
                    $sdhBySig[$a.Signature] = [PSCustomObject]@{ Finding = $finding; Stamped = [System.Collections.Generic.List[string]]::new() }
                }
            }
        }
    }

    # Append the full list of SDProp-stamped copies to each AdminSDHolder finding.
    foreach ($entry in @($sdhBySig.Values)) {
        if ($entry.Stamped.Count -eq 0) { continue }
        $entry.Finding.CurrentState += " || SDProp has stamped this ACE onto $($entry.Stamped.Count) protected object(s) as an explicit copy (not reported separately; removing it from AdminSDHolder removes them at the next SDProp run): $($entry.Stamped -join '; ')"
    }

    Write-Status "  ACL audit: $($targets.Count) objects checked, $($Findings.Count) explicit dangerous grant finding(s)."

    $Findings
}
