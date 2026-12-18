################################
# AK_LAPSBypass.ps1 - Section 14: LAPS Bypass Detection
# Dot-sourced by BadderBloodAnswerKey.ps1
################################
function Invoke-AKLAPSBypassAudit {
    <#
        .SYNOPSIS
            Checks for LAPS password read bypass paths via ACLs.
        .PARAMETER DomainDN
            Domain distinguished name (the top of the container walk).
        .PARAMETER AllComputers
            All computer objects (pre-fetched).
        .PARAMETER BadderBloodUsers
            Users created by BadderBlood.
        .PARAMETER BadderBloodGroups
            Groups created by BadderBlood.
        .OUTPUTS
            List of findings.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$DomainDN,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$AllComputers,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$BadderBloodUsers,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$BadderBloodGroups
    )

    Write-Status "SECTION 14: Checking for LAPS password read bypass paths..."

    $Findings = [System.Collections.Generic.List[PSObject]]::new()

    # Detect which LAPS attribute exists
    $schemaNC = (Get-ADRootDSE).SchemaNamingContext
    $lapsAttrGuid = $null
    $lapsAttrName = $null
    # Same selection LAPS_Bypass.ps1 makes when it plants the ACEs: Windows LAPS
    # if its schema is present, otherwise legacy LAPS. Schema query errors are fatal.
    try {
        $wlaps = Get-ADObject -SearchBase $schemaNC -LDAPFilter "(&(lDAPDisplayName=msLAPS-Password)(schemaidguid=*))" -Properties schemaIDGUID -ErrorAction Stop
        $llaps = Get-ADObject -SearchBase $schemaNC -LDAPFilter "(&(lDAPDisplayName=ms-Mcs-AdmPwd)(schemaidguid=*))" -Properties schemaIDGUID -ErrorAction Stop
    } catch {
        throw "LAPS audit: schema query for msLAPS-Password / ms-Mcs-AdmPwd under '$schemaNC' failed: $($_.Exception.Message)"
    }
    if ($wlaps) { $lapsAttrGuid = [System.GUID]$wlaps.schemaIDGUID; $lapsAttrName = "msLAPS-Password" }
    elseif ($llaps) { $lapsAttrGuid = [System.GUID]$llaps.schemaIDGUID; $lapsAttrName = "ms-Mcs-AdmPwd" }
    else {
        throw "LAPS audit: neither msLAPS-Password nor ms-Mcs-AdmPwd exists in the schema ($schemaNC). The LAPS schema has not been extended, so LAPS_Bypass.ps1 could not have planted its ACEs - check the BadderBlood build log."
    }

    if ($lapsAttrGuid) {
        Write-Status "  Using LAPS attribute: $lapsAttrName"

        # BadderBlood trustee lookups: O(1) per ACE instead of a Where-Object scan.
        $bbSams = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($u in $BadderBloodUsers)  { [void]$bbSams.Add([string]$u.SamAccountName) }
        foreach ($g in $BadderBloodGroups) { [void]$bbSams.Add([string]$g.SamAccountName) }

        # Every container above a computer, up to and including the domain
        # root - not just the immediate parent OU - so an explicit grant set
        # higher up (e.g. GenericAll on the domain root) is still found.
        $directComputers = @{}   # container DN -> computers directly in it
        $belowComputers  = @{}   # container DN -> computers anywhere below it
        foreach ($comp in $AllComputers) {
            $p = Get-AKParentDN -DistinguishedName $comp.DistinguishedName
            $isFirst = $true
            while ($p) {
                if ($isFirst) { $directComputers[$p] = 1 + [int]$directComputers[$p]; $isFirst = $false }
                $belowComputers[$p] = 1 + [int]$belowComputers[$p]
                if ($p -ieq $DomainDN) { break }
                $p = Get-AKParentDN -DistinguishedName $p
            }
        }

        # schemaIDGUID of the 'computer' class (fixed in every AD schema).
        $computerClassGuid = [guid]'bf967a86-0de6-11d0-a285-00aa003049e2'

        Set-Location AD:
        foreach ($ouDN in @($belowComputers.Keys | Sort-Object)) {
            try {
                $ouAcl = Get-Acl "AD:\$ouDN" -ErrorAction Stop
            } catch {
                throw "LAPS audit: failed to read ACL on container 'AD:\$ouDN': $($_.Exception.Message)"
            }

            foreach ($ace in $ouAcl.Access) {
                # Only explicit ACEs. An inherited ACE is a copy of an explicit
                # ACE on an ancestor container, which this loop also audits, so
                # each grant is reported once - where it is actually set.
                if ($ace.IsInherited) { continue }

                $isLAPSRead = ($ace.ObjectType -eq $lapsAttrGuid -and $ace.ActiveDirectoryRights -match "ReadProperty")
                $isGenericAll = ($ace.ActiveDirectoryRights -match "GenericAll")

                if (-not (($isLAPSRead -or $isGenericAll) -and
                    $ace.AccessControlType -eq "Allow" -and
                    $ace.IdentityReference -notmatch "(SYSTEM|Domain Admins|Enterprise Admins|Administrators|CREATOR OWNER)$")) {
                    continue
                }

                $samName = $ace.IdentityReference.ToString() -replace "^.*\\"
                if (-not $bbSams.Contains($samName)) { continue }

                # Which computers the ACE actually reaches. An ACE scoped to
                # another object class (InheritedObjectType) is not inherited
                # by computer objects, and an InheritanceType of None applies
                # to the container itself, which has no LAPS attribute.
                $iot = [guid]$ace.InheritedObjectType
                if ($iot -ne [guid]::Empty -and $iot -ne $computerClassGuid) { continue }
                $inh = "$($ace.InheritanceType)"
                $reached = switch ($inh) {
                    'None'            { 0 }
                    'Children'        { [int]$directComputers[$ouDN] }
                    'SelfAndChildren' { [int]$directComputers[$ouDN] }
                    'All'             { [int]$belowComputers[$ouDN] }
                    'Descendents'     { [int]$belowComputers[$ouDN] }
                    default { throw "LAPS audit: ACE for '$($ace.IdentityReference)' on '$ouDN' has unknown InheritanceType '$inh'." }
                }
                if ($reached -eq 0) { continue }

                $ouName = ($ouDN -split ',')[0] -replace '^(OU|CN|DC)=',''
                $rightDesc = if ($isGenericAll) { "GenericAll (implies LAPS read)" } else { "ReadProperty on $lapsAttrName" }
                $iotName = if ($iot -eq $computerClassGuid) { 'computer' } else { $null }
                $scope = Get-AKAceScopeText -InheritanceType $inh -InheritedObjectTypeName $iotName

                $ri = $NewAttackVectorExplanations["LAPSBypass"]
                $Findings.Add((Write-Finding -Category "LAPS Bypass" `
                    -Severity "CRITICAL" `
                    -Finding "'$samName' can read LAPS passwords on $reached computer(s) under '$ouName' via $rightDesc (explicit ACE on '$ouDN')" `
                    -CurrentState "$($ace.IdentityReference) has $rightDesc on $ouDN | IsInherited: False (set explicitly here) | InheritanceType: $inh | Applies to: $scope - $reached computer(s)" `
                    -ExpectedState "Remove this ACE from '$ouDN' (its inherited copies on the containers/computers below go with it). Only designated LAPS admin groups should read $lapsAttrName" `
                    -WhyBad $ri.Why -AttackScenario $ri.Attack -Principle $ri.Principle `
                    -ObjectDN $ouDN))
            }
        }

        # Also check every individual computer object - no sample.
        foreach ($comp in $AllComputers) {
            try {
                $compAcl = Get-Acl "AD:\$($comp.DistinguishedName)" -ErrorAction Stop

                foreach ($ace in $compAcl.Access) {
                    if ($ace.ObjectType -eq $lapsAttrGuid -and
                        $ace.ActiveDirectoryRights -match "ReadProperty" -and
                        $ace.AccessControlType -eq "Allow" -and
                        -not $ace.IsInherited -and
                        $ace.IdentityReference -notmatch "(SYSTEM|Domain Admins|Enterprise Admins|Administrators)$") {

                        $samName = $ace.IdentityReference.ToString() -replace "^.*\\"
                        if (-not $bbSams.Contains($samName)) { continue }

                        $ri = $NewAttackVectorExplanations["LAPSBypass"]
                        $Findings.Add((Write-Finding -Category "LAPS Bypass" `
                            -Severity "HIGH" `
                            -Finding "'$samName' can read LAPS password on computer '$($comp.Name)' (direct ACE)" `
                            -CurrentState "Non-inherited ReadProperty on $lapsAttrName" `
                            -ExpectedState "Remove direct ACE. Use OU-level delegation to designated admin groups only" `
                            -WhyBad $ri.Why -AttackScenario $ri.Attack -Principle $ri.Principle `
                            -ObjectDN $comp.DistinguishedName))
                    }
                }
            } catch {
                throw "LAPS audit: failed to read ACL on computer 'AD:\$($comp.DistinguishedName)': $($_.Exception.Message)"
            }
        }
    }

    $Findings
}
