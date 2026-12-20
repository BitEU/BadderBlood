################################
# GenerateRandomPermissions.ps1 - BadderBlood Realistic ACL Misconfiguration
# Instead of random GenericAll on root, creates realistic delegation mistakes:
# - Helpdesk with too-broad password reset
# - IT groups with WriteDACL on wrong OUs
# - Leftover project permissions
# - Chained attack paths for BloodHound exercises
################################

function Get-ScriptDirectory {
    Split-Path -Parent $PSCommandPath
}
$scriptPath = Get-ScriptDirectory
$adplatformsourcedir = Split-Path -Path $scriptPath -Parent

# Import ACL function files
$ACLScriptspath = $adplatformsourcedir + "\AD_OU_SetACL"
$files = Get-ChildItem $ACLScriptspath -Name "*permissions.ps1"
foreach ($file in $files) {
    . ($ACLScriptspath + "\" + $file)
}

# =========================================================================
# Setup: Schema maps needed for ACL functions (cached across calls)
# Schema GUIDs and extended rights are static - no need to re-query
# =========================================================================
$dom = Get-ADDomain
$setDC = $dom.pdcemulator
$dn = $dom.distinguishedname
Set-Location AD:

# Cache schema GUID maps at script scope - they never change during a run
if (-not $script:_bbGuidMapCached) {
    $schemaPath = Get-ADRootDSE
    $script:_bbGuidMap = @{}
    Get-ADObject -SearchBase ($schemaPath.SchemaNamingContext) -LDAPFilter "(schemaidguid=*)" -Properties lDAPDisplayName, schemaIDGUID |
        ForEach-Object { $script:_bbGuidMap[$_.lDAPDisplayName] = [System.GUID]$_.schemaIDGUID }

    $script:_bbExtendedRightsMap = @{}
    Get-ADObject -SearchBase ($schemaPath.ConfigurationNamingContext) -LDAPFilter "(&(objectclass=controlAccessRight)(rightsguid=*))" -Properties displayName, rightsGuid |
        ForEach-Object { $script:_bbExtendedRightsMap[$_.displayName] = [System.GUID]$_.rightsGuid }

    $script:_bbGuidMapCached = $true
    Write-Host "    [perf] Cached $($script:_bbGuidMap.Count) schema GUIDs and $($script:_bbExtendedRightsMap.Count) extended rights" -ForegroundColor DarkGray
}
$guidmap = $script:_bbGuidMap
$extendedrightsmap = $script:_bbExtendedRightsMap

# Object queries - always refresh, and never cap: a -ResultSetSize limit would silently
# drop every object past it once the domain grows.
$AllOUs = Get-ADOrganizationalUnit -Filter * -Server $setDC -ResultSetSize $null
$allUsers = Get-ADUser -Filter * -ResultSetSize $null -Server $setDC
$allGroups = Get-ADGroup -Filter * -ResultSetSize $null -Server $setDC
$allComputers = Get-ADComputer -Filter * -ResultSetSize $null -Server $setDC

# Non-critical groups - build in single pass instead of pipeline filter
$nonCritGroups = [System.Collections.Generic.List[object]]::new()
$allSecGlobalGroups = Get-ADGroup -Filter { GroupCategory -eq "Security" -and GroupScope -eq "Global" } -Properties isCriticalSystemObject -Server $setDC -ResultSetSize $null
foreach ($g in $allSecGlobalGroups) {
    if ($g.isCriticalSystemObject -ne $true) { $nonCritGroups.Add($g) }
}

# =========================================================================
# SCENARIO 1: Helpdesk group with password reset on too many OUs
# (Realistic: IT created a helpdesk delegation that covers admin OUs too)
# =========================================================================
Write-Host "  [*] Scenario 1: Overly broad helpdesk delegation..." -ForegroundColor Cyan

$helpdeskGroups = @($allGroups | Where-Object { $_.Name -like "*Helpdesk*" -or $_.Name -like "*Service-Desk*" -or $_.Name -like "*PasswordReset*" })
if ($helpdeskGroups.Count -eq 0) {
    throw "Scenario 1: no group named *Helpdesk*, *Service-Desk* or *PasswordReset* among $($allGroups.Count) groups. Invoke-BadderBlood always creates ROLE-Helpdesk-PasswordReset - check the group-creation phase."
}
$peopleOU = $AllOUs | Where-Object { $_.DistinguishedName -eq "OU=People,$dn" }
if (-not $peopleOU) { throw "Scenario 1: OU 'OU=People,$dn' does not exist - check CreateOUStructure." }
$tier1OU = $AllOUs | Where-Object { $_.DistinguishedName -eq "OU=Tier 1,$dn" }
if (-not $tier1OU) { throw "Scenario 1: OU 'OU=Tier 1,$dn' does not exist - check CreateOUStructure." }

$helpdeskGroup = $helpdeskGroups | Get-Random
# Grant password reset on People OU (intended) - this is fine
try { ResetUserPasswords -objGroup $helpdeskGroup -objOU $peopleOU -inheritanceType 'Descendents' } catch { throw }
try { UnlockUserAccount -objGroup $helpdeskGroup -objOU $peopleOU -inheritanceType 'Descendents' } catch { throw }
# MISCONFIGURATION: Also grant on Tier 1 OU (covers admin accounts!)
try { ResetUserPasswords -objGroup $helpdeskGroup -objOU $tier1OU -inheritanceType 'Descendents' } catch { throw }
Write-Host "    [!] Helpdesk '$($helpdeskGroup.Name)' has password reset on Tier 1 OU" -ForegroundColor Yellow
# The helpdesk staff are the members of this delegation (an empty group left both the intended
# rights and the Tier 1 misconfiguration dormant). The activity simulator's helpdesk auto-resolver
# finds the team the same way - whoever holds the unlock delegation on People - and works as them.
$helpdeskStaff = @(Get-ADUser -Filter { Enabled -eq $true } -Properties Title -Server $setDC -ResultSetSize $null |
    Where-Object { $_.Title -in 'Helpdesk Analyst', 'Desktop Support Technician', 'Service Desk Supervisor', 'Service Desk Lead' })
if ($helpdeskStaff.Count -eq 0) {
    throw "Scenario 1: no enabled users titled Helpdesk Analyst / Desktop Support Technician / Service Desk Supervisor / Service Desk Lead to staff '$($helpdeskGroup.Name)' - check CreateUsers and jobtitles.csv."
}
try { Add-ADGroupMember -Identity $helpdeskGroup -Members $helpdeskStaff -Server $setDC -ErrorAction Stop } catch { throw "Scenario 1: adding the $($helpdeskStaff.Count) helpdesk staff to '$($helpdeskGroup.Name)' failed: $($_.Exception.Message)" }
Write-Host "    [+] Helpdesk '$($helpdeskGroup.Name)' staffed with $($helpdeskStaff.Count) helpdesk/service desk users" -ForegroundColor Green

# =========================================================================
# SCENARIO 2: IT group with FullControl on specific department OUs
# (Realistic: Departmental IT team got full control for "troubleshooting")
# =========================================================================
Write-Host "  [*] Scenario 2: IT group with excessive OU permissions..." -ForegroundColor Cyan

$itGroups = @($allGroups | Where-Object { $_.Name -like "*Server-Admin*" -or $_.Name -like "*ADM-*" -or $_.Name -like "*Workstation-Admin*" })
if ($itGroups.Count -eq 0) {
    throw "Scenario 2: no group named *Server-Admin*, *ADM-* or *Workstation-Admin* among $($allGroups.Count) groups - check the group-creation phase."
}
$tier2DeptOUs = @($AllOUs | Where-Object { $_.DistinguishedName -like "OU=*,OU=Tier 2,$dn" })
if ($tier2DeptOUs.Count -eq 0) { throw "Scenario 2: no OUs under 'OU=Tier 2,$dn' - check CreateOUStructure." }

# Pick up to 3 IT groups and give them FullControl on department OUs
$selectedITGroups = $itGroups | Get-Random -Count ([Math]::Min(3, $itGroups.Count))
foreach ($itGroup in $selectedITGroups) {
    $targetOU = $tier2DeptOUs | Get-Random
    try {
        FullControl -objGroup $itGroup -objOU $targetOU -inheritanceType 'Descendents'
        Write-Host "    [!] '$($itGroup.Name)' has FullControl on '$($targetOU.Name)'" -ForegroundColor Yellow
    } catch { throw }
}

# =========================================================================
# SCENARIO 3: Individual users with GenericAll on specific OUs
# (Realistic: Someone was granted permissions directly instead of via group)
# =========================================================================
Write-Host "  [*] Scenario 3: Direct user ACL grants..." -ForegroundColor Cyan

$directPermUsers = $allUsers | Get-Random -Count ([Math]::Min(5, $allUsers.Count))
foreach ($user in $directPermUsers) {
    $targetOU = $AllOUs | Get-Random
    $permType = Get-Random -Minimum 1 -Maximum 101

    if ($permType -le 30) {
        try { ModifyUserProperties -objGroup $user -objOU $targetOU -inheritanceType 'Descendents' } catch { throw }
    } elseif ($permType -le 50) {
        try { ModifyComputerProperties -objGroup $user -objOU $targetOU -inheritanceType 'Descendents' } catch { throw }
    } elseif ($permType -le 70) {
        try { ModifyGroupMembership -objGroup $user -objOU $targetOU -inheritanceType 'Descendents' } catch { throw }
    } elseif ($permType -le 85) {
        try { ResetUserPasswords -objGroup $user -objOU $targetOU -inheritanceType 'Descendents' } catch { throw }
    } else {
        try { ForcePasswordChangeAtLogon -objGroup $user -objOU $targetOU -inheritanceType 'Descendents' } catch { throw }
    }
}

# =========================================================================
# SCENARIO 4: GenericAll on domain root - BUT only 1-2 objects, not dozens
# (Realistic: A migration tool service account that was never cleaned up)
# =========================================================================
Write-Host "  [*] Scenario 4: Leftover migration permissions on domain root..." -ForegroundColor Cyan

$rootPermRoll = Get-Random -Minimum 1 -Maximum 101
if ($rootPermRoll -le 60) {
    # One group with GenericAll on root (the "migration team" leftover)
    $prjGroups = @($nonCritGroups | Where-Object { $_.Name -like "PRJ-*" })
    if ($prjGroups.Count -eq 0) {
        throw "Scenario 4: no non-critical global security group named PRJ-* (out of $($nonCritGroups.Count)) to act as the migration-team leftover - check the group-creation phase."
    }
    $migrationGroup = $prjGroups | Get-Random
    try {
        FullControl -objGroup $migrationGroup -objOU $dn -inheritanceType 'Descendents'
        Write-Host "    [!] '$($migrationGroup.Name)' has FullControl on domain root (migration leftover)" -ForegroundColor Yellow
    } catch { throw }
}

# One user (service account) with GenericAll on root
$svcAccounts = @($allUsers | Where-Object { $_.SamAccountName -like "*SA" })
if ($svcAccounts.Count -eq 0) {
    throw "Scenario 4: no service accounts (SamAccountName *SA) among $($allUsers.Count) users - CreateUsers should have created them."
}
$svcAccount = $svcAccounts | Get-Random
$svcRoll = Get-Random -Minimum 1 -Maximum 101
if ($svcRoll -le 40) {
    try {
        FullControl -objGroup $svcAccount -objOU $dn -inheritanceType 'Descendents'
        Write-Host "    [!] Service account '$($svcAccount.SamAccountName)' has FullControl on domain root" -ForegroundColor Yellow
    } catch { throw }
}

# =========================================================================
# SCENARIO 5: WriteDACL / WriteOwner on critical containers
# (Realistic: Group that can modify ACLs = can grant itself anything)
# =========================================================================
Write-Host "  [*] Scenario 5: WriteDACL escalation paths..." -ForegroundColor Cyan

$critOUs = @($AllOUs | Where-Object { $_.DistinguishedName -like "OU=Tier 0*" -or $_.DistinguishedName -like "OU=Admin*" })
if ($critOUs.Count -eq 0) { throw "Scenario 5: no OU=Tier 0* or OU=Admin* OUs exist - check CreateOUStructure." }
if ($nonCritGroups.Count -lt 2) { throw "Scenario 5: need 2 non-critical global security groups, found $($nonCritGroups.Count)." }
$writeDaclGroups = $nonCritGroups | Get-Random -Count 2
foreach ($wdGroup in $writeDaclGroups) {
    $critOU = $critOUs | Get-Random
    try {
        $groupSID = New-Object System.Security.Principal.SecurityIdentifier $wdGroup.SID
        # Typed arguments: with 4 untyped strings the constructor overload is ambiguous
        # (inheritance type vs object-type GUID) and New-Object throws. AD:\ path, not
        # the bare OU object, so Get-Acl/Set-Acl use the AD provider.
        $critPath = "AD:\$($critOU.DistinguishedName)"
        $objAcl = Get-Acl -Path $critPath
        $objAcl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $groupSID,
            [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl,
            [System.Security.AccessControl.AccessControlType]::Allow,
            [System.DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents)))
        Set-Acl -AclObject $objAcl -Path $critPath
        Write-Host "    [!] '$($wdGroup.Name)' has WriteDACL on '$($critOU.Name)'" -ForegroundColor Yellow
    } catch { throw }
}

# =========================================================================
# SCENARIO 6: Groups with permissions on other groups (membership modification)
# (Realistic: A group can add members to a privileged group)
# =========================================================================
Write-Host "  [*] Scenario 6: Group-to-group permission chains..." -ForegroundColor Cyan

# Pick a few non-critical groups and give them WriteProperty on member attribute of other groups
if ($nonCritGroups.Count -lt 3) { throw "Scenario 6: need 3 non-critical global security groups, found $($nonCritGroups.Count)." }
$chainSourceGroups = $nonCritGroups | Get-Random -Count 3
foreach ($srcGroup in $chainSourceGroups) {
    $targetGroup = $allGroups | Where-Object { $_.DistinguishedName -ne $srcGroup.DistinguishedName } | Get-Random
    try {
        $groupSID = New-Object System.Security.Principal.SecurityIdentifier $srcGroup.SID
        $objAcl = Get-Acl "AD:\$($targetGroup.DistinguishedName)"
        $objAcl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule $groupSID, "WriteProperty", "Allow", $guidmap["member"], "None"))
        Set-Acl -AclObject $objAcl -Path "AD:\$($targetGroup.DistinguishedName)"
    } catch { throw }
}

Write-Host "  [+] Realistic ACL misconfiguration complete." -ForegroundColor Green