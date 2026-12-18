################################
# AK_NestedGroups.ps1 - Section 4: Nested Group Membership Chains
# Dot-sourced by BadderBloodAnswerKey.ps1
################################
function Invoke-AKNestedGroupAudit {
    <#
        .SYNOPSIS
            Analyzes nested group membership chains in privileged groups.
        .OUTPUTS
            List of findings.
    #>
    [CmdletBinding()]
    param()

    Write-Status "SECTION 4: Analyzing nested group membership chains..."

    $Findings = [System.Collections.Generic.List[PSObject]]::new()

    foreach ($groupName in $PrivilegedGroups) {
        try {
            $directMembers = Get-ADGroupMember $groupName -ErrorAction Stop
            $nestedGroups = $directMembers | Where-Object { $_.objectClass -eq "group" }

            foreach ($nestedGroup in $nestedGroups) {
                $ngObj  = Get-ADGroup $nestedGroup.SamAccountName -Properties Description, msDS-cloudExtensionAttribute3, adminDescription -ErrorAction Stop
                $ngDesc = $ngObj.Description
                $isBB = Test-IsBadderBloodADObject -ADObject $ngObj

                $Findings.Add((Write-Finding -Category "Nested Group Membership" `
                    -Severity "HIGH" `
                    -Finding "Group '$($nestedGroup.SamAccountName)' is nested inside '$groupName'" `
                    -CurrentState "Nested member of $groupName (BadderBlood: $isBB)" `
                    -ExpectedState "REMOVE group nesting - evaluate each member individually" `
                    -ObjectDN $nestedGroup.distinguishedName))
            }
        }
        catch {
            throw "Nested group audit failed for privileged group '$groupName' (Get-ADGroupMember / Get-ADGroup on nested members): $($_.Exception.Message)"
        }
    }

    $Findings
}
