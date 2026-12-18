################################
# AK_ShadowCredentials.ps1 - Section 10: Shadow Credentials Detection
# Dot-sourced by BadderBloodAnswerKey.ps1
################################
function Invoke-AKShadowCredentialsAudit {
    <#
        .SYNOPSIS
            Checks for Shadow Credentials (msDS-KeyCredentialLink) ACL misconfigurations.
        .PARAMETER AllUsers
            Every user in the domain. ShadowCredentials.ps1 picks its targets
            from all users (Get-ADUser -Filter *), not only BadderBlood-created
            ones, so every user's ACL is checked.
        .OUTPUTS
            List of findings.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$AllUsers
    )

    Write-Status "SECTION 10: Checking for Shadow Credentials (msDS-KeyCredentialLink) ACL misconfigurations..."

    $Findings = [System.Collections.Generic.List[PSObject]]::new()

    $schemaNC = (Get-ADRootDSE).SchemaNamingContext
    try {
        $schemaObj = Get-ADObject -SearchBase $schemaNC -LDAPFilter "(&(lDAPDisplayName=msDS-KeyCredentialLink)(schemaidguid=*))" -Properties schemaIDGUID -ErrorAction Stop
    } catch {
        throw "Shadow Credentials audit: schema query for msDS-KeyCredentialLink under '$schemaNC' failed: $($_.Exception.Message)"
    }
    if (-not $schemaObj) {
        throw "Shadow Credentials audit: msDS-KeyCredentialLink is not in the schema ($schemaNC). It needs a Server 2016+ schema; BadderBlood's Shadow Credentials attack vector cannot exist without it."
    }
    $keyCredLinkGuid = [System.GUID]$schemaObj.schemaIDGUID

    if ($keyCredLinkGuid) {
        # Every user - no sample. A random subset missed planted ACEs.
        Write-Status "  Checking msDS-KeyCredentialLink ACEs on all $(@($AllUsers).Count) users..."
        Set-Location AD:
        foreach ($user in $AllUsers) {
            try {
                $acl = Get-Acl "AD:\$($user.DistinguishedName)" -ErrorAction Stop
                foreach ($ace in $acl.Access) {
                    if ($ace.ObjectType -eq $keyCredLinkGuid -and
                        $ace.ActiveDirectoryRights -match "WriteProperty" -and
                        $ace.AccessControlType -eq "Allow" -and
                        $ace.IdentityReference -notmatch "(SYSTEM|Domain Admins|Enterprise Admins|Administrators|SELF|Key Admins|Enterprise Key Admins)$") {

                        $ri = $NewAttackVectorExplanations["ShadowCredentials"]
                        $Findings.Add((Write-Finding -Category "Shadow Credentials" `
                            -Severity "HIGH" `
                            -Finding "'$($ace.IdentityReference)' can write msDS-KeyCredentialLink on '$($user.SamAccountName)'" `
                            -CurrentState "WriteProperty on msDS-KeyCredentialLink granted to '$($ace.IdentityReference)'" `
                            -ExpectedState "Remove WriteProperty on msDS-KeyCredentialLink. Only DCs and ADCS enrollment agents need this" `
                            -WhyBad $ri.Why -AttackScenario $ri.Attack -Principle $ri.Principle `
                            -ObjectDN $user.DistinguishedName))
                    }
                }
            } catch {
                throw "Shadow Credentials audit: failed to read ACL on 'AD:\$($user.DistinguishedName)': $($_.Exception.Message)"
            }
        }
    }

    $Findings
}
