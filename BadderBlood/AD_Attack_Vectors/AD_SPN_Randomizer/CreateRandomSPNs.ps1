################################
# CreateRandomSPNs.ps1 - BadderBlood Realistic SPN Assignment
# SPNs are assigned to service accounts (not random users) with
# realistic service types (MSSQLSvc, HTTP, etc.)
################################
Function CreateRandomSPNs {
    <#
        .SYNOPSIS
            Creates realistic SPNs on service accounts to simulate Kerberoasting targets.
        .DESCRIPTION
            Instead of spraying random SPNs on random users, this assigns realistic
            service SPNs (SQL, HTTP, etc.) primarily to service accounts, with a few
            on regular users to simulate real-world misconfiguration.
        .NOTES
            BadderBlood - Realistic AD Lab Generator
    #>
    [CmdletBinding()]
    param
    (
        [Parameter(Mandatory = $false)]
        [int32]$SPNCount = 12
    )

    $computers = Get-ADComputer -Filter *
    $allUsers = Get-ADUser -Filter *

    # Separate service accounts from regular users
    $serviceAccounts = $allUsers | Where-Object { $_.SamAccountName -like "*SA" -or $_.SamAccountName -like "svc_*" -or $_.SamAccountName -like "svc-*" }
    $regularUsers = $allUsers | Where-Object { $_.SamAccountName -notlike "*SA" -and $_.SamAccountName -notlike "svc_*" -and $_.SamAccountName -notlike "svc-*" }

    # Service accounts are the required Kerberoasting targets - fail hard if none exist
    if (!$serviceAccounts -or @($serviceAccounts).Count -eq 0) {
        throw "CreateRandomSPNs requires service accounts (SamAccountName like '*SA', 'svc_*', or 'svc-*') to assign Kerberoastable SPNs, but none were found among $(@($allUsers).Count) users. Ensure service accounts were created before running this vector."
    }

    # Realistic SPN service types
    $realisticSPNs = @(
        @{Service = 'MSSQLSvc'; Port = '1433'; Desc = 'SQL Server'},
        @{Service = 'MSSQLSvc'; Port = '1434'; Desc = 'SQL Browser'},
        @{Service = 'HTTP'; Port = ''; Desc = 'Web Application'},
        @{Service = 'HTTP'; Port = '8080'; Desc = 'Web App Alt Port'},
        @{Service = 'HTTP'; Port = '443'; Desc = 'HTTPS Application'},
        @{Service = 'TERMSRV'; Port = ''; Desc = 'Remote Desktop'},
        @{Service = 'exchangeMDB'; Port = ''; Desc = 'Exchange'},
        @{Service = 'SIP'; Port = ''; Desc = 'Skype/Lync'},
        @{Service = 'FTP'; Port = ''; Desc = 'Legacy FTP'},
        @{Service = 'CIFS'; Port = ''; Desc = 'File Share'},
        @{Service = 'MSSQLSvc'; Port = '4022'; Desc = 'SQL Broker'},
        @{Service = 'HTTP'; Port = '8443'; Desc = 'Management Console'}
    )

    # Build every candidate SPN once, drop any already registered in the domain, and
    # draw without replacement - so the same SPN can never be generated twice (AD
    # rejects duplicate SPNs). BadderBlood computers have no dNSHostName, so the FQDN
    # is built explicitly from the computer name and the domain DNS root.
    $dnsRoot = (Get-ADDomain -ErrorAction Stop).DNSRoot
    $existingSpns = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    Get-ADObject -LDAPFilter "(servicePrincipalName=*)" -Properties servicePrincipalName -ErrorAction Stop |
        ForEach-Object { foreach ($s in $_.servicePrincipalName) { [void]$existingSpns.Add($s) } }

    $candidates = foreach ($computer in $computers) {
        $fqdn = "$($computer.Name).$dnsRoot"
        foreach ($t in $realisticSPNs) {
            $spn = if ($t.Port) { "$($t.Service)/${fqdn}:$($t.Port)" } else { "$($t.Service)/$fqdn" }
            if (-not $existingSpns.Contains($spn)) { [pscustomobject]@{ Spn = $spn; Desc = $t.Desc } }
        }
    }
    $candidates = @($candidates)
    if ($candidates.Count -lt $SPNCount) {
        throw "CreateRandomSPNs needs $SPNCount unique SPNs but only $($candidates.Count) unused combinations exist ($(@($computers).Count) computers x $($realisticSPNs.Count) service types, minus SPNs already in the domain). Lower -SPNCount or create more computers."
    }

    foreach ($pick in ($candidates | Get-Random -Count $SPNCount)) {
        # 80% on service accounts, 20% on regular users (the misconfiguration)
        $targetRoll = Get-Random -Minimum 1 -Maximum 101
        $user = if ($targetRoll -le 80) { $serviceAccounts | Get-Random } else { $regularUsers | Get-Random }

        Try {
            $user | Set-ADUser -ServicePrincipalNames @{Add = $pick.Spn } -ErrorAction Stop
            Write-Host "    [+] SPN '$($pick.Spn)' -> $($user.SamAccountName) ($($pick.Desc))" -ForegroundColor Gray
        } Catch {
            throw "Failed to assign SPN '$($pick.Spn)' to $($user.SamAccountName): $($_.Exception.Message)"
        }
    }
}