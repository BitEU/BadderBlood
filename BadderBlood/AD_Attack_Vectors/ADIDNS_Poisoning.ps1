################################
# ADIDNS_Poisoning.ps1 - BadderBlood ADIDNS Misconfiguration
# Simulates realistic Active Directory-Integrated DNS misconfigurations
# where low-privilege users can create or modify DNS records.
# Enables MITM, credential relay, and name resolution attacks.
################################
function Set-ADIDNSMisconfiguration {
    <#
        .SYNOPSIS
            Creates ADIDNS misconfigurations enabling DNS record manipulation.
        .DESCRIPTION
            Modifies ACLs on AD-integrated DNS zones and creates wildcard/
            stale records that enable:
            1. Authenticated users creating new DNS records (default in AD)
            2. Low-priv groups with write access to DNS zones
            3. Stale DNS records pointing to non-existent hosts (takeover)
            4. Wildcard records for name resolution poisoning
            Exploitable via Invoke-DNSUpdate, dnstool.py, krbrelayx.
        .PARAMETER StaleRecordCount
            Number of stale DNS records to create (default: 5)
        .NOTES
            BadderBlood - Realistic AD Lab Generator
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 20)]
        [int]$StaleRecordCount = 5
    )

    $dom = Get-ADDomain
    $setDC = $dom.PDCEmulator
    $dn = $dom.DistinguishedName
    $dnsRoot = $dom.DNSRoot

    # Locate the AD-integrated DNS zone (required for ADIDNS poisoning - no fallback)
    $dnsZoneDN = "DC=$dnsRoot,CN=MicrosoftDNS,DC=DomainDnsZones,$dn"
    try {
        Get-ADObject $dnsZoneDN -Server $setDC -ErrorAction Stop | Out-Null
    } catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
        throw "ADIDNS misconfiguration requires the AD-integrated DNS zone '$dnsZoneDN' on $setDC, but it was not found. Ensure the forward lookup zone for '$dnsRoot' is Active Directory-integrated (stored in DomainDnsZones)."
    }

    $allGroups = Get-ADGroup -Filter { GroupCategory -eq "Security" -and GroupScope -eq "Global" } -Properties isCriticalSystemObject -Server $setDC -ResultSetSize $null
    $nonCritGroups = @($allGroups | Where-Object { $_.isCriticalSystemObject -ne $true })

    $configured = 0

    # =========================================================================
    # 1. ACL MISCONFIGURATION: Grant a group write access to the DNS zone
    #    Realistic: "The network team needs to manage DNS records"
    # =========================================================================
    if ($nonCritGroups.Count -gt 0) {
        $attackerGroup = $nonCritGroups | Get-Random
        $groupSID = New-Object System.Security.Principal.SecurityIdentifier $attackerGroup.SID

        Set-Location AD:
        $acl = Get-Acl "AD:\$dnsZoneDN"
        $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $groupSID,
            "CreateChild,DeleteChild",
            "Allow"
        )
        $acl.AddAccessRule($rule)
        try {
            Set-Acl -AclObject $acl -Path "AD:\$dnsZoneDN" -ErrorAction Stop
        } catch {
            throw "ADIDNS: failed to grant group '$($attackerGroup.Name)' CreateChild/DeleteChild on DNS zone '$dnsZoneDN': $($_.Exception.Message)"
        }

        Write-Host "    [!] ADIDNS: Group '$($attackerGroup.Name)' can create/delete records in '$($dnsZoneDN.Split(',')[0])'" -ForegroundColor Yellow
        $configured++

        # Also grant GenericWrite on the zone container to another group
        $attackerGroup2 = $nonCritGroups | Get-Random
        $groupSID2 = New-Object System.Security.Principal.SecurityIdentifier $attackerGroup2.SID

        $acl = Get-Acl "AD:\$dnsZoneDN"
        # Typed arguments: 4 untyped strings make the constructor overload ambiguous.
        $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $groupSID2,
            [System.DirectoryServices.ActiveDirectoryRights]::GenericWrite,
            [System.Security.AccessControl.AccessControlType]::Allow,
            [System.DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents
        )
        $acl.AddAccessRule($rule)
        try {
            Set-Acl -AclObject $acl -Path "AD:\$dnsZoneDN" -ErrorAction Stop
        } catch {
            throw "ADIDNS: failed to grant group '$($attackerGroup2.Name)' GenericWrite on DNS zone '$dnsZoneDN': $($_.Exception.Message)"
        }

        Write-Host "    [!] ADIDNS: Group '$($attackerGroup2.Name)' has GenericWrite on DNS zone" -ForegroundColor Yellow
        $configured++
    }

    # =========================================================================
    # 2. STALE DNS RECORDS: Create A records pointing to non-existent IPs
    #    Realistic: servers were decommissioned but DNS wasn't cleaned up
    # =========================================================================
    $staleHostnames = @(
        'oldfileserver', 'legacy-sql01', 'dev-web03', 'staging-app',
        'test-dc02', 'backup-nas01', 'print-srv02', 'decomm-exch01',
        'temp-jump01', 'poc-server', 'migration-svc', 'old-intranet',
        'retired-vpn', 'unused-proxy', 'former-ca01', 'old-wsus',
        'legacy-sccm', 'prev-adfs', 'old-radius', 'decomm-nps'
    )

    # Pick random non-routable IPs for stale records
    $staleIPs = @(
        '10.99.99.1', '10.99.99.2', '10.99.99.3', '10.99.99.4',
        '10.99.99.5', '172.16.255.1', '172.16.255.2', '192.168.255.1',
        '192.168.255.2', '192.168.255.3'
    )

    # Stale A records require the DnsServer module's Add-DnsServerResourceRecordA cmdlet (no fallback)
    if (-not (Get-Command Add-DnsServerResourceRecordA -ErrorAction SilentlyContinue)) {
        throw "ADIDNS stale record creation requires the 'Add-DnsServerResourceRecordA' cmdlet (DnsServer module / RSAT DNS), but it was not found on this host."
    }

    $selectedStale = $staleHostnames | Get-Random -Count ([Math]::Min($StaleRecordCount, $staleHostnames.Count))

    foreach ($hostname in $selectedStale) {
        $staleIP = $staleIPs | Get-Random

        try {
            Add-DnsServerResourceRecordA -Name $hostname -ZoneName $dnsRoot -IPv4Address $staleIP -ComputerName $setDC -ErrorAction Stop
        } catch {
            throw "ADIDNS: failed to create stale A record '$hostname.$dnsRoot' -> $staleIP : $($_.Exception.Message)"
        }
        Write-Host "    [!] Stale DNS: $hostname.$dnsRoot -> $staleIP (decommissioned server)" -ForegroundColor Yellow
        $configured++
    }

    Write-Host "    [+] Created $configured ADIDNS misconfigurations" -ForegroundColor Green
}
