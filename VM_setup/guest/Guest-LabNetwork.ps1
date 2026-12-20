# Runs INSIDE DC01 over SSH (stage labnet). Puts the DC on the shared lab segment (VM_setup\LabNetwork.ps1)
# as its ONLY published address:
#   - the lab NIC (found by MAC) is renamed 'Lab' and gets a static address, no gateway, DNS = itself
#   - the QEMU user-mode NIC (10.0.2.x) stays for the host's SSH/RDP forwards and internet, but stops
#     registering in DNS, the DNS server listens only on the lab address (plus loopback), and its existing A records are removed;
#     otherwise lab clients can be handed 10.0.2.15, which only exists inside DC01's own NAT
#   - an AD Sites subnet for the lab network, so clients map to Default-First-Site-Name
#   - ICMPv4 echo allowed in, so the lab can be checked with ping
# Exit 0 = success; anything else = failure.
param(
    [Parameter(Mandatory = $true)][string]$LabIp,
    [Parameter(Mandatory = $true)][int]$PrefixLength,
    [Parameter(Mandatory = $true)][string]$LabMac,        # 52-54-00-10-10-0a (Get-NetAdapter format)
    [Parameter(Mandatory = $true)][string]$DomainName
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Write-Step([string]$Message) { Write-Output "[labnet] $Message" }

try {
    # ---- Lab NIC -------------------------------------------------------------------------------
    $a = @(Get-NetAdapter | Where-Object { $_.MacAddress -eq $LabMac.ToUpper() })
    if ($a.Count -ne 1) {
        throw "Expected one adapter with MAC $LabMac, found $($a.Count). Adapters: $((Get-NetAdapter | ForEach-Object { $_.Name + '=' + $_.MacAddress }) -join ', ')"
    }
    if ($a[0].Name -ne 'Lab') { Rename-NetAdapter -Name $a[0].Name -NewName 'Lab' }
    if ("$((Get-NetAdapter -Name Lab).Status)" -ne 'Up') { throw "The Lab adapter is $((Get-NetAdapter -Name Lab).Status), not Up (is the lab hub running on the host?)." }
    Set-NetIPInterface -InterfaceAlias Lab -AddressFamily IPv4 -Dhcp Disabled
    Get-NetIPAddress -InterfaceAlias Lab -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -ne $LabIp } |
        ForEach-Object { Remove-NetIPAddress -InputObject $_ -Confirm:$false }
    if (-not (Get-NetIPAddress -InterfaceAlias Lab -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq $LabIp })) {
        New-NetIPAddress -InterfaceAlias Lab -IPAddress $LabIp -PrefixLength $PrefixLength | Out-Null
    }
    Set-DnsClientServerAddress -InterfaceAlias Lab -ServerAddresses '127.0.0.1'
    Set-DnsClient -InterfaceAlias Lab -RegisterThisConnectionsAddress $true
    Write-Step "Lab adapter: $LabIp/$PrefixLength, no gateway, DNS 127.0.0.1, registers in DNS"

    # ---- Management NIC (QEMU user-mode) out of DNS ----------------------------------------------
    $mgmt = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '10.0.2.*' })
    if ($mgmt.Count -ne 1) { throw "Expected one 10.0.2.x (QEMU user-mode) address, found $($mgmt.Count)." }
    $mgmtIp = $mgmt[0].IPAddress
    Set-DnsClient -InterfaceAlias $mgmt[0].InterfaceAlias -RegisterThisConnectionsAddress $false
    Write-Step "Management adapter '$($mgmt[0].InterfaceAlias)' ($mgmtIp): DNS registration off"

    # Only interface addresses are accepted here (127.0.0.1 gives DNS_ERROR_INVALID_IP_ADDRESS); the DNS
    # server binds 127.0.0.1 and ::1 regardless, so the DC's own lookups keep working.
    $out = & dnscmd.exe /ResetListenAddresses $LabIp 2>&1
    if ($LASTEXITCODE -ne 0) { throw "dnscmd /ResetListenAddresses failed (exit $LASTEXITCODE): $out" }
    Restart-Service -Name DNS -Force
    Write-Step "DNS server listens on $LabIp (and loopback) only"

    function Remove-MgmtRecords {
        $n = 0
        foreach ($z in @(Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated -and -not $_.IsReverseLookupZone -and $_.ZoneType -eq 'Primary' })) {
            foreach ($r in @(Get-DnsServerResourceRecord -ZoneName $z.ZoneName -RRType A -ErrorAction SilentlyContinue | Where-Object { $_.RecordData.IPv4Address.IPAddressToString -like '10.0.2.*' })) {
                Remove-DnsServerResourceRecord -ZoneName $z.ZoneName -InputObject $r -Force
                $n++
            }
        }
        return $n
    }
    Write-Step "Removed $(Remove-MgmtRecords) A record(s) pointing at 10.0.2.x"

    & ipconfig.exe /registerdns | Out-Null
    Restart-Service -Name Netlogon -Force
    & nltest.exe /dsregdns | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "nltest /dsregdns failed (exit $LASTEXITCODE)." }

    # ---- AD site subnet ---------------------------------------------------------------------------
    $subnet = '{0}.0/{1}' -f (($LabIp -split '\.')[0..2] -join '.'), $PrefixLength
    if (-not (Get-ADReplicationSubnet -Filter "Name -eq '$subnet'" -ErrorAction SilentlyContinue)) {
        New-ADReplicationSubnet -Name $subnet -Site 'Default-First-Site-Name'
        Write-Step "AD Sites subnet $subnet -> Default-First-Site-Name created"
    } else { Write-Step "AD Sites subnet $subnet already exists" }

    # ---- Ping on the lab network ------------------------------------------------------------------
    Enable-NetFirewallRule -Name 'FPS-ICMP4-ERQ-In'
    Write-Step 'ICMPv4 echo request allowed in'

    # ---- Verify: the domain and the DC resolve ONLY to the lab address ----------------------------
    $dcFqdn = "$env:COMPUTERNAME.$DomainName"
    $deadline = (Get-Date).AddMinutes(4)
    while ($true) {
        [void](Remove-MgmtRecords)    # Netlogon re-registers asynchronously; keep 10.0.2.x out until it settles
        Clear-DnsServerCache -Force -ErrorAction SilentlyContinue
        $bad = @()
        foreach ($name in $DomainName, $dcFqdn, "gc._msdcs.$DomainName") {
            $ips = @(Resolve-DnsName -Name $name -Type A -DnsOnly -Server 127.0.0.1 -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'A' } | ForEach-Object { $_.IPAddress })
            if ($ips.Count -eq 0 -or @($ips | Where-Object { $_ -ne $LabIp }).Count -gt 0) { $bad += "$name -> [$($ips -join ', ')]" }
        }
        if ($bad.Count -eq 0) { break }
        if ((Get-Date) -gt $deadline) { throw "After 4 minutes these names do not resolve only to ${LabIp}: $($bad -join '; ')" }
        Start-Sleep -Seconds 15
    }
    Write-Step "$DomainName, $dcFqdn and gc._msdcs resolve only to $LabIp"
    $prof = Get-NetConnectionProfile -InterfaceAlias Lab -ErrorAction SilentlyContinue
    Write-Step "Lab network profile: $(if ($prof) { "$($prof.NetworkCategory) ($($prof.Name))" } else { 'not identified yet' })"
    Write-Step 'Lab network configured'
    exit 0
} catch {
    Write-Output "[labnet] FAILED: $($_.Exception.Message)"
    Write-Output "[labnet] At: $($_.InvocationInfo.PositionMessage)"
    exit 1
}
