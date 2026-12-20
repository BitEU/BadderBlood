# Runs INSIDE DC01 over SSH as the last stage (finalize), right before the 'student-ready' snapshot.
# Students are Domain Admins: everything left on DC01 is readable by them, so this removes what the
# build left behind that would hand them the answers, and fixes what must survive a reboot:
#   - the retired SQL-only supplier simulation tasks (older builds) are removed
#   - removed: C:\BadderBlood, C:\ADServices (the scripts that create every weakness), C:\content (incl.
#     the answer key - the simulator-vm stage already put it on the simulator VM and the host),
#     C:\tests, C:\Simulator (deploy scripts, credentials.json, the user password CSV),
#     C:\all_user_passwords.csv, the FirstLogon / hMailServer install logs, the DSInternals module
#     (only needed while BadderBlood injects SIDHistory), and finally C:\BBSetup (this script's folder)
#   - SQL Server (BADSQL) on static TCP 1433, the port its firewall rule opens (older builds used a
#     dynamic port; BadSQL.ps1 now sets 1433 itself)
#   - Network Location Awareness waits for DNS and AD DS, so the lab NIC comes up DomainAuthenticated
#     after a reboot instead of Public
# Idempotent. Exit 0 = success; anything else = failure.
param(
    [string]$SqlInstanceName = 'BADSQL'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Write-Step([string]$Message) { Write-Output "[finalize] $Message" }

try {
    # ---- Retired: the SQL-only supplier simulation ----------------------------------------------
    # Purchasing now happens in the purchasing app and the supplier portal, done by inventory control
    # staff, vendor liaisons and receiving clerks (Invoke-SupplierSimulator.ps1 on the simulator VM).
    # Builds from before that still have the scheduled tasks that wrote straight into SQL: remove them.
    foreach ($name in 'BLACKTEAM - Supplier Delivery Simulation', 'BLACKTEAM - Inventory Reorder Check', 'SBF - Supplier Delivery Simulation', 'SBF - Inventory Reorder Check') {
        if (Get-ScheduledTask -TaskPath '\' -TaskName $name -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskPath '\' -TaskName $name -Confirm:$false
            Write-Step "removed the retired scheduled task '$name'"
        }
    }
    if (Test-Path -LiteralPath 'C:\BLACKTEAM\sql') { Remove-Item -LiteralPath 'C:\BLACKTEAM\sql' -Recurse -Force }
    if ((Test-Path -LiteralPath 'C:\BLACKTEAM') -and -not (Get-ChildItem -LiteralPath 'C:\BLACKTEAM' -Force)) { Remove-Item -LiteralPath 'C:\BLACKTEAM' -Force }

    # ---- SQL Server on static TCP 1433 ---------------------------------------------------------
    $map = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL'
    $id = $map.$SqlInstanceName
    if (-not $id) { throw "SQL instance '$SqlInstanceName' not found in the registry." }
    $ipAll = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$id\MSSQLServer\SuperSocketNetLib\Tcp\IPAll"
    $cur = Get-ItemProperty -LiteralPath $ipAll
    if ($cur.TcpPort -ne '1433' -or $cur.TcpDynamicPorts) {
        Set-ItemProperty -LiteralPath $ipAll -Name TcpDynamicPorts -Value ''
        Set-ItemProperty -LiteralPath $ipAll -Name TcpPort -Value '1433'
        Restart-Service -Name "MSSQL`$$SqlInstanceName" -Force
        Write-Step "SQL Server ${SqlInstanceName}: TCP port $(if ($cur.TcpDynamicPorts) { "dynamic $($cur.TcpDynamicPorts)" } else { "'$($cur.TcpPort)'" }) -> static 1433, restarted"
    }
    $deadline = (Get-Date).AddSeconds(90)
    while (-not (Get-NetTCPConnection -LocalPort 1433 -State Listen -ErrorAction SilentlyContinue)) {
        if ((Get-Date) -gt $deadline) { throw "SQL Server is not listening on TCP 1433 90 s after the restart." }
        Start-Sleep -Seconds 3
    }
    Write-Step 'SQL Server listening on TCP 1433 (the port the BadSQL firewall rule opens)'

    # ---- Network Location Awareness after DNS + AD DS --------------------------------------------
    # On a DC, NLA starts before DNS/AD DS answer, fails to see the domain and settles on Public until
    # the next network change: the lab NIC came up Public after every reboot.
    $deps = @('NSI', 'RpcSs', 'TcpIp', 'Dhcp', 'Eventlog', 'DNS', 'NTDS')
    $have = @((Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NlaSvc').DependOnService)
    if (@($deps | Where-Object { $have -notcontains $_ }).Count -gt 0) {
        $o = & sc.exe config NlaSvc depend= ($deps -join '/') 2>&1
        if ($LASTEXITCODE -ne 0) { throw "sc.exe config NlaSvc depend= failed: $o" }
    }
    $o = & sc.exe config NlaSvc start= delayed-auto 2>&1
    if ($LASTEXITCODE -ne 0) { throw "sc.exe config NlaSvc start= delayed-auto failed: $o" }
    Write-Step "Network Location Awareness: delayed start, depends on $($deps -join ', ') (takes effect at the next boot)"

    # ---- Build leftovers -------------------------------------------------------------------------
    $gone = @()
    foreach ($p in 'C:\BadderBlood', 'C:\ADServices', 'C:\content', 'C:\tests', 'C:\Simulator', 'C:\all_user_passwords.csv',
                   'C:\FirstLogon.log', 'C:\FirstLogon.done', 'C:\FirstLogon.failed', 'C:\hmail-install.log',
                   'C:\Program Files\WindowsPowerShell\Modules\DSInternals') {
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force; $gone += $p }
    }
    $still = @($gone | Where-Object { Test-Path -LiteralPath $_ })
    if ($still.Count -gt 0) { throw "Still present after Remove-Item: $($still -join ', ')" }
    Write-Step "removed: $(if ($gone) { $gone -join ', ' } else { 'nothing left to remove' })"
    if (Get-Module -ListAvailable -Name DSInternals) { throw 'The DSInternals module is still installed somewhere else: ' + ((Get-Module -ListAvailable -Name DSInternals).ModuleBase -join ', ') }

    # Last: the setup's own working folder (this script runs from it; PowerShell already read it)
    if (Test-Path -LiteralPath 'C:\BBSetup') { Remove-Item -LiteralPath 'C:\BBSetup' -Recurse -Force }
    if (Test-Path -LiteralPath 'C:\BBSetup') { throw 'C:\BBSetup is still present.' }
    Write-Step 'removed C:\BBSetup (the setup working folder)'
    Write-Step ('C:\ now: ' + ((Get-ChildItem -LiteralPath 'C:\' -Force | Where-Object { $_.Name -notmatch '^(\$|System Volume|Recovery|Documents and Settings|pagefile|swapfile|DumpStack|bootmgr|BOOTNXT|BOOTSECT|Boot$)' } | ForEach-Object { $_.Name }) -join ', '))
    exit 0
} catch {
    Write-Output "[finalize] FAILED: $($_.Exception.Message)"
    Write-Output "[finalize] At: $($_.InvocationInfo.PositionMessage)"
    exit 1
}
