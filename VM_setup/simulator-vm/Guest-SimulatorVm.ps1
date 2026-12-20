# Runs INSIDE the simulator VM (SBF-SIM, a clone of the SBF Desktop template) over SSH, stage
# simulator-vm. Turns the clone into the out-of-scope activity generator:
#   - lab NIC (found by MAC) renamed 'Lab': static address, DNS = DC01, never registered in DNS
#   - Windows Firewall blocks ALL inbound traffic on the lab NIC: students on the lab network cannot
#     reach it (the management NIC keeps the host's SSH/RDP forwards for the instructor)
#   - C:\Simulator from the bundle the host assembled (runtime scripts from the repo; credentials.json
#     and all_user_passwords.csv from DC01), checked against DC01's lab address
#   - one scheduled task per runtime generator (\BLACKTEAM\, at startup, SYSTEM) running the
#     Start-SimulatorLoop.ps1 supervisor, started now and checked to be running
# Workgroup machine by design (Simulator\Rules_of_Engagement.txt). Exit 0 = success.
param(
    [Parameter(Mandatory = $true)][string]$LabIp,
    [Parameter(Mandatory = $true)][int]$PrefixLength,
    [Parameter(Mandatory = $true)][string]$LabMac,        # 52-54-00-10-10-14 (Get-NetAdapter format)
    [Parameter(Mandatory = $true)][string]$DcIp,
    [string]$Bundle = 'C:\BBSetup\simulator-bundle.zip',
    [string]$SimulatorDir = 'C:\Simulator',
    [int]$RestartDelaySec = 120
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Generators = @('Invoke-LockoutSimulator', 'Invoke-HelpdeskAutoResolve', 'Invoke-UserSessionSimulator', 'Invoke-OrderSimulator', 'Invoke-EmailSimulator', 'Invoke-SupplierSimulator')
$TaskPath = '\BLACKTEAM\'

function Write-Step([string]$Message) { Write-Output "[simvm] $Message" }

try {
    # ---- Lab NIC -------------------------------------------------------------------------------
    $a = @(Get-NetAdapter | Where-Object { $_.MacAddress -eq $LabMac.ToUpper() })
    if ($a.Count -ne 1) { throw "Expected one adapter with MAC $LabMac, found $($a.Count). Adapters: $((Get-NetAdapter | ForEach-Object { $_.Name + '=' + $_.MacAddress }) -join ', ')" }
    if ($a[0].Name -ne 'Lab') { Rename-NetAdapter -Name $a[0].Name -NewName 'Lab' }
    if ("$((Get-NetAdapter -Name Lab).Status)" -ne 'Up') { throw "The Lab adapter is $((Get-NetAdapter -Name Lab).Status), not Up (is the lab hub running on the host?)." }
    Set-NetIPInterface -InterfaceAlias Lab -AddressFamily IPv4 -Dhcp Disabled -InterfaceMetric 5
    Get-NetIPAddress -InterfaceAlias Lab -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -ne $LabIp } |
        ForEach-Object { Remove-NetIPAddress -InputObject $_ -Confirm:$false }
    if (-not (Get-NetIPAddress -InterfaceAlias Lab -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq $LabIp })) {
        New-NetIPAddress -InterfaceAlias Lab -IPAddress $LabIp -PrefixLength $PrefixLength | Out-Null
    }
    Set-DnsClientServerAddress -InterfaceAlias Lab -ServerAddresses $DcIp
    Set-DnsClient -InterfaceAlias Lab -RegisterThisConnectionsAddress $false
    Write-Step "Lab adapter: $LabIp/$PrefixLength, DNS $DcIp, not registered in DNS"

    # ---- Out of scope: nothing on the lab network can connect in ---------------------------------
    Set-NetFirewallProfile -All -Enabled True
    $fw = 'BLACKTEAM-Block-Lab-Inbound'
    if (-not (Get-NetFirewallRule -Name $fw -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -Name $fw -DisplayName 'BLACKTEAM - block all inbound from the lab network (simulator is out of scope)' -Group 'BLACKTEAM' -Direction Inbound -InterfaceAlias Lab -Action Block -Profile Any | Out-Null
    }
    Write-Step 'Firewall: all inbound traffic on the Lab adapter blocked (outbound and replies unaffected)'

    # ---- DC01 services the generators use --------------------------------------------------------
    $deadline = (Get-Date).AddMinutes(3)
    while ($true) {
        $down = @()
        foreach ($p in @(@(389, 'LDAP'), @(80, 'HTTP/IIS'), @(25, 'SMTP'), @(445, 'SMB'))) {
            $c = New-Object Net.Sockets.TcpClient
            try { if (-not $c.ConnectAsync($DcIp, $p[0]).Wait(5000)) { $down += "$($p[1]) $($p[0])" } } catch { $down += "$($p[1]) $($p[0])" } finally { $c.Close() }
        }
        if ($down.Count -eq 0) { break }
        if ((Get-Date) -gt $deadline) { throw "DC01 ($DcIp) does not accept TCP connections on: $($down -join ', ')." }
        Start-Sleep -Seconds 10
    }
    Write-Step "DC01 $DcIp reachable on LDAP 389, HTTP 80, SMTP 25, SMB 445"

    # ---- C:\Simulator ----------------------------------------------------------------------------
    foreach ($t in @(Get-ScheduledTask -TaskPath $TaskPath -ErrorAction SilentlyContinue)) {
        Stop-ScheduledTask -InputObject $t -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -InputObject $t -Confirm:$false
    }
    Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" | Where-Object { $_.CommandLine -match 'Start-SimulatorLoop\.ps1|\\Simulator\\Invoke-' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $SimulatorDir) { Remove-Item -LiteralPath $SimulatorDir -Recurse -Force }
    Expand-Archive -LiteralPath $Bundle -DestinationPath $SimulatorDir
    Remove-Item -LiteralPath $Bundle -Force      # holds every lab user's password; C:\Simulator is the only copy
    Get-ChildItem -LiteralPath $SimulatorDir -Recurse -File | Unblock-File
    $need = @($Generators | ForEach-Object { "$_.ps1" }) + @('Start-SimulatorLoop.ps1', 'credentials.json', 'all_user_passwords.csv')
    $missing = @($need | Where-Object { -not (Test-Path -LiteralPath (Join-Path $SimulatorDir $_) -PathType Leaf) })
    if ($missing.Count -gt 0) { throw "The bundle is missing: $($missing -join ', ')" }
    # The answer key lives here, out of band, and nowhere students can reach (the DC copy is deleted)
    $akSrc = Join-Path $SimulatorDir 'AnswerKey'
    if (-not (Test-Path -LiteralPath $akSrc -PathType Container)) { throw "The bundle has no AnswerKey folder." }
    New-Item -ItemType Directory -Force -Path 'C:\BLACKTEAM' | Out-Null
    if (Test-Path -LiteralPath 'C:\BLACKTEAM\AnswerKey') { Remove-Item -LiteralPath 'C:\BLACKTEAM\AnswerKey' -Recurse -Force }
    Move-Item -LiteralPath $akSrc -Destination 'C:\BLACKTEAM\AnswerKey'
    Write-Step "answer key: C:\BLACKTEAM\AnswerKey ($(@(Get-ChildItem -LiteralPath 'C:\BLACKTEAM\AnswerKey' -Recurse -File).Count) files)"

    $creds = Get-Content -LiteralPath (Join-Path $SimulatorDir 'credentials.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $wrong = @('dc', 'iis', 'sql', 'smb', 'smtp' | Where-Object { $creds.hosts.$_.ip -ne $DcIp })
    if ($wrong.Count -gt 0) { throw "credentials.json hosts $($wrong -join ', ') do not point at $DcIp." }
    $users = @(Import-Csv -LiteralPath (Join-Path $SimulatorDir 'all_user_passwords.csv')).Count
    Write-Step "C:\Simulator ready: $($Generators.Count) generators, credentials.json -> $DcIp, $users user credentials"

    # ---- Generators as supervised startup tasks --------------------------------------------------
    foreach ($g in $Generators) {
        $name = $g -replace '^Invoke-', ''
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $SimulatorDir\Start-SimulatorLoop.ps1 -Generator $g -RestartDelaySec $RestartDelaySec"
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $name -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) `
            -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest) -Settings $settings `
            -Description "BadderBlood activity simulator: supervises $g.ps1 (restarts it $RestartDelaySec s after it exits)." -Force | Out-Null
        Start-ScheduledTask -TaskPath $TaskPath -TaskName $name
    }
    # Each supervisor first checks that DC01 is fully up (on a fresh 2-vCPU clone that alone takes up to
    # a minute), then starts its generator: poll for up to 3 minutes.
    $deadline = (Get-Date).AddMinutes(3)
    while ($true) {
        Start-Sleep -Seconds 10
        $dead = @(); $up = @()
        foreach ($g in $Generators) {
            $name = $g -replace '^Invoke-', ''
            $state = "$((Get-ScheduledTask -TaskPath $TaskPath -TaskName $name).State)"
            $proc = @(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" | Where-Object { $_.CommandLine -match ([regex]::Escape("\$g.ps1")) })
            if ($state -eq 'Running' -and $proc.Count -gt 0) { $up += "$name : task Running, generator PID $($proc[0].ProcessId)"; continue }
            $sup = Join-Path $SimulatorDir "Logs\Supervisor_$g.log"
            $glog = Get-ChildItem -LiteralPath (Join-Path $SimulatorDir 'Logs') -Filter "$name*.log" -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
            $why = @()
            if (Test-Path -LiteralPath $sup) { $why += 'supervisor: ' + ((Get-Content -LiteralPath $sup -Tail 2) -join ' | ') }
            if ($glog) { $why += 'generator: ' + ((Get-Content -LiteralPath $glog.FullName -Tail 4) -join ' | ') }
            if ($why.Count -eq 0) { $why = @('no supervisor or generator log yet') }
            $dead += "$name (task $state): $($why -join ' ;; ')"
        }
        if ($dead.Count -eq 0) { $up | ForEach-Object { Write-Step $_ }; break }
        if ((Get-Date) -gt $deadline) { throw "Generators not running 3 min after start: $($dead -join ' || ')" }
    }
    Write-Step "All $($Generators.Count) generators running; logs in $SimulatorDir\Logs"
    exit 0
} catch {
    Write-Output "[simvm] FAILED: $($_.Exception.Message)"
    Write-Output "[simvm] At: $($_.InvocationInfo.PositionMessage)"
    exit 1
}
