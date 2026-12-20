# Supervisor for ONE runtime generator on the simulator VM. Installed as C:\Simulator\Start-SimulatorLoop.ps1
# and started at boot by a scheduled task per generator (\SBF Simulator\..., SYSTEM).
#
# The generators exit 1 by design after repeated failures (DC01 down or rebooting, Blue Team rotated a
# BlackTeam password without updating credentials.json, a service stopped, ...). This loop runs the
# generator again after -RestartDelaySec, so activity resumes on its own once the cause is fixed, and
# logs every start and exit to C:\Simulator\Logs\Supervisor_<Generator>.log. What failed is in the
# generator's own log next to it.
#
# Before every start it waits until DC01 is fully up (Wait-DcReady), so a lab start, a DC reboot or a
# stopped service does not burn the generator's failure budget while IIS/SQL are still coming up.
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Invoke-LockoutSimulator', 'Invoke-HelpdeskAutoResolve', 'Invoke-UserSessionSimulator', 'Invoke-OrderSimulator', 'Invoke-EmailSimulator', 'Invoke-SupplierSimulator')]
    [string]$Generator,
    [int]$RestartDelaySec = 120,
    [string]$SimulatorDir = 'C:\Simulator'
)
$log = Join-Path $SimulatorDir "Logs\Supervisor_$Generator.log"
New-Item -ItemType Directory -Force -Path (Split-Path $log) | Out-Null
function Write-SupervisorLog([string]$Message) {
    ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) | Out-File -FilePath $log -Append -Encoding UTF8
}

# DC01 is fully up when, from here, LDAP, SMB and SMTP accept connections and the helpdesk API serves a
# request (IIS + ASP.NET + SQL). The API is asked as the scorebot: 200, or 401 if Blue Team rotated that
# password, both mean the server works (a bad credential is the generator's to report); 5xx or no
# answer means not yet. Hosts and credentials are re-read from credentials.json every time.
function Wait-DcReady {
    $t0 = Get-Date; $waiting = $null
    while ($true) {
        $why = $null
        try {
            $creds = Get-Content -LiteralPath (Join-Path $SimulatorDir 'credentials.json') -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($p in @(@($creds.hosts.dc.ip, 389, 'LDAP'), @($creds.hosts.smb.ip, 445, 'SMB'), @($creds.hosts.smtp.ip, 25, 'SMTP'), @($creds.hosts.iis.ip, 80, 'HTTP'))) {
                $c = New-Object Net.Sockets.TcpClient
                try { if (-not $c.ConnectAsync($p[0], $p[1]).Wait(3000)) { $why = "$($p[2]) $($p[0]):$($p[1]) not answering" } } catch { $why = "$($p[2]) $($p[0]):$($p[1]) refused" } finally { $c.Close() }
                if ($why) { break }
            }
            if (-not $why) {
                $sb = $creds.scorebot
                $cred = New-Object PSCredential("$($sb.domain)\$($sb.username)", (ConvertTo-SecureString $sb.password -AsPlainText -Force))
                try {
                    [void](Invoke-WebRequest -Uri "http://$($creds.hosts.iis.ip)/apps/helpdesk/api/tickets.aspx" -Credential $cred -UseBasicParsing -TimeoutSec 20)
                } catch {
                    $code = 0
                    if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
                    if ($code -ne 401) { $why = "helpdesk API not serving yet ($(if ($code) { "HTTP $code" } else { $_.Exception.Message }))" }
                }
            }
        } catch { $why = "cannot read credentials.json: $($_.Exception.Message)" }
        if (-not $why) {
            if ($waiting) { Write-SupervisorLog ('DC01 fully up after {0:N0} s of waiting' -f ((Get-Date) - $t0).TotalSeconds) }
            return
        }
        if ($why -ne $waiting) { Write-SupervisorLog "waiting for DC01: $why"; $waiting = $why }
        Start-Sleep -Seconds 15
    }
}

$script = Join-Path $SimulatorDir "$Generator.ps1"
$run = 0
while ($true) {
    Wait-DcReady
    $run++
    Write-SupervisorLog "start #$run : $script"
    $t0 = Get-Date
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script *> $null
    $code = $LASTEXITCODE
    Write-SupervisorLog ('exit code {0} after {1:N1} min; restarting in {2} s (the reason is in the generator log in {3}\Logs)' -f $code, ((Get-Date) - $t0).TotalMinutes, $RestartDelaySec, $SimulatorDir)
    Start-Sleep -Seconds $RestartDelaySec
}
