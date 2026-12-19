# Runs INSIDE DC01 over SSH (stage mail). Silent hMailServer 5.6.8 install, then sets the
# lab-wide administrator password that Simulator\Deploy-MailServer.ps1 has hardcoded.
# A silent install leaves the admin password EMPTY, so the MD5 of the password is written into
# AdministratorPassword= in hMailServer.INI and the service is restarted; then the password is
# verified through the COM API exactly the way Deploy-MailServer.ps1 authenticates.
# Exit 0 = success; anything else = failure.
param(
    [Parameter(Mandatory = $true)][string]$InstallerPath
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Must match $hmsAdminPlain in Simulator\Deploy-MailServer.ps1
$HMailAdminPassword = 'MyP@ssw0rd123!'
$IniPath = 'C:\Program Files (x86)\hMailServer\Bin\hMailServer.INI'
$InstallLog = 'C:\hmail-install.log'

function Write-Step([string]$Message) { Write-Output "[mail] $Message" }

function Wait-ServiceRunning([string]$Name, [int]$TimeoutSeconds) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ($true) {
        $svc = @(Get-Service | Where-Object { $_.Name -eq $Name })
        if ($svc.Count -eq 1 -and "$($svc[0].Status)" -eq 'Running') { return }
        if ((Get-Date) -gt $deadline) {
            $state = if ($svc.Count -eq 1) { "$($svc[0].Status)" } else { 'not installed' }
            throw "Service '$Name' is '$state' after waiting $TimeoutSeconds s (expected Running)."
        }
        Start-Sleep -Seconds 3
    }
}

try {
    if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) { throw "Installer '$InstallerPath' not found in the guest." }

    Write-Step "Running $InstallerPath /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=$InstallLog"
    $p = Start-Process -FilePath $InstallerPath -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$InstallLog") -Wait -PassThru
    Write-Step "Installer exit code: $($p.ExitCode)"
    if ($p.ExitCode -ne 0) {
        $tail = if (Test-Path -LiteralPath $InstallLog) { (Get-Content -LiteralPath $InstallLog -Tail 40) -join "`n" } else { '(no install log written)' }
        throw "hMailServer installer exited with code $($p.ExitCode). Last lines of ${InstallLog}:`n$tail"
    }

    Wait-ServiceRunning -Name 'hMailServer' -TimeoutSeconds 180
    Write-Step "hMailServer service running"

    # ---- Set the administrator password via the INI (MD5, lowercase hex) ----
    if (-not (Test-Path -LiteralPath $IniPath -PathType Leaf)) { throw "'$IniPath' not found after install." }
    $bytes = [System.IO.File]::ReadAllBytes($IniPath)
    foreach ($b in $bytes) {
        if ($b -gt 127) { throw "'$IniPath' contains non-ASCII bytes (unexpected encoding); refusing to rewrite it." }
    }
    $lines = [System.Text.Encoding]::ASCII.GetString($bytes) -split "`r?`n"
    $matchIdx = @()
    for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^\s*AdministratorPassword\s*=') { $matchIdx += $i } }
    if ($matchIdx.Count -ne 1) {
        throw "Expected exactly one 'AdministratorPassword=' line in '$IniPath', found $($matchIdx.Count). INI contents:`n$($lines -join "`n")"
    }
    $md5 = [System.Security.Cryptography.MD5]::Create()
    $hash = -join ($md5.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($HMailAdminPassword)) | ForEach-Object { $_.ToString('x2') })
    Write-Step "Writing AdministratorPassword=<md5 $hash> (line $($matchIdx[0] + 1), previous value: '$($lines[$matchIdx[0]])')"
    $lines[$matchIdx[0]] = "AdministratorPassword=$hash"
    [System.IO.File]::WriteAllText($IniPath, ($lines -join "`r`n"), [System.Text.Encoding]::ASCII)

    Write-Step "Restart-Service hMailServer"
    Restart-Service -Name hMailServer
    Wait-ServiceRunning -Name 'hMailServer' -TimeoutSeconds 180

    # ---- Verify exactly like Deploy-MailServer.ps1: Authenticate returns an Account or $null ----
    $app = New-Object -ComObject hMailServer.Application
    $acct = $app.Authenticate('Administrator', $HMailAdminPassword)
    if ($null -eq $acct) {
        throw "hMailServer COM Authenticate('Administrator', <lab password>) returned null after setting the INI hash. The password was NOT applied."
    }
    Write-Step "COM Authenticate as Administrator succeeded (hMailServer $($app.Version))"
    exit 0
} catch {
    Write-Output "[mail] FAILED: $($_.Exception.Message)"
    Write-Output "[mail] At: $($_.InvocationInfo.PositionMessage)"
    exit 1
}
