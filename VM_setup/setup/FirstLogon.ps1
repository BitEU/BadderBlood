# BadderBlood lab bootstrap: runs once at first logon of the fresh DC01 VM (autounattend.xml
# FirstLogonCommands). Enables OpenSSH (key auth) so the host can drive the lab, then copies
# the repo to C:\ (C:\BadderBlood, C:\content, C:\ADServices, C:\Simulator, C:\tests).
#
# Result markers the host's Setup-BadderBloodLab.ps1 polls for over SSH:
#   C:\FirstLogon.done    - everything succeeded
#   C:\FirstLogon.failed  - something failed; the file holds the error (the host stops and shows it)
# OpenSSH is set up FIRST so that a later failure (repo copy) can still be read by the host.
param(
    [Parameter(Mandatory = $true)][string]$SourceRoot
)

$ErrorActionPreference = 'Stop'
$log = 'C:\FirstLogon.log'
Start-Transcript -Path $log -Append | Out-Null

function Write-Step([string]$Message) {
    Write-Output ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message)
}

try {
    if (-not (Test-Path -LiteralPath $SourceRoot -PathType Container)) {
        throw "SourceRoot '$SourceRoot' (the config ISO drive passed by autounattend.xml) does not exist."
    }

    # ---- 1. OpenSSH server ---------------------------------------------------------------
    Write-Step "Looking up the OpenSSH.Server Windows capability"
    $caps = @(Get-WindowsCapability -Online -Name 'OpenSSH.Server*')
    if ($caps.Count -ne 1) {
        throw "Expected exactly one OpenSSH.Server* capability, found $($caps.Count): $(($caps | ForEach-Object { $_.Name }) -join ', ')"
    }
    $cap = $caps[0]
    Write-Step "Capability $($cap.Name) state: $($cap.State)"
    if ("$($cap.State)" -ne 'Installed') {
        Write-Step "Add-WindowsCapability -Online -Name $($cap.Name) (downloads from Windows Update)"
        $res = Add-WindowsCapability -Online -Name $cap.Name
        Write-Step "Add-WindowsCapability finished. RestartNeeded=$($res.RestartNeeded)"
        $after = @(Get-WindowsCapability -Online -Name $cap.Name)
        if ($after.Count -ne 1 -or "$($after[0].State)" -ne 'Installed') {
            throw "Add-WindowsCapability returned but $($cap.Name) state is '$($after[0].State)', not Installed."
        }
    }

    Set-Service -Name sshd -StartupType Automatic
    Start-Service -Name sshd
    $svc = Get-Service -Name sshd
    if ("$($svc.Status)" -ne 'Running') { throw "sshd service status is '$($svc.Status)' after Start-Service." }
    Write-Step "sshd running"

    # Default shell for SSH sessions = Windows PowerShell (the host sends PowerShell commands)
    if (-not (Test-Path -LiteralPath 'HKLM:\SOFTWARE\OpenSSH')) {
        New-Item -Path 'HKLM:\SOFTWARE\OpenSSH' | Out-Null
    }
    New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force | Out-Null
    Write-Step "OpenSSH DefaultShell set to Windows PowerShell"

    # Firewall rule (the capability normally creates it; explicit existence test, no error hiding)
    $rule = @(Get-NetFirewallRule | Where-Object { $_.Name -eq 'OpenSSH-Server-In-TCP' })
    if ($rule.Count -eq 0) {
        New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
        Write-Step "Firewall rule OpenSSH-Server-In-TCP created"
    } else {
        Enable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP'
        Write-Step "Firewall rule OpenSSH-Server-In-TCP already present (enabled)"
    }

    # Host public key for the Administrators group (generated fresh per install by the host)
    $pub = Join-Path $SourceRoot 'setup\lab_key.pub'
    if (-not (Test-Path -LiteralPath $pub -PathType Leaf)) { throw "Public key '$pub' not found on the config ISO." }
    $ak = 'C:\ProgramData\ssh\administrators_authorized_keys'
    Copy-Item -LiteralPath $pub -Destination $ak -Force
    Set-ItemProperty -LiteralPath $ak -Name IsReadOnly -Value $false
    # (no 2>&1: under PS 5.1 + ErrorActionPreference Stop a redirected stderr line would throw
    #  before $LASTEXITCODE could be reported; stderr still lands in the transcript)
    $icaclsOut = & icacls.exe $ak /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F'
    if ($LASTEXITCODE -ne 0) { throw "icacls on $ak failed (exit $LASTEXITCODE): $icaclsOut" }
    Write-Step "administrators_authorized_keys installed, inheritance removed"

    # ---- 2. Repo working tree -> C:\ -------------------------------------------------------
    $repoSrc = Join-Path $SourceRoot 'repo'
    if (-not (Test-Path -LiteralPath $repoSrc -PathType Container)) { throw "'$repoSrc' not found on the config ISO." }
    Write-Step "Copying $repoSrc\* to C:\"
    Copy-Item -Path (Join-Path $repoSrc '*') -Destination 'C:\' -Recurse -Force
    foreach ($d in 'C:\BadderBlood', 'C:\content', 'C:\ADServices', 'C:\Simulator', 'C:\tests') {
        if (-not (Test-Path -LiteralPath $d -PathType Container)) { throw "After copying the repo, '$d' does not exist." }
        # Files copied from a CD are read-only; the lab scripts write next to themselves.
        Get-ChildItem -LiteralPath $d -Recurse -File | ForEach-Object { $_.IsReadOnly = $false }
        Get-ChildItem -LiteralPath $d -Recurse -File | Unblock-File
    }
    foreach ($f in 'C:\BadderBlood\Invoke-BadderBlood.ps1', 'C:\ADServices\BadSQL.ps1', 'C:\Simulator\Invoke-ContinuousActivitySimulator.ps1') {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "After copying the repo, '$f' does not exist." }
    }
    Write-Step "Repo copied"

    Set-Content -Path 'C:\FirstLogon.done' -Value (Get-Date -Format o)
    Write-Step "FirstLogon complete"
    Stop-Transcript | Out-Null
    exit 0
} catch {
    $msg = "FirstLogon.ps1 FAILED at $(Get-Date -Format o)`r`nError: $($_.Exception.Message)`r`nAt: $($_.InvocationInfo.PositionMessage)`r`nStack: $($_.ScriptStackTrace)`r`nFull log: $log"
    Write-Output $msg
    Set-Content -Path 'C:\FirstLogon.failed' -Value $msg
    Stop-Transcript | Out-Null
    exit 1
}
