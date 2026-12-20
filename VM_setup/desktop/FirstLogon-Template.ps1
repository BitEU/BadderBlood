# SBF Desktop template bootstrap: runs once at the first logon of the template build VM
# (autounattend-template.xml FirstLogonCommands). Enables OpenSSH with key auth so the host's
# Build-SbfDesktopTemplate.ps1 can drive the rest of the build.
#
# Result markers the host polls for over SSH:
#   C:\FirstLogon.done    - OpenSSH is up
#   C:\FirstLogon.failed  - something failed; the file holds the error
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
    $caps = @(Get-WindowsCapability -Online -Name 'OpenSSH.Server*')
    if ($caps.Count -ne 1) {
        throw "Expected exactly one OpenSSH.Server* capability, found $($caps.Count): $(($caps | ForEach-Object { $_.Name }) -join ', ')"
    }
    $cap = $caps[0]
    Write-Step "Capability $($cap.Name) state: $($cap.State)"
    if ("$($cap.State)" -ne 'Installed') {
        Write-Step "Add-WindowsCapability -Online -Name $($cap.Name) (downloads from Windows Update)"
        [void](Add-WindowsCapability -Online -Name $cap.Name)
        $after = @(Get-WindowsCapability -Online -Name $cap.Name)
        if ("$($after[0].State)" -ne 'Installed') { throw "$($cap.Name) state is '$($after[0].State)' after Add-WindowsCapability, not Installed." }
    }
    Set-Service -Name sshd -StartupType Automatic
    Start-Service -Name sshd
    if ("$((Get-Service -Name sshd).Status)" -ne 'Running') { throw "sshd is not running after Start-Service." }

    if (-not (Test-Path -LiteralPath 'HKLM:\SOFTWARE\OpenSSH')) { New-Item -Path 'HKLM:\SOFTWARE\OpenSSH' | Out-Null }
    New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force | Out-Null

    if (@(Get-NetFirewallRule | Where-Object { $_.Name -eq 'OpenSSH-Server-In-TCP' }).Count -eq 0) {
        New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
    } else {
        Enable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP'
    }

    $pub = Join-Path $SourceRoot 'setup\lab_key.pub'
    if (-not (Test-Path -LiteralPath $pub -PathType Leaf)) { throw "Public key '$pub' not found on the config ISO." }
    $ak = 'C:\ProgramData\ssh\administrators_authorized_keys'
    Copy-Item -LiteralPath $pub -Destination $ak -Force
    Set-ItemProperty -LiteralPath $ak -Name IsReadOnly -Value $false
    $icaclsOut = & icacls.exe $ak /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F'
    if ($LASTEXITCODE -ne 0) { throw "icacls on $ak failed (exit $LASTEXITCODE): $icaclsOut" }
    Write-Step "OpenSSH ready with the lab key"

    Set-Content -Path 'C:\FirstLogon.done' -Value (Get-Date -Format o)
    Stop-Transcript | Out-Null
    exit 0
} catch {
    $msg = "FirstLogon-Template.ps1 FAILED at $(Get-Date -Format o)`r`nError: $($_.Exception.Message)`r`nAt: $($_.InvocationInfo.PositionMessage)`r`nFull log: $log"
    Write-Output $msg
    Set-Content -Path 'C:\FirstLogon.failed' -Value $msg
    Stop-Transcript | Out-Null
    exit 1
}
