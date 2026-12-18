# BadderBlood lab bootstrap: runs once at first logon of the fresh DC01 VM.
# Enables OpenSSH (key auth) so the host can drive the lab, and copies the repo to C:\.
param([string]$SourceRoot)

$log = "C:\FirstLogon.log"
Start-Transcript -Path $log -Append

# Repo working tree -> C:\ (gives C:\BadderBlood, C:\content, C:\ADServices, C:\Simulator)
Copy-Item -Path (Join-Path $SourceRoot "repo\*") -Destination "C:\" -Recurse -Force
foreach ($d in "C:\BadderBlood","C:\content","C:\ADServices","C:\Simulator") {
    Get-ChildItem $d -Recurse -File | ForEach-Object { $_.IsReadOnly = $false }
    Get-ChildItem $d -Recurse | Unblock-File
}

# OpenSSH server
$cap = Get-WindowsCapability -Online -Name "OpenSSH.Server*" | Select-Object -First 1
if ($cap.State -ne "Installed") { Add-WindowsCapability -Online -Name $cap.Name }
Set-Service sshd -StartupType Automatic
Start-Service sshd
New-ItemProperty -Path "HKLM:\SOFTWARE\OpenSSH" -Name DefaultShell -Value "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -PropertyType String -Force
if (-not (Get-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -DisplayName "OpenSSH Server (sshd)" -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22
}

# Host key for the Administrators group
$ak = "C:\ProgramData\ssh\administrators_authorized_keys"
Copy-Item (Join-Path $SourceRoot "setup\lab_key.pub") $ak -Force
icacls $ak /inheritance:r /grant "Administrators:F" /grant "SYSTEM:F" | Out-Null

Set-Content -Path "C:\FirstLogon.done" -Value (Get-Date -Format o)
Stop-Transcript
