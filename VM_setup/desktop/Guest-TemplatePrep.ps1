# Runs INSIDE the SBF Desktop template build VM over SSH, after the Server Core App Compatibility FOD
# is installed. Turns Server Core into the desktop template:
#   - Explorer as the logon shell (FULL path: Server Core special-cases the literal 'explorer.exe'
#     and keeps launching servercoreshell/SConfig even when explorer.exe exists)
#   - Open-Shell Start menu (Explorer's own Start menu and search don't work on Core)
#   - Open-Shell's first-run settings dialog pre-dismissed for the Administrator and every new profile
#   - autologon credentials and build markers removed before sysprep
# Exit 0 = success; anything else = failure.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Write-Step([string]$Message) { Write-Output "[template] $Message" }

# Open-Shell 4.4.198 (MIT), pinned; the SHA256 matches the digest GitHub publishes for the asset.
$OpenShellUrl    = 'https://github.com/Open-Shell/Open-Shell-Menu/releases/download/v4.4.198/OpenShellSetup_4_4_198.exe'
$OpenShellSha256 = 'A4D2D4459DE55B5E962BA2A14F7BB794170511649138173DFA72949837B48C3F'
$Work = 'C:\SbfTemplate'

try {
    if (-not (Test-Path -LiteralPath 'C:\Windows\explorer.exe')) {
        throw "C:\Windows\explorer.exe does not exist: the App Compatibility FOD is not installed."
    }

    # ---- Explorer as the logon shell --------------------------------------------------------
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty -Path $wl -Name Shell -Value 'C:\Windows\explorer.exe'
    Write-Step "Winlogon Shell = $((Get-ItemProperty $wl).Shell)"

    # ---- Open-Shell -------------------------------------------------------------------------
    New-Item -ItemType Directory -Force -Path $Work | Out-Null
    $setup = Join-Path $Work 'OpenShellSetup_4_4_198.exe'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Write-Step "Downloading $OpenShellUrl"
    Invoke-WebRequest -UseBasicParsing -Uri $OpenShellUrl -OutFile $setup
    $sha = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash
    if ($sha -ne $OpenShellSha256) { throw "Open-Shell installer SHA256 is $sha, expected $OpenShellSha256." }
    Write-Step "Installer verified (SHA256 $sha)"
    $p = Start-Process -FilePath $setup -ArgumentList '/qn', 'ADDLOCAL=StartMenu' -PassThru
    if (-not $p.WaitForExit(600000)) { Stop-Process -Id $p.Id -Force; throw 'Open-Shell installer did not finish within 10 minutes.' }
    if ($p.ExitCode -ne 0) { throw "Open-Shell installer exit code $($p.ExitCode)." }
    if (-not (Test-Path -LiteralPath 'C:\Program Files\Open-Shell\StartMenu.exe')) { throw 'C:\Program Files\Open-Shell\StartMenu.exe is missing after the install.' }
    $run = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    $auto = "$((Get-ItemProperty $run).'Open-Shell Start Menu')"
    if ($auto -notmatch 'StartMenu\.exe') { throw "Open-Shell's HKLM Run entry is missing (got '$auto')." }
    Write-Step "Open-Shell $((Get-Item 'C:\Program Files\Open-Shell\StartMenu.exe').VersionInfo.FileVersion) installed; autostart: $auto"

    # ---- Pre-dismiss Open-Shell's first-run dialog -------------------------------------------
    # It records the choice per user as HKCU\Software\OpenShell\StartMenu\ShowedStyle2 = 1 (the
    # default Windows 7 style stays selected). Set it for the Administrator and in the Default
    # profile, which every new account (students' domain logins included) is created from.
    $osKey = 'Software\OpenShell\StartMenu'
    New-Item -Path "HKCU:\$osKey" -Force | Out-Null
    New-ItemProperty -Path "HKCU:\$osKey" -Name ShowedStyle2 -Value 1 -PropertyType DWord -Force | Out-Null
    $hive = 'HKU\SbfDefaultUser'
    & reg.exe load $hive 'C:\Users\Default\NTUSER.DAT' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "reg load of C:\Users\Default\NTUSER.DAT failed (exit $LASTEXITCODE)." }
    try {
        & reg.exe add "$hive\$osKey" /v ShowedStyle2 /t REG_DWORD /d 1 /f | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "reg add ShowedStyle2 in the Default profile failed (exit $LASTEXITCODE)." }
        # Analysts should see real file names: show extensions for every new profile.
        & reg.exe add "$hive\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v HideFileExt /t REG_DWORD /d 0 /f | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "reg add HideFileExt in the Default profile failed (exit $LASTEXITCODE)." }
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        & reg.exe unload $hive | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "reg unload $hive failed (exit $LASTEXITCODE); the Default profile hive would stay locked." }
    }
    Write-Step "Open-Shell first-run dialog pre-dismissed (Administrator + Default profile); file extensions shown for new profiles"

    # ---- Clean up before sysprep -------------------------------------------------------------
    foreach ($v in 'DefaultPassword', 'AutoLogonCount') { Remove-ItemProperty -Path $wl -Name $v -ErrorAction SilentlyContinue }
    Set-ItemProperty -Path $wl -Name AutoAdminLogon -Value '0'
    Remove-Item -LiteralPath $Work -Recurse -Force
    foreach ($f in 'C:\FirstLogon.done', 'C:\FirstLogon.log', 'C:\olympics') { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Recurse -Force } }
    # Setup caches the install's answer file here. A clone's first boot finds this cached copy first,
    # sees it "already processed", logs "No unattend file was present" and never looks at the
    # clone's own autounattend.xml on its config CD (random name, no password, no autologon).
    foreach ($f in 'C:\Windows\Panther\unattend.xml', 'C:\Windows\Panther\autounattend.xml', 'C:\Windows\Panther\Unattend', 'C:\Windows\System32\Sysprep\unattend.xml') {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Recurse -Force; Write-Step "removed cached answer file $f" }
    }
    Write-Step "Autologon credentials, cached answer files and build files removed"
    exit 0
} catch {
    Write-Output "[template] FAILED: $($_.Exception.Message)"
    Write-Output "[template] At: $($_.InvocationInfo.PositionMessage)"
    exit 1
}
