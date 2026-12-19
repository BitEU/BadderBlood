# Runs INSIDE DC01 over SSH (stage prereqs). README installation steps 4-6 and 12:
# Defender real-time off, Enterprise Root CA, NuGet + DSInternals, .NET 3.5 from the Server ISO.
# Exit 0 = success; anything else = failure.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # progress bars only; errors are NOT affected

function Write-Step([string]$Message) { Write-Output "[prereqs] $Message" }

try {
    # ---- Defender real-time monitoring off ----
    Write-Step "Set-MpPreference -DisableRealtimeMonitoring `$true"
    Set-MpPreference -DisableRealtimeMonitoring $true
    $mp = Get-MpPreference
    if (-not $mp.DisableRealtimeMonitoring) {
        throw "Set-MpPreference ran but Get-MpPreference still reports DisableRealtimeMonitoring=$($mp.DisableRealtimeMonitoring) (Tamper Protection?)."
    }
    Write-Step "Defender real-time monitoring disabled"

    # ---- AD CS Enterprise Root CA ----
    Write-Step "Install-WindowsFeature ADCS-Cert-Authority -IncludeManagementTools"
    $feat = Install-WindowsFeature -Name ADCS-Cert-Authority -IncludeManagementTools
    Write-Step ("Success={0} ExitCode={1}" -f $feat.Success, $feat.ExitCode)
    if (-not $feat.Success) { throw "Install-WindowsFeature ADCS-Cert-Authority returned Success=False (ExitCode $($feat.ExitCode))." }

    Write-Step "Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -CryptoProviderName 'RSA#Microsoft Software Key Storage Provider' -KeyLength 2048 -HashAlgorithmName SHA256 -Force"
    $ca = Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -CryptoProviderName 'RSA#Microsoft Software Key Storage Provider' -KeyLength 2048 -HashAlgorithmName SHA256 -Force
    Write-Step ("Install-AdcsCertificationAuthority ErrorId={0} ErrorString={1}" -f $ca.ErrorId, $ca.ErrorString)
    if ($null -ne $ca.ErrorId -and [int]$ca.ErrorId -ne 0) {
        throw "Install-AdcsCertificationAuthority failed: ErrorId=$($ca.ErrorId) $($ca.ErrorString)"
    }
    $certsvc = Get-Service -Name CertSvc
    if ("$($certsvc.Status)" -ne 'Running') { throw "CertSvc status is '$($certsvc.Status)' after installing the CA." }
    Write-Step "Enterprise Root CA installed, CertSvc running"

    # ---- NuGet + DSInternals ----
    Write-Step "Install-PackageProvider -Name NuGet -Force"
    $nuget = Install-PackageProvider -Name NuGet -Force
    Write-Step "NuGet provider version $($nuget.Version)"
    Write-Step "Set-PSRepository -Name PSGallery -InstallationPolicy Trusted"
    Set-PSRepository -Name PSGallery -InstallationPolicy Trusted
    # Pinned: SIDHistory_dsinternals.ps1 needs Add-ADDBSidHistory, and DSInternals 4.15 removed it
    # from the module's exports "to prevent it from being used in migration scenarios" (4.15 release
    # notes; still absent in 7.x). 4.14 is the last release that exports it.
    Write-Step "Install-Module -Name DSInternals -RequiredVersion 4.14 -Force"
    Install-Module -Name DSInternals -RequiredVersion 4.14 -Force
    Import-Module -Name DSInternals -RequiredVersion 4.14 -Force
    if (-not (Get-Command -Name Add-ADDBSidHistory -Module DSInternals -ErrorAction SilentlyContinue)) {
        throw "DSInternals 4.14 was installed and imported but does not provide Add-ADDBSidHistory."
    }
    Write-Step "DSInternals $((Get-Module -Name DSInternals).Version) installed (Add-ADDBSidHistory available)"

    # ---- .NET Framework 3.5 from the attached Server ISO (hMailServer needs it) ----
    $sxs = @(Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -and (Test-Path -LiteralPath (Join-Path $_.Root 'sources\sxs') -PathType Container) } |
        ForEach-Object { Join-Path $_.Root 'sources\sxs' })
    if ($sxs.Count -eq 0) {
        $drives = (Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Root }) -join ', '
        throw "No drive with \sources\sxs found (drives: $drives). The Windows Server ISO must stay attached to the VM as a CD-ROM (QEMU -drive ...,if=ide,index=1,media=cdrom)."
    }
    if ($sxs.Count -gt 1) { throw "More than one drive has \sources\sxs ($($sxs -join ', ')); expected exactly the Windows Server ISO." }
    Write-Step "Install-WindowsFeature Net-Framework-Core -Source $($sxs[0])"
    $net = Install-WindowsFeature -Name Net-Framework-Core -Source $sxs[0]
    Write-Step ("Success={0} ExitCode={1}" -f $net.Success, $net.ExitCode)
    if (-not $net.Success) { throw "Install-WindowsFeature Net-Framework-Core -Source $($sxs[0]) returned Success=False (ExitCode $($net.ExitCode))." }

    Write-Step "All prerequisites installed"
    exit 0
} catch {
    Write-Output "[prereqs] FAILED: $($_.Exception.Message)"
    Write-Output "[prereqs] At: $($_.InvocationInfo.PositionMessage)"
    exit 1
}
