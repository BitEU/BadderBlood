# Runs INSIDE DC01 over SSH (copied to C:\BBSetup by Setup-BadderBloodLab.ps1, stage promote-dc).
# Installs AD DS and creates the forest. Does NOT reboot: the host shuts the VM down and
# cold-starts it (WHPX cannot survive a guest reboot).
# Exit 0 = success; anything else = failure (details on stdout/stderr).
param(
    [Parameter(Mandatory = $true)][string]$DomainName,
    # Base64 (UTF-8) so the password survives the SSH command line without quoting problems.
    [Parameter(Mandatory = $true)][string]$SafeModePasswordB64
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # progress bars only; errors are NOT affected

try {
    $plain = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($SafeModePasswordB64))
    $secure = ConvertTo-SecureString -String $plain -AsPlainText -Force

    Write-Output "[promote-dc] Install-WindowsFeature AD-Domain-Services -IncludeManagementTools"
    $feat = Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools
    Write-Output ("[promote-dc] Success={0} RestartNeeded={1} ExitCode={2}" -f $feat.Success, $feat.RestartNeeded, $feat.ExitCode)
    if (-not $feat.Success) {
        throw "Install-WindowsFeature AD-Domain-Services returned Success=False (ExitCode $($feat.ExitCode)). See C:\Windows\Logs\CBS\CBS.log."
    }

    Write-Output "[promote-dc] Install-ADDSForest -DomainName $DomainName -InstallDns -Force -NoRebootOnCompletion"
    $res = Install-ADDSForest -DomainName $DomainName -SafeModeAdministratorPassword $secure -InstallDns -Force -NoRebootOnCompletion
    Write-Output ("[promote-dc] Install-ADDSForest Status={0} RebootRequired={1} Message={2}" -f $res.Status, $res.RebootRequired, $res.Message)
    if ("$($res.Status)" -ne 'Success') {
        throw "Install-ADDSForest returned Status='$($res.Status)' Message='$($res.Message)'. See C:\Windows\debug\dcpromo.log."
    }
    Write-Output "[promote-dc] Promotion staged; a restart is required (the host does a shutdown + cold start)."
    exit 0
} catch {
    Write-Output "[promote-dc] FAILED: $($_.Exception.Message)"
    Write-Output "[promote-dc] At: $($_.InvocationInfo.PositionMessage)"
    exit 1
}
