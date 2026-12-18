#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    BadderBlood GPO Companion - Deploys deliberately misconfigured Group Policy Objects
.DESCRIPTION
    Creates 18-20 insecure/misconfigured GPOs linked at the domain level to complement
    BadderBlood's user/group/ACL misconfigurations. Designed for lab environments where
    students practice identifying and remediating AD security issues.

    GPO categories created:
      - Weak authentication & password policies
      - Disabled security controls (firewall, UAC, SMB signing)
      - Dangerous privilege assignments (User Rights)
      - Insecure protocol enablement (WDigest, LLMNR, NetBIOS)
      - Audit policy suppression
      - Credential exposure vectors
      - Lateral movement enablers
      - LAPS misconfiguration (overpermissioned OU ACL backdoor)
      - GPO persistence via writable scheduled task scripts
      - GPO permission delegation to BadderBlood users

    MUST be run AFTER BadderBlood has populated the domain with users/groups.

.PARAMETER SkipLinking
    Creates GPOs but does not link them to the domain (for testing).

.PARAMETER IncludeDecoyGPOs
    Adds 2-3 harmless but suspiciously-named GPOs as red herrings.

.EXAMPLE
    .\Invoke-BadderBloodGPO.ps1
    .\Invoke-BadderBloodGPO.ps1 -IncludeDecoyGPOs

.NOTES
    Run on a Domain Controller as Domain Admin.
    Run AFTER BadderBlood has completed.
    Requires: ActiveDirectory and GroupPolicy PowerShell modules.
#>

[CmdletBinding()]
param(
    [switch]$SkipLinking,
    [switch]$IncludeDecoyGPOs
)

# Every failure is fatal. A GPO the manifest and answer key describe but AD
# does not actually have is a broken lab, so nothing below warns and carries on.
$ErrorActionPreference = 'Stop'

# ============================================================================
# PREFLIGHT CHECKS
# ============================================================================

Write-Host @"
===============================================================================
   BadderBlood GPO Companion - Insecure GPO Deployment
   $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
===============================================================================
"@ -ForegroundColor Yellow

# Verify modules
try {
    Import-Module ActiveDirectory -ErrorAction Stop
    Import-Module GroupPolicy -ErrorAction Stop
} catch {
    # throw, not exit: Invoke-BadderBlood runs this script with '&', where
    # 'exit 1' only sets $LASTEXITCODE and lets the build carry on.
    throw "Invoke-BadderBloodGPO: required modules ActiveDirectory and GroupPolicy could not be imported - run on a DC with RSAT installed. Error: $($_.Exception.Message)"
}

$DomainInfo = Get-ADDomain
$DomainDN = $DomainInfo.DistinguishedName
$DomainDNS = $DomainInfo.DNSRoot
$DomainNetBIOS = $DomainInfo.NetBIOSName

Write-Host "[*] Domain: $DomainDNS" -ForegroundColor Cyan
Write-Host "[*] Domain DN: $DomainDN" -ForegroundColor Cyan

# BadderBlood objects are identified ONLY by their tag: users and computers in
# msDS-cloudExtensionAttribute3, groups in adminDescription (the group class can't
# hold msDS-cloudExtensionAttribute3). No description matching. This script runs
# inside Invoke-BadderBlood right after those objects were created, so finding none
# means creation or tagging failed - stop instead of skipping the GPO delegation.
$BBUsers  = @(Get-ADUser  -LDAPFilter "(msDS-cloudExtensionAttribute3=BadderBlood)" -Properties SamAccountName -ErrorAction Stop)
$BBGroups = @(Get-ADGroup -LDAPFilter "(adminDescription=BadderBlood)" -ErrorAction Stop)
if ($BBUsers.Count -lt 5) {
    throw "Found $($BBUsers.Count) users tagged msDS-cloudExtensionAttribute3=BadderBlood; GPO delegation needs at least 5. User creation or tagging failed - check the Invoke-BadderBlood log."
}
if ($BBGroups.Count -lt 2) {
    throw "Found $($BBGroups.Count) groups tagged adminDescription=BadderBlood; GPO delegation needs at least 2. Group creation failed - check the Invoke-BadderBlood log for 'Could not create group'."
}
Write-Host "[*] BadderBlood objects: $($BBUsers.Count) tagged users, $($BBGroups.Count) tagged groups" -ForegroundColor Green
$BBUsers  = $BBUsers  | Get-Random -Count ([Math]::Min(50, $BBUsers.Count))
$BBGroups = $BBGroups | Get-Random -Count ([Math]::Min(20, $BBGroups.Count))

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

function New-InsecureGPO {
    param(
        [string]$Name,
        [string]$Comment,
        [switch]$LinkToDomain
    )

    # Check if GPO already exists (explicit, non-erroring lookup; real errors still surface)
    $existing = Get-BBGPOByName -Name $Name
    if ($existing) {
        Write-Host "  [!] GPO '$Name' already exists, skipping creation." -ForegroundColor Yellow
        return $existing
    }

    try {
        $gpo = New-GPO -Name $Name -Comment $Comment -ErrorAction Stop
    } catch {
        throw "New-GPO failed for '$Name': $($_.Exception.Message)"
    }
    Write-Host "  [+] Created GPO: $Name" -ForegroundColor Green

    if ($LinkToDomain -and -not $SkipLinking) {
        Add-BBGPLink -GPOName $Name -Target $DomainDN
        Write-Host "    -> Linked to domain root" -ForegroundColor Gray
    }

    return $gpo
}

function Get-BBGPOByName {
    param([string]$Name)
    return (Get-GPO -All -ErrorAction Stop | Where-Object { $_.DisplayName -eq $Name } | Select-Object -First 1)
}

function Test-BBGPLink {
    # True when GPO $GPOName is linked directly at $Target.
    param([string]$GPOName, [string]$Target)
    $links = (Get-GPInheritance -Target $Target -ErrorAction Stop).GpoLinks
    return [bool]($links | Where-Object { $_.DisplayName -eq $GPOName })
}

function Add-BBGPLink {
    # Links $GPOName at $Target. An existing link is an idempotent skip (logged);
    # any other failure stops the run.
    param([string]$GPOName, [string]$Target)
    if (Test-BBGPLink -GPOName $GPOName -Target $Target) {
        Write-Host "    [skip] '$GPOName' is already linked to $Target" -ForegroundColor DarkGray
        return
    }
    try {
        New-GPLink -Name $GPOName -Target $Target -LinkEnabled Yes -ErrorAction Stop | Out-Null
    } catch {
        throw "New-GPLink failed linking GPO '$GPOName' to '$Target': $($_.Exception.Message)"
    }
}

function Wait-BBGPOSysvolFolder {
    # New-GPO returns before the GPO's SYSVOL folder is always visible over the
    # DFS path. Wait up to 30s for it; if it never appears, stop rather than
    # creating the folder by hand (which would leave a GPO with no real GPT).
    param([string]$GPOName, [guid]$GPOId)
    $gpoPath = "\\$DomainDNS\SYSVOL\$DomainDNS\Policies\{$GPOId}"
    $waited = 0
    while (-not (Test-Path $gpoPath) -and $waited -lt 30) { Start-Sleep -Seconds 1; $waited++ }
    if (-not (Test-Path $gpoPath)) {
        throw "SYSVOL folder for GPO '$GPOName' did not appear at '$gpoPath' within 30 seconds. Check that \\$DomainDNS\SYSVOL is reachable from this host and that SYSVOL (DFSR) is healthy (dcdiag /test:sysvolcheck)."
    }
    return $gpoPath
}

function Set-GPORegistryValue {
    param(
        [string]$GPOName,
        [string]$Key,
        [string]$ValueName,
        [string]$Type,
        $Value
    )
    try {
        Set-GPRegistryValue -Name $GPOName -Key $Key -ValueName $ValueName -Type $Type -Value $Value -ErrorAction Stop | Out-Null
    } catch {
        throw "Set-GPRegistryValue failed on GPO '$GPOName' for $Key\$ValueName ($Type = '$Value'): $($_.Exception.Message)"
    }
}

$CreatedGPOs = [System.Collections.Generic.List[PSObject]]::new()

# ============================================================================
# GPO 1: WEAK PASSWORD POLICY
# ============================================================================
Write-Host "`n[*] Creating GPO 1: Weak Password Policy..." -ForegroundColor Cyan

$gpo1 = New-InsecureGPO -Name "IT-PasswordPolicy-Standard" `
    -Comment "Standard password policy for domain users" -LinkToDomain

# Password policy via Security Template (GptTmpl.inf)
# We need to write directly to SYSVOL for security settings
$gpo1Path = Wait-BBGPOSysvolFolder -GPOName "IT-PasswordPolicy-Standard" -GPOId $gpo1.Id
$machPath = "$gpo1Path\Machine\Microsoft\Windows NT\SecEdit"
[System.IO.Directory]::CreateDirectory($machPath) | Out-Null

$pwPolicyInf = @"
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = 0
MaximumPasswordAge = 0
MinimumPasswordLength = 4
PasswordComplexity = 0
PasswordHistorySize = 0
ClearTextPassword = 0
; Lockout IS enabled. A threshold of 0 means accounts never lock, which left
; the simulator's Phase 3 lockout activity with nothing to trigger and no
; 4740 events to generate. A high threshold is still weak, and still lets
; password spraying through, but it produces the telemetry the lab needs.
LockoutBadCount = 10
LockoutDuration = 15
ResetLockoutCount = 15
[Version]
signature="`$CHICAGO`$"
Revision=1
"@
[System.IO.File]::WriteAllText("$machPath\GptTmpl.inf", $pwPolicyInf, [System.Text.Encoding]::Unicode)

# A hand-written GptTmpl.inf is inert unless the Security CSE is registered on
# the GPO object. Without gPCMachineExtensionNames the client has no reason to
# read the file, which is why this policy previously had no effect at all.
#   {827D319E-...} = Security client-side extension
#   {803E14A0-...} = Security Settings snap-in
$securityCSE = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]"
try {
    Set-ADObject -Identity "CN={$($gpo1.Id)},CN=Policies,CN=System,$DomainDN" `
        -Replace @{ gPCMachineExtensionNames = $securityCSE } -ErrorAction Stop
    Write-Host "    -> Registered Security CSE (gPCMachineExtensionNames)" -ForegroundColor Gray
} catch {
    throw "Registering the Security CSE (gPCMachineExtensionNames) on GPO 'IT-PasswordPolicy-Standard' (CN={$($gpo1.Id)},CN=Policies,CN=System,$DomainDN) failed - without it GptTmpl.inf is inert: $($_.Exception.Message)"
}

# Account policy (password age/length/complexity/lockout) only ever applies
# from a GPO linked at the DOMAIN ROOT, and only from the one with highest
# precedence. Default Domain Policy sits at link order 1 and was winning, so
# the effective policy stayed at the Windows defaults no matter what this GPO
# said. Moving this to order 1 pushes it in front.
if (-not $SkipLinking) {
    try {
        Set-GPLink -Name "IT-PasswordPolicy-Standard" -Target $DomainDN -Order 1 -ErrorAction Stop | Out-Null
        Write-Host "    -> Link order 1 (ahead of Default Domain Policy)" -ForegroundColor Gray
    } catch {
        throw "Set-GPLink -Order 1 for 'IT-PasswordPolicy-Standard' on '$DomainDN' failed - without it Default Domain Policy wins and the weak account policy never applies: $($_.Exception.Message)"
    }
}

# Bump the GPO version counter so clients re-process on next refresh.
Set-GPORegistryValue -GPOName "IT-PasswordPolicy-Standard" -Key "HKLM\Software\Policies\BadderBloodGPO" -ValueName "Marker1" -Type String -Value "deployed"

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "IT-PasswordPolicy-Standard"
    GUID = $gpo1.Id
    Category = "Weak Password Policy"
    Severity = "CRITICAL"
    Issue = "Min length 4, complexity off, passwords never expire, no history, and a lockout threshold of 10 that still permits slow password spraying. Linked at domain root with link order 1 so it overrides Default Domain Policy for the whole domain"
    Fix = "Set min length 14+, enable complexity, max age 90 days, history 24, and lockout after 5 attempts. Account policy only applies from the highest-precedence domain-linked GPO, so check link order as well as the settings themselves"
})

# ============================================================================
# GPO 2: DISABLE WINDOWS FIREWALL
# ============================================================================
Write-Host "[*] Creating GPO 2: Disable Windows Firewall..." -ForegroundColor Cyan

$gpo2 = New-InsecureGPO -Name "NET-Firewall-Exceptions" `
    -Comment "Network team firewall exceptions for application compatibility" -LinkToDomain

# Disable all three firewall profiles
Set-GPORegistryValue -GPOName "NET-Firewall-Exceptions" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile" `
    -ValueName "EnableFirewall" -Type DWord -Value 0

Set-GPORegistryValue -GPOName "NET-Firewall-Exceptions" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile" `
    -ValueName "EnableFirewall" -Type DWord -Value 0

Set-GPORegistryValue -GPOName "NET-Firewall-Exceptions" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile" `
    -ValueName "EnableFirewall" -Type DWord -Value 0

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "NET-Firewall-Exceptions"
    GUID = $gpo2.Id
    Category = "Disabled Security Control"
    Severity = "CRITICAL"
    Issue = "Windows Firewall disabled on all profiles (Domain, Private, Public)"
    Fix = "Enable firewall on all profiles. Configure specific exceptions via firewall rules, not by disabling entirely"
})

# ============================================================================
# GPO 3: DISABLE UAC
# ============================================================================
Write-Host "[*] Creating GPO 3: Disable UAC..." -ForegroundColor Cyan

$gpo3 = New-InsecureGPO -Name "APP-Compatibility-UAC" `
    -Comment "Application compatibility - UAC adjustments per vendor recommendation" -LinkToDomain

Set-GPORegistryValue -GPOName "APP-Compatibility-UAC" `
    -Key "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" `
    -ValueName "EnableLUA" -Type DWord -Value 0

Set-GPORegistryValue -GPOName "APP-Compatibility-UAC" `
    -Key "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" `
    -ValueName "ConsentPromptBehaviorAdmin" -Type DWord -Value 0

Set-GPORegistryValue -GPOName "APP-Compatibility-UAC" `
    -Key "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" `
    -ValueName "FilterAdministratorToken" -Type DWord -Value 0

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "APP-Compatibility-UAC"
    GUID = $gpo3.Id
    Category = "Disabled Security Control"
    Severity = "HIGH"
    Issue = "UAC completely disabled. Admin approval mode off. FilterAdministratorToken off"
    Fix = "Enable UAC (EnableLUA=1), set ConsentPromptBehaviorAdmin=2 (consent for non-Windows), enable FilterAdministratorToken"
})

# ============================================================================
# GPO 4: ENABLE WDIGEST (PLAINTEXT CREDS IN MEMORY)
# ============================================================================
Write-Host "[*] Creating GPO 4: Enable WDigest..." -ForegroundColor Cyan

$gpo4 = New-InsecureGPO -Name "SEC-Authentication-Legacy" `
    -Comment "Legacy application authentication support" -LinkToDomain

Set-GPORegistryValue -GPOName "SEC-Authentication-Legacy" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" `
    -ValueName "UseLogonCredential" -Type DWord -Value 1

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "SEC-Authentication-Legacy"
    GUID = $gpo4.Id
    Category = "Credential Exposure"
    Severity = "CRITICAL"
    Issue = "WDigest authentication enabled - plaintext passwords stored in LSASS memory. Mimikatz can dump them"
    Fix = "Set UseLogonCredential to 0. Migrate legacy apps away from WDigest/HTTP Digest authentication"
})

# ============================================================================
# GPO 5: DISABLE SMB SIGNING
# ============================================================================
Write-Host "[*] Creating GPO 5: Disable SMB Signing..." -ForegroundColor Cyan

$gpo5 = New-InsecureGPO -Name "NET-SMBPerformance-Tuning" `
    -Comment "SMB performance optimization per storage vendor guidance" -LinkToDomain

Set-GPORegistryValue -GPOName "NET-SMBPerformance-Tuning" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" `
    -ValueName "RequireSecuritySignature" -Type DWord -Value 0

Set-GPORegistryValue -GPOName "NET-SMBPerformance-Tuning" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" `
    -ValueName "EnableSecuritySignature" -Type DWord -Value 0

Set-GPORegistryValue -GPOName "NET-SMBPerformance-Tuning" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanManWorkstation\Parameters" `
    -ValueName "RequireSecuritySignature" -Type DWord -Value 0

Set-GPORegistryValue -GPOName "NET-SMBPerformance-Tuning" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanManWorkstation\Parameters" `
    -ValueName "EnableSecuritySignature" -Type DWord -Value 0

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "NET-SMBPerformance-Tuning"
    GUID = $gpo5.Id
    Category = "Lateral Movement Enabler"
    Severity = "CRITICAL"
    Issue = "SMB signing disabled on both server and client. Enables NTLM relay attacks (ntlmrelayx)"
    Fix = "RequireSecuritySignature = 1 on both LanmanServer and LanManWorkstation"
})

# ============================================================================
# GPO 6: ENABLE LLMNR AND NETBIOS
# ============================================================================
Write-Host "[*] Creating GPO 6: Enable LLMNR/NetBIOS..." -ForegroundColor Cyan

$gpo6 = New-InsecureGPO -Name "NET-NameResolution-Compat" `
    -Comment "Name resolution compatibility for legacy devices" -LinkToDomain

# Explicitly enforce LLMNR enabled (1 = enabled; without this key, Windows defaults to enabled,
# but setting it explicitly prevents a remediation GPO from disabling it via the same key)
Set-GPORegistryValue -GPOName "NET-NameResolution-Compat" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" `
    -ValueName "EnableMulticast" -Type DWord -Value 1

# Disable DNS devolution safeguards
Set-GPORegistryValue -GPOName "NET-NameResolution-Compat" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" `
    -ValueName "UseDomainNameDevolution" -Type DWord -Value 1

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "NET-NameResolution-Compat"
    GUID = $gpo6.Id
    Category = "Credential Exposure"
    Severity = "HIGH"
    Issue = "LLMNR explicitly enabled. Allows Responder/Inveigh to capture NTLMv2 hashes on the network"
    Fix = "Disable LLMNR (EnableMulticast=0). Disable NetBIOS over TCP/IP via DHCP options. Use DNS only"
})

# ============================================================================
# GPO 7: ALLOW NTLMV1 AUTHENTICATION
# ============================================================================
Write-Host "[*] Creating GPO 7: Allow NTLMv1..." -ForegroundColor Cyan

$gpo7 = New-InsecureGPO -Name "SEC-NTLM-Compatibility" `
    -Comment "NTLM compatibility for legacy printer/scanner integration" -LinkToDomain

# LAN Manager authentication level: Send LM & NTLM (least secure)
Set-GPORegistryValue -GPOName "SEC-NTLM-Compatibility" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
    -ValueName "LmCompatibilityLevel" -Type DWord -Value 0

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "SEC-NTLM-Compatibility"
    GUID = $gpo7.Id
    Category = "Weak Authentication"
    Severity = "CRITICAL"
    Issue = "LM compatibility set to 0 (Send LM & NTLM). LM hashes are trivially crackable"
    Fix = "Set LmCompatibilityLevel to 5 (Send NTLMv2 only, refuse LM & NTLM)"
})

# ============================================================================
# GPO 8: DISABLE WINDOWS DEFENDER / ANTIMALWARE
# ============================================================================
Write-Host "[*] Creating GPO 8: Disable Defender..." -ForegroundColor Cyan

$gpo8 = New-InsecureGPO -Name "APP-Antivirus-Exclusions" `
    -Comment "Antivirus policy - third party AV coordination" -LinkToDomain

Set-GPORegistryValue -GPOName "APP-Antivirus-Exclusions" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" `
    -ValueName "DisableAntiSpyware" -Type DWord -Value 1

Set-GPORegistryValue -GPOName "APP-Antivirus-Exclusions" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" `
    -ValueName "DisableRealtimeMonitoring" -Type DWord -Value 1

Set-GPORegistryValue -GPOName "APP-Antivirus-Exclusions" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" `
    -ValueName "DisableBehaviorMonitoring" -Type DWord -Value 1

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "APP-Antivirus-Exclusions"
    GUID = $gpo8.Id
    Category = "Disabled Security Control"
    Severity = "CRITICAL"
    Issue = "Windows Defender completely disabled via GPO. No real-time or behavior monitoring"
    Fix = "Remove GPO or set all values to 0. If using third-party AV, it should be verified as active first"
})

# ============================================================================
# GPO 9: DISABLE POWERSHELL LOGGING
# ============================================================================
Write-Host "[*] Creating GPO 9: Disable PowerShell Logging..." -ForegroundColor Cyan

$gpo9 = New-InsecureGPO -Name "IT-PowerShell-Config" `
    -Comment "PowerShell enterprise configuration" -LinkToDomain

# Disable Script Block Logging
Set-GPORegistryValue -GPOName "IT-PowerShell-Config" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" `
    -ValueName "EnableScriptBlockLogging" -Type DWord -Value 0

# Disable Module Logging
Set-GPORegistryValue -GPOName "IT-PowerShell-Config" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" `
    -ValueName "EnableModuleLogging" -Type DWord -Value 0

# Disable Transcription
Set-GPORegistryValue -GPOName "IT-PowerShell-Config" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" `
    -ValueName "EnableTranscripting" -Type DWord -Value 0

# Turn on unrestricted script execution. This is NOT the PowerShell v2
# downgrade (that needs the v2 engine optional feature, not a policy key);
# it forces script execution on for every machine in scope.
Set-GPORegistryValue -GPOName "IT-PowerShell-Config" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell" `
    -ValueName "EnableScripts" -Type DWord -Value 1

Set-GPORegistryValue -GPOName "IT-PowerShell-Config" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell" `
    -ValueName "ExecutionPolicy" -Type String -Value "Unrestricted"

# NOTE ON TATTOOING
# Most settings in this script are written with Set-GPORegistryValue to keys
# outside HKLM\SOFTWARE\Policies, which means they TATTOO: unlinking or
# deleting the GPO does not revert them. That is deliberate and realistic -
# plenty of real estates are in exactly this state - but it means "delete the
# GPO" is not a valid remediation for them, and the answer key says so.

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "IT-PowerShell-Config"
    GUID = $gpo9.Id
    Category = "Audit/Logging Suppression"
    Severity = "HIGH"
    Issue = "All PowerShell logging disabled (ScriptBlock, Module, Transcription). Attackers can run scripts undetected"
    Fix = "Enable ScriptBlockLogging, ModuleLogging (log all modules: *), and Transcription to a secured share"
})

# ============================================================================
# GPO 10: ALLOW CREDENTIAL CACHING (HIGH COUNT)
# ============================================================================
Write-Host "[*] Creating GPO 10: Excessive Credential Caching..." -ForegroundColor Cyan

$gpo10 = New-InsecureGPO -Name "IT-OfflineLogon-Policy" `
    -Comment "Offline logon support for traveling users" -LinkToDomain

Set-GPORegistryValue -GPOName "IT-OfflineLogon-Policy" `
    -Key "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" `
    -ValueName "CachedLogonsCount" -Type String -Value "50"

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "IT-OfflineLogon-Policy"
    GUID = $gpo10.Id
    Category = "Credential Exposure"
    Severity = "MEDIUM"
    Issue = "50 cached credentials stored locally. Default is 10, best practice is 1-2. More cached creds = more targets for offline cracking"
    Fix = "Set CachedLogonsCount to 1 or 2 maximum"
})

# ============================================================================
# GPO 11: ENABLE REMOTE DESKTOP WITH WEAK SETTINGS
# ============================================================================
Write-Host "[*] Creating GPO 11: Insecure Remote Desktop..." -ForegroundColor Cyan

$gpo11 = New-InsecureGPO -Name "IT-RemoteAccess-Standard" `
    -Comment "Standard remote access configuration" -LinkToDomain

# Enable RDP
Set-GPORegistryValue -GPOName "IT-RemoteAccess-Standard" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" `
    -ValueName "fDenyTSConnections" -Type DWord -Value 0

# Disable NLA (Network Level Authentication)
Set-GPORegistryValue -GPOName "IT-RemoteAccess-Standard" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" `
    -ValueName "UserAuthentication" -Type DWord -Value 0

# Set minimum encryption to Low
Set-GPORegistryValue -GPOName "IT-RemoteAccess-Standard" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" `
    -ValueName "MinEncryptionLevel" -Type DWord -Value 1

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "IT-RemoteAccess-Standard"
    GUID = $gpo11.Id
    Category = "Lateral Movement Enabler"
    Severity = "HIGH"
    Issue = "RDP enabled with NLA disabled and minimum encryption. Allows brute force without authentication, enables MITM"
    Fix = "Enable NLA (UserAuthentication=1), set MinEncryptionLevel=3 (High), restrict via firewall rules and RDP gateway"
})

# ============================================================================
# GPO 12: AUTORUN / AUTOPLAY ENABLED
# ============================================================================
Write-Host "[*] Creating GPO 12: Enable AutoRun..." -ForegroundColor Cyan

$gpo12 = New-InsecureGPO -Name "IT-MediaPolicy-Standard" `
    -Comment "Media handling policy" -LinkToDomain

Set-GPORegistryValue -GPOName "IT-MediaPolicy-Standard" `
    -Key "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" `
    -ValueName "NoDriveTypeAutoRun" -Type DWord -Value 0

Set-GPORegistryValue -GPOName "IT-MediaPolicy-Standard" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer" `
    -ValueName "NoAutoplayfornonVolume" -Type DWord -Value 0

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "IT-MediaPolicy-Standard"
    GUID = $gpo12.Id
    Category = "Malware Vector"
    Severity = "MEDIUM"
    Issue = "AutoRun/AutoPlay enabled for all drive types. USB-based malware executes automatically on insertion"
    Fix = "Set NoDriveTypeAutoRun to 255 (disable all). Set NoAutoplayfornonVolume to 1"
})

# ============================================================================
# GPO 13: DISABLE CREDENTIAL GUARD / LSASS PROTECTION
# ============================================================================
Write-Host "[*] Creating GPO 13: Disable Credential Guard..." -ForegroundColor Cyan

$gpo13 = New-InsecureGPO -Name "SEC-CredentialProtection-Config" `
    -Comment "Credential protection configuration - compatibility mode" -LinkToDomain

# Disable Credential Guard
Set-GPORegistryValue -GPOName "SEC-CredentialProtection-Config" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" `
    -ValueName "EnableVirtualizationBasedSecurity" -Type DWord -Value 0

# Disable LSA Protection (RunAsPPL)
Set-GPORegistryValue -GPOName "SEC-CredentialProtection-Config" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
    -ValueName "RunAsPPL" -Type DWord -Value 0

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "SEC-CredentialProtection-Config"
    GUID = $gpo13.Id
    Category = "Credential Exposure"
    Severity = "HIGH"
    Issue = "Credential Guard and LSA Protection (RunAsPPL) both disabled. LSASS is unprotected from Mimikatz-style attacks"
    Fix = "Enable VBS (EnableVirtualizationBasedSecurity=1), enable RunAsPPL=1. Test for app compat first"
})

# ============================================================================
# GPO 14: ALLOW ANONYMOUS ENUMERATION
# ============================================================================
Write-Host "[*] Creating GPO 14: Allow Anonymous Enumeration..." -ForegroundColor Cyan

$gpo14 = New-InsecureGPO -Name "NET-AnonymousAccess-Legacy" `
    -Comment "Anonymous access for legacy monitoring appliances" -LinkToDomain

# Allow anonymous SID/Name translation
Set-GPORegistryValue -GPOName "NET-AnonymousAccess-Legacy" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
    -ValueName "RestrictAnonymousSAM" -Type DWord -Value 0

Set-GPORegistryValue -GPOName "NET-AnonymousAccess-Legacy" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
    -ValueName "RestrictAnonymous" -Type DWord -Value 0

# Allow null session shares
Set-GPORegistryValue -GPOName "NET-AnonymousAccess-Legacy" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" `
    -ValueName "RestrictNullSessAccess" -Type DWord -Value 0

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "NET-AnonymousAccess-Legacy"
    GUID = $gpo14.Id
    Category = "Information Disclosure"
    Severity = "HIGH"
    Issue = "Anonymous enumeration of SAM accounts and shares allowed. Null sessions permitted. Attackers can enumerate all users without credentials"
    Fix = "RestrictAnonymousSAM=1, RestrictAnonymous=1, RestrictNullSessAccess=1"
})

# ============================================================================
# GPO 15: INSECURE WINRM CONFIGURATION
# ============================================================================
Write-Host "[*] Creating GPO 15: Insecure WinRM..." -ForegroundColor Cyan

$gpo15 = New-InsecureGPO -Name "IT-WinRM-Management" `
    -Comment "WinRM remote management standard" -LinkToDomain

# Allow unencrypted WinRM traffic
Set-GPORegistryValue -GPOName "IT-WinRM-Management" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service" `
    -ValueName "AllowUnencryptedTraffic" -Type DWord -Value 1

# Allow Basic authentication (sends creds in Base64/cleartext)
Set-GPORegistryValue -GPOName "IT-WinRM-Management" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service" `
    -ValueName "AllowBasic" -Type DWord -Value 1

# Client side too
Set-GPORegistryValue -GPOName "IT-WinRM-Management" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client" `
    -ValueName "AllowUnencryptedTraffic" -Type DWord -Value 1

Set-GPORegistryValue -GPOName "IT-WinRM-Management" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client" `
    -ValueName "AllowBasic" -Type DWord -Value 1

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "IT-WinRM-Management"
    GUID = $gpo15.Id
    Category = "Credential Exposure"
    Severity = "HIGH"
    Issue = "WinRM allows unencrypted traffic and Basic authentication. Credentials sent in cleartext over the network"
    Fix = "AllowUnencryptedTraffic=0, AllowBasic=0 on both service and client. Use Kerberos or CredSSP with HTTPS"
})

# ============================================================================
# GPO 16: DISABLE EVENT LOG / REDUCE LOG SIZE
# ============================================================================
Write-Host "[*] Creating GPO 16: Cripple Event Logging..." -ForegroundColor Cyan

$gpo16 = New-InsecureGPO -Name "IT-EventLog-Retention" `
    -Comment "Event log storage management - disk space conservation" -LinkToDomain

# Undersized event logs. 64KB was below the 1MB minimum Windows will accept
# and rolled the Security log within minutes, which also destroyed the
# simulator's 4624/4625/4740 telemetry and left the Blue Team exercises with
# nothing to read. 1MB is still badly undersized for a DC (default is 20MB),
# so it remains a real finding, but a few hours of events survive.
Set-GPORegistryValue -GPOName "IT-EventLog-Retention" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security" `
    -ValueName "MaxSize" -Type DWord -Value 1024

# Overwrite events as needed
Set-GPORegistryValue -GPOName "IT-EventLog-Retention" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security" `
    -ValueName "Retention" -Type String -Value "0"

# Tiny System log
Set-GPORegistryValue -GPOName "IT-EventLog-Retention" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System" `
    -ValueName "MaxSize" -Type DWord -Value 1024

# Tiny PowerShell log
Set-GPORegistryValue -GPOName "IT-EventLog-Retention" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Windows PowerShell" `
    -ValueName "MaxSize" -Type DWord -Value 1024

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "IT-EventLog-Retention"
    GUID = $gpo16.Id
    Category = "Audit/Logging Suppression"
    Severity = "HIGH"
    Issue = "Security, System, and PowerShell event logs capped at 1MB with overwrite-as-needed. The Windows default is 20MB; at 1MB a busy domain controller rolls its Security log within hours, so authentication and lockout evidence is gone long before anyone investigates"
    Fix = "Set Security log to at least 1GB (1048576 KB), System to 256MB. Forward logs to SIEM. Retention = archive, not overwrite"
})

# ============================================================================
# GPO 17: STORED PASSWORDS IN GPO PREFERENCES (SIMULATED)
# ============================================================================
Write-Host "[*] Creating GPO 17: Simulated GPP Password..." -ForegroundColor Cyan

$gpo17 = New-InsecureGPO -Name "IT-LocalAdmin-Deploy" `
    -Comment "Local administrator account standardization" -LinkToDomain

# We simulate the classic MS14-025 GPP password vulnerability by writing a
# Groups.xml to SYSVOL with a cpassword field. The AES key is public
# (Microsoft published it in MSDN), so any domain user can decrypt it.
$gpo17Path = Wait-BBGPOSysvolFolder -GPOName "IT-LocalAdmin-Deploy" -GPOId $gpo17.Id
$prefPath = "$gpo17Path\Machine\Preferences\Groups"
[System.IO.Directory]::CreateDirectory($prefPath) | Out-Null

# This is the classic cpassword value - AES-256 encrypted with the publicly-known
# Microsoft key. Decrypts to "P@ssw0rd123!" using gpp-decrypt or Get-GPPPassword
$groupsXml = @"
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="LocalAdmin"
        image="2" changed="2024-06-15 09:30:00" uid="{B1C7F4A2-3D5E-4F8A-9B2C-1A2B3C4D5E6F}"
        userContext="0" removePolicy="0">
    <Properties action="U" newName="" fullName="Lab Local Admin" description="Managed local admin"
                cpassword="Ohae/KyxnLuvdCQXUtAl+ULnqO7YrxfG2OrOz8PvQ2c"
                changeLogon="0" noChange="0" neverExpires="1" acctDisabled="0"
                userName="LocalAdmin"/>
  </User>
</Groups>
"@
[System.IO.File]::WriteAllText("$prefPath\Groups.xml", $groupsXml, [System.Text.Encoding]::UTF8)

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "IT-LocalAdmin-Deploy"
    GUID = $gpo17.Id
    Category = "Credential Exposure"
    Severity = "CRITICAL"
    Issue = "GPO Preferences contains a cpassword (MS14-025). Any domain user can read SYSVOL and decrypt it with gpp-decrypt"
    Fix = "Delete the GPO or remove Groups.xml. Use LAPS for local admin password management. Never deploy passwords via GPP"
})

# ============================================================================
# GPO 18: DISABLE LDAP SIGNING
# ============================================================================
Write-Host "[*] Creating GPO 18: Disable LDAP Signing..." -ForegroundColor Cyan

$gpo18 = New-InsecureGPO -Name "NET-LDAP-Compatibility" `
    -Comment "LDAP compatibility for legacy directory-integrated applications" -LinkToDomain

# LDAP server signing requirement: None
Set-GPORegistryValue -GPOName "NET-LDAP-Compatibility" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" `
    -ValueName "LDAPServerIntegrity" -Type DWord -Value 0

# LDAP client signing: Not required
Set-GPORegistryValue -GPOName "NET-LDAP-Compatibility" `
    -Key "HKLM\SYSTEM\CurrentControlSet\Services\LDAP" `
    -ValueName "LDAPClientIntegrity" -Type DWord -Value 0

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "NET-LDAP-Compatibility"
    GUID = $gpo18.Id
    Category = "Lateral Movement Enabler"
    Severity = "HIGH"
    Issue = "LDAP signing not required for server or client. Enables LDAP relay attacks and MITM of LDAP traffic"
    Fix = "LDAPServerIntegrity=2 (Require signing), LDAPClientIntegrity=1 (Negotiate signing). Test app compat, then enforce"
})

# ============================================================================
# GPO 19: LAPS BACKDOOR - OVERPERMISSIONED LAPS DEPLOYMENT
# ============================================================================
Write-Host "[*] Creating GPO 19: LAPS Backdoor..." -ForegroundColor Cyan

# The legacy LAPS schema (ms-Mcs-AdmPwd) is required: Phase 1 of Invoke-BadderBlood
# installs it (AD_LAPS_Install\InstallLAPSSchema.ps1), and the passwords seeded
# below - the point of this finding - live in that attribute. Without it the
# finding is empty, so stop instead of deploying a hollow "simulated" version.
$schemaNC = (Get-ADRootDSE -ErrorAction Stop).schemaNamingContext
$lapsAttr = Get-ADObject -SearchBase $schemaNC -LDAPFilter "(lDAPDisplayName=ms-Mcs-AdmPwd)" -ErrorAction Stop
if (-not $lapsAttr) {
    throw "Legacy LAPS schema attribute 'ms-Mcs-AdmPwd' not found in $schemaNC. Phase 1 of Invoke-BadderBlood (AD_LAPS_Install\InstallLAPSSchema.ps1, Update-AdmPwdADSchema) installs it - was the build run with -SkipLapsInstall, or did that phase fail?"
}
Write-Host "    LAPS schema (legacy ms-Mcs-AdmPwd) detected." -ForegroundColor Gray

# Linked to the LAPS OU only. It used to be linked at the domain root as well,
# which meant the policy applied to everything including the DC while the OU it
# claimed to manage sat empty.
$gpo19 = New-InsecureGPO -Name "SEC-LAPS-Deployment" `
    -Comment "LAPS deployment - local admin password rotation"

# Create a target OU for "LAPS-managed workstations" if it doesn't exist
$LAPSTargetOU = "OU=LAPS-ManagedWorkstations,$DomainDN"
if (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$LAPSTargetOU'" -ErrorAction Stop) {
    Write-Host "    OU '$LAPSTargetOU' already exists." -ForegroundColor Gray
} else {
    try {
        New-ADOrganizationalUnit -Name "LAPS-ManagedWorkstations" -Path $DomainDN `
            -Description "Workstations managed by LAPS - local admin passwords rotated via GPO" `
            -ProtectedFromAccidentalDeletion $false -ErrorAction Stop
    } catch {
        throw "Creating OU '$LAPSTargetOU' failed: $($_.Exception.Message)"
    }
    Write-Host "    [+] Created OU: LAPS-ManagedWorkstations" -ForegroundColor Green
}

# Link this GPO to the LAPS OU as well (in addition to domain if linked there)
if (-not $SkipLinking) {
    Add-BBGPLink -GPOName "SEC-LAPS-Deployment" -Target $LAPSTargetOU
    Write-Host "    -> Linked to $LAPSTargetOU" -ForegroundColor Gray
}

# Legacy LAPS CSE settings
Set-GPORegistryValue -GPOName "SEC-LAPS-Deployment" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd" `
    -ValueName "AdmPwdEnabled" -Type DWord -Value 1

Set-GPORegistryValue -GPOName "SEC-LAPS-Deployment" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd" `
    -ValueName "PwdExpirationProtectionEnabled" -Type DWord -Value 0

# Weak password settings for LAPS-managed password
Set-GPORegistryValue -GPOName "SEC-LAPS-Deployment" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd" `
    -ValueName "PasswordLength" -Type DWord -Value 8

Set-GPORegistryValue -GPOName "SEC-LAPS-Deployment" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd" `
    -ValueName "PasswordComplexity" -Type DWord -Value 1

Set-GPORegistryValue -GPOName "SEC-LAPS-Deployment" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd" `
    -ValueName "PasswordAgeDays" -Type DWord -Value 365

# *** THE ACTUAL VULNERABILITY: Grant Domain Users ExtendedRights on the OU ***
# In a proper LAPS deployment, only helpdesk/admin groups should be able to read
# ms-Mcs-AdmPwd. Granting "Domain Users" means ANY authenticated user can read
# every LAPS-managed local admin password in the OU.

try {
    $DomainUsersGroup = Get-ADGroup "Domain Users" -ErrorAction Stop

    # Get the OU's ACL
    $OUPath = "AD:\$LAPSTargetOU"
    $acl = Get-Acl $OUPath -ErrorAction Stop

    # Build the ACE: ExtendedRight (All) for Domain Users
    # This grants read access to ALL confidential attributes, including ms-Mcs-AdmPwd
    $DomainUsersSID = $DomainUsersGroup.SID
    $ExtendedRightGUID = [GUID]"00000000-0000-0000-0000-000000000000"  # All extended rights
    $InheritanceType = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents

    # Computer object GUID for inheritance filter
    $ComputerSchemaGUID = [GUID]"bf967a86-0de6-11d0-a285-00aa003049e2"

    $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $DomainUsersSID,
        [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
        [System.Security.AccessControl.AccessControlType]::Allow,
        $ExtendedRightGUID,
        $InheritanceType,
        $ComputerSchemaGUID
    )

    $acl.AddAccessRule($ace)
    Set-Acl -Path $OUPath -AclObject $acl -ErrorAction Stop

    Write-Host "    [+] BACKDOOR: Granted 'Domain Users' ExtendedRight (All) on $LAPSTargetOU" -ForegroundColor Yellow
    Write-Host "         -> ANY domain user can now read LAPS passwords in this OU" -ForegroundColor Yellow

    # Also grant GenericRead for good measure (makes enumeration trivial)
    $readAce = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $DomainUsersSID,
        [System.DirectoryServices.ActiveDirectoryRights]::ReadProperty,
        [System.Security.AccessControl.AccessControlType]::Allow,
        $ExtendedRightGUID,
        $InheritanceType,
        $ComputerSchemaGUID
    )
    $acl.AddAccessRule($readAce)
    Set-Acl -Path $OUPath -AclObject $acl -ErrorAction Stop

} catch {
    throw "Setting the LAPS OU ACL backdoor (Domain Users ExtendedRight + ReadProperty on computer objects) on '$LAPSTargetOU' failed - the GPO exists but the finding does not: $($_.Exception.Message)"
}

$lapsIssue = "LAPS deployed but 'Domain Users' has ExtendedRight (All) on target OU. ANY user can read local admin passwords. Password policy also weak (length 8, 365-day rotation)"

# --------------------------------------------------------------------------
# Populate the OU and seed passwords.
# An over-permissioned LAPS OU is only a finding if there is a password behind
# it. The OU used to be empty and nothing ever wrote ms-Mcs-AdmPwd, so a student
# who found the ACL and queried the attribute got nothing back and reasonably
# concluded the lab was broken.
# --------------------------------------------------------------------------
$lapsWordlist = Join-Path $PSScriptRoot "AD_Data\rockyou-sample.txt"
if (-not (Test-Path $lapsWordlist)) {
    throw "LAPS password wordlist not found at '$lapsWordlist'. The seeded LAPS passwords are meant to be crackable rockyou entries; restore AD_Data\rockyou-sample.txt from the repo."
}
$lapsPasswords = @(Get-Content $lapsWordlist -ErrorAction Stop | Where-Object { $_.Trim() })
if ($lapsPasswords.Count -eq 0) {
    throw "LAPS password wordlist '$lapsWordlist' contains no passwords."
}
Write-Host "    Loaded $($lapsPasswords.Count) candidate passwords from rockyou sample." -ForegroundColor Gray

# Move a slice of real workstations into the managed OU.
$wsPool = @(Get-ADComputer -Filter { OperatingSystem -notlike "*Server*" } -ResultSetSize $null -ErrorAction Stop)
if ($wsPool.Count -eq 0) {
    throw "No workstation computer objects (OperatingSystem not like '*Server*') found to move into '$LAPSTargetOU'. Computer creation (CreateComputers.ps1) must have failed - check for computers tagged msDS-cloudExtensionAttribute3=BadderBlood."
}
$lapsManaged = @($wsPool | Get-Random -Count ([Math]::Min(40, $wsPool.Count)))

$moved = 0
foreach ($c in $lapsManaged) {
    if ($c.DistinguishedName -like "*,$LAPSTargetOU") {
        Write-Host "    [skip] $($c.Name) is already in $LAPSTargetOU" -ForegroundColor DarkGray
        continue
    }
    try {
        Move-ADObject -Identity $c.ObjectGUID -TargetPath $LAPSTargetOU -ErrorAction Stop
    } catch {
        throw "Moving computer '$($c.DistinguishedName)' into '$LAPSTargetOU' failed: $($_.Exception.Message)"
    }
    $moved++
}
Write-Host "    [+] Moved $moved workstations into $LAPSTargetOU" -ForegroundColor Green

# Seed ms-Mcs-AdmPwd. Real LAPS generates a long random string; these are
# straight out of rockyou, so a student who reads one can also crack it,
# and an instructor can show why password source matters.
# Addressed by ObjectGUID: the DN captured above is stale once the object moved.
$seeded = 0
foreach ($c in $lapsManaged) {
    $pw = $lapsPasswords | Get-Random
    $expiry = ([DateTime]::UtcNow.AddDays((Get-Random -Minimum -45 -Maximum 30))).ToFileTimeUtc()
    try {
        Set-ADComputer -Identity $c.ObjectGUID -Replace @{
            'ms-Mcs-AdmPwd'               = $pw
            'ms-Mcs-AdmPwdExpirationTime' = [string]$expiry
        } -ErrorAction Stop
    } catch {
        throw "Seeding ms-Mcs-AdmPwd on computer '$($c.Name)' (ObjectGUID $($c.ObjectGUID)) failed: $($_.Exception.Message)"
    }
    $seeded++
}
Write-Host "    [+] Seeded ms-Mcs-AdmPwd on $seeded computers (rockyou-sourced)" -ForegroundColor Green
$CreatedGPOs.Add([PSCustomObject]@{
    Name = "SEC-LAPS-Deployment"
    GUID = $gpo19.Id
    Category = "LAPS Misconfiguration"
    Severity = "CRITICAL"
    Issue = $lapsIssue
    Fix = "Remove 'Domain Users' ExtendedRight from OU. Grant ms-Mcs-AdmPwd read only to designated admin/helpdesk groups. Increase password length to 20+, reduce rotation to 30 days"
})

# ============================================================================
# GPO 20: MALICIOUS SCHEDULED TASK - GPO PERSISTENCE VECTOR
# ============================================================================
Write-Host "[*] Creating GPO 20: Malicious Scheduled Task..." -ForegroundColor Cyan

$gpo20 = New-InsecureGPO -Name "IT-Maintenance-Tasks" `
    -Comment "Automated maintenance scripts - weekly system health checks" -LinkToDomain

# Step 1: Create the share and script on the DC
# The share will be writable by Domain Users (the vulnerability)
$SharePath = "C:\ITScripts"
$ScriptName = "Invoke-SystemHealthCheck.ps1"

if (-not (Test-Path $SharePath)) {
    New-Item -ItemType Directory -Path $SharePath -Force | Out-Null
    Write-Host "    [+] Created directory: $SharePath" -ForegroundColor Green
}

# Create a benign-looking maintenance script
$MaintenanceScript = @'
#=============================================================
# Invoke-SystemHealthCheck.ps1
# Automated system health check - runs weekly via GPO
# IT Operations - Do not modify without change control approval
#=============================================================

$LogPath = "C:\Windows\Temp\HealthCheck_$(Get-Date -Format 'yyyyMMdd').log"

# Collect basic health metrics
$disk = Get-WmiObject Win32_LogicalDisk -Filter "DeviceID='C:'" |
    Select-Object @{N='FreeGB';E={[math]::Round($_.FreeSpace/1GB,2)}}

$uptime = (Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime

$services = Get-Service | Where-Object {$_.StartType -eq 'Automatic' -and $_.Status -ne 'Running'} |
    Select-Object Name, Status

$logEntry = @"
=== System Health Check - $(Get-Date) ===
Hostname:    $env:COMPUTERNAME
Free Disk:   $($disk.FreeGB) GB
Uptime:      $($uptime.Days) days, $($uptime.Hours) hours
Stopped Auto Services: $($services.Count)
$(if($services){$services | Format-Table -AutoSize | Out-String})
"@

$logEntry | Out-File -FilePath $LogPath -Append
'@

$MaintenanceScript | Out-File -FilePath "$SharePath\$ScriptName" -Encoding UTF8
Write-Host "    [+] Created script: $SharePath\$ScriptName" -ForegroundColor Green

# Step 2: Create the SMB share with WEAK permissions
# THIS IS THE VULNERABILITY: Domain Users get Change (Write) access
try {
    # Remove existing share if present (explicit, non-erroring lookup)
    $existingShare = Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -eq "ITScripts" }
    if ($existingShare) {
        Write-Host "    Existing share 'ITScripts' ($($existingShare.Path)) found - removing and recreating." -ForegroundColor Gray
        Remove-SmbShare -Name "ITScripts" -Force -ErrorAction Stop
    }

    New-SmbShare -Name "ITScripts" -Path $SharePath `
        -Description "IT Operations maintenance scripts (GPO-deployed)" `
        -FullAccess "Everyone" -ErrorAction Stop | Out-Null

    Write-Host "    [+] Created share: \\$env:COMPUTERNAME\ITScripts (Everyone=FullAccess)" -ForegroundColor Green

    # Set NTFS permissions: Domain Users get Modify
    $acl = Get-Acl $SharePath
    $DomainUsersSID = (Get-ADGroup "Domain Users").SID
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $DomainUsersSID,
        "Modify",
        "ContainerInherit,ObjectInherit",
        "None",
        "Allow"
    )
    $acl.AddAccessRule($rule)
    Set-Acl -Path $SharePath -AclObject $acl

    Write-Host "    [+] NTFS: 'Domain Users' has Modify on $SharePath" -ForegroundColor Yellow
    Write-Host "         -> ANY domain user can replace the maintenance script" -ForegroundColor Yellow

} catch {
    # No "NTFS only" fallback: the scheduled task below runs the script over
    # \\<DC>\ITScripts, so without the share the finding does not exist.
    throw "Creating the writable ITScripts share / NTFS ACL for GPO 'IT-Maintenance-Tasks' failed (share 'ITScripts' -> '$SharePath', Everyone=FullAccess, Domain Users=Modify): $($_.Exception.Message)"
}

# Step 3: Deploy the Scheduled Task via GPO using ScheduledTasks.xml in SYSVOL
# This creates an Immediate Scheduled Task that runs as SYSTEM
$gpo20Path = Wait-BBGPOSysvolFolder -GPOName "IT-Maintenance-Tasks" -GPOId $gpo20.Id
$taskPrefPath = "$gpo20Path\Machine\Preferences\ScheduledTasks"
[System.IO.Directory]::CreateDirectory($taskPrefPath) | Out-Null

# Generate unique task GUID
$taskGuid = [GUID]::NewGuid().ToString("B").ToUpper()
$changedDate = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$dcHostname = $env:COMPUTERNAME

$scheduledTaskXml = @"
<?xml version="1.0" encoding="utf-8"?>
<ScheduledTasks clsid="{CC63F200-7309-4ba0-AB94-2D6A11F4DC76}">
  <TaskV2 clsid="{D8896631-B747-47a7-84A6-C155337F3BC8}" name="IT-SystemHealthCheck"
          image="0" changed="$changedDate" uid="$taskGuid"
          userContext="0" removePolicy="0">
    <Properties action="C" name="IT-SystemHealthCheck" runAs="NT AUTHORITY\SYSTEM"
                logonType="S4U">
      <Task version="1.2">
        <RegistrationInfo>
          <Author>$DomainNetBIOS\Administrator</Author>
          <Description>Weekly system health check - IT Operations. Runs maintenance script from central repository.</Description>
        </RegistrationInfo>
        <Principals>
          <Principal id="Author">
            <UserId>NT AUTHORITY\SYSTEM</UserId>
            <LogonType>S4U</LogonType>
            <RunLevel>HighestAvailable</RunLevel>
          </Principal>
        </Principals>
        <Settings>
          <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
          <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
          <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
          <AllowHardTerminate>true</AllowHardTerminate>
          <StartWhenAvailable>true</StartWhenAvailable>
          <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
          <AllowStartOnDemand>true</AllowStartOnDemand>
          <Enabled>true</Enabled>
          <Hidden>false</Hidden>
          <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
          <Priority>7</Priority>
        </Settings>
        <Triggers>
          <CalendarTrigger>
            <StartBoundary>2024-01-01T02:00:00</StartBoundary>
            <Enabled>true</Enabled>
            <ScheduleByWeek>
              <DaysOfWeek><Sunday/></DaysOfWeek>
              <WeeksInterval>1</WeeksInterval>
            </ScheduleByWeek>
          </CalendarTrigger>
          <BootTrigger>
            <Enabled>true</Enabled>
            <Delay>PT5M</Delay>
          </BootTrigger>
        </Triggers>
        <Actions>
          <Exec>
            <Command>powershell.exe</Command>
            <Arguments>-ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -File "\\$dcHostname\ITScripts\$ScriptName"</Arguments>
          </Exec>
        </Actions>
      </Task>
    </Properties>
  </TaskV2>
</ScheduledTasks>
"@

[System.IO.File]::WriteAllText("$taskPrefPath\ScheduledTasks.xml", $scheduledTaskXml, [System.Text.Encoding]::UTF8)
Write-Host "    [+] Deployed ScheduledTasks.xml to SYSVOL" -ForegroundColor Green
Write-Host "    [+] Task: 'IT-SystemHealthCheck' runs as SYSTEM every Sunday + at boot" -ForegroundColor Green
Write-Host "    [+] Executes: \\$dcHostname\ITScripts\$ScriptName" -ForegroundColor Green
Write-Host "    [!] ATTACK: Any domain user can replace the script -> code execution as SYSTEM on all targets" -ForegroundColor Yellow

$CreatedGPOs.Add([PSCustomObject]@{
    Name = "IT-Maintenance-Tasks"
    GUID = $gpo20.Id
    Category = "GPO Persistence / Code Execution"
    Severity = "CRITICAL"
    Issue = "GPO deploys a Scheduled Task running as SYSTEM that executes \\$dcHostname\ITScripts\$ScriptName. The share and NTFS permissions grant 'Domain Users' write access. Any user can replace the script to get SYSTEM execution on every domain computer at next boot or weekly run"
    Fix = "1) Remove 'Domain Users' write from share AND NTFS ACL on $SharePath. 2) Grant only IT admin read to the share. 3) Remove Scheduled Task from GPO or point to a properly secured path. 4) Consider code signing for deployed scripts"
})

# ============================================================================
# CORPORATE WALLPAPER GPO
# Sets a static fallback wallpaper pointing at the NETLOGON copy of Background.png.
# At logon, Set-Wallpaper.ps1 (deployed by BadFS into NETLOGON) overwrites this with
# a personalised composite showing the signed-in user's name, domain, IP, computer,
# title, and department rendered onto the base image via System.Drawing.
# The NETLOGON path is world-readable by all domain users - intentional for the lab.
# ============================================================================
Write-Host "`n[*] Deploying corporate wallpaper GPO..." -ForegroundColor Cyan

$bgUNCPath = "\\$DomainDNS\NETLOGON\Background.png"

$gpoWall = New-InsecureGPO -Name "Corp-Desktop-Policy" `
    -Comment "Corporate desktop configuration - enforced wallpaper" -LinkToDomain

# Static fallback: plain Background.png from NETLOGON.
# Set-Wallpaper.ps1 (logon script) replaces this with the personalised composite at login.
Set-GPORegistryValue -GPOName "Corp-Desktop-Policy" `
    -Key "HKCU\Control Panel\Desktop" `
    -ValueName "Wallpaper" -Type String -Value $bgUNCPath

Set-GPORegistryValue -GPOName "Corp-Desktop-Policy" `
    -Key "HKCU\Control Panel\Desktop" `
    -ValueName "WallpaperStyle" -Type String -Value "2"

Set-GPORegistryValue -GPOName "Corp-Desktop-Policy" `
    -Key "HKCU\Control Panel\Desktop" `
    -ValueName "TileWallpaper" -Type String -Value "0"

Write-Host "  [+] Wallpaper GPO configured (fallback: $bgUNCPath)" -ForegroundColor Green
Write-Host "  [+] Personalised wallpaper rendered at logon via NETLOGON\Set-Wallpaper.ps1" -ForegroundColor Green

$CreatedGPOs.Add([PSCustomObject]@{
    Name     = "Corp-Desktop-Policy"
    GUID     = $gpoWall.Id
    Category = "Privilege Escalation"
    Severity = "CRITICAL"
    Issue    = "Set-Wallpaper.ps1 in NETLOGON runs on every workstation at every logon, and BadFS grants Domain Users Modify on it. Any domain user can append arbitrary code to that script and have it run in every other user's session, including administrators who log on to a workstation. NETLOGON being readable is normal and is not the finding; being writable is."
    Fix      = "Remove Modify for Domain Users on \\$DomainDNS\NETLOGON\Set-Wallpaper.ps1. Logon scripts must be writable only by Domain Admins and SYSTEM; Domain Users need Read and Execute and nothing more."
})

# ============================================================================
# GPO 21/22: RESTRICTED GROUPS + DANGEROUS USER RIGHTS
# ============================================================================
# These two are the ones that light up in BloodHound: Restricted Groups
# produces AdminTo edges from a broad group to every workstation, and the
# privilege assignments hand out SeDebug/SeBackup, either of which is a
# straight path to SYSTEM or to the contents of ntds.dit.
#
# Both live in GptTmpl.inf under the Security CSE, which is the same machinery
# GPO 1 uses. A GptTmpl.inf without gPCMachineExtensionNames is inert, so the
# helper below always registers the extension.

function Set-GPOSecurityTemplate {
    <#
      Writes a GptTmpl.inf into a GPO's SYSVOL path and registers the Security
      client-side extension so the client will actually read it.
    #>
    param(
        [Parameter(Mandatory)][string]$GPOName,
        [Parameter(Mandatory)][guid]$GPOId,
        [Parameter(Mandatory)][string]$TemplateBody
    )

    $gpoPath  = Wait-BBGPOSysvolFolder -GPOName $GPOName -GPOId $GPOId
    $secPath  = "$gpoPath\Machine\Microsoft\Windows NT\SecEdit"

    [System.IO.Directory]::CreateDirectory($secPath) | Out-Null

    [System.IO.File]::WriteAllText("$secPath\GptTmpl.inf", $TemplateBody, [System.Text.Encoding]::Unicode)

    $securityCSE = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]"
    try {
        Set-ADObject -Identity "CN={$GPOId},CN=Policies,CN=System,$DomainDN" `
            -Replace @{ gPCMachineExtensionNames = $securityCSE } -ErrorAction Stop
    } catch {
        throw "Registering the Security CSE (gPCMachineExtensionNames) on GPO '$GPOName' (CN={$GPOId},CN=Policies,CN=System,$DomainDN) failed - without it GptTmpl.inf is inert: $($_.Exception.Message)"
    }

    # Bump the version counter so clients re-process.
    Set-GPORegistryValue -GPOName $GPOName -Key "HKLM\Software\Policies\BadderBloodGPO" `
        -ValueName "SecEditMarker" -Type String -Value "deployed"
}

Write-Host "`n[*] Creating GPO 21: Restricted Groups (local Administrators)..." -ForegroundColor Cyan

$gpo21 = New-InsecureGPO -Name "Corp-Workstation-LocalAdmins" `
    -Comment "Standard local administrator membership for workstations" -LinkToDomain

# "Domain Users" into the local Administrators group on every machine in scope.
# In BloodHound this is an AdminTo edge from every user in the domain to every
# workstation, which is usually the shortest path to Domain Admin in the lab.
$restrictedInf = @"
[Unicode]
Unicode=yes
[Group Membership]
*S-1-5-32-544__Memberof =
*S-1-5-32-544__Members = *S-1-5-21-DOMAIN-513,*S-1-5-32-544
[Version]
signature="`$CHICAGO`$"
Revision=1
"@
# Resolve the real Domain Users SID for this domain.
$domainSid = (Get-ADDomain).DomainSID.Value
$restrictedInf = $restrictedInf.Replace("S-1-5-21-DOMAIN-513", "$domainSid-513")

Set-GPOSecurityTemplate -GPOName "Corp-Workstation-LocalAdmins" -GPOId $gpo21.Id -TemplateBody $restrictedInf

$CreatedGPOs.Add([PSCustomObject]@{
    Name     = "Corp-Workstation-LocalAdmins"
    GUID     = $gpo21.Id
    Category = "Privilege Escalation"
    Severity = "CRITICAL"
    Issue    = "Restricted Groups places Domain Users into the local Administrators group on every machine the GPO applies to. Every authenticated user is a local admin everywhere, which BloodHound renders as an AdminTo edge from the whole domain to every workstation."
    Fix      = "Remove Domain Users from the Restricted Groups entry. Grant local admin to a dedicated, per-tier group containing named accounts, and prefer LAPS plus just-in-time elevation over standing membership."
})

Write-Host "`n[*] Creating GPO 22: Dangerous user rights assignments..." -ForegroundColor Cyan

$gpo22 = New-InsecureGPO -Name "IT-Helpdesk-Rights" `
    -Comment "Helpdesk operational privileges" -LinkToDomain

# SeDebugPrivilege lets the holder open any process, including LSASS, so it is
# credential theft by design. SeBackupPrivilege bypasses file ACLs entirely,
# which on a DC means reading ntds.dit. Either is Domain Admin by another name.
#
# Invoke-BadderBlood.ps1 (phase 5) always creates this group with
# CreateGroup -RequiredRoleName 'Helpdesk-PasswordReset', before the random
# groups, and verifies it with this exact LDAP filter. CreateGroup names it
# ROLE-Helpdesk-PasswordReset, or ROLE-Helpdesk-PasswordReset-N when the name
# was already taken; random groups may add more -N copies. Sorting by name
# picks the unsuffixed (guaranteed) one when it exists.
$helpdeskMatches = @(Get-ADGroup -LDAPFilter "(&(adminDescription=BadderBlood)(|(name=ROLE-Helpdesk-PasswordReset)(name=ROLE-Helpdesk-PasswordReset-*)))" -ErrorAction Stop | Sort-Object Name)
if ($helpdeskMatches.Count -eq 0) {
    throw "GPO 22 'IT-Helpdesk-Rights' needs the BadderBlood group 'ROLE-Helpdesk-PasswordReset' (adminDescription=BadderBlood), but none exists. Invoke-BadderBlood.ps1 phase 5 creates it unconditionally (CreateGroup -RequiredRoleName 'Helpdesk-PasswordReset') and stops if it is missing, so either group creation has not run on this domain or the group was deleted/renamed since."
}
$helpdeskGroup = $helpdeskMatches[0].Name
$helpdeskSid = $helpdeskMatches[0].SID.Value

if ($helpdeskSid) {
    $rightsInf = @"
[Unicode]
Unicode=yes
[Privilege Rights]
SeDebugPrivilege = *$helpdeskSid,*S-1-5-32-544
SeBackupPrivilege = *$helpdeskSid,*S-1-5-32-544
SeRestorePrivilege = *$helpdeskSid,*S-1-5-32-544
SeTakeOwnershipPrivilege = *$helpdeskSid
[Version]
signature="`$CHICAGO`$"
Revision=1
"@
    Set-GPOSecurityTemplate -GPOName "IT-Helpdesk-Rights" -GPOId $gpo22.Id -TemplateBody $rightsInf

    $CreatedGPOs.Add([PSCustomObject]@{
        Name     = "IT-Helpdesk-Rights"
        GUID     = $gpo22.Id
        Category = "Dangerous Privilege Assignment"
        Severity = "CRITICAL"
        Issue    = "'$helpdeskGroup' is granted SeDebugPrivilege, SeBackupPrivilege, SeRestorePrivilege and SeTakeOwnershipPrivilege. SeDebug allows opening LSASS and harvesting credentials; SeBackup ignores file ACLs, which on a domain controller means reading ntds.dit. Both are Domain Admin equivalent."
        Fix      = "Remove these privileges from the helpdesk group. SeDebug and SeBackup belong to Administrators and backup operators on dedicated hosts only, never to a password-reset role."
    })
}

Write-Host "`n[*] Creating GPO 23: AlwaysInstallElevated..." -ForegroundColor Cyan

$gpo23 = New-InsecureGPO -Name "Corp-Software-Install" `
    -Comment "Allow users to install approved software packages" -LinkToDomain

# AlwaysInstallElevated must be set in BOTH hives to take effect. When it is,
# any user can run msiexec against an MSI of their choosing and have it
# execute as SYSTEM. It is one of the most reliable local escalations there is.
Set-GPORegistryValue -GPOName "Corp-Software-Install" `
    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer" `
    -ValueName "AlwaysInstallElevated" -Type DWord -Value 1

Set-GPORegistryValue -GPOName "Corp-Software-Install" `
    -Key "HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer" `
    -ValueName "AlwaysInstallElevated" -Type DWord -Value 1

$CreatedGPOs.Add([PSCustomObject]@{
    Name     = "Corp-Software-Install"
    GUID     = $gpo23.Id
    Category = "Privilege Escalation"
    Severity = "HIGH"
    Issue    = "AlwaysInstallElevated is enabled in both HKLM and HKCU, so any unprivileged user can install an MSI of their own making and have it run as SYSTEM. msfvenom and msiexec is the whole attack."
    Fix      = "Set AlwaysInstallElevated to 0 in both hives, or delete the values. Software should be deployed by a management system running under its own service identity, not by elevating user-initiated installs."
})

# ============================================================================
# GPO 24: AUDIT POLICY SUPPRESSION (WORKSTATIONS ONLY)
# ============================================================================
# Advanced Audit Policy lives in audit.csv, not GptTmpl.inf, and needs its own
# client-side extension registered. This is deliberately scoped to workstations:
# switching logon auditing off at the domain controller would also destroy the
# simulator's 4624/4625/4740 telemetry, which the Blue Team exercises depend on.

Write-Host "`n[*] Creating GPO 24: Audit policy suppression (workstations)..." -ForegroundColor Cyan

$gpo24 = New-InsecureGPO -Name "IT-Audit-Baseline" `
    -Comment "Audit baseline - reduce event volume"

$auditCsv = @"
Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
,System,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030},No Auditing,,0
,System,Audit Logoff,{0CCE9216-69AE-11D9-BED3-505054503030},No Auditing,,0
,System,Audit Account Lockout,{0CCE9217-69AE-11D9-BED3-505054503030},No Auditing,,0
,System,Audit Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},No Auditing,,0
,System,Audit User Account Management,{0CCE9235-69AE-11D9-BED3-505054503030},No Auditing,,0
,System,Audit Security Group Management,{0CCE9237-69AE-11D9-BED3-505054503030},No Auditing,,0
"@

try {
    $gpo24Path  = Wait-BBGPOSysvolFolder -GPOName "IT-Audit-Baseline" -GPOId $gpo24.Id
    $auditPath  = "$gpo24Path\Machine\Microsoft\Windows NT\Audit"
    [System.IO.Directory]::CreateDirectory($auditPath) | Out-Null
    [System.IO.File]::WriteAllText("$auditPath\audit.csv", $auditCsv, (New-Object System.Text.UTF8Encoding $false))

    # Audit CSE {F3CCC681-...} plus the Security snap-in.
    $auditCSE = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}][{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]"
    Set-ADObject -Identity "CN={$($gpo24.Id)},CN=Policies,CN=System,$DomainDN" `
        -Replace @{ gPCMachineExtensionNames = $auditCSE } -ErrorAction Stop

    # Force the subcategory settings to win over the legacy audit categories.
    Set-GPORegistryValue -GPOName "IT-Audit-Baseline" `
        -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
        -ValueName "SCENoApplyLegacyAuditPolicy" -Type DWord -Value 1

    Write-Host "    [+] audit.csv written and Audit CSE registered" -ForegroundColor Green
} catch {
    throw "Configuring audit suppression on GPO 'IT-Audit-Baseline' (audit.csv in SYSVOL + Audit CSE on CN={$($gpo24.Id)},CN=Policies,CN=System,$DomainDN) failed: $($_.Exception.Message)"
}

$CreatedGPOs.Add([PSCustomObject]@{
    Name     = "IT-Audit-Baseline"
    GUID     = $gpo24.Id
    Category = "Audit/Logging Suppression"
    Severity = "HIGH"
    Issue    = "Advanced Audit Policy disables Logon, Logoff, Account Lockout, Process Creation and Account/Group Management auditing on every workstation in scope. Lateral movement, local privilege escalation and tampering leave no trace on the endpoint. Scoped to workstations, so the domain controller still logs authentication."
    Fix      = "Re-enable Success and Failure auditing for Logon, Account Lockout, Process Creation and Account Management, and forward workstation Security logs to a collector so they cannot be cleared locally."
})

# ============================================================================
# GPO PERMISSION DELEGATION TO BADBLOOD OBJECTS
# ============================================================================
Write-Host "`n[*] Delegating GPO edit permissions to BadderBlood users and groups..." -ForegroundColor Cyan

# 5 users get GpoEditDeleteModifySecurity on 5 GPOs, 2 groups get GpoEdit on 2 GPOs.
# Counts were enforced when $BBUsers/$BBGroups were collected. A failed grant stops
# the run: a delegation the answer key expects but AD doesn't have is a broken lab.
$DelegationTargets = @($BBUsers | Get-Random -Count 5)
$GPOsToDelegate    = @($CreatedGPOs | Get-Random -Count 5)
for ($i = 0; $i -lt 5; $i++) {
    $targetUser = $DelegationTargets[$i]; $targetGPO = $GPOsToDelegate[$i]
    try {
        Set-GPPermission -Name $targetGPO.Name -TargetName $targetUser.SamAccountName `
            -TargetType User -PermissionLevel GpoEditDeleteModifySecurity -ErrorAction Stop | Out-Null
    } catch {
        throw "Granting GpoEditDeleteModifySecurity on '$($targetGPO.Name)' to user '$($targetUser.SamAccountName)' failed: $($_.Exception.Message)"
    }
    Write-Host "  [+] Granted GpoEditDeleteModifySecurity on '$($targetGPO.Name)' to '$($targetUser.SamAccountName)'" -ForegroundColor Yellow
}

$GroupDelegates = @($BBGroups | Get-Random -Count 2)
$GPOsForGroups  = @($CreatedGPOs | Get-Random -Count 2)
for ($i = 0; $i -lt 2; $i++) {
    try {
        Set-GPPermission -Name $GPOsForGroups[$i].Name -TargetName $GroupDelegates[$i].SamAccountName `
            -TargetType Group -PermissionLevel GpoEdit -ErrorAction Stop | Out-Null
    } catch {
        throw "Granting GpoEdit on '$($GPOsForGroups[$i].Name)' to group '$($GroupDelegates[$i].SamAccountName)' failed: $($_.Exception.Message)"
    }
    Write-Host "  [+] Granted GpoEdit on '$($GPOsForGroups[$i].Name)' to group '$($GroupDelegates[$i].SamAccountName)'" -ForegroundColor Yellow
}

# ============================================================================
# DECOY GPOs (Optional - harmless but suspicious-looking)
# ============================================================================
if ($IncludeDecoyGPOs) {
    Write-Host "`n[*] Creating decoy GPOs (harmless red herrings)..." -ForegroundColor Cyan

    # Decoy 1: Suspicious name but actually just sets wallpaper
    $decoy1 = New-InsecureGPO -Name "SEC-EmergencyAccess-Override" `
        -Comment "Emergency access policy override" -LinkToDomain
    Set-GPORegistryValue -GPOName "SEC-EmergencyAccess-Override" `
        -Key "HKCU\Control Panel\Desktop" `
        -ValueName "WallPaper" -Type String -Value ""

    # Decoy 2: Sounds scary but just sets timezone
    $decoy2 = New-InsecureGPO -Name "IT-AdminBackdoor-Cleanup" `
        -Comment "Scheduled cleanup task configuration" -LinkToDomain

    # Decoy 3: Unlinked GPO that does nothing
    $decoy3 = New-InsecureGPO -Name "YOURORGANIZATION-TempPolicy-DELETE" `
        -Comment "Temporary policy - to be deleted after migration Q4 2024"
    # Deliberately NOT linked

    Write-Host "  [+] Created 3 decoy GPOs (2 linked, 1 unlinked)" -ForegroundColor Gray
}

# ============================================================================
# TATTOOING NOTICE ON AFFECTED FINDINGS
# ============================================================================
# These GPOs write to keys outside HKLM\SOFTWARE\Policies, so the values
# survive the GPO being unlinked or deleted. That is deliberate and realistic,
# but it makes "remove the GPO" wrong as remediation - the setting stays put.
# Rather than quietly leave the answer key giving advice that does not work,
# every affected finding carries the warning and a Tattoos column.

$TattooingGPOs = @(
    "APP-Compatibility-UAC", "SEC-Authentication-Legacy", "NET-SMBPerformance-Tuning",
    "SEC-NTLM-Compatibility", "NET-AnonymousAccess-Legacy", "NET-LDAP-Compatibility",
    "SEC-CredentialProtection-Config", "IT-OfflineLogon-Policy", "IT-RemoteAccess-Standard",
    "Corp-Desktop-Policy", "IT-EventLog-Retention", "NET-NameResolution-Compat"
)

$tattooNote = " IMPORTANT - THIS SETTING TATTOOS: it was written outside the Policies hive, so unlinking or deleting this GPO will NOT revert it. Remediate the registry value directly on affected hosts (or push a corrective GPO that sets it back explicitly), then confirm with gpresult /h and a direct registry read. Verifying by checking that the GPO is gone is not sufficient."

foreach ($finding in $CreatedGPOs) {
    if ($TattooingGPOs -contains $finding.Name) {
        $finding | Add-Member -NotePropertyName Tattoos -NotePropertyValue $true -Force
        $finding.Fix = $finding.Fix + $tattooNote
    } else {
        $finding | Add-Member -NotePropertyName Tattoos -NotePropertyValue $false -Force
    }
}
Write-Host "[*] Flagged $(@($CreatedGPOs | Where-Object Tattoos).Count) findings as tattooing" -ForegroundColor Yellow

# ============================================================================
# EXPORT MANIFEST
# ============================================================================
$manifestPath = "$PSScriptRoot\BadderBloodGPO_Manifest_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
$CreatedGPOs | Export-Csv -Path $manifestPath -NoTypeInformation
Write-Host "`n[*] GPO manifest saved: $manifestPath" -ForegroundColor Green

# ============================================================================
# SUMMARY
# ============================================================================
Write-Host ""
# ============================================================================
# OU LINKING - stop workstation policy applying to the domain controller
# ============================================================================
# Everything used to be linked at the domain root, so UAC, WDigest, cached
# logons and RDP settings all applied to the DC, which no real estate looks
# like. Protocol-level findings deliberately STAY at the root, because LDAP
# signing, SMB signing and the account policy are most interesting precisely
# because they reach the domain controller.
#
# Tier 2 holds workstations and Tier 1 holds servers (see CreateComputers.ps1).

if (-not $SkipLinking) {
    Write-Host "`n[*] Re-linking policies to tiered OUs..." -ForegroundColor Cyan

    $WorkstationOU = "OU=Tier 2,$DomainDN"
    $ServerOU      = "OU=Tier 1,$DomainDN"

    $WorkstationPolicies = @(
        "APP-Compatibility-UAC", "SEC-Authentication-Legacy", "SEC-NTLM-Compatibility",
        "APP-Antivirus-Exclusions", "IT-PowerShell-Config", "IT-OfflineLogon-Policy",
        "IT-RemoteAccess-Standard", "IT-MediaPolicy-Standard", "SEC-CredentialProtection-Config",
        "IT-LocalAdmin-Deploy", "Corp-Desktop-Policy", "Corp-Workstation-LocalAdmins",
        "Corp-Software-Install", "IT-Audit-Baseline", "IT-EventLog-Retention"
    )
    $ServerPolicies = @(
        "IT-WinRM-Management", "IT-Maintenance-Tasks", "NET-Firewall-Exceptions"
    )
    # Left at the domain root on purpose - these matter most ON the DC.
    $DomainWidePolicies = @(
        "IT-PasswordPolicy-Standard", "NET-LDAP-Compatibility",
        "NET-SMBPerformance-Tuning", "NET-AnonymousAccess-Legacy", "NET-NameResolution-Compat"
    )

    foreach ($pair in @(@{ OU = $WorkstationOU; List = $WorkstationPolicies },
                        @{ OU = $ServerOU;      List = $ServerPolicies })) {
        if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$($pair.OU)'" -ErrorAction Stop)) {
            throw "Tiered OU '$($pair.OU)' not found - cannot move $($pair.List -join ', ') off the domain root. It should have been created by AD_OU_CreateStructure\CreateOUStructure.ps1."
        }
        foreach ($name in $pair.List) {
            # Every policy in these lists is created above; a missing one is a bug.
            if (-not (Get-BBGPOByName -Name $name)) {
                throw "GPO '$name' (listed for re-linking to $($pair.OU)) does not exist - it should have been created earlier in this script."
            }
            Add-BBGPLink -GPOName $name -Target $pair.OU
            if (Test-BBGPLink -GPOName $name -Target $DomainDN) {
                try {
                    Remove-GPLink -Name $name -Target $DomainDN -ErrorAction Stop | Out-Null
                } catch {
                    throw "Remove-GPLink failed unlinking '$name' from the domain root '$DomainDN': $($_.Exception.Message)"
                }
            }
            Write-Host "    -> $name linked to $($pair.OU)" -ForegroundColor Gray
        }
    }
    Write-Host "    Domain root retains: $($DomainWidePolicies -join ', ')" -ForegroundColor Gray
}

Write-Host ("=" * 80) -ForegroundColor Yellow
Write-Host "  BADDERBLOOD GPO COMPANION - DEPLOYMENT COMPLETE" -ForegroundColor Green
Write-Host ("=" * 80) -ForegroundColor Yellow
Write-Host ""
Write-Host "  GPOs Created: $($CreatedGPOs.Count)" -ForegroundColor White
Write-Host "  Domain Links: $(if($SkipLinking){'SKIPPED'}else{'YES - protocol/account policies at domain root, workstation/server policies on Tier 2/Tier 1 OUs'})" -ForegroundColor White
Write-Host ""
Write-Host "  SEVERITY BREAKDOWN:" -ForegroundColor White
Write-Host "    CRITICAL: $(($CreatedGPOs | Where-Object Severity -eq 'CRITICAL').Count)" -ForegroundColor Red
Write-Host "    HIGH:     $(($CreatedGPOs | Where-Object Severity -eq 'HIGH').Count)" -ForegroundColor DarkYellow
Write-Host "    MEDIUM:   $(($CreatedGPOs | Where-Object Severity -eq 'MEDIUM').Count)" -ForegroundColor Yellow
Write-Host ""
Write-Host "  Run BadderBloodAnswerKey.ps1 -IncludeGPOAnalysis to add these to the answer key." -ForegroundColor Cyan
Write-Host "  Or run BadderBloodGPO_AnswerKey.ps1 for a standalone GPO audit." -ForegroundColor Cyan
Write-Host ("=" * 80) -ForegroundColor Yellow
