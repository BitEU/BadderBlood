# Runs INSIDE DC01 over SSH (stage simulator-vm), before the simulator VM is created. Points the
# DC-side simulator configuration at the shared lab network, where the simulator VM lives:
#   - C:\Simulator\credentials.json: every hosts.<role>.ip becomes the DC's lab address (the simulator
#     stage ran before the lab network existed and wrote the QEMU user-mode address, which only
#     exists inside DC01's own NAT)
#   - hMailServer relay range 'LabSubnet' = the lab subnet, priority 20 (above the built-in 'Internet'
#     range, or the lab's intended open relay never takes effect)
#   - Windows Firewall: inbound SMTP 25/587 (hMailServer has no rule of its own)
# Idempotent. Exit 0 = success; anything else = failure.
param(
    [Parameter(Mandatory = $true)][string]$DcLabIp,
    [Parameter(Mandatory = $true)][string]$LabSubnet,       # a.b.c.d/N
    [string]$CredentialFile = 'C:\Simulator\credentials.json',
    [string]$PasswordCsv = 'C:\Simulator\all_user_passwords.csv',
    [string]$HMailAdminPassword = 'MyP@ssw0rd123!'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Write-Step([string]$Message) { Write-Output "[simprep] $Message" }

try {
    if (-not (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -eq $DcLabIp })) {
        throw "$DcLabIp is not assigned to this DC (run the labnet stage first)."
    }

    # ---- credentials.json hosts block ------------------------------------------------------------
    foreach ($f in $CredentialFile, $PasswordCsv) { if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "$f is missing (the simulator stage creates it)." } }
    $creds = Get-Content -LiteralPath $CredentialFile -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not $creds.hosts) { throw "$CredentialFile has no 'hosts' block (re-run the simulator stage)." }
    $changed = @()
    foreach ($role in 'dc', 'iis', 'sql', 'smb', 'smtp') {
        if (-not $creds.hosts.$role) { throw "$CredentialFile has no hosts.$role entry." }
        if ($creds.hosts.$role.ip -ne $DcLabIp) { $changed += "$role $($creds.hosts.$role.ip) -> $DcLabIp"; $creds.hosts.$role.ip = $DcLabIp }
    }
    if ($changed.Count -gt 0) {
        [IO.File]::WriteAllText($CredentialFile, ($creds | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))
        Write-Step "credentials.json hosts: $($changed -join ', ')"
    } else { Write-Step "credentials.json hosts already point at $DcLabIp" }
    $check = Get-Content -LiteralPath $CredentialFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $bad = @('dc', 'iis', 'sql', 'smb', 'smtp' | Where-Object { $check.hosts.$_.ip -ne $DcLabIp })
    if ($bad.Count -gt 0) { throw "credentials.json re-read: hosts $($bad -join ', ') do not point at $DcLabIp." }

    # ---- hMailServer relay range -----------------------------------------------------------------
    if ($LabSubnet -notmatch '^(\d{1,3}(\.\d{1,3}){3})/(\d{1,2})$') { throw "-LabSubnet '$LabSubnet' is not a.b.c.d/N." }
    $prefix = [int]$Matches[3]
    $b = ([Net.IPAddress]::Parse($Matches[1])).GetAddressBytes(); [Array]::Reverse($b)
    $ip = [BitConverter]::ToUInt32($b, 0)
    $hostMask = [uint32](([uint64]1 -shl (32 - $prefix)) - 1)
    $net = $ip -band ([uint32]::MaxValue -bxor $hostMask)
    $lo = [BitConverter]::GetBytes([uint32]$net); [Array]::Reverse($lo)
    $hi = [BitConverter]::GetBytes([uint32]($net -bor $hostMask)); [Array]::Reverse($hi)
    $lower = ([Net.IPAddress]::new($lo)).ToString(); $upper = ([Net.IPAddress]::new($hi)).ToString()

    $hms = New-Object -ComObject hMailServer.Application
    if (-not $hms.Authenticate('Administrator', $HMailAdminPassword)) { throw 'hMailServer rejected the Administrator password.' }
    $ranges = $hms.Settings.SecurityRanges
    $range = $null
    for ($i = 0; $i -lt $ranges.Count; $i++) { if ($ranges.Item($i).Name -ieq 'LabSubnet') { $range = $ranges.Item($i) } }
    if (-not $range) {
        # Same settings as Deploy-MailServer.ps1 (Phase 6) creates
        $range = $ranges.Add(); $range.Name = 'LabSubnet'
        $range.AllowDeliveryFromLocalToLocal = $true; $range.AllowDeliveryFromLocalToRemote = $true
        $range.AllowDeliveryFromRemoteToLocal = $true; $range.AllowDeliveryFromRemoteToRemote = $false
        $range.RequireSMTPAuthLocalToExternal = $false; $range.RequireSMTPAuthLocalToLocal = $false
        $range.RequireSMTPAuthExternalToLocal = $false; $range.AllowSMTPConnections = $true
    }
    $was = '{0}-{1} priority {2}' -f $range.LowerIP, $range.UpperIP, $range.Priority
    $range.LowerIP = $lower; $range.UpperIP = $upper; $range.Priority = 20
    $range.Save()
    Write-Step "hMailServer relay range LabSubnet: $was -> $lower-$upper priority 20"

    # ---- Firewall: SMTP --------------------------------------------------------------------------
    foreach ($port in 25, 587) {
        $name = "hMailServer-SMTP-$port"
        if (-not (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -Name $name -DisplayName "hMailServer SMTP (TCP $port-In)" -Direction Inbound -Protocol TCP -LocalPort $port -Action Allow -Profile Any | Out-Null
        }
    }
    Write-Step 'Firewall: inbound TCP 25 and 587 allowed (hMailServer SMTP)'

    # ---- Unlock delegation for the helpdesk auto-resolver ------------------------------------------
    # Invoke-HelpdeskAutoResolve.ps1 clears lockoutTime as BlackTeam_Scorebot from the workgroup
    # simulator VM; without this delegation every unlock is "Access is denied". Same ACE as
    # Deploy-BlackTeamAccounts.ps1 (Phase 1) grants on new builds.
    Import-Module ActiveDirectory
    $domainDn = (Get-ADDomain).DistinguishedName
    $sid = (Get-ADUser -Identity 'BlackTeam_Scorebot').SID
    $schemaNc = (Get-ADRootDSE).schemaNamingContext
    $attrGuid = [guid](Get-ADObject -SearchBase $schemaNc -LDAPFilter '(lDAPDisplayName=lockoutTime)' -Properties schemaIDGUID).schemaIDGUID
    $userGuid = [guid](Get-ADObject -SearchBase $schemaNc -LDAPFilter '(lDAPDisplayName=user)' -Properties schemaIDGUID).schemaIDGUID
    $hasAce = {
        $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$domainDn")
        @($de.psbase.ObjectSecurity.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object {
            $_.IdentityReference -eq $sid -and $_.ObjectType -eq $attrGuid -and $_.InheritedObjectType -eq $userGuid -and
            $_.AccessControlType -eq 'Allow' -and ($_.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty) }).Count -gt 0
    }
    if (-not (& $hasAce)) {
        $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$domainDn")
        $de.psbase.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
        $de.psbase.ObjectSecurity.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, 'WriteProperty', 'Allow', $attrGuid, 'Descendents', $userGuid)))
        $de.psbase.CommitChanges()
        if (-not (& $hasAce)) { throw "The lockoutTime delegation for BlackTeam_Scorebot is not on $domainDn after CommitChanges." }
        Write-Step "BlackTeam_Scorebot may now unlock user accounts (WriteProperty lockoutTime on users, $domainDn)"
    } else { Write-Step 'BlackTeam_Scorebot already may unlock user accounts' }

    # ---- Home folders belong to their users ---------------------------------------------------------
    # Builds from before the BadFS.ps1 fix gave users only the inherited BUILTIN\Users read on their
    # own home folder, so the user-session generator (and the users themselves) could not edit their
    # own files. Same ACE BadFS.ps1 now sets when it creates the folder.
    $usersDir = Join-Path (Get-SmbShare -Name CorpData).Path 'Users'
    $fixed = 0; $ok = 0
    foreach ($dir in @(Get-ChildItem -LiteralPath $usersDir -Directory)) {
        $u = Get-ADUser -Filter "SamAccountName -eq '$($dir.Name)'"
        if (-not $u) { continue }
        $acl = Get-Acl -LiteralPath $dir.FullName
        $has = @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object {
            $_.IdentityReference -eq $u.SID -and $_.AccessControlType -eq 'Allow' -and
            ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Modify) -eq [Security.AccessControl.FileSystemRights]::Modify -and
            ($_.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ObjectInherit) }).Count -gt 0
        if ($has) { $ok++; continue }
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($u.SID, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        Set-Acl -LiteralPath $dir.FullName -AclObject $acl
        $fixed++
    }
    Write-Step "Home folders in ${usersDir}: owner given Modify on $fixed, already had it on $ok"
    Write-Step 'DC side ready for the simulator VM'
    exit 0
} catch {
    Write-Output "[simprep] FAILED: $($_.Exception.Message)"
    Write-Output "[simprep] At: $($_.InvocationInfo.PositionMessage)"
    exit 1
}
