# Runs INSIDE DC01 over SSH (stage simulator-vm), before the simulator VM is created. Points the
# DC-side simulator configuration at the shared lab network, where the simulator VM lives:
#   - C:\Simulator\credentials.json: every hosts.<role>.ip becomes the DC's lab address (the simulator
#     stage ran before the lab network existed and wrote the QEMU user-mode address, which only
#     exists inside DC01's own NAT)
#   - hMailServer relay range 'LabSubnet' = the lab subnet, priority 20 (above the built-in 'Internet'
#     range, or the lab's intended open relay never takes effect)
#   - Windows Firewall: inbound SMTP 25/587 (hMailServer has no rule of its own)
#   - the helpdesk team (members of the account-unlock delegation on OU=People) staffed, the helpdesk
#     app crediting the authenticated user, old 'AutoResolve_Bot' tickets credited to helpdesk staff
#   - home folders: each user may modify their own
# Brings builds from before these source fixes up to date; on new builds most steps find nothing to do.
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

    # ---- The helpdesk team does the unlocking, not a Black Team account ----------------------------
    # Invoke-HelpdeskAutoResolve.ps1 works as a member of whatever group holds the account-unlock
    # delegation (WriteProperty lockoutTime) on OU=People - BadderBlood's helpdesk group. Builds from
    # before GenerateRandomPermissions.ps1 staffed that group left it empty; give it the helpdesk staff.
    # BlackTeam_Scorebot never needs to unlock: an unlock ACE for it (earlier builds) is removed.
    Import-Module ActiveDirectory
    $domainDn = (Get-ADDomain).DistinguishedName
    $schemaNc = (Get-ADRootDSE).schemaNamingContext
    $attrGuid = [guid](Get-ADObject -SearchBase $schemaNc -LDAPFilter '(lDAPDisplayName=lockoutTime)' -Properties schemaIDGUID).schemaIDGUID
    $sbSid = (Get-ADUser -Identity 'BlackTeam_Scorebot').SID
    $root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$domainDn")
    $sbAces = @($root.psbase.ObjectSecurity.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $sbSid })
    if ($sbAces.Count -gt 0) {
        $root.psbase.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
        foreach ($a in $sbAces) { [void]$root.psbase.ObjectSecurity.RemoveAccessRuleSpecific($a) }
        $root.psbase.CommitChanges()
        Write-Step "removed $($sbAces.Count) ACE(s) for BlackTeam_Scorebot from $domainDn (it no longer unlocks accounts)"
    }

    $people = "OU=People,$domainDn"
    $ou = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$people")
    $unlockSids = @($ou.psbase.ObjectSecurity.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.ObjectType -eq $attrGuid -and ($_.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty) } |
        ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique)
    $unlockGroups = @($unlockSids | ForEach-Object { Get-ADObject -LDAPFilter "(&(objectClass=group)(objectSid=$_))" } | Where-Object { $_ -and $_.Name -notlike 'BlackTeam*' })
    if ($unlockGroups.Count -eq 0) { throw "No group holds the account-unlock delegation (WriteProperty lockoutTime) on $people - BadderBlood's GenerateRandomPermissions.ps1 scenario 1 creates it." }
    $staff = @(Get-ADUser -Filter { Enabled -eq $true } -Properties Title | Where-Object { $_.Title -in 'Helpdesk Analyst', 'Desktop Support Technician', 'Service Desk Supervisor', 'Service Desk Lead' })
    if ($staff.Count -eq 0) { throw 'No enabled helpdesk staff (Helpdesk Analyst / Desktop Support Technician / Service Desk Supervisor / Service Desk Lead) in AD.' }
    foreach ($g in $unlockGroups) {
        $have = @(Get-ADGroupMember -Identity $g.DistinguishedName -Recursive | ForEach-Object { $_.SamAccountName })
        $add = @($staff | Where-Object { $have -notcontains $_.SamAccountName })
        if ($add.Count -gt 0) { Add-ADGroupMember -Identity $g.DistinguishedName -Members $add }
        Write-Step "helpdesk team '$($g.Name)' (account-unlock delegation on OU=People): $($have.Count + $add.Count) members ($($add.Count) helpdesk staff added)"
    }

    # ---- Helpdesk app: credit the person who did it ------------------------------------------------
    # Builds from before Deploy-HelpdeskSystem.ps1 recorded the authenticated user took the resolver's
    # name from the request (hardcoded 'BluTeam_ITStaff' in the UI, 'AutoResolve_Bot' from the
    # simulator) and seeded history as 'AutoResolve_Bot'. Patch the deployed files the same way the
    # source now generates them, and credit the old bot rows to helpdesk staff.
    $hdBase = 'C:\inetpub\SpringfieldBoxFactory\apps\helpdesk'
    $resolveAspx = Join-Path $hdBase 'api\resolve.aspx'
    $indexHtml = Join-Path $hdBase 'index.html'
    foreach ($f in $resolveAspx, $indexHtml) { if (-not (Test-Path -LiteralPath $f)) { throw "Helpdesk app file $f is missing (Deploy-HelpdeskSystem.ps1, Phase 3)." } }
    $t = [IO.File]::ReadAllText($resolveAspx)
    $old = 'string resolvedBy  = ExtractJson(body, "resolvedBy") ?? "BluTeam_ITStaff";'
    if ($t.Contains($old)) {
        $t = $t.Replace($old, '')
        $anchor = 'string status      = ExtractJson(body, "status")     ?? "Resolved";'
        if (-not $t.Contains($anchor)) { throw "resolve.aspx has no '$anchor' line to patch after." }
        $t = $t.Replace($anchor, $anchor + "`r`n            // Who did it is the authenticated Windows user (the app allows no anonymous access);`r`n            // a name in the request only says which queue an Assigned ticket goes to.`r`n            string actor = Context.User.Identity.Name;`r`n            if (actor.Contains(""\\"")) actor = actor.Substring(actor.IndexOf('\\') + 1);`r`n            string resolvedBy = status == ""Assigned"" ? (ExtractJson(body, ""assignTo"") ?? ExtractJson(body, ""resolvedBy"") ?? actor) : actor;")
        [IO.File]::WriteAllText($resolveAspx, $t, (New-Object System.Text.UTF8Encoding($true)))
        Write-Step 'helpdesk resolve.aspx: the resolver is now the authenticated user'
    }
    if (-not ([IO.File]::ReadAllText($resolveAspx)).Contains('string actor = Context.User.Identity.Name;')) { throw "resolve.aspx was not patched (unexpected content)." }
    $h = [IO.File]::ReadAllText($indexHtml)
    if ($h.Contains("resolvedBy: 'BluTeam_ITStaff', ")) {
        [IO.File]::WriteAllText($indexHtml, $h.Replace("resolvedBy: 'BluTeam_ITStaff', ", ''), (New-Object System.Text.UTF8Encoding($true)))
        Write-Step "helpdesk index.html: no longer sends the hardcoded 'BluTeam_ITStaff'"
    }
    $values = ($staff | ForEach-Object { "(N'$($_.SamAccountName.Replace("'", "''"))')" }) -join ','
    $sql = @"
DECLARE @staff TABLE (i INT IDENTITY(0,1), sam NVARCHAR(50));
INSERT INTO @staff (sam) VALUES $values;
DECLARE @n INT = (SELECT COUNT(*) FROM @staff);
UPDATE t SET ResolvedBy = s.sam FROM Tickets t JOIN @staff s ON s.i = ABS(CHECKSUM(t.TicketID, t.UserSam)) % @n WHERE t.ResolvedBy IN ('AutoResolve_Bot', 'BluTeam_ITStaff');
UPDATE h SET PerformedBy = t.ResolvedBy FROM TicketHistory h JOIN Tickets t ON t.TicketID = h.TicketID WHERE h.PerformedBy IN ('AutoResolve_Bot', 'BluTeam_ITStaff') AND h.Action = 'Resolved';
SELECT COUNT(*) FROM Tickets WHERE ResolvedBy IN ('AutoResolve_Bot', 'BluTeam_ITStaff');
"@
    # BADSQL is 'Automatic (Delayed Start)', the SQL Server Express default, and this stage starts right
    # after DC01 boots: about two minutes before the instance would start on its own. Start it, then
    # retry the connection while it comes up (Pooling=false: a pooled connection keeps handing back
    # the cached error of a failed attempt for a while).
    $sqlSvc = Get-Service -Name 'MSSQL$BADSQL'
    if ($sqlSvc.Status -ne 'Running') {
        Write-Step "SQL Server (BADSQL) is $($sqlSvc.Status) (delayed start after boot) - starting it now"
        if ($sqlSvc.Status -eq 'Stopped') { Start-Service -Name 'MSSQL$BADSQL' }
        $sqlSvc.WaitForStatus('Running', [TimeSpan]::FromMinutes(3))
    }
    $c = New-Object System.Data.SqlClient.SqlConnection('Server=localhost\BADSQL;Database=ITDeskDB;Integrated Security=SSPI;Connection Timeout=10;Pooling=false')
    try {
        for ($try = 1; ; $try++) {
            try { $c.Open(); break } catch {
                if ($try -ge 12) { throw "SQL Server localhost\BADSQL is running but still refuses connections after 2 min: $($_.Exception.Message)" }
                Start-Sleep -Seconds 10
            }
        }
        $cmd = $c.CreateCommand(); $cmd.CommandText = $sql; $left = [int]$cmd.ExecuteScalar()
    } finally { $c.Dispose() }
    if ($left -ne 0) { throw "$left ticket(s) still credited to a bot name after the update." }
    Write-Step 'helpdesk ticket history: bot-credited tickets now credited to helpdesk staff'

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
