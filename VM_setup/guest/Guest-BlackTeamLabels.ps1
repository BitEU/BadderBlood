# Runs INSIDE a lab VM over SSH (DC01 and the simulator VM, stage simulator-vm). Gives everything that
# exists for lab reasons rather than as Springfield Box Factory infrastructure a BLACKTEAM name, so
# students can tell competition scaffolding from findings (and cannot claim entrapment), and puts the
# firewall rules in the 'BLACKTEAM' group (Get-NetFirewallRule -Group BLACKTEAM). Idempotent: renames
# what still has an old name, leaves what is already labelled.
#   - the management NIC (QEMU user-mode, 10.0.2.x): 'BLACKTEAM-Management'
#   - OpenSSH: firewall rule BLACKTEAM-OpenSSH-Server-In-TCP, scoped to the management NIC (Black Team
#     access is out of band; nothing on the lab network reaches sshd), and the sshd display name
#   - the lab key in administrators_authorized_keys: comment 'BLACKTEAM-lab-management-key'
#   - DC01: the scheduled tasks that simulate supplier deliveries / reorders ('SBF - ...' -> 'BLACKTEAM - ...')
#   - DC01: hMailServer's SMTP rules lose the 'BadderBlood-' name prefix (company infrastructure, no label)
# Exit 0 = success; anything else = failure.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Write-Step([string]$Message) { Write-Output "[blackteam] $Message" }

try {
    # ---- Management NIC ------------------------------------------------------------------------
    $mgmt = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '10.0.2.*' })
    if ($mgmt.Count -ne 1) { throw "Expected one 10.0.2.x (QEMU user-mode management) address, found $($mgmt.Count)." }
    if ($mgmt[0].InterfaceAlias -ne 'BLACKTEAM-Management') {
        Rename-NetAdapter -Name $mgmt[0].InterfaceAlias -NewName 'BLACKTEAM-Management'
        Write-Step "management NIC '$($mgmt[0].InterfaceAlias)' ($($mgmt[0].IPAddress)) -> 'BLACKTEAM-Management'"
    } else { Write-Step 'management NIC already BLACKTEAM-Management' }

    # ---- OpenSSH (Black Team access) -----------------------------------------------------------
    $old = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
    if ($old) { Rename-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -NewName 'BLACKTEAM-OpenSSH-Server-In-TCP' }
    $ssh = Get-NetFirewallRule -Name 'BLACKTEAM-OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
    if (-not $ssh) { throw "No OpenSSH firewall rule (neither OpenSSH-Server-In-TCP nor BLACKTEAM-OpenSSH-Server-In-TCP) - how did this SSH session get in?" }
    Set-NetFirewallRule -Name 'BLACKTEAM-OpenSSH-Server-In-TCP' -NewDisplayName 'BLACKTEAM - OpenSSH Server (lab management, out of scope)' `
        -Description 'Competition infrastructure: Black Team management access over the out-of-band management NIC. Off-limits (Rules of Engagement).' `
        -InterfaceAlias 'BLACKTEAM-Management' -Enabled True
    # -Group on Set-NetFirewallRule selects rules, it does not set the group: set it on the rule object
    $r = Get-NetFirewallRule -Name 'BLACKTEAM-OpenSSH-Server-In-TCP'
    if ($r.Group -ne 'BLACKTEAM') { $r.Group = 'BLACKTEAM'; Set-NetFirewallRule -InputObject $r }
    Set-Service -Name sshd -DisplayName 'BLACKTEAM - OpenSSH SSH Server (lab management)' -Description 'Competition infrastructure: Black Team management access. Off-limits (Rules of Engagement).'
    Write-Step "OpenSSH: firewall rule BLACKTEAM-OpenSSH-Server-In-TCP (only on BLACKTEAM-Management$(if ($old) { ', renamed from OpenSSH-Server-In-TCP' })), sshd display name"

    # ---- Lab key comment -----------------------------------------------------------------------
    $ak = 'C:\ProgramData\ssh\administrators_authorized_keys'
    if (Test-Path -LiteralPath $ak) {
        $lines = @(Get-Content -LiteralPath $ak)
        $new = @($lines | ForEach-Object { if ($_ -match '^(\S+ \S+) badderblood-lab@\S*$') { "$($Matches[1]) BLACKTEAM-lab-management-key" } else { $_ } })
        if (($new -join "`n") -ne ($lines -join "`n")) {
            # Rewriting the content keeps the file's ACL (SYSTEM + Administrators only, which sshd requires); ASCII, no BOM
            [IO.File]::WriteAllText($ak, (($new -join "`n") + "`n"), (New-Object System.Text.ASCIIEncoding))
            Write-Step 'lab key in administrators_authorized_keys: comment -> BLACKTEAM-lab-management-key (was the instructor PC name)'
        } else { Write-Step 'lab key comment already labelled' }
    }

    # ---- DC01: simulation scheduled tasks ------------------------------------------------------
    foreach ($pair in @(@('SBF - Supplier Delivery Simulation', 'BLACKTEAM - Supplier Delivery Simulation'), @('SBF - Inventory Reorder Check', 'BLACKTEAM - Inventory Reorder Check'))) {
        $t = Get-ScheduledTask -TaskPath '\' -TaskName $pair[0] -ErrorAction SilentlyContinue
        if (-not $t) { continue }
        if ($t.Principal.UserId -notin 'SYSTEM', 'NT AUTHORITY\SYSTEM') { throw "Task '$($pair[0])' runs as $($t.Principal.UserId), not SYSTEM: re-registering it would need that account's password." }
        $desc = '<Description>Competition infrastructure (Black Team): simulated business activity. Off-limits (Rules of Engagement).</Description>'
        $xml = (Export-ScheduledTask -TaskPath '\' -TaskName $pair[0]) -replace '<URI>[^<]*</URI>', '' -replace '<Description>[^<]*</Description>', ''
        $xml = $xml -replace '<RegistrationInfo>', "<RegistrationInfo>$desc" -replace '<RegistrationInfo\s*/>', "<RegistrationInfo>$desc</RegistrationInfo>"
        Register-ScheduledTask -TaskPath '\' -TaskName $pair[1] -Xml $xml -User 'SYSTEM' -Force | Out-Null
        if (-not (Get-ScheduledTask -TaskPath '\' -TaskName $pair[1] -ErrorAction SilentlyContinue)) { throw "Task '$($pair[1])' is not registered after Register-ScheduledTask." }
        Unregister-ScheduledTask -TaskPath '\' -TaskName $pair[0] -Confirm:$false
        Write-Step "scheduled task '$($pair[0])' -> '$($pair[1])'"
    }

    # ---- DC01: hMailServer SMTP rules (company infrastructure: plain names) --------------------
    foreach ($port in 25, 587) {
        if (Get-NetFirewallRule -Name "BadderBlood-hMailServer-SMTP-$port" -ErrorAction SilentlyContinue) {
            Rename-NetFirewallRule -Name "BadderBlood-hMailServer-SMTP-$port" -NewName "hMailServer-SMTP-$port"
            Write-Step "firewall rule BadderBlood-hMailServer-SMTP-$port -> hMailServer-SMTP-$port"
        }
    }

    # ---- DC01: the Rules of Engagement students get say what BLACKTEAM means ---------------------
    # Builds from before the label pass generated them without this section (Deploy-BlackTeamAccounts.ps1
    # writes it now).
    $share = Get-SmbShare -Name CorpData -ErrorAction SilentlyContinue
    if ($share) {
        $section = @'

================================================================================
BLACKTEAM INFRASTRUCTURE - OFF-LIMITS
================================================================================

Anything whose name starts with BLACKTEAM is competition infrastructure, not part
of Springfield Box Factory: firewall rules (Get-NetFirewallRule -Group BLACKTEAM),
scheduled tasks, services, the BLACKTEAM-Management network adapter and the
BLACKTEAM-lab-management-key SSH key. It is how the Black Team reaches, scores and
restores your systems. It is not a finding: do not disable, delete, block or
modify it. Everything else is yours to investigate.
'@
        foreach ($roe in @('C:\Simulator\Rules_of_Engagement.txt', (Join-Path $share.Path 'Public_Company_Data\Rules_of_Engagement.txt'))) {
            if (-not (Test-Path -LiteralPath $roe)) { continue }
            $text = [IO.File]::ReadAllText($roe)
            if ($text -notmatch 'BLACKTEAM INFRASTRUCTURE') {
                [IO.File]::WriteAllText($roe, $text.TrimEnd() + "`r`n" + ($section -replace "`r?`n", "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
                Write-Step "Rules of Engagement: BLACKTEAM section added to $roe"
            }
        }
    }

    $fw = @(Get-NetFirewallRule -Group 'BLACKTEAM' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    $tasks = @(Get-ScheduledTask | Where-Object { $_.TaskName -like 'BLACKTEAM*' -or $_.TaskPath -like '\BLACKTEAM\*' } | ForEach-Object { $_.TaskPath + $_.TaskName })
    Write-Step "BLACKTEAM firewall rules: $($fw -join ', '); BLACKTEAM tasks: $(if ($tasks) { $tasks -join ', ' } else { 'none' })"
    exit 0
} catch {
    Write-Output "[blackteam] FAILED: $($_.Exception.Message)"
    Write-Output "[blackteam] At: $($_.InvocationInfo.PositionMessage)"
    exit 1
}
