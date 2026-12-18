# ============================================================================
# AK_OrgChart.ps1 - draw.io org chart generation
# ============================================================================
# Both the implementation AND a standalone tool.
#
#   Dot-sourced  (. .\AK_OrgChart.ps1)   defines New-AKOrgChart and stops.
#                                         This is what BadderBloodAnswerKey.ps1
#                                         does; it then passes the $AllUsers it
#                                         has already fetched, so the directory
#                                         is never queried twice.
#
#   Invoked      (.\AK_OrgChart.ps1 ...)  queries AD itself and writes a chart,
#                                         with the same options the old
#                                         Generate-OrgChart.ps1 took.
#
# New-AKOrgChart itself touches Active Directory nowhere - it takes users as
# data - so it can run against a live domain, a cached export, or a fixture.
#
# EXAMPLES
#   .\AK_OrgChart.ps1
#   .\AK_OrgChart.ps1 -Department PRD -OutputFile C:\Temp\production.drawio
#   .\AK_OrgChart.ps1 -CompanyName "Acme Corp" -MaxDepth 4 -SkipOrphans
# ============================================================================

param(
    # Where to write the chart. Only used when this script is invoked directly.
    [string]$OutputFile = "",

    # Limit to one department code (PRD, WHS, QUA, SAF, ENG, CSV, ...).
    [string]$Department = "",

    # Title to treat as the top of the tree.
    [string]$RootTitle = "Chief Executive Officer",

    # Maximum depth to render. 0 means no limit.
    [int]$MaxDepth = 0,

    # Company name shown in the chart header.
    [string]$CompanyName = "Springfield Box Factory",

    # Leave out users with no manager and no reports.
    [switch]$SkipOrphans
)

function New-AKOrgChart {
    <#
    .SYNOPSIS
        Builds a draw.io org chart from a set of AD user objects.
    .PARAMETER Users
        Enabled users WITH their manager chain. Must carry at least
        SamAccountName, DisplayName, Title, Department, departmentNumber,
        Manager, DistinguishedName, GivenName and Surname.
    .OUTPUTS
        The path of the file written. Throws if the chart cannot be built
        (no users, no root user, empty department, missing jobtitles.csv,
        titles missing from jobtitles.csv, dangling manager references).
    #>
    param(
        [Parameter(Mandatory)]
        [object[]]$Users,

        [Parameter(Mandatory)]
        [string]$OutputFile,

        [string]$Department  = "",
        [string]$RootTitle   = "Chief Executive Officer",
        [int]$MaxDepth       = 0,
        [string]$CompanyName = "Springfield Box Factory",
        [switch]$SkipOrphans
    )

    if (-not $Users -or $Users.Count -eq 0) {
        throw "New-AKOrgChart: no users were supplied (-Users is empty), so no chart can be written to '$OutputFile'. Check the Get-ADUser query that produced the user list."
    }

    # The ported body refers to $allUsers throughout.
    $allUsers = $Users

    # -----------------------------------------------------------------------
    # 2. Build DN lookup from ALL users
    # -----------------------------------------------------------------------
    $dnMap = @{}
    foreach ($u in $allUsers) { $dnMap[$u.DistinguishedName] = $u }

    # Determine the display set (filtered by dept if requested)
    if ($Department) {
        $displayUsers = @($allUsers | Where-Object { $_.departmentNumber -eq $Department })
        if ($displayUsers.Count -eq 0) {
            throw "New-AKOrgChart: no users have departmentNumber '$Department' (searched $($allUsers.Count) users). Check the -Department code against AD_Departments.csv and the departmentNumber attribute set by CreateUsers.ps1."
        }
        Write-Host "[*] Filtered to $($displayUsers.Count) users in department '$Department'." -ForegroundColor Cyan
    } else {
        $displayUsers = $allUsers
    }

    # -----------------------------------------------------------------------
    # 3. Build parent -> children map (from ALL users so chains are complete)
    # -----------------------------------------------------------------------
    $childMap = @{}   # managerDN -> [childDN, ...]

    # A Manager DN that is not among the supplied users would silently cut that
    # person (and everyone under them) out of the chart. Collect and fail.
    $danglingManagers = [System.Collections.Generic.List[string]]::new()
    foreach ($u in $allUsers) {
        if ([string]::IsNullOrEmpty($u.Manager)) { continue }
        if (-not $dnMap.ContainsKey($u.Manager)) {
            $danglingManagers.Add("$($u.SamAccountName) -> $($u.Manager)")
        }
    }
    if ($danglingManagers.Count -gt 0) {
        throw ("New-AKOrgChart: $($danglingManagers.Count) user(s) have a Manager DN that is not in the supplied user set, so their reporting chain cannot be drawn. " +
            "Either the manager object is missing/disabled or the user list was filtered too narrowly. First entries: " +
            (($danglingManagers | Select-Object -First 10) -join '; '))
    }

    foreach ($u in $allUsers) {
        if ([string]::IsNullOrEmpty($u.Manager)) { continue }
        if (-not $childMap.ContainsKey($u.Manager)) { $childMap[$u.Manager] = [System.Collections.Generic.List[string]]::new() }
        $childMap[$u.Manager].Add($u.DistinguishedName)
    }

    Write-Host "[*] Built child map: $($childMap.Count) managers have direct reports." -ForegroundColor Cyan

    # -----------------------------------------------------------------------
    # 4. Find the root user
    # -----------------------------------------------------------------------
    # Search by RootTitle across all users (not just filtered set)
    $rootCandidates = @($allUsers | Where-Object { $_.Title -eq $RootTitle })

    if ($rootCandidates.Count -eq 0) {
        throw ("New-AKOrgChart: no user has Title '$RootTitle' (searched $($allUsers.Count) users). The chart needs exactly one root. " +
            "Check that CreateUsers.ps1 created the '$RootTitle' account and that its Title attribute is set, or pass -RootTitle with the correct title.")
    }
    if ($rootCandidates.Count -gt 1) {
        throw ("New-AKOrgChart: $($rootCandidates.Count) users have Title '$RootTitle' ($((($rootCandidates | ForEach-Object { $_.SamAccountName }) -join ', '))). " +
            "The chart needs exactly one root - fix the duplicate titles in AD.")
    }
    $rootUser = $rootCandidates[0]
    if (-not $childMap.ContainsKey($rootUser.DistinguishedName)) {
        throw ("New-AKOrgChart: root user '$($rootUser.SamAccountName)' ($RootTitle) has no direct reports, so the chart would be a single node. " +
            "Manager relationships are not set - check Fix-ManagerRelationships.ps1 output.")
    }

    # -----------------------------------------------------------------------
    # 5. Iterative BFS to collect nodes to render
    # -----------------------------------------------------------------------
    $nodesToRender  = [System.Collections.Generic.HashSet[string]]::new()
    $edgesToRender  = [System.Collections.Generic.List[object]]::new()
    $levelMap       = @{}   # DN -> depth

    # Build display set as a HashSet for fast membership checks
    $displayDNs = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($u in $displayUsers) { $displayDNs.Add($u.DistinguishedName) | Out-Null }

    if ($rootUser) {
        $bfsQueue = [System.Collections.Generic.Queue[object]]::new()
        $bfsQueue.Enqueue([PSCustomObject]@{ DN = $rootUser.DistinguishedName; Depth = 0 })
        $levelMap[$rootUser.DistinguishedName] = 0
        $nodesToRender.Add($rootUser.DistinguishedName) | Out-Null

        # Walk the WHOLE tree first. Filtering during the descent was the old
        # behaviour and it could not work: the CEO is not in any one
        # department, so the very first hop failed the test and the traversal
        # stopped, leaving a single-node chart. Department scoping is a
        # pruning problem, not a traversal problem.
        while ($bfsQueue.Count -gt 0) {
            $item = $bfsQueue.Dequeue()
            if ($MaxDepth -gt 0 -and $item.Depth -ge $MaxDepth) { continue }

            if ($childMap.ContainsKey($item.DN)) {
                foreach ($childDN in $childMap[$item.DN]) {
                    if (-not $nodesToRender.Contains($childDN)) {
                        $nodesToRender.Add($childDN) | Out-Null
                        $levelMap[$childDN] = $item.Depth + 1
                        $bfsQueue.Enqueue([PSCustomObject]@{ DN = $childDN; Depth = $item.Depth + 1 })
                    }
                    $edgesToRender.Add([PSCustomObject]@{ From = $item.DN; To = $childDN })
                }
            }
        }

        # Now prune to the department, keeping every ancestor so the retained
        # people stay connected to the root instead of floating.
        if ($Department) {
            $keep = [System.Collections.Generic.HashSet[string]]::new()
            $reachableMembers = @($displayDNs | Where-Object { $nodesToRender.Contains($_) })
            if ($reachableMembers.Count -eq 0) {
                throw ("New-AKOrgChart: none of the $($displayDNs.Count) users in department '$Department' are reachable from root '$($rootUser.SamAccountName)' through Manager links" +
                    $(if ($MaxDepth -gt 0) { " within -MaxDepth $MaxDepth" } else { "" }) +
                    ". The department chart would contain only the root. Check the Manager attribute on that department's users (Fix-ManagerRelationships.ps1).")
            }
            foreach ($dn in $displayDNs) {
                if (-not $nodesToRender.Contains($dn)) { continue }
                $cursor = $dn
                $guard  = 0
                while ($cursor -and $guard -lt 32) {
                    if (-not $keep.Add($cursor)) { break }   # ancestors already walked
                    $node = $dnMap[$cursor]
                    if (-not $node -or [string]::IsNullOrEmpty($node.Manager)) { break }
                    $cursor = $node.Manager
                    $guard++
                }
            }
            # The root anchors the chart even when it is outside the department.
            $keep.Add($rootUser.DistinguishedName) | Out-Null

            $dropped = @($nodesToRender | Where-Object { -not $keep.Contains($_) })
            foreach ($dn in $dropped) { $nodesToRender.Remove($dn) | Out-Null }

            $keptEdges = [System.Collections.Generic.List[object]]::new()
            foreach ($e in $edgesToRender) {
                if ($keep.Contains($e.From) -and $keep.Contains($e.To)) { $keptEdges.Add($e) }
            }
            $edgesToRender = $keptEdges

            Write-Host "[*] Department '$Department': kept $($nodesToRender.Count) nodes (members plus their management chain)." -ForegroundColor Cyan
        }
    }

    # Optionally drop orphan ICs (no manager, no reports) to reduce noise
    if ($SkipOrphans) {
        $toRemove = $nodesToRender | Where-Object {
            $dn = $_
            $noParentEdge = -not ($edgesToRender | Where-Object { $_.To -eq $dn })
            $noChildEdge  = -not ($edgesToRender | Where-Object { $_.From -eq $dn })
            $noParentEdge -and $noChildEdge
        }
        foreach ($dn in @($toRemove)) { $nodesToRender.Remove($dn) | Out-Null }
    }

    Write-Host "[*] Chart will contain $($nodesToRender.Count) nodes and $($edgesToRender.Count) edges." -ForegroundColor Cyan

    # -----------------------------------------------------------------------
    # 6. Load title level map BEFORE layout (needed for positioning)
    # -----------------------------------------------------------------------
    $titleLevelMap = @{}
    # This module lives in content\AnswerKey_Sections, so AD_Data is two levels
    # up and across. That resolves to the repo copy in development and to
    # C:\BadderBlood\AD_Data on a deployed box (C:\content\AnswerKey_Sections\..\..).
    $jtPath = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\..\BadderBlood\AD_Data\jobtitles.csv"))
    if (-not (Test-Path -LiteralPath $jtPath -PathType Leaf)) {
        throw "New-AKOrgChart: jobtitles.csv not found at '$jtPath' (resolved from $PSScriptRoot). The chart colours nodes by title level from that file. Copy BadderBlood\AD_Data next to the content folder."
    }
    Import-Csv -LiteralPath $jtPath -ErrorAction Stop | ForEach-Object {
        if ([string]::IsNullOrWhiteSpace($_.Title) -or $_.Level -notmatch '^\d+$') {
            throw "New-AKOrgChart: bad row in '$jtPath': Title='$($_.Title)' Level='$($_.Level)'. Every row needs a Title and an integer Level."
        }
        $titleLevelMap[$_.Title] = [int]$_.Level
    }
    if ($titleLevelMap.Count -eq 0) {
        throw "New-AKOrgChart: '$jtPath' contains no job title rows."
    }
    Write-Host "[*] Loaded $($titleLevelMap.Count) job title levels from jobtitles.csv" -ForegroundColor Cyan

    # Every rendered node must have a title that jobtitles.csv knows; otherwise
    # its colour would be guessed.
    $unknownTitles = @($nodesToRender | ForEach-Object { $dnMap[$_] } |
        Where-Object { -not $titleLevelMap.ContainsKey([string]$_.Title) } |
        ForEach-Object { "$($_.SamAccountName) (Title='$($_.Title)')" })
    if ($unknownTitles.Count -gt 0) {
        throw ("New-AKOrgChart: $($unknownTitles.Count) user(s) in the chart have a Title not listed in '$jtPath'. First entries: " +
            (($unknownTitles | Select-Object -First 10) -join '; '))
    }

    # -----------------------------------------------------------------------
    # 7. Assign draw.io cell IDs and compute layout positions
    # -----------------------------------------------------------------------
    # Node dimensions and spacing
    $nodeW = 180
    $nodeH = 70
    $hGap  = 15          # Horizontal gap between sibling nodes
    $vGap  = 120         # Vertical gap between levels

    # Position map
    $posMap = @{}
    $idMap  = @{}
    $cellId = 2

    # Build parent->children map for layout
    $childrenMap = @{}
    foreach ($edge in $edgesToRender) {
        if (-not $childrenMap.ContainsKey($edge.From)) {
            $childrenMap[$edge.From] = [System.Collections.Generic.List[string]]::new()
        }
        $childrenMap[$edge.From].Add($edge.To)
    }

    # --- Tree layout: vertical hierarchy like a real org chart ---
    # Key idea: separate children into "managers" (have reports) and "leaf ICs" (no reports).
    # Managers are laid out horizontally as subtrees (they need width for their own subtrees).
    # Leaf ICs are stacked vertically in a single column to the right of their manager,
    # keeping the chart TALL not wide.

    $maxLeafCols = 4   # Max columns for leaf IC block under a manager
    $widthCache  = @{}
    $heightCache = @{}

    # Separate a node's children into managers (have subtrees) and leaves (no subtrees)
    function Get-ChildGroups {
        param([string]$dn)
        $managers = [System.Collections.Generic.List[string]]::new()
        $leaves   = [System.Collections.Generic.List[string]]::new()
        if ($childrenMap.ContainsKey($dn)) {
            foreach ($child in $childrenMap[$dn]) {
                if ($childrenMap.ContainsKey($child)) {
                    $managers.Add($child)
                } else {
                    $leaves.Add($child)
                }
            }
        }
        return @{ Managers = $managers; Leaves = $leaves }
    }

    # Width of a subtree
    function Get-SubtreeWidth {
        param([string]$dn)
        if ($widthCache.ContainsKey($dn)) { return $widthCache[$dn] }

        if (-not $childrenMap.ContainsKey($dn)) {
            $widthCache[$dn] = $nodeW
            return $nodeW
        }

        $groups = Get-ChildGroups -dn $dn

        # Width needed for manager subtrees side by side
        $mgrWidth = 0
        foreach ($m in $groups.Managers) {
            if ($mgrWidth -gt 0) { $mgrWidth += $hGap }
            $mgrWidth += (Get-SubtreeWidth -dn $m)
        }

        # Width needed for leaf IC block (columns of nodeW)
        $leafCount = $groups.Leaves.Count
        $leafCols  = if ($leafCount -gt 0) { [math]::Min($leafCount, $maxLeafCols) } else { 0 }
        $leafBlockW = if ($leafCols -gt 0) { $leafCols * $nodeW + ($leafCols - 1) * $hGap } else { 0 }

        # Total children width: managers + gap + leaf block, side by side
        $childrenWidth = 0
        if ($mgrWidth -gt 0 -and $leafBlockW -gt 0) {
            $childrenWidth = $mgrWidth + $hGap + $leafBlockW
        } elseif ($mgrWidth -gt 0) {
            $childrenWidth = $mgrWidth
        } else {
            $childrenWidth = $leafBlockW
        }

        $w = [math]::Max($nodeW, $childrenWidth)
        $widthCache[$dn] = $w
        return $w
    }

    # Height of a subtree (needed for proper vertical stacking)
    function Get-SubtreeHeight {
        param([string]$dn)
        if ($heightCache.ContainsKey($dn)) { return $heightCache[$dn] }

        if (-not $childrenMap.ContainsKey($dn)) {
            $heightCache[$dn] = $nodeH
            return $nodeH
        }

        $groups = Get-ChildGroups -dn $dn

        # Height of manager subtrees (take the tallest)
        $maxMgrH = 0
        foreach ($m in $groups.Managers) {
            $mh = Get-SubtreeHeight -dn $m
            $maxMgrH = [math]::Max($maxMgrH, $mh)
        }

        # Height of leaf block
        $leafCount = $groups.Leaves.Count
        $leafRows  = if ($leafCount -gt 0) { [math]::Ceiling($leafCount / $maxLeafCols) } else { 0 }
        $leafBlockH = if ($leafRows -gt 0) { $leafRows * $nodeH + ($leafRows - 1) * $hGap } else { 0 }

        $childH = [math]::Max($maxMgrH, $leafBlockH)
        $h = $nodeH + $vGap + $childH
        $heightCache[$dn] = $h
        return $h
    }

    # Position nodes recursively
    function Set-SubtreePositions {
        param(
            [string]$dn,
            [double]$leftX,
            [double]$y
        )

        $user = $dnMap[$dn]
        if (-not $user) { throw "New-AKOrgChart layout: DN '$dn' is in the render tree but not in the user map." }

        $subtreeW = Get-SubtreeWidth -dn $dn

        # Center this node above its subtree
        $nodeX = $leftX + ($subtreeW / 2) - ($nodeW / 2)
        $posMap[$dn] = [PSCustomObject]@{ X = $nodeX; Y = $y }
        $idMap[$dn] = "node_$script:cellId"
        $script:cellId++

        if (-not $childrenMap.ContainsKey($dn)) { return }

        $groups  = Get-ChildGroups -dn $dn
        $childY  = $y + $nodeH + $vGap

        # Calculate total children width to center under parent
        $mgrWidth = 0
        foreach ($m in $groups.Managers) {
            if ($mgrWidth -gt 0) { $mgrWidth += $hGap }
            $mgrWidth += (Get-SubtreeWidth -dn $m)
        }
        $leafCount = $groups.Leaves.Count
        $leafCols  = if ($leafCount -gt 0) { [math]::Min($leafCount, $maxLeafCols) } else { 0 }
        $leafBlockW = if ($leafCols -gt 0) { $leafCols * $nodeW + ($leafCols - 1) * $hGap } else { 0 }

        $totalChildW = 0
        if ($mgrWidth -gt 0 -and $leafBlockW -gt 0) {
            $totalChildW = $mgrWidth + $hGap + $leafBlockW
        } elseif ($mgrWidth -gt 0) {
            $totalChildW = $mgrWidth
        } else {
            $totalChildW = $leafBlockW
        }

        # Center children block under parent
        $startX = $leftX + ($subtreeW - $totalChildW) / 2

        # Place manager subtrees first
        $currentX = $startX
        foreach ($m in $groups.Managers) {
            $mw = Get-SubtreeWidth -dn $m
            Set-SubtreePositions -dn $m -leftX $currentX -y $childY
            $currentX += $mw + $hGap
        }

        # Place leaf ICs in a block of columns/rows
        if ($leafCount -gt 0) {
            $leafStartX = $currentX
            $leafIndex = 0
            foreach ($leaf in $groups.Leaves) {
                $col = $leafIndex % $maxLeafCols
                $row = [math]::Floor($leafIndex / $maxLeafCols)
                $lx = $leafStartX + $col * ($nodeW + $hGap)
                $ly = $childY + $row * ($nodeH + $hGap)

                $posMap[$leaf] = [PSCustomObject]@{ X = $lx; Y = $ly }
                $idMap[$leaf] = "node_$script:cellId"
                $script:cellId++
                $leafIndex++
            }
        }
    }

    # Start layout from root (a root is guaranteed - section 4 throws without one)
    Get-SubtreeWidth -dn $rootUser.DistinguishedName | Out-Null
    Get-SubtreeHeight -dn $rootUser.DistinguishedName | Out-Null
    Set-SubtreePositions -dn $rootUser.DistinguishedName -leftX 0 -y 0

    # -----------------------------------------------------------------------
    # 8. Color scheme by title level
    # -----------------------------------------------------------------------
    function Get-NodeColor {
        param([string]$Title)
        # Every rendered title was validated against jobtitles.csv above.
        if (-not $titleLevelMap.ContainsKey($Title)) { throw "New-AKOrgChart: title '$Title' has no level in jobtitles.csv." }
        $lv = $titleLevelMap[$Title]
        switch ($lv) {
            1 { return @{ Fill = '#1a237e'; Font = '#ffffff'; Stroke = '#0d1657' } }
            2 { return @{ Fill = '#283593'; Font = '#ffffff'; Stroke = '#1a237e' } }
            3 { return @{ Fill = '#1565c0'; Font = '#ffffff'; Stroke = '#0d47a1' } }
            4 { return @{ Fill = '#1976d2'; Font = '#ffffff'; Stroke = '#1565c0' } }
            5 { return @{ Fill = '#1e88e5'; Font = '#ffffff'; Stroke = '#1976d2' } }
            6 { return @{ Fill = '#42a5f5'; Font = '#000000'; Stroke = '#1e88e5' } }
            7 { return @{ Fill = '#90caf9'; Font = '#000000'; Stroke = '#42a5f5' } }
            default { return @{ Fill = '#e3f2fd'; Font = '#000000'; Stroke = '#90caf9' } }
        }
    }

    # -----------------------------------------------------------------------
    # 9. Build draw.io XML
    # -----------------------------------------------------------------------
    $sb = [System.Text.StringBuilder]::new()

    [void]$sb.AppendLine('<?xml version="1.0" encoding="UTF-8"?>')
    [void]$sb.AppendLine('<mxGraphModel dx="1422" dy="762" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="1169" pageHeight="827" math="0" shadow="0">')
    [void]$sb.AppendLine('  <root>')
    [void]$sb.AppendLine('    <mxCell id="0" />')
    [void]$sb.AppendLine('    <mxCell id="1" parent="0" />')

    # Chart title box
    $titleLabel = [System.Security.SecurityElement]::Escape("$CompanyName - Organization Chart")
    $chartDate  = [System.Security.SecurityElement]::Escape("Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
    [void]$sb.AppendLine("    <mxCell id=""title_box"" value=""&lt;b&gt;$titleLabel&lt;/b&gt;&lt;br/&gt;$chartDate"" style=""text;html=1;strokeColor=none;fillColor=#f5f5f5;align=center;verticalAlign=middle;whiteSpace=wrap;rounded=0;fontSize=14;fontColor=#333333;"" vertex=""1"" parent=""1"">")
    [void]$sb.AppendLine('      <mxGeometry x="-200" y="-80" width="400" height="60" as="geometry" />')
    [void]$sb.AppendLine('    </mxCell>')

    # Nodes
    foreach ($dn in $nodesToRender) {
        $u = $dnMap[$dn]
        if (-not $u) { throw "New-AKOrgChart: DN '$dn' is in the render set but not in the user map." }

        $id  = $idMap[$dn]
        $pos = $posMap[$dn]
        if (-not $pos -or -not $id) { throw "New-AKOrgChart: node '$dn' was never positioned by the tree layout (it is not under root '$($rootUser.SamAccountName)')." }

        if ([string]::IsNullOrWhiteSpace($u.DisplayName)) {
            throw "New-AKOrgChart: user '$($u.SamAccountName)' ($dn) has no DisplayName. Check that the caller fetched -Properties DisplayName and that CreateUsers.ps1 set it."
        }
        $displayName = $u.DisplayName
        $titleText   = if ($u.Title)       { $u.Title }       else { "" }
        $deptText    = if ($u.Department)  { $u.Department }  else { "" }
        $phoneText   = if ($u.OfficePhone) { $u.OfficePhone } else { "" }

        $displayName = [System.Security.SecurityElement]::Escape($displayName)
        $titleText   = [System.Security.SecurityElement]::Escape($titleText)
        $deptText    = [System.Security.SecurityElement]::Escape($deptText)
        $phoneText   = [System.Security.SecurityElement]::Escape($phoneText)

        $colors = Get-NodeColor -Title $u.Title
        $fill   = $colors.Fill
        $font   = $colors.Font
        $stroke = $colors.Stroke

        $label = "&lt;b&gt;$displayName&lt;/b&gt;&lt;br/&gt;$titleText&lt;br/&gt;&lt;font color=&quot;#666666&quot;&gt;$deptText&lt;/font&gt;"
        if ($phoneText) { $label += "&lt;br/&gt;&lt;font color=&quot;#888888&quot;&gt;$phoneText&lt;/font&gt;" }

        $style = "rounded=1;whiteSpace=wrap;html=1;fillColor=$fill;strokeColor=$stroke;fontColor=$font;fontSize=10;verticalAlign=top;"

        [void]$sb.AppendLine("    <mxCell id=""$id"" value=""$label"" style=""$style"" vertex=""1"" parent=""1"">")
        [void]$sb.AppendLine("      <mxGeometry x=""$($pos.X)"" y=""$($pos.Y)"" width=""$nodeW"" height=""$nodeH"" as=""geometry"" />")
        [void]$sb.AppendLine('    </mxCell>')
    }

    # Edges
    $edgeId = $cellId
    foreach ($edge in $edgesToRender) {
        $fromId = $idMap[$edge.From]
        $toId   = $idMap[$edge.To]
        if (-not $fromId -or -not $toId) { throw "New-AKOrgChart: edge '$($edge.From)' -> '$($edge.To)' references a node that was never positioned." }

        $style = "edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;jettySize=auto;exitX=0.5;exitY=1;exitDx=0;exitDy=0;entryX=0.5;entryY=0;entryDx=0;entryDy=0;strokeColor=#666666;"
        [void]$sb.AppendLine("    <mxCell id=""edge_$edgeId"" style=""$style"" edge=""1"" source=""$fromId"" target=""$toId"" parent=""1"">")
        [void]$sb.AppendLine('      <mxGeometry relative="1" as="geometry" />')
        [void]$sb.AppendLine('    </mxCell>')
        $edgeId++
    }

    [void]$sb.AppendLine('  </root>')
    [void]$sb.AppendLine('</mxGraphModel>')

    # -----------------------------------------------------------------------
    # 10. Write output file
    # -----------------------------------------------------------------------
    $outPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile)
    [System.IO.File]::WriteAllText($outPath, $sb.ToString(), [System.Text.Encoding]::UTF8)

    Write-Host "[+] Org chart written to: $outPath" -ForegroundColor Green
    Write-Host "[+] Open it at https://app.diagrams.net or in draw.io Desktop (File > Open)" -ForegroundColor Green
    Write-Host "    Nodes: $($nodesToRender.Count)  |  Edges: $($edgesToRender.Count)" -ForegroundColor Gray
    return $outPath
}


# ============================================================================
# STANDALONE ENTRY POINT
# ============================================================================
# Runs only when this file is INVOKED. When the answer key dot-sources it,
# $MyInvocation.InvocationName is '.' and everything below is skipped, so the
# script is safe to source as a plain function library.
# ============================================================================

if ($MyInvocation.InvocationName -ne '.') {

    $ErrorActionPreference = 'Stop'

    if (-not $OutputFile) {
        $suffix = if ($Department) { "_$Department" } else { "_Company" }
        $OutputFile = ".\OrgChart${suffix}_$(Get-Date -Format 'yyyyMMdd_HHmmss').drawio"
    }

    try {
        $domain = Get-ADDomain -ErrorAction Stop
        $setDC  = $domain.PDCEmulator
    } catch {
        Write-Host "[!] Get-ADDomain failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "[!] Cannot connect to AD. Run this on a domain-joined machine with RSAT installed." -ForegroundColor Red
        exit 1
    }

    Write-Host "[*] Querying AD users from $setDC ..." -ForegroundColor Cyan

    # Always pull ALL users (enabled and disabled), even when filtering by
    # department, so the management chain above a filtered person never
    # dangles. New-AKOrgChart throws on a Manager DN outside the supplied set,
    # and this matches what BadderBloodAnswerKey.ps1 passes in.
    $adProps = @('SamAccountName','DisplayName','Title','Department','departmentNumber',
                 'Manager','DistinguishedName','GivenName','Surname','Enabled','OfficePhone','Office')

    $allADUsers = @(Get-ADUser -Filter * -Properties $adProps -Server $setDC -ErrorAction Stop)
    Write-Host "[*] Found $($allADUsers.Count) total users." -ForegroundColor Cyan

    New-AKOrgChart -Users $allADUsers -OutputFile $OutputFile -Department $Department `
        -RootTitle $RootTitle -MaxDepth $MaxDepth -CompanyName $CompanyName -SkipOrphans:$SkipOrphans
}
