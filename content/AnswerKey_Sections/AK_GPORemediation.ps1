################################
# AK_GPORemediation.ps1 - GPO Remediation (Fix/Delete insecure GPOs)
# Extracted from Remediate-BadderBloodGPO.ps1
# Dot-sourced by BadderBloodAnswerKey.ps1
################################
function Invoke-AKGPORemediation {
    <#
        .SYNOPSIS
            Remediates GPO misconfigurations deployed by Invoke-BadderBloodGPO.ps1.
        .PARAMETER Apply
            Actually apply fixes. Without this, runs in report-only mode.
        .PARAMETER DeleteInsecureGPOs
            Delete known insecure GPOs entirely instead of reconfiguring.
        .PARAMETER BackupFirst
            Back up all GPOs before making changes (recommended).
        .PARAMETER OutputPath
            Directory for backup and logs.
        .PARAMETER DomainDN
            Domain distinguished name.
        .PARAMETER DomainDNS
            Domain DNS name.
        .OUTPUTS
            PSCustomObject with RemediationLog and FixCount.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [switch]$Apply,
        [switch]$DeleteInsecureGPOs,
        [switch]$BackupFirst,
        [Parameter(Mandatory)]
        [string]$OutputPath,
        [Parameter(Mandatory)]
        [string]$DomainDN,
        [Parameter(Mandatory)]
        [string]$DomainDNS
    )

    try { Import-Module GroupPolicy -ErrorAction Stop }
    catch {
        throw "GPO remediation requested but the GroupPolicy module could not be loaded: $($_.Exception.Message). Install the Group Policy Management RSAT feature, or run the answer key with -IncludeGPORemediation `$false."
    }

    Write-Host @"
===============================================================================
   BadderBlood GPO Remediation
   Mode: $(if($Apply){"APPLY (changes WILL be made)"}else{"REPORT ONLY (dry run)"})
   $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
===============================================================================
"@ -ForegroundColor $(if($Apply){"Red"}else{"Yellow"})

    if ($Apply) {
        Write-Host "`n  WARNING: This script will modify Group Policy Objects!" -ForegroundColor Red
        Write-Host "  Press Ctrl+C within 5 seconds to abort...`n" -ForegroundColor Red
        Start-Sleep -Seconds 5
    }

    # Log all actions
    $logFile = Join-Path $OutputPath "Remediation_Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"
    $logLines = [System.Collections.Generic.List[string]]::new()

    function Write-Log {
        param([string]$Message, [string]$Color = "White", [string]$Level = "INFO")
        $timestamp = Get-Date -Format 'HH:mm:ss'
        $logEntry = "[$timestamp] [$Level] $Message"
        $logLines.Add($logEntry)
        Write-Host "  $Message" -ForegroundColor $Color
    }

    $RemediationLog = [System.Collections.Generic.List[PSObject]]::new()
    $fixCount = 0

    # A remediation step that fails must stop the run: log it, flush what has
    # been done so far to disk (so the operator can see exactly which changes
    # were already made), then throw. Nothing after a failure is attempted.
    function Stop-Remediation {
        param([string]$Message)
        Write-Log "[FAILED] $Message" "Red" "ERROR"
        try {
            $RemediationLog | Export-Csv -Path (Join-Path $OutputPath "Remediation_Actions.csv") -NoTypeInformation -ErrorAction Stop
            $logLines | Out-File -FilePath $logFile -Encoding UTF8 -ErrorAction Stop
        } catch {
            throw "GPO remediation FAILED: $Message (additionally, writing the partial remediation log to '$OutputPath' failed: $($_.Exception.Message))"
        }
        throw "GPO remediation FAILED: $Message. Actions completed before the failure are in '$logFile' and Remediation_Actions.csv."
    }

    function Add-Remediation {
        param(
            [string]$GPOName,
            [string]$Action,
            [string]$Setting,
            [string]$OldValue,
            [string]$NewValue,
            [string]$Status
        )
        $RemediationLog.Add([PSCustomObject]@{
            GPOName  = $GPOName
            Action   = $Action
            Setting  = $Setting
            OldValue = $OldValue
            NewValue = $NewValue
            Status   = $Status
        })
    }

    # ============================================================================
    # BACKUP (if requested)
    # ============================================================================
    if ($BackupFirst -and $Apply) {
        Write-Host "`n[*] Backing up all GPOs..." -ForegroundColor Cyan
        $backupDir = Join-Path $OutputPath "GPO_Backups"
        New-Item -ItemType Directory -Path $backupDir -Force | Out-Null

        $AllGPOs = @(Get-GPO -All -ErrorAction Stop)
        foreach ($gpo in $AllGPOs) {
            try {
                Backup-GPO -Name $gpo.DisplayName -Path $backupDir -ErrorAction Stop | Out-Null
                Write-Log "Backed up: $($gpo.DisplayName)" "Gray"
            } catch {
                # -BackupFirst was requested: never modify GPOs without the backup.
                Stop-Remediation "Backup-GPO '$($gpo.DisplayName)' to '$backupDir' failed (no GPO has been modified yet): $($_.Exception.Message)"
            }
        }
        Write-Log "Backups saved to: $backupDir" "Green"
    }

    # ============================================================================
    # OPTION A: DELETE INSECURE GPOs ENTIRELY
    # ============================================================================
    if ($DeleteInsecureGPOs) {
        Write-Host "`n[*] MODE: Delete all known insecure GPOs" -ForegroundColor Cyan

        # Explicit existence test (not an error-suppressed Get-GPO -Name).
        $existingGPOs = @{}
        foreach ($g in @(Get-GPO -All -ErrorAction Stop)) { $existingGPOs[$g.DisplayName] = $g }

        foreach ($gpoName in $KnownBadGPONames) {
            if (-not $existingGPOs.ContainsKey($gpoName)) {
                # Nothing to delete is a result (e.g. already remediated), but say so.
                Write-Log "[ABSENT] Known insecure GPO '$gpoName' does not exist - nothing to delete" "Gray" "INFO"
                continue
            }
            $gpo = $existingGPOs[$gpoName]

            if ($Apply) {
                try {
                    # Remove-GPO also removes the GPO's links in the domain
                    # (unless -KeepLinks is given).
                    Remove-GPO -Name $gpoName -ErrorAction Stop
                } catch {
                    Stop-Remediation "Remove-GPO '$gpoName' {$($gpo.Id)} failed: $($_.Exception.Message)"
                }
                Write-Log "[DELETED] GPO: $gpoName" "Green" "FIX"
                Add-Remediation -GPOName $gpoName -Action "DELETE" -Setting "Entire GPO" `
                    -OldValue "Existed with insecure settings" -NewValue "DELETED" -Status "APPLIED"
                $fixCount++
            } else {
                Write-Log "[WOULD DELETE] GPO: $gpoName {$($gpo.Id)}" "Yellow" "PLAN"
                Add-Remediation -GPOName $gpoName -Action "DELETE" -Setting "Entire GPO" `
                    -OldValue "Exists" -NewValue "Would be deleted" -Status "PLANNED"
                $fixCount++
            }
        }

    } else {
        # ============================================================================
        # OPTION B: FIX SETTINGS IN-PLACE
        # ============================================================================
        Write-Host "`n[*] MODE: Remediate insecure settings in-place" -ForegroundColor Cyan

        $AllGPOs = @(Get-GPO -All -ErrorAction Stop)

        foreach ($gpo in $AllGPOs) {
            $gpoName = $gpo.DisplayName

            # --- FIX: Windows Firewall ---
            try {
                $fwVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile" -ValueName "EnableFirewall"
                if ($fwVal -and $fwVal.Value -eq 0) {
                    if ($Apply) {
                        foreach ($profile in @("DomainProfile","StandardProfile","PublicProfile")) {
                            Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\$profile" `
                                -ValueName "EnableFirewall" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        }
                        Write-Log "[FIXED] $gpoName - Windows Firewall ENABLED on all profiles" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Enable Windows Firewall on all profiles" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "EnableFirewall" -OldValue "0" -NewValue "1" `
                        -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' EnableFirewall check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: UAC ---
            try {
                $uacVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ValueName "EnableLUA"
                if ($uacVal -and $uacVal.Value -eq 0) {
                    if ($Apply) {
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" `
                            -ValueName "EnableLUA" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" `
                            -ValueName "ConsentPromptBehaviorAdmin" -Type DWord -Value 2 -ErrorAction Stop | Out-Null
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" `
                            -ValueName "FilterAdministratorToken" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        Write-Log "[FIXED] $gpoName - UAC re-enabled with secure defaults" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Re-enable UAC" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "EnableLUA + ConsentPrompt + FilterAdmin" `
                        -OldValue "0, 0, 0" -NewValue "1, 2, 1" -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' EnableLUA check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: WDigest ---
            try {
                $wdVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -ValueName "UseLogonCredential"
                if ($wdVal -and $wdVal.Value -eq 1) {
                    if ($Apply) {
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" `
                            -ValueName "UseLogonCredential" -Type DWord -Value 0 -ErrorAction Stop | Out-Null
                        Write-Log "[FIXED] $gpoName - WDigest DISABLED" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Disable WDigest" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "UseLogonCredential" -OldValue "1" -NewValue "0" `
                        -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' UseLogonCredential check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: SMB Signing ---
            try {
                $smbVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -ValueName "RequireSecuritySignature"
                if ($smbVal -and $smbVal.Value -eq 0) {
                    if ($Apply) {
                        foreach ($svc in @("LanmanServer","LanManWorkstation")) {
                            Set-GPRegistryValue -Name $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Services\$svc\Parameters" `
                                -ValueName "RequireSecuritySignature" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                            Set-GPRegistryValue -Name $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Services\$svc\Parameters" `
                                -ValueName "EnableSecuritySignature" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        }
                        Write-Log "[FIXED] $gpoName - SMB Signing REQUIRED on server and client" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Require SMB Signing" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "SMB RequireSecuritySignature" -OldValue "0" -NewValue "1" `
                        -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' RequireSecuritySignature check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: LLMNR ---
            try {
                $llVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -ValueName "EnableMulticast"
                if ($llVal -and $llVal.Value -eq 1) {
                    if ($Apply) {
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" `
                            -ValueName "EnableMulticast" -Type DWord -Value 0 -ErrorAction Stop | Out-Null
                        Write-Log "[FIXED] $gpoName - LLMNR DISABLED" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Disable LLMNR" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "EnableMulticast" -OldValue "1" -NewValue "0" `
                        -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' EnableMulticast check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: NTLMv1 ---
            try {
                $ntVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" -ValueName "LmCompatibilityLevel"
                if ($ntVal -and $ntVal.Value -lt 3) {
                    if ($Apply) {
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
                            -ValueName "LmCompatibilityLevel" -Type DWord -Value 5 -ErrorAction Stop | Out-Null
                        Write-Log "[FIXED] $gpoName - LmCompatibilityLevel set to 5 (NTLMv2 only)" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Set LmCompatibilityLevel to 5" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "LmCompatibilityLevel" `
                        -OldValue "$($ntVal.Value)" -NewValue "5" -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' LmCompatibilityLevel check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: Defender ---
            try {
                $defVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" -ValueName "DisableAntiSpyware"
                if ($defVal -and $defVal.Value -eq 1) {
                    if ($Apply) {
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" `
                            -ValueName "DisableAntiSpyware" -Type DWord -Value 0 -ErrorAction Stop | Out-Null
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" `
                            -ValueName "DisableRealtimeMonitoring" -Type DWord -Value 0 -ErrorAction Stop | Out-Null
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" `
                            -ValueName "DisableBehaviorMonitoring" -Type DWord -Value 0 -ErrorAction Stop | Out-Null
                        Write-Log "[FIXED] $gpoName - Windows Defender RE-ENABLED" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Re-enable Windows Defender" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "DisableAntiSpyware + RealTime + Behavior" `
                        -OldValue "1, 1, 1" -NewValue "0, 0, 0" -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' DisableAntiSpyware check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: PowerShell Logging ---
            try {
                $psVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -ValueName "EnableScriptBlockLogging"
                if ($psVal -and $psVal.Value -eq 0) {
                    if ($Apply) {
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" `
                            -ValueName "EnableScriptBlockLogging" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" `
                            -ValueName "EnableModuleLogging" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" `
                            -ValueName "EnableTranscripting" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        Write-Log "[FIXED] $gpoName - PowerShell logging ENABLED (all three)" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Enable all PowerShell logging" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "PS ScriptBlock + Module + Transcription" `
                        -OldValue "0, 0, 0" -NewValue "1, 1, 1" -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' EnableScriptBlockLogging check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: Cached Credentials ---
            try {
                $ccVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ValueName "CachedLogonsCount"
                if ($ccVal -and [int]$ccVal.Value -gt 10) {
                    if ($Apply) {
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" `
                            -ValueName "CachedLogonsCount" -Type String -Value "2" -ErrorAction Stop | Out-Null
                        Write-Log "[FIXED] $gpoName - CachedLogonsCount reduced to 2" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Reduce CachedLogonsCount to 2" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "CachedLogonsCount" `
                        -OldValue "$($ccVal.Value)" -NewValue "2" -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' CachedLogonsCount check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: RDP NLA ---
            try {
                $nlaVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -ValueName "UserAuthentication"
                if ($nlaVal -and $nlaVal.Value -eq 0) {
                    if ($Apply) {
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" `
                            -ValueName "UserAuthentication" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" `
                            -ValueName "MinEncryptionLevel" -Type DWord -Value 3 -ErrorAction Stop | Out-Null
                        Write-Log "[FIXED] $gpoName - RDP NLA enabled, High encryption" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Enable RDP NLA + High encryption" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "RDP UserAuthentication + MinEncryption" `
                        -OldValue "0, 1" -NewValue "1, 3" -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' UserAuthentication check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: AutoRun ---
            try {
                $arVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -ValueName "NoDriveTypeAutoRun"
                if ($arVal -and $arVal.Value -eq 0) {
                    if ($Apply) {
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" `
                            -ValueName "NoDriveTypeAutoRun" -Type DWord -Value 255 -ErrorAction Stop | Out-Null
                        Write-Log "[FIXED] $gpoName - AutoRun DISABLED for all drives" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Disable AutoRun" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "NoDriveTypeAutoRun" -OldValue "0" -NewValue "255" `
                        -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' NoDriveTypeAutoRun check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: Credential Guard / LSA Protection ---
            try {
                $rplVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" -ValueName "RunAsPPL"
                if ($rplVal -and $rplVal.Value -eq 0) {
                    if ($Apply) {
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
                            -ValueName "RunAsPPL" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" `
                            -ValueName "EnableVirtualizationBasedSecurity" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        Write-Log "[FIXED] $gpoName - RunAsPPL + VBS ENABLED" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Enable RunAsPPL + VBS" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "RunAsPPL + VBS" -OldValue "0, 0" -NewValue "1, 1" `
                        -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' RunAsPPL check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: Anonymous Enumeration ---
            try {
                $anVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" -ValueName "RestrictAnonymousSAM"
                if ($anVal -and $anVal.Value -eq 0) {
                    if ($Apply) {
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
                            -ValueName "RestrictAnonymousSAM" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
                            -ValueName "RestrictAnonymous" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" `
                            -ValueName "RestrictNullSessAccess" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        Write-Log "[FIXED] $gpoName - Anonymous enumeration BLOCKED" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Block anonymous enumeration" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "RestrictAnonymous*" -OldValue "0" -NewValue "1" `
                        -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' RestrictAnonymousSAM check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: WinRM ---
            try {
                $wrmVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service" -ValueName "AllowUnencryptedTraffic"
                if ($wrmVal -and $wrmVal.Value -eq 1) {
                    if ($Apply) {
                        foreach ($side in @("Service","Client")) {
                            Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" `
                                -ValueName "AllowUnencryptedTraffic" -Type DWord -Value 0 -ErrorAction Stop | Out-Null
                            Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" `
                                -ValueName "AllowBasic" -Type DWord -Value 0 -ErrorAction Stop | Out-Null
                        }
                        Write-Log "[FIXED] $gpoName - WinRM secured (no unencrypted, no Basic)" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Secure WinRM settings" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "WinRM AllowUnencrypted + AllowBasic" `
                        -OldValue "1, 1" -NewValue "0, 0" -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' AllowUnencryptedTraffic check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: Event Log Size ---
            try {
                $evtVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security" -ValueName "MaxSize"
                if ($evtVal -and [int]$evtVal.Value -lt 1024) {
                    if ($Apply) {
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security" `
                            -ValueName "MaxSize" -Type DWord -Value 1048576 -ErrorAction Stop | Out-Null
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System" `
                            -ValueName "MaxSize" -Type DWord -Value 262144 -ErrorAction Stop | Out-Null
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Windows PowerShell" `
                            -ValueName "MaxSize" -Type DWord -Value 262144 -ErrorAction Stop | Out-Null
                        Write-Log "[FIXED] $gpoName - Event logs sized properly (Security=1GB, System/PS=256MB)" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Increase event log sizes" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "EventLog MaxSize (Sec/Sys/PS)" `
                        -OldValue "64 KB" -NewValue "1048576 / 262144 / 262144 KB" -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' MaxSize check/fix failed: $($_.Exception.Message)"
            }

            # --- FIX: LDAP Signing ---
            try {
                $ldVal = Get-AKGPRegistryValueIfSet -GpoName $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -ValueName "LDAPServerIntegrity"
                if ($ldVal -and $ldVal.Value -eq 0) {
                    if ($Apply) {
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" `
                            -ValueName "LDAPServerIntegrity" -Type DWord -Value 2 -ErrorAction Stop | Out-Null
                        Set-GPRegistryValue -Name $gpoName -Key "HKLM\SYSTEM\CurrentControlSet\Services\LDAP" `
                            -ValueName "LDAPClientIntegrity" -Type DWord -Value 1 -ErrorAction Stop | Out-Null
                        Write-Log "[FIXED] $gpoName - LDAP signing REQUIRED" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $gpoName - Require LDAP signing" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpoName -Action "SET" -Setting "LDAPServerIntegrity + LDAPClientIntegrity" `
                        -OldValue "0, 0" -NewValue "2, 1" -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            } catch {
                Stop-Remediation "GPO '$gpoName' LDAPServerIntegrity check/fix failed: $($_.Exception.Message)"
            }
        }

        # ============================================================================
        # FIX: PASSWORD POLICY (Security Templates)
        # ============================================================================
        Write-Host "`n[*] Remediating password policies in SYSVOL..." -ForegroundColor Cyan

        $SYSVOLPath = "\\$DomainDNS\SYSVOL\$DomainDNS\Policies"
        if (-not (Test-Path -LiteralPath $SYSVOLPath -PathType Container)) {
            Stop-Remediation "SYSVOL Policies folder '$SYSVOLPath' is not reachable - cannot remediate password policies or GPP password files"
        }

        foreach ($gpo in $AllGPOs) {
            $gpoFolder = "$SYSVOLPath\{$($gpo.Id)}"
            if (-not (Test-Path -LiteralPath $gpoFolder -PathType Container)) {
                Stop-Remediation "GPO '$($gpo.DisplayName)' has no SYSVOL folder at '$gpoFolder' (broken GPO or SYSVOL replication)"
            }
            $infPath = "$gpoFolder\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
            if (Test-Path -LiteralPath $infPath -PathType Leaf) {
                try {
                    $content = Get-Content -LiteralPath $infPath -Raw -ErrorAction Stop
                } catch {
                    Stop-Remediation "Reading '$infPath' (GPO '$($gpo.DisplayName)') failed: $($_.Exception.Message)"
                }
                $needsFix = $false

                if ($content -match "MinimumPasswordLength\s*=\s*(\d+)" -and [int]$Matches[1] -lt 8) { $needsFix = $true }
                if ($content -match "PasswordComplexity\s*=\s*0") { $needsFix = $true }
                if ($content -match "MaximumPasswordAge\s*=\s*0") { $needsFix = $true }
                if ($content -match "LockoutBadCount\s*=\s*0") { $needsFix = $true }

                if ($needsFix) {
                    $secureInf = @"
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = 1
MaximumPasswordAge = 90
MinimumPasswordLength = 14
PasswordComplexity = 1
PasswordHistorySize = 24
LockoutBadCount = 5
ResetLockoutCount = 30
LockoutDuration = 30
ClearTextPassword = 0
[Version]
signature="`$CHICAGO`$"
Revision=1
"@
                    if ($Apply) {
                        try {
                            $secureInf | Out-File -FilePath $infPath -Encoding Unicode -Force -ErrorAction Stop
                        } catch {
                            Stop-Remediation "Writing hardened password policy to '$infPath' (GPO '$($gpo.DisplayName)') failed: $($_.Exception.Message)"
                        }
                        Write-Log "[FIXED] $($gpo.DisplayName) - Password policy hardened (14 char, complexity, lockout)" "Green" "FIX"
                    } else {
                        Write-Log "[WOULD FIX] $($gpo.DisplayName) - Harden password policy" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpo.DisplayName -Action "REPLACE" -Setting "GptTmpl.inf password policy" `
                        -OldValue "Weak (len 4, no complexity, no lockout)" `
                        -NewValue "Hardened (len 14, complexity, lockout 5, history 24)" `
                        -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            }
        }

        # ============================================================================
        # FIX: GPP PASSWORDS (MS14-025) - Delete Groups.xml files
        # ============================================================================
        Write-Host "`n[*] Removing GPP password files from SYSVOL..." -ForegroundColor Cyan

        foreach ($gpo in $AllGPOs) {
            foreach ($scope in @("Machine","User")) {
                $gppGroupsPath = "$SYSVOLPath\{$($gpo.Id)}\$scope\Preferences\Groups\Groups.xml"
                if (Test-Path -LiteralPath $gppGroupsPath -PathType Leaf) {
                    try {
                        $xml = Get-Content -LiteralPath $gppGroupsPath -Raw -ErrorAction Stop
                    } catch {
                        Stop-Remediation "Reading '$gppGroupsPath' (GPO '$($gpo.DisplayName)') failed: $($_.Exception.Message)"
                    }
                    if ($xml -match "cpassword") {
                        if ($Apply) {
                            try {
                                Remove-Item -LiteralPath $gppGroupsPath -Force -ErrorAction Stop
                            } catch {
                                Stop-Remediation "Deleting GPP password file '$gppGroupsPath' (GPO '$($gpo.DisplayName)') failed: $($_.Exception.Message)"
                            }
                            Write-Log "[FIXED] Deleted GPP password file from '$($gpo.DisplayName)'" "Green" "FIX"
                        } else {
                            Write-Log "[WOULD FIX] Delete GPP password file from '$($gpo.DisplayName)'" "Yellow" "PLAN"
                        }
                        Add-Remediation -GPOName $gpo.DisplayName -Action "DELETE" -Setting "Groups.xml with cpassword" `
                            -OldValue "cpassword present (decryptable)" -NewValue "File deleted" `
                            -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                        $fixCount++
                    }
                }
            }
        }
    }

    # ============================================================================
    # FIX: GPO PERMISSION DELEGATION
    # ============================================================================
    Write-Host "`n[*] Reviewing GPO permission delegations..." -ForegroundColor Cyan

    foreach ($gpo in @(Get-GPO -All -ErrorAction Stop)) {
        try {
            $perms = Get-GPPermission -Name $gpo.DisplayName -All -ErrorAction Stop
            foreach ($perm in $perms) {
                $trustee = $perm.Trustee.Name
                $permLevel = $perm.Permission

                if ($trustee -in $LegitGPOEditors) { continue }

                if ($permLevel -in @("GpoEdit","GpoEditDeleteModifySecurity","GpoCustom")) {
                    # Check if BadderBlood object. No match (e.g. a well-known
                    # principal) means "not BadderBlood"; a query error is fatal.
                    try {
                        $obj = Get-ADObject -Filter "SamAccountName -eq '$trustee'" -Properties Description, msDS-cloudExtensionAttribute3, adminDescription -ErrorAction Stop
                    } catch {
                        Stop-Remediation "Looking up GPO trustee '$trustee' (GPO '$($gpo.DisplayName)') failed: $($_.Exception.Message)"
                    }
                    $isBB = Test-IsBadderBloodADObject -ADObject $obj

                    if ($Apply) {
                        # Set-GPPermission needs the trustee's type; take it from
                        # the AD object instead of guessing.
                        if (-not $obj) {
                            Stop-Remediation "Cannot remove $permLevel from '$trustee' on '$($gpo.DisplayName)': no AD object has SamAccountName '$trustee', so its -TargetType cannot be determined"
                        }
                        $type = switch ($obj.ObjectClass) {
                            'group'    { 'Group' }
                            'user'     { 'User' }
                            'computer' { 'Computer' }
                            default    { $null }
                        }
                        if (-not $type) {
                            Stop-Remediation "Cannot remove $permLevel from '$trustee' on '$($gpo.DisplayName)': unsupported object class '$($obj.ObjectClass)'"
                        }
                        try {
                            Set-GPPermission -Name $gpo.DisplayName -TargetName $trustee -TargetType $type `
                                -PermissionLevel None -Replace -ErrorAction Stop | Out-Null
                        } catch {
                            Stop-Remediation "Set-GPPermission removing $permLevel from '$trustee' ($type) on '$($gpo.DisplayName)' failed: $($_.Exception.Message)"
                        }
                        Write-Log "[FIXED] Removed $permLevel from '$trustee' on '$($gpo.DisplayName)'" "Green" "FIX"
                    } else {
                        $bbTag = if ($isBB) { " [BADDERBLOOD]" } else { "" }
                        Write-Log "[WOULD FIX] Remove $permLevel from '$trustee'$bbTag on '$($gpo.DisplayName)'" "Yellow" "PLAN"
                    }
                    Add-Remediation -GPOName $gpo.DisplayName -Action "REMOVE_PERM" -Setting "$trustee -> $permLevel" `
                        -OldValue "$permLevel" -NewValue "None (removed)" `
                        -Status $(if($Apply){"APPLIED"}else{"PLANNED"})
                    $fixCount++
                }
            }
        } catch {
            # Stop-Remediation already logged and flushed; anything else is new.
            if ($_.Exception.Message -like 'GPO remediation FAILED:*') { throw }
            Stop-Remediation "GPO permission review of '$($gpo.DisplayName)' {$($gpo.Id)} failed: $($_.Exception.Message)"
        }
    }

    # ============================================================================
    # EXPORT LOG AND SUMMARY
    # ============================================================================

    if (-not (Test-Path $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }

    $RemediationLog | Export-Csv -Path (Join-Path $OutputPath "Remediation_Actions.csv") -NoTypeInformation
    $logLines | Out-File -FilePath $logFile -Encoding UTF8

    Write-Host ""
    Write-Host ("=" * 80) -ForegroundColor Yellow
    Write-Host "  GPO REMEDIATION $(if($Apply){'COMPLETE'}else{'PLAN (DRY RUN)'})" -ForegroundColor $(if($Apply){"Green"}else{"Yellow"})
    Write-Host ("=" * 80) -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Actions $(if($Apply){'applied'}else{'planned'}): $fixCount" -ForegroundColor White
    Write-Host "  Log: $logFile" -ForegroundColor Cyan
    Write-Host "  Actions CSV: $(Join-Path $OutputPath 'Remediation_Actions.csv')" -ForegroundColor Cyan
    if ($BackupFirst -and $Apply) {
        Write-Host "  Backups: $(Join-Path $OutputPath 'GPO_Backups')" -ForegroundColor Cyan
    }
    Write-Host ""

    [PSCustomObject]@{
        RemediationLog = $RemediationLog
        FixCount       = $fixCount
    }
}
