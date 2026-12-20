# Shared lab network ("lab segment"): every lab VM gets a second NIC on 10.10.0.0/24 next to its QEMU
# user-mode NIC (which stays for host SSH/RDP port forwards and internet).
#
# QEMU on Windows cannot do multicast socket networking (-netdev socket,mcast= and -netdev dgram with a
# multicast remote both bind to the group address, which Windows refuses: "can't bind ip=230.0.0.1").
# So each VM's lab NIC is a -netdev dgram talking plain UDP over 127.0.0.1 to its own port on a switch
# process, LabSwitch.ps1. It is a MAC-learning switch: QEMU's own hub (-netdev hubport, used before)
# repeats every frame to every port, which let any VM on the segment sniff all the others' unicast
# traffic (measured: an empty slot received the simulator's SMB and SMTP sessions with DC01).
# Nothing leaves the host. Measured on the lab PC with the hub: ~0-4 ms ping, ~85 MB/s SMB write.
#
# Slot = last octet of the VM's lab address: DC01 10, simulator 20, endpoints 101-150.
#   switch side of slot N: UDP 127.0.0.1:(41000+N)   VM side of slot N: UDP 127.0.0.1:(42000+N)
#   lab NIC MAC of slot N: 52:54:00:10:10:<N in hex>
# Dot-source this file; it only defines variables and functions.

$LabNet = @{
    Prefix       = '10.10.0'
    PrefixLength = 24
    HubPortBase  = 41000                 # the switch's side of each slot
    VmPortBase   = 42000
    Slots        = @(10, 20) + @(101..150)
    SwitchName   = 'sbf-labswitch'
    DcSlot       = 10
    SimSlot      = 20
}

function Get-LabIp([int]$Slot) { return '{0}.{1}' -f $LabNet.Prefix, $Slot }
function Get-LabMac([int]$Slot) { return '52:54:00:10:10:{0:x2}' -f $Slot }

function Get-LabNicQemuArgs {
    # The two QEMU arguments pairs that put a VM's second NIC on the lab segment at the given slot.
    param([Parameter(Mandatory = $true)][int]$Slot)
    if ($LabNet.Slots -notcontains $Slot) { throw "Lab slot $Slot is not one of the switch's slots ($($LabNet.Slots -join ', '))." }
    $vmPort = $LabNet.VmPortBase + $Slot; $hubPort = $LabNet.HubPortBase + $Slot
    return @(
        '-netdev', "dgram,id=lab,local.type=inet,local.host=127.0.0.1,local.port=$vmPort,remote.type=inet,remote.host=127.0.0.1,remote.port=$hubPort",
        '-device', "e1000,netdev=lab,mac=$(Get-LabMac $Slot)"
    )
}

function Get-LabSwitchProcess {
    return @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'powershell.exe'" |
        Where-Object { $_.CommandLine -and $_.CommandLine -match 'LabSwitch\.ps1' })
}

function Start-LabSwitch {
    # Starts the switch unless it already runs. Returns a short status line for the caller's log.
    param([Parameter(Mandatory = $true)][string]$LogDir)
    $running = @(Get-LabSwitchProcess)
    if ($running.Count -gt 0) { return "lab switch already running (PID $($running[0].ProcessId))" }
    # The QEMU hub this replaced holds the same UDP ports; VMs keep running across the swap (their lab
    # NICs just send to the same ports).
    $hub = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'qemu-system-x86_64.exe'" | Where-Object { $_.CommandLine -match '-name\s+sbf-labhub(\s|$)' })
    foreach ($h in $hub) { Stop-Process -Id $h.ProcessId -Force; Wait-Process -Id $h.ProcessId -Timeout 15 -ErrorAction SilentlyContinue }
    if (-not (Test-Path -LiteralPath $LogDir -PathType Container)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
    $err = Join-Path $LogDir 'labswitch-stderr.log'
    $script = Join-Path $PSScriptRoot 'LabSwitch.ps1'
    $p = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -PassThru -WindowStyle Hidden `
        -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`" -LogDir `"$LogDir`" -Name $($LabNet.SwitchName)" `
        -RedirectStandardError $err -RedirectStandardOutput (Join-Path $LogDir 'labswitch-stdout.log')
    Start-Sleep -Seconds 5      # compiles the switch (Add-Type) and binds its ports
    if ($p.HasExited) {
        throw "The lab switch ($script) exited at once: $((Get-Content -LiteralPath $err -Raw) -replace '\s+', ' '). A UDP port in $($LabNet.HubPortBase + $LabNet.Slots[0])-$($LabNet.HubPortBase + $LabNet.Slots[-1]) may be in use."
    }
    $what = 'lab switch started'
    if ($hub.Count -gt 0) { $what = "replaced the old QEMU hub (PID $(($hub | ForEach-Object { $_.ProcessId }) -join ', ')) with the lab switch" }
    return "$what (PID $($p.Id), $($LabNet.Slots.Count) slots on $($LabNet.Prefix).0/$($LabNet.PrefixLength), log $LogDir\labswitch.log)"
}
