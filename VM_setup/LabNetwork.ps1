# Shared lab network ("lab segment"): every lab VM gets a second NIC on 10.10.0.0/24 next to its QEMU
# user-mode NIC (which stays for host SSH/RDP port forwards and internet).
#
# QEMU on Windows cannot do multicast socket networking (-netdev socket,mcast= and -netdev dgram with a
# multicast remote both bind to the group address, which Windows refuses: "can't bind ip=230.0.0.1").
# So the segment is a QEMU process that runs no guest ('-machine none') and joins one UDP port per VM
# slot to QEMU's built-in hub. Each VM's lab NIC talks plain UDP over 127.0.0.1 to its own hub port.
# Nothing leaves the host. Measured on the lab PC: ~0-4 ms ping, ~85 MB/s SMB write between two VMs.
#
# Slot = last octet of the VM's lab address: DC01 10, simulator 20, endpoints 101-150.
#   hub side of slot N: UDP 127.0.0.1:(41000+N)      VM side of slot N: UDP 127.0.0.1:(42000+N)
#   lab NIC MAC of slot N: 52:54:00:10:10:<N in hex>
# Dot-source this file; it only defines variables and functions.

$LabNet = @{
    Prefix       = '10.10.0'
    PrefixLength = 24
    HubPortBase  = 41000
    VmPortBase   = 42000
    Slots        = @(10, 20) + @(101..150)
    HubName      = 'sbf-labhub'
    DcSlot       = 10
    SimSlot      = 20
}

function Get-LabIp([int]$Slot) { return '{0}.{1}' -f $LabNet.Prefix, $Slot }
function Get-LabMac([int]$Slot) { return '52:54:00:10:10:{0:x2}' -f $Slot }

function Get-LabNicQemuArgs {
    # The two QEMU arguments pairs that put a VM's second NIC on the lab segment at the given slot.
    param([Parameter(Mandatory = $true)][int]$Slot)
    if ($LabNet.Slots -notcontains $Slot) { throw "Lab slot $Slot is not one of the hub's slots ($($LabNet.Slots -join ', '))." }
    $vmPort = $LabNet.VmPortBase + $Slot; $hubPort = $LabNet.HubPortBase + $Slot
    return @(
        '-netdev', "dgram,id=lab,local.type=inet,local.host=127.0.0.1,local.port=$vmPort,remote.type=inet,remote.host=127.0.0.1,remote.port=$hubPort",
        '-device', "e1000,netdev=lab,mac=$(Get-LabMac $Slot)"
    )
}

function Get-LabHubProcess {
    return @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'qemu-system-x86_64.exe'" |
        Where-Object { $_.CommandLine -and $_.CommandLine -match "-name\s+$($LabNet.HubName)(\s|$)" })
}

function Start-LabHub {
    # Starts the hub unless it already runs. Returns a short status line for the caller's log.
    param([Parameter(Mandatory = $true)][string]$QemuExe, [Parameter(Mandatory = $true)][string]$LogDir)
    $running = @(Get-LabHubProcess)
    if ($running.Count -gt 0) { return "lab hub already running (PID $($running[0].ProcessId))" }
    $a = @('-name', $LabNet.HubName, '-machine', 'none', '-nodefaults', '-display', 'none')
    foreach ($s in $LabNet.Slots) {
        $a += @('-netdev', "dgram,id=p$s,local.type=inet,local.host=127.0.0.1,local.port=$($LabNet.HubPortBase + $s),remote.type=inet,remote.host=127.0.0.1,remote.port=$($LabNet.VmPortBase + $s)",
                '-netdev', "hubport,id=hp$s,hubid=0,netdev=p$s")
    }
    if (-not (Test-Path -LiteralPath $LogDir -PathType Container)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
    $err = Join-Path $LogDir 'labhub-stderr.log'
    $p = Start-Process -FilePath $QemuExe -ArgumentList ($a -join ' ') -PassThru -WindowStyle Hidden `
        -RedirectStandardError $err -RedirectStandardOutput (Join-Path $LogDir 'labhub-stdout.log')
    Start-Sleep -Seconds 2
    if ($p.HasExited) {
        throw "The lab hub (QEMU '$($LabNet.HubName)') exited at once: $((Get-Content -LiteralPath $err -Raw) -replace '\s+', ' '). A UDP port in $($LabNet.HubPortBase + $LabNet.Slots[0])-$($LabNet.HubPortBase + $LabNet.Slots[-1]) may be in use."
    }
    return "lab hub started (PID $($p.Id), $($LabNet.Slots.Count) slots on $($LabNet.Prefix).0/$($LabNet.PrefixLength))"
}
