# The shared lab segment's Ethernet switch (VM_setup\LabNetwork.ps1 starts it; one per host).
#
# Same wiring as the QEMU hub it replaces: slot N listens on UDP 127.0.0.1:(HubPortBase+N) and delivers
# to its VM's -netdev dgram at 127.0.0.1:(VmPortBase+N); one datagram = one Ethernet frame. Unlike a hub,
# it learns which slot each source MAC lives on and sends unicast frames only to that slot, so a VM
# (a student's endpoint with Wireshark) cannot see other machines' traffic. Broadcast, multicast and
# not-yet-learned destinations are flooded to every other slot, like a real switch. MACs age out after
# 300 s. Counters and the MAC table go to <LogDir>\labswitch.log every 60 s.
param(
    [Parameter(Mandatory = $true)][string]$LogDir,
    [string]$Name = 'sbf-labswitch'      # only marks the process (Get-LabSwitchProcess)
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabNetwork.ps1')

Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;

public class SbfLabSwitch {
    class Port { public int Slot; public Socket Sock; public IPEndPoint Vm; }
    class Entry { public Port Port; public DateTime Seen; }
    const int SIO_UDP_CONNRESET = unchecked((int)0x9800000C);
    readonly List<Port> ports = new List<Port>();
    readonly ConcurrentDictionary<ulong, Entry> macs = new ConcurrentDictionary<ulong, Entry>();
    readonly TimeSpan aging = TimeSpan.FromSeconds(300);
    public long Forwarded, Flooded, Filtered, Runts;

    public SbfLabSwitch(int[] slots, int hubBase, int vmBase) {
        foreach (int s in slots) {
            var sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            // Sends to a slot with no VM make Windows report "port unreachable" on the NEXT receive of
            // that socket (WSAECONNRESET); switch that behaviour off.
            sock.IOControl(SIO_UDP_CONNRESET, new byte[] { 0, 0, 0, 0 }, null);
            sock.Bind(new IPEndPoint(IPAddress.Loopback, hubBase + s));
            ports.Add(new Port { Slot = s, Sock = sock, Vm = new IPEndPoint(IPAddress.Loopback, vmBase + s) });
        }
    }

    public void Start() {
        foreach (var p in ports) {
            var port = p;
            var t = new Thread(() => Receive(port)) { IsBackground = true, Name = "slot" + port.Slot };
            t.Start();
        }
    }

    static ulong Mac(byte[] f, int o) {
        return ((ulong)f[o] << 40) | ((ulong)f[o + 1] << 32) | ((ulong)f[o + 2] << 24) | ((ulong)f[o + 3] << 16) | ((ulong)f[o + 4] << 8) | f[o + 5];
    }

    void Receive(Port src) {
        var buf = new byte[65536];
        EndPoint from = new IPEndPoint(IPAddress.Any, 0);
        while (true) {
            int n;
            try { n = src.Sock.ReceiveFrom(buf, ref from); } catch (SocketException) { continue; }
            if (n < 14) { Interlocked.Increment(ref Runts); continue; }
            DateTime now = DateTime.UtcNow;
            if ((buf[6] & 1) == 0) macs[Mac(buf, 6)] = new Entry { Port = src, Seen = now };   // learn unicast sources
            Entry e;
            if ((buf[0] & 1) == 0 && macs.TryGetValue(Mac(buf, 0), out e) && now - e.Seen < aging) {
                if (e.Port == src) { Interlocked.Increment(ref Filtered); continue; }
                Send(e.Port, buf, n);
                Interlocked.Increment(ref Forwarded);
            } else {
                foreach (var p in ports) if (p != src) Send(p, buf, n);
                Interlocked.Increment(ref Flooded);
            }
        }
    }

    static void Send(Port p, byte[] f, int n) {
        try { p.Sock.SendTo(f, 0, n, SocketFlags.None, p.Vm); } catch (SocketException) { }
    }

    public string Status() {
        var learned = new List<string>();
        DateTime now = DateTime.UtcNow;
        foreach (var kv in macs) {
            if (now - kv.Value.Seen >= aging) continue;
            learned.Add(string.Format("{0:X12}@slot{1}", kv.Key, kv.Value.Port.Slot));
        }
        learned.Sort();
        return string.Format("forwarded {0}, flooded {1}, filtered {2}, runts {3}; MACs: {4}",
            Interlocked.Read(ref Forwarded), Interlocked.Read(ref Flooded), Interlocked.Read(ref Filtered), Interlocked.Read(ref Runts),
            learned.Count == 0 ? "none" : string.Join(" ", learned));
    }
}
'@

if (-not (Test-Path -LiteralPath $LogDir -PathType Container)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$log = Join-Path $LogDir 'labswitch.log'
function Write-SwitchLog([string]$Message) { ('{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) | Out-File -FilePath $log -Append -Encoding UTF8 }

$sw = New-Object SbfLabSwitch(([int[]]$LabNet.Slots), $LabNet.HubPortBase, $LabNet.VmPortBase)
$sw.Start()
Write-SwitchLog "$Name started (PID $PID): $($LabNet.Slots.Count) slots on $($LabNet.Prefix).0/$($LabNet.PrefixLength), UDP 127.0.0.1:$($LabNet.HubPortBase + $LabNet.Slots[0])-$($LabNet.HubPortBase + $LabNet.Slots[-1])"
while ($true) {
    Start-Sleep -Seconds 60
    Write-SwitchLog $sw.Status()
}
