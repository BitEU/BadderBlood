# BadderBlood lab VM - one-click setup

Double-click **`Start-BadderBloodLab.cmd`**. It takes a Windows 10/11 PC from nothing to a fully
deployed BadderBlood domain controller (Springfield Box Factory, `spboxfactory.com`) running in
QEMU with the Windows Hypervisor Platform (WHPX) accelerator. This is the automated alternative
to the manual steps in the [root README](../README.md#installation-on-a-freshly-installed-windows-server).

## Requirements

* Windows 10 2004+ or Windows 11, 64-bit, **administrator** rights (the .cmd asks via UAC).
* CPU virtualization (VT-x / AMD-V) enabled in the BIOS/UEFI.
* **RAM:** 24 GB or more recommended. The VM gets 16 GB (`-VmMemoryGB`), and the setup refuses to
  start if the host would keep less than 6 GB.
* **Disk:** about **100 GB free** on the work folder's drive (ISO 5 GB, VM disk with 7 snapshots).
* **Internet** for the ISO, hMailServer, QEMU (winget), and the Windows features and modules the
  guest downloads (OpenSSH, NuGet, DSInternals, SQL Server Express).
* Installed automatically if missing: QEMU (`winget install SoftwareFreedomConservancy.QEMU`) and the
  Windows OpenSSH client. If the WHPX API is not usable, the setup enables the
  **Windows Hypervisor Platform** feature and asks you to **reboot and double-click again**.

## How long it takes

About 3-4 hours on a modern desktop, plus the ISO download. Roughly: the Windows install takes
20-40 min, DC promotion 10 min, prerequisites 10 min, BadderBlood ~40 min, the services 30-60 min
(SQL Express downloads and installs), mail 5 min, and the simulator 20-40 min.

## Connecting

Everything below assumes the default ports and work folder.

* **SSH** (default shell is PowerShell):
  ```
  ssh -i "%USERPROFILE%\BadderBloodLab\lab_key" -p 2222 -o UserKnownHostsFile="%USERPROFILE%\BadderBloodLab\known_hosts" Administrator@127.0.0.1
  ```
* **RDP:** `mstsc /v:localhost:3390`, user `SPBOXFACTORY\Administrator`, password `BadderBl00d!Lab`
  (or your `-AdminPassword`). The DSRM password is the same.
* **hMailServer** admin password: `MyP@ssw0rd123!`
* **Answer key** (in the guest): `C:\content\AnswerKey_<timestamp>\`
* Ports listen on 127.0.0.1 only. The guest sits on QEMU's user-mode network `10.0.2.0/24`.

## Start, stop, reset

From an elevated PowerShell in `VM_setup\`:

```
.\Setup-BadderBloodLab.ps1 -StartVm                      # boot with the exact flags + P-core pinning, wait for SSH
.\Setup-BadderBloodLab.ps1 -StopVm                       # Stop-Computer in the guest, then stop QEMU
.\Setup-BadderBloodLab.ps1 -RevertToSnapshot lab-network # VM must be stopped
```

List snapshots with `"C:\Program Files\qemu\qemu-img.exe" snapshot -l "%USERPROFILE%\BadderBloodLab\dc01.qcow2"`
(VM stopped). Snapshots: `clean-os`, `dc-promoted`, `pre-badderblood`, `badderblood`, `services`,
`mail`, `full-lab`, `lab-network`. `-RevertToSnapshot` does not change `state.txt`.

## Lab network

DC01 has a second NIC on a shared lab segment, `10.10.0.0/24`, where the other lab VMs (simulator,
endpoints) meet it; DC01 is `10.10.0.10` and that is the only address it publishes in DNS. Its first
NIC (QEMU user mode, `10.0.2.15`) stays for the SSH/RDP forwards above and internet access.

QEMU on Windows cannot do multicast networking, so the segment is a small QEMU process named
`sbf-labhub` (no guest, `-machine none`) that joins one UDP port per VM to QEMU's built-in hub, all on
127.0.0.1: nothing is reachable from outside this PC. Every VM start launches it if it is not running;
`-StopVm` leaves it running for the other VMs. Slots, ports and MACs: `LabNetwork.ps1`.

Don't close the QEMU console or display windows while the setup runs. The watchdog would cold-restart
the VM, and that counts as a crash.