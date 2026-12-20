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
(SQL Express downloads and installs), mail 5 min, and the simulator 20-40 min. The simulator VM adds
about 20 min, plus about 90 min the first time if the SBF Desktop template still has to be built.

## Connecting

Everything below assumes the default ports and work folder.

* **SSH** (default shell is PowerShell):
  ```
  ssh -i "%USERPROFILE%\BadderBloodLab\lab_key" -p 2222 -o UserKnownHostsFile="%USERPROFILE%\BadderBloodLab\known_hosts" Administrator@127.0.0.1
  ```
* **RDP:** `mstsc /v:localhost:3390`, user `SPBOXFACTORY\Administrator`, password `BadderBl00d!Lab`
  (or your `-AdminPassword`). The DSRM password is the same.
* **hMailServer** admin password: `MyP@ssw0rd123!`
* **Answer key:**  `%USERPROFILE%\BadderBloodLab\answer-key\AnswerKey_<timestamp>.zip`, 
  and `C:\BLACKTEAM\AnswerKey` on the simulator VM.
* Ports listen on 127.0.0.1 only. The guest sits on QEMU's user-mode network `10.0.2.0/24`.

## Start, stop, reset

From an elevated PowerShell in `VM_setup\`:

```
.\Setup-BadderBloodLab.ps1 -StartVm                       # DC01, then the simulator VM
.\Setup-BadderBloodLab.ps1 -StopVm                        # simulator VM first, then DC01
.\Setup-BadderBloodLab.ps1 -RevertToSnapshot student-ready # VMs must be stopped; reverts both disks
```

List snapshots with `"C:\Program Files\qemu\qemu-img.exe" snapshot -l "%USERPROFILE%\BadderBloodLab\dc01.qcow2"`
(VM stopped). Snapshots: `clean-os`, `dc-promoted`, `pre-badderblood`, `badderblood`, `services`,
`mail`, `full-lab`, `lab-network`, `simulator-vm`, `student-ready`; the simulator VM's `sim.qcow2` has
`simulator-vm`.
`-RevertToSnapshot` does not change `state.txt`. Reverting DC01 to a snapshot from before
`simulator-vm` leaves the simulator VM as it is, and its generators then fail (the run says so).

## Lab network

DC01 has a second NIC on a shared lab segment, `10.10.0.0/24`, where the other lab VMs (simulator,
endpoints) meet it; DC01 is `10.10.0.10` and that is the only address it publishes in DNS. Its first
NIC (QEMU user mode, `10.0.2.15`) stays for the SSH/RDP forwards above and internet access.

QEMU on Windows cannot do multicast networking, so the segment is a small MAC-learning switch
(`LabSwitch.ps1`, a hidden PowerShell process) with one UDP port per VM, all on 127.0.0.1: nothing is
reachable from outside this PC. Like a real switch it delivers unicast frames only to the VM they are
addressed to, so a VM on the segment cannot sniff the others' traffic (QEMU's own hub, used before,
repeated everything to everyone). Every VM start launches it if it is not running; `-StopVm` leaves it
running for the other VMs. Counters and learned MACs: `%USERPROFILE%\BadderBloodLab\logs\labswitch.log`.
Slots, ports and MACs: `LabNetwork.ps1`.

## Simulator VM

The `simulator-vm` stage clones the SBF Desktop template (`desktop\`, built first if it is
missing) into `SBF-SIM`, a workgroup VM at `10.10.0.20` that runs the six runtime activity generators
(`Simulator\Invoke-*.ps1`: lockouts, helpdesk auto-resolve, user sessions, orders, purchasing and
suppliers, email) against DC01. Each does its work as the staff whose job it is (helpdesk technicians,
sales reps, shipping and receiving clerks, inventory control, vendor liaisons), with their own accounts,
so app records and DC events name real people. Each generator runs under a supervisor (`simulator-vm\Start-SimulatorLoop.ps1`, one scheduled
task per generator under `\BLACKTEAM\`, at startup, as SYSTEM). Before every start it waits until
DC01 is fully up (LDAP, SMB, SMTP and the helpdesk API serving), and it restarts the generator 2
minutes after it exits, so activity resumes on its own after DC01 reboots or a Blue Team change is fixed.

Everything that exists for lab reasons rather than as company infrastructure is named `BLACKTEAM`
(`guest\Guest-BlackTeamLabels.ps1`): the management NIC (`BLACKTEAM-Management`), the OpenSSH
firewall rule (only on that NIC) and service, the lab SSH key, and on the simulator VM its tasks and
firewall rule. The Rules of Engagement tell students that
anything named BLACKTEAM is off-limits and not a finding.

* **SSH:** `ssh -i "%USERPROFILE%\BadderBloodLab\lab_key" -p 2223 -o UserKnownHostsFile="%USERPROFILE%\BadderBloodLab\known_hosts-sim" Administrator@127.0.0.1`
* **RDP:** `mstsc /v:localhost:3391`, user `Administrator`
* **Logs:** `C:\Simulator\Logs` (one per generator, plus `Supervisor_*.log`). **Credentials:**
  `C:\Simulator\credentials.json`, which Blue Team asks the instructor to update after rotating a
  BlackTeam password (Rules of Engagement).


## Resetting a box

Just like how CCDC box resets cost 30 pts, we have a reset method as well. The command to invoke it 
is below, and reverts it to the original state which discards the team's hardening and password changes:

```
.\Setup-BadderBloodLab.ps1 -StopVm ; .\Setup-BadderBloodLab.ps1 -RevertToSnapshot student-ready ; .\Setup-BadderBloodLab.ps1 -StartVm
```

It takes about 3 minutes. Pick and announce the price before the exercise.

Don't close the QEMU console or display windows while the setup runs. The watchdog would cold-restart
the VM, and that counts as a crash.