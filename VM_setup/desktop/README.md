# SBF Desktop template

A golden image for the lab's non-DC Windows VMs (the out-of-scope simulator VM and the student-facing
endpoints): **Windows Server 2022 Core + the Server Core App Compatibility FOD + Explorer as the logon
shell + the Open-Shell Start menu**, sysprep-generalized, written as a standalone compressed qcow2
(SATA disk + e1000 NIC, no virtio drivers) so QEMU on this PC and Proxmox can both use it.

## Build

```
.\Build-SbfDesktopTemplate.ps1                     # full build, ~50 min, no admin rights needed
.\Build-SbfDesktopTemplate.ps1 -FromStep prep -Force   # redo prep/sysprep/qcow2/test from the 'fod-installed' checkpoint
.\Build-SbfDesktopTemplate.ps1 -FromStep clonetest     # only re-test the existing template
```

It takes the Server 2022 evaluation ISO and the lab SSH key from the lab work folder
(`%USERPROFILE%\BadderBloodLab`, created by `..\Setup-BadderBloodLab.ps1`) and writes
`templates\sbf-desktop-template.qcow2` plus a `.json` manifest (SHA256, versions). Log:
`templates\build.log`. If a build fails, the build disk is kept with its `fod-installed` checkpoint.

## Using it

Make each VM a thin overlay and give it a config ISO whose root holds **`unattend.xml`** (filled in
from `unattend-clone-template.xml`: computer name, Administrator password, time zone, optional
autologon). The name matters: Windows only looks for `Autounattend.xml` on removable media during the
windowsPE pass; a generalized image's specialize/oobeSystem passes need `Unattend.xml`.

```
qemu-img create -f qcow2 -b sbf-desktop-template.qcow2 -F qcow2 endpoint01.qcow2
```

The lab SSH key is authorized for the Administrator, so the host can manage every clone over SSH.

## Things that are not obvious (and why the scripts do what they do)

- The Winlogon `Shell` value must be the full path `C:\Windows\explorer.exe`. Server Core treats the
  literal default `explorer.exe` specially and still starts SConfig, even with the FOD installed.
- With the FOD, Explorer gives the taskbar, tray and desktop on Server Core, but its own Start menu and
  search do not work; Open-Shell provides the Start menu. Explorer as the shell on Server Core is not
  documented or supported by Microsoft.
- The FOD cannot be installed over SSH ("Access is denied": the Windows Update API refuses network
  logons), so it runs as a SYSTEM scheduled task. On the 20348.587 evaluation build the first attempt
  downloads the payload and fails (`0x80070002`, state Staged); after a reboot the second installs it.
- Open-Shell's first-run settings dialog is pre-dismissed (`ShowedStyle2 = 1`) in the Default profile,
  so new accounts, including domain users, go straight to the desktop.
- Setup's cached `C:\Windows\Panther\unattend.xml` is deleted before sysprep; left in place it is
  found first on a clone's first boot and the clone's own answer file is ignored.
- WHPX on this host needs `-accel whpx,hyperv=off` and cannot warm-reboot Windows guests; the builder
  powers off and cold-starts QEMU instead. Those are host-side choices; nothing in the image depends on them.
