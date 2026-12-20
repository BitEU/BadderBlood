BadderBlood
========
BadderBlood is designed to be an improvement on BadBlood by Secframe. BadBlood randomly fills a Microsoft Active Directory Domain with a structure and thousands of objects. The original tool is very good at what it does, but makes an AD with an unrealistically abysmal configuration. While I won't say such a deployment is impossible, certainly any company that resembles BadBlood deserves to be swept into the dustbin of history.

BadderBlood distinguishes itself in another key area: it adds heavily misconfigured GPOs and services all set up in a realistic manner. Nothing fancy, but it rounds out a terrible domain configuration.


## What's in the box

| Folder | Purpose |
| :--- | :--- |
| `BadderBlood/` | Core AD build: OUs, users, groups, computers, ACLs, attack vectors, and insecure GPOs. Entry point: `Invoke-BadderBlood.ps1`. |
| `content/` | Instructor answer key. `BadderBloodAnswerKey.ps1` audits the domain and reports every finding, why it matters, and the expected fix, and writes the draw.io org charts. `AnswerKey_Sections/AK_OrgChart.ps1` also runs standalone if you just want a chart. |
| `ADServices/` | Vulnerable services built from live AD data: file share (`BadFS`), website (`BadIIS`), and SQL Server (`BadSQL`). |
| `Simulator/` | Continuous background activity (logons, lockouts, helpdesk tickets, orders, email) for Blue Team exercises. See [Simulator/README.md](Simulator/README.md). |

See [info_on_structure.md](info_on_structure.md) for statistical misconfiguration numbers and `Invoke-BadderBlood.ps1` for syntax (changing user/group/computer counts, drift %, etc.).


## Why every account shares a creation date

Springfield Box Factory has been making boxes since **1944**. Only the paperwork goes back to
**1994-02-03**, the day the plant computerised; no employment record predates it. The old domain was
built on the graveyard of a Novell NetWare estate and had been running for three decades until the
instability required the whole forest to be rebuilt.

`whenCreated` is `systemOnly` in the AD schema and cannot be backdated, so the real hire date lives
in `C:\content\employee_master.csv` and in `msDS-cloudExtensionAttribute1` on each account.


## Acknowledgments

SecFrame/David Rowe for making [BadBlood](https://www.secframe.com/badblood/).


## Installation (on a freshly installed Windows Server)

Automated alternative: [VM_setup/README.md](VM_setup/README.md) builds the whole lab in a QEMU VM on a Windows 10/11 PC with one double-click.

1. ```Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools```
2. ```Install-ADDSForest -DomainName "spboxfactory.com"```
3. Wait for the machine to restart
4. ```Set-MpPreference -DisableRealtimeMonitoring $true```
5. ```Install-WindowsFeature -Name ADCS-Cert-Authority -IncludeManagementTools```
6. ```Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -CryptoProviderName "RSA#Microsoft Software Key Storage Provider" -KeyLength 2048 -HashAlgorithmName SHA256 -Force```
    - Then install the DSInternals module, which the SID History attack requires (Invoke-BadderBlood stops if it's missing): ```Install-PackageProvider -Name NuGet -Force; Install-Module DSInternals -RequiredVersion 4.14 -Force```. Pin the version: DSInternals 4.15 and later no longer export ```Add-ADDBSidHistory```.
7. Download this repo and copy its contents to the root of the C drive, so you end up with ```C:\BadderBlood```, ```C:\content```, ```C:\ADServices```, and ```C:\Simulator```
8. Run ```Get-ChildItem -Path C:\BadderBlood, C:\content, C:\ADServices, C:\Simulator -Recurse | Unblock-File```
9. ```powershell.exe -ExecutionPolicy Bypass -File C:\BadderBlood\Invoke-BadderBlood.ps1```
10. The answer key and the draw.io org charts are generated automatically as the last phase of step 9, into a timestamped folder under ```C:\content\```. You get `OrgChart_Company.drawio` plus one chart per department, because the company-wide chart is unreadable at 1200 people. Nothing else to run. Students who get Domain Admin can read anything on the DC, so copy the answer key off it and delete `C:\content` (and the `C:\BadderBlood` / `C:\ADServices` scripts) before they get access; the [VM_setup](VM_setup/README.md) build does this for you.
    - Skip it with ```-SkipAnswerKey``` if you want the domain built without the instructor bundle.
    - Re-run it any time with ```powershell.exe -ExecutionPolicy Bypass -File C:\content\BadderBloodAnswerKey.ps1 -IncludeGPOAnalysis```
    - Want only a chart, without re-auditing the domain? ```powershell.exe -ExecutionPolicy Bypass -File C:\content\AnswerKey_Sections\AK_OrgChart.ps1 -Department PRD```
11. Once the core AD/GPO stuff is run, you can move on to the three services. Run, in this order, these commands:
    1. ```powershell.exe -ExecutionPolicy Bypass -File C:\ADServices\BadFS.ps1```
    2. ```powershell.exe -ExecutionPolicy Bypass -File C:\ADServices\BadIIS.ps1```
    3. ```powershell.exe -ExecutionPolicy Bypass -File C:\ADServices\BadSQL.ps1```
12. Run ```Install-WindowsFeature Net-Framework-Core```
13. Once that is set up, install hMailServer. **Do not script this download** - hmailserver.com sits behind a Cloudflare JS challenge, so `Invoke-WebRequest` and `curl` receive an HTML challenge page saved as an `.exe` rather than the installer, which then fails to run with no useful error. Download it in a browser, or pull a release directly from GitHub, which has no challenge:
    - Browser: https://www.hmailserver.com/download
    - Scriptable: https://github.com/hmailserver/hmailserver/releases
    - When the installer asks for the administrator password, enter `MyP@ssw0rd123!`. The simulator scripts have it hardcoded and stop with an error if it doesn't match.
14. Once hmailserver is setup, run ```powershell.exe -ExecutionPolicy Bypass -File C:\Simulator\Invoke-ContinuousActivitySimulator.ps1 -LabSubnet "10.0.2.0/24"```


## Installation on QEMU

1. Download virtio-win.iso from https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/latest-virtio/
2. Download and install QEMU from https://qemu.weilnetz.de/w64/
3. Download the win server eval ISO you want
4. Create the virtual disk the install goes onto (qcow2 is sparse, so a 120G disk costs ~200 KiB until written):
```qemu-img.exe create -f qcow2 "C:\Users\<you>\Downloads\ws2022.qcow2" 120G```
5. You can now cd to the QEMU dir and run this, changing the paths to reflect your install: 
```.\qemu-system-x86_64.exe -m 16G -smp 8,sockets=1,cores=8,threads=1 -cpu Haswell-v4,vendor=GenuineIntel,+hypervisor,+kvm_pv_unhalt -machine q35 -accel whpx -drive file="C:\Users\wcdaht-srs\Downloads\ws2022.qcow2",format=qcow2,if=virtio -cdrom "C:\Users\wcdaht-srs\Downloads\SERVER_EVAL_x64FRE_en-us.iso" -drive file="C:\Users\wcdaht-srs\Downloads\virtio-win.iso",media=cdrom -boot d -vga std -net nic,model=e1000 -net user```
6. Go through all the install steps, load storage drivers with virtio, etc
7. Once the machine restarts, you can now use this cmd:
```.\qemu-system-x86_64.exe -m 16G -smp 8,sockets=1,cores=8,threads=1 -cpu Haswell-v4,vendor=GenuineIntel,+hypervisor,+kvm_pv_unhalt -machine q35 -accel whpx -drive file="C:\Users\wcdaht-srs\Downloads\ws2022.qcow2",format=qcow2,if=virtio -vga std -net nic,model=e1000 -net user,hostfwd=tcp::3390-:3389```
8. Now you can rdp into it via localhost:3390

Note: QEMU prints ```whpx: injection failed, MSI (0, 0) ... lost (c0350005)``` once at startup. It is cosmetic - the guest still boots and takes keyboard input normally. Do not "fix" it with ```kernel-irqchip=off```; that flag silences the message but wedges the guest at the Windows logo with no error.

Note: if ```qemu-system-x86_64.exe -object whpx-accel,help``` lists a ```hyperv=``` option (newer builds, e.g. 10.2.90), use ```-accel whpx,hyperv=off``` instead of ```-accel whpx```. Otherwise the guest floods stderr with ```WHPX: Unsupported MSR access (0x400000f0)``` and Windows Setup sits at "Getting files ready for installation (0%)" indefinitely.


## Nuking your AD (Just use snapshots instead, really dont do this)

If you want to nuke AD:
1. Run ```Uninstall-ADDSDomainController -LastDomainControllerInDomain -RemoveApplicationPartitions -IgnoreLastDnsServerForZone -LocalAdministratorPassword $LocalAdminPass -Force```
2. ```Restart-Computer -Force```
3. ```Install-ADDSForest -DomainName "spboxfactory.com" -Force```
4. Start from Step 9


## License
This project is licensed under the gplv3 License - see the [LICENSE](LICENSE) file for details


## Disclaimer
Please note: all tools/ scripts in this repo are released for use "AS IS" without any warranties of any kind, including, but not limited to their installation, use, or performance. We disclaim any and all warranties, either express or implied, including but not limited to any warranty of noninfringement, merchantability, and/ or fitness for a particular purpose. We do not warrant that the technology will meet your requirements, that the operation thereof will be uninterrupted or error-free, or that any errors will be corrected.

Any use of these scripts and tools is at your own risk. There is no guarantee that they have been through thorough testing in a comparable environment and we are not responsible for any damage or data loss or time loss incurred with their use.

You are responsible for reviewing and testing any scripts you run thoroughly before use in any non-testing environment.  This tool is not designed for a production environment.