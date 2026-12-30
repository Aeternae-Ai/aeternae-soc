# Which logs matter and how to switch them on

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

### 1.8 Which logs matter most

The number on the right says how many detections run once this log arrives with all its fields. It is counted from the catalogue of this version.

| Rank | Log | What it shows | Detections |
|---|---|---|---|
| 1 | Windows: started programs with their command lines. From Sysmon (event 1) or from the Security log (event 4688) | Almost every attack starts a program at some point | 2,470 |
| 2 | Sysmon, the other events | Files, registry, network connections, DNS, drivers, injected code | about 1,700 |
| 3 | PowerShell script blocks (event 4104) and modules (4103) | What a script really did, even when it was hidden | about 440 |
| 4 | Windows Security log | Logons, failed logons, new accounts, group changes | about 375 |
| 5 | Linux: started programs, audit log, sign-ins | The same for Linux | about 440 |
| 6 | Microsoft 365, Entra ID and Azure | Sign-ins and changes in the cloud | about 290 |
| 7 | Web server access log | Probing and attacks on your website | 177 |
| 8 | Network devices of Cisco | Firewall, VPN, protection on PCs | about 150 |
| 9 | Amazon Web Services | Changes to accounts, keys, storage | 125 |
| 10 | Windows System log | New services, cleared logs, crashes | about 95 |
| 11 | Windows Defender log | What the virus scanner found or somebody switched off | 17 |

**A good start for a small organisation:** ranks 1 to 4 on every Windows server and on the PCs of the people with the most rights, Defender's
log everywhere, and the cloud you use. That is worth more than a little of everything.


### 1.9 Windows: switch the records on

As installed, Windows records logons but not what programs do. Five steps change that. Do them on one machine first.

**Step 1: audit settings.** Open a Command Prompt **as administrator** and run these lines. They stand in Setup as well, with a **Copy** button
(3.11).

```text
auditpol /set /subcategory:"Process Creation" /success:enable
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
        /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
auditpol /set /subcategory:"Other Object Access Events" /success:enable
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
        /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
```

(The two `reg add` commands are one line each; they are broken here to fit the page.)

| Line | What it records | Event |
|---|---|---|
| Process Creation | Every started program | 4688 |
| ProcessCreationIncludeCmdLine | The command line in that event. Without it the event is of little use | 4688 |
| Logon | Good and failed sign-ins | 4624, 4625 |
| Credential Validation | Password checks, important on domain controllers | 4776 |
| User Account Management | New, changed, locked accounts | 4720 and others |
| Security Group Management | Who was put in which group | 4728, 4732, 4756 |
| Other Object Access Events | New and changed scheduled tasks | 4698 and others |
| ScriptBlockLogging | The full text of PowerShell scripts | 4104 |

Things to know:

* **Passwords in command lines.** From now on, a password typed on a command line stands in the log. Tell your administrators.
* **Group policy wins.** In a domain, set the same things in a group policy (Computer Configuration > Policies > Windows Settings > Security
  Settings > Advanced Audit Policy Configuration). A policy replaces what you typed by hand.
* **Windows in another language.** The names of the audit categories are translated there. `auditpol /list /subcategory:*` shows them.
* Check with `auditpol /get /category:*`.

**Step 2: Sysmon.** Sysmon is a free Microsoft program that records far more than Windows does. Two scripts install it. They are in the package
`aeternae-sysmon-0.11.0.zip` on the Releases page, and in the folder `sysmon/` of the app's source. Unpack the folder on the machine and start
the `.cmd` file with a double click; it asks for administrator rights by itself. Sysmon itself is not in the package.

| Script | What it does | Log size it sets |
|---|---|---|
| `install-sysmon.cmd` | Downloads Sysmon from Microsoft, refuses it unless Microsoft signed it, installs it with a configuration that fits, and switches on the log of the task scheduler. | 256 MB |
| `upgrade-sysmon-config.cmd` | Gives an installed Sysmon a fuller configuration: also loaded libraries and access to other programs, far more named pipes, and more of the rest. About 245 detections read those three. Keeps the old configuration and puts it back if Sysmon refuses the new one. | 512 MB |

Start with the first. Add the second after a day, when you know how much one machine sends; expect clearly more events. On a 500 MB licence try
it on one machine only. Each script writes a file with the extension `.log` next to itself. The last line must read `DONE`; a line with `ERROR` says what went wrong.

| Message in the log | What to do |
|---|---|
| `ERROR: run this as administrator` | Start the `.cmd` file, not the `.ps1` file. |
| `Sysmon signature check failed` | The download was changed or broken on its way. Do not go on; try again from another network. |
| `Sysmon is not installed. Run install-sysmon.cmd first.` | The upgrade script needs an installed Sysmon. |
| `Sysmon rejected the config` | The old configuration was put back. Update Sysmon, then try again. |

**Step 3: an index for Windows logs.** In Splunk open **Settings > Indexes > New Index**, type the name `wineventlog`, and save. The app looks
there first. Another name works too; the scan in Setup finds it.

**Step 4: collect.** On the machine with Splunk itself, or in a forwarder on each other machine, the logs are switched on in a file
`inputs.conf`. For a forwarder: `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`.

```text
[WinEventLog://Security]
index = wineventlog
disabled = 0

[WinEventLog://System]
index = wineventlog
disabled = 0

[WinEventLog://Application]
index = wineventlog
disabled = 0
renderXml = false

[WinEventLog://Microsoft-Windows-PowerShell/Operational]
index = wineventlog
disabled = 0

[WinEventLog://Windows PowerShell]
index = wineventlog
disabled = 0

[WinEventLog://Microsoft-Windows-Windows Defender/Operational]
index = wineventlog
disabled = 0

[WinEventLog://Microsoft-Windows-TaskScheduler/Operational]
index = wineventlog
disabled = 0

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
index = wineventlog
disabled = 0
renderXml = true
```

* **Sysmon has to be XML** (`renderXml = true`). The app reads it in that form.
* **The Application log must not be XML.** The Setup page warns you when it is.
* **Security, System and PowerShell** can be either. The classic form (without `renderXml`) carries every field; the XML form carries 42 of the 56 fields the Security detections use.
* The classic field names are the English ones. On a Windows in another language, collect the Security log as XML.
* Restart the forwarder afterwards (service "SplunkForwarder").
* If machines send to this Splunk for the first time, open the door for them: **Settings > Forwarding and receiving > Configure receiving > New
  Receiving Port**, 9997 is usual. Allow that port in the firewall for your machines only.

**Step 5: look whether it arrives.** After ten minutes run this over the last hour:

```text
| tstats count where index=wineventlog by sourcetype host
```

You should see one line for each log and machine. The page **Telemetry** has a panel "Do the important Windows logs arrive? (7 days)" that names nine
signals. "none seen" there means: the log arrives, but that event did not happen or Windows is not set to record it. "missing" means nothing came.


### 1.10 Linux

| What | How to get it | Source type the app looks for | Detections |
|---|---|---|---|
| Started programs, files, connections | Sysmon for Linux (Microsoft, free), its log collected from the system log | `sysmon:linux` | about 280 |
| Audit log | The service `auditd` with rules for program starts; collect `/var/log/audit/audit.log` | `linux_audit` | about 120 |
| Sign-ins and `sudo` | Collect `/var/log/auth.log` (Debian, Ubuntu) or `/var/log/secure` (Red Hat family) | `linux_secure` | 5 |
| System log | Collect `/var/log/syslog` or `/var/log/messages` | `syslog` or `linux_messages_syslog` | 9 |

An example for a forwarder on Debian or Ubuntu (`/opt/splunkforwarder/etc/system/local/inputs.conf`), into an index `linux` that you made before:

```text
[monitor:///var/log/auth.log]
index = linux
sourcetype = linux_secure

[monitor:///var/log/audit/audit.log]
index = linux
sourcetype = linux_audit
```

The forwarder must be allowed to read these files. An audit log without rules records little: to see started programs, add a rule for the system
call `execve`, for example `-a always,exit -F arch=b64 -S execve -k exec` in `/etc/audit/rules.d/exec.rules`, then run `augenrules --load`.


### 1.11 Web server, network, cloud

Cloud logs come through Splunk's own add-ons from splunkbase.splunk.com. The app needs none of them to run, but it reads what they collect.

| Log | How it usually arrives | Source type |
|---|---|---|
| Web server | A forwarder reads the access log. Use the "combined" format | `access_combined` |
| Microsoft 365 | Splunk Add-on for Microsoft Office 365 | `o365:management:activity` |
| Entra ID sign-ins and changes | Splunk's add-ons for Azure or Microsoft Cloud Services | `ms:aad:signin`, `ms:aad:audit`, `azure:monitor:aad` |
| Azure activity | The same | `mscs:azure:audit`, `azure:monitor:activity` |
| Amazon CloudTrail | Splunk Add-on for AWS | `aws:cloudtrail` |
| Google Cloud | Splunk Add-on for Google Cloud Platform | `google:gcp:pubsub:audit...`, `google:gcp:pubsub:message` |
| GitHub audit log | Splunk Add-on for GitHub | `github:cloud:audit`, `github:enterprise:audit` |
| Okta | This app itself (3.2), or Splunk's add-on | `OktaIM2:log` |
| Fortinet firewall | Its add-on | `fgt_event`, `fortigate_event` |
| Zeek | Its JSON logs through a forwarder | `zeek:http:json`, `zeek:dns:json` and others |

For cloud logs the field names differ between add-ons. The detections that came from Splunk Security Content were written for the names of Splunk's
add-ons and work with them. Many of the others were written for other names and stay silent until fields are mapped (3.2, "The Fields column"). A
source whose names were not checked on real logs carries the remark "Its field names were not checked on real data."
