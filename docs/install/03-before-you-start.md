[Contents](README.md) | [Back: Installation and Setup](02-installation-and-setup.md) | [Next: 2. Install](04-install.md)

## 1. Before you start


### 1.1 What the app is

* Splunk collects logs. The app reads them every hour with 7,770 ready-made detections, as far as your logs allow.
* Every hit becomes one alert in a queue, with its evidence. You close it with a reason, mute it, or send it to a ticket system.
* It runs inside your Splunk. It has no server, no database and no user list of its own.
* It does not collect logs from your machines. Splunk and its forwarders do that. The one log it can fetch itself is the Okta System Log.
* It only looks. It does not block an address, stop a program or change a setting on the machines it watches.


### 1.2 The way of a log line to an alert

```text
  a machine                      your Splunk                                    you
 +-------------------+          +---------------------------------------------+
 | Windows, Linux,   |          |                                             |
 | web server, cloud |          |  index            for example "wineventlog" |
 |                   |          |    |                                        |
 | 1 something       |          |    | 3 a search macro says where each       |
 |   happens and is  |          |    |   kind of log is (Setup > Data)        |
 |   written to a log|          |    v                                        |
 |        |          |          |  detection searches, once an hour,          |
 |        v          |          |  each reads one hour of logs                |
 | 2 the forwarder   |          |    |                                        |
 |   sends it -------+--------->|    | 4 a rule matches                       |
 +-------------------+          |    v                                        |
                                |  is the rule switched off? muted for this   |
                                |  entity? does an exclusion fit?             |
                                |    |            |                           |
                                |    | no         | yes: nothing is opened    |
                                |    v            v                           |
                                |  5 one alert for each rule and entity.      |
                                |    A repeat within 24 hours adds to the     |   +--------+
                                |    open alert instead of a new one ---------+-->|6 Triage|
                                |    (KV store), evidence in index aeth_audit |   |  queue |
                                +---------------------------------------------+   +--------+
```

Two things follow from this picture, and most questions of the first day are answered by them:

* **A log that does not arrive cannot be detected on.** Steps 1 and 2 are your work, and they matter more than anything in the app.
* **An alert comes with a delay of 5 to about 75 minutes.** A detection search runs once an hour and reads from 65 minutes ago to 5 minutes ago.


### 1.3 What you need

| | What is needed | Remark |
|---|---|---|
| Splunk | Splunk Enterprise, one server (search head and indexer in one) | Run on 9.0.0 (Windows) up to build 180, and from build 183 on 10.9.0.3 (Linux, a test copy). Later builds than 180 were not run on 9.0.0, and the versions in between were not tried. A search head cluster was not tried. The app is not for Splunk Cloud: it installs its detections into its own folders, which Splunk Cloud does not allow. |
| Operating system | Windows or Linux | Windows with Splunk 9.0.0 up to build 180, Linux with 10.9.0.3 on a test copy, since build 190 with public practice data. |
| Licence | Trial, Developer or Enterprise | See 1.4. Splunk Free does not fill the queue. |
| KV store | Must run | It does, unless somebody switched it off. Check: `splunk show kvstore-status` on the command line. |
| Disk | 30 MB for the app, plus lists and your logs | See 1.5. |
| CPU | 12 cores is Splunk's reference, less works with less data | See 1.5. |
| Rights | A Splunk user with the role `admin` | Setup can be opened by `admin` only. (The shipped list also names `sc_admin`, the admin role of Splunk Cloud; on Splunk Enterprise there is no such role unless you make one.) |
| Network | Nothing has to be open to the internet | Threat lists and optional services need ways out: 1.7. |
| Add-ons | None | Splunk's Common Information Model add-on (free) makes 129 more detections run. |
| A restart | One, after the installation | Plan it: Splunk is away for some minutes. |


### 1.4 Which Splunk licence

| Licence | Logs a day | What works |
|---|---|---|
| Enterprise Trial (every new installation) | 500 MB, for 60 days | Everything but the test data, which needs more than 1 GB a day. |
| Splunk Free (after the trial) | 500 MB, without an end | **Not the queue.** Splunk Free triggers no alerts, and the queue is filled by an alert action. The pages, the catalogue and searches by hand do not depend on that. Nobody has tried it. |
| Developer | 10 GB, 6 months, renewable | Everything. Splunk allows it for developing and testing only. |
| Enterprise | What you bought | Everything. |

Two more facts about Splunk Free. It has no users and no roles: whoever reaches Splunk Web is an administrator. So never let it be reached
from a network you do not trust. And logins for clients and access rules (3.4, 3.5) cannot work there.

**What happens over the limit.** Splunk writes a warning for each day over the licence. On Splunk Free three such days within 30 stop all
searches until the count drops; collecting goes on. Leave room: when an app is installed or an input is changed, Splunk restarts its
reader of the Windows logs. Once in about 180 of such restarts it lost its place in the author's test and read most of a day of Sysmon
again, 600 MB, stored twice. On a 500 MB licence that is one day over the limit. The app tells you when it happens (alert "Engine: a log
was read twice").


### 1.5 Size: CPU, memory, disk, licence

**What runs.** After installation 509 detection searches are scheduled, plus 7 for data models that stay off until Splunk's Common
Information Model add-on is there. They are spread over the hour, 8 or 9 start each minute, and each reads one hour of one kind of log.
Fourteen smaller searches keep the engine going (backup, Optimizer, audit trail, rows that wait for the queue, AI if you use it).

**How many places that takes.** Splunk runs only so many searches at once. As Splunk ships, that is 6 plus one for each CPU core, and half
of these places may be used by scheduled searches. If each detection search takes S seconds, they fill `509 x S / 3600` places on average:

| One search takes | Places used on average | 4 cores (5 places) | 8 cores (7 places) | 12 cores (9 places) |
|---|---|---|---|---|
| 5 seconds | 0.7 | fine | fine | fine |
| 10 seconds | 1.4 | fine | fine | fine |
| 20 seconds | 2.8 | close | fine | fine |
| 30 seconds | 4.2 | too much | close | fine |
| 60 seconds | 8.5 | too much | too much | too much |

The more logs an hour holds, the longer each search takes. You do not have to guess: **Detect > Engine health** shows the longest run and
the skipped runs, and **Detect > Optimizer** shows the places in use and says so above 60 percent.

**Memory.** Splunk's reference machine has 12 cores and 12 GB. For a test with a few machines, 4 cores and 8 GB are a reasonable start.

**Disk.**

| What | Size | Kept |
|---|---|---|
| The app | About 30 MB | |
| Threat lists | Grow with the lists; the address-to-network table is the largest, up to 3 million lines | Replaced at each download |
| Index `aeth_audit` (evidence and the audit trail) | At most 200 result rows for each alert and run, usually far fewer | Two years |
| Index `aeternae` (status of the threat lists, Okta log if set up) | Small without Okta | As Splunk's default for a new index |
| Nightly backup of the queue | Compressed, small | The last 14 files |
| Rows that wait to be filed, when Splunk's store did not answer (5.3) | Nothing in normal times, 200 MB at most | Until they are filed, 7 days at most |
| Your own logs | The large part, and not the app's | As you set it in Settings > Indexes |

**Licence.** What the app writes into its own indexes counts against the licence like any other log. That is the evidence of each alert, the
audit trail and status lines. With a calm queue it is a few megabytes a day.

**A worked example for a small site.** Ten Windows PCs and one server, Sysmon with the smaller configuration, one Splunk server with 8 cores:

1. Install everything on **one** PC first and let it run for a day.
2. Look at **Detect > Optimizer**, press **Check now**, and read **Logs a day**. That is the amount of one PC plus the server.
3. Multiply. If ten PCs would take more than about 70 percent of your licence, thin out first (the Optimizer shows what), then add the others.
4. Add the others two or three at a time, one day apart.


### 1.6 Rights

| Who | Needs | Why |
|---|---|---|
| You | Splunk role `admin` | Install, restart, Setup, switching log sources, saving keys. |
| People who work alerts | One of the SOC roles. As shipped: `admin` and `power` | The queue is closed to everybody else from the first start (the shipped lists also name `sc_admin`, an administrator's role: **Setup > Access**). |
| People who only look at Splunk | Nothing | With the role `user` alone they can open the pages, but not read the queue. |
| On the Windows machines | A local administrator, once | To switch on auditing and install Sysmon. |
| The forwarder's account | The right to read the Security and Sysmon logs | The forwarder's local system account has it. A lower account needs the Windows group "Event Log Readers". |


### 1.7 Ways out to the network

The app works without any way out. Each line below can stay closed; then the part in the last column is missing.
All connections start on the Splunk server. The services of this table are reached over HTTPS on port 443; email goes to the mail server and port that Splunk is set to, and an AI model, a ticket system or a webhook of your own is reached at the address and port you type in Setup (plain `http://` only when it runs on the Splunk server itself). Only the download of the detections follows a redirect, and only to GitHub's own addresses. The app has no field for a proxy.

| Address | For | When it is used |
|---|---|---|
| `check.torproject.org` | List of Tor exits | Every 6 hours, from the first day |
| `www.spamhaus.org` | Spamhaus DROP list | Once a day, from the first day |
| `raw.githubusercontent.com` | FireHOL level 1 list | Once a day, from the first day |
| `feodotracker.abuse.ch`, `sslbl.abuse.ch` | Botnet servers | Every 6 hours, from the first day |
| `iptoasn.com` | Which network an address belongs to | Once a week, from the first day |
| `api.openai.com`, `api.anthropic.com`, `api.moonshot.ai`, `api.z.ai`, or your own address | AI assistant | Only the one you choose, after you set it up |
| `api.abuseipdb.com`, `api.greynoise.io`, `www.virustotal.com`, `api.shodan.io` | Looking up an address, domain or file hash | Somebody presses **Enrich IP** or runs `aethenrich`. GreyNoise answers without a key, so that one is asked also before any key is saved; the others once their keys are in Setup |
| `api.hudsonrock.com` | Stolen passwords of your domains | Every 6 hours, after you switch it on |
| Your Okta address | Okta System Log | Every 2 minutes, after you set it up |
| Your ticket system, your mail server | Tickets | Somebody escalates an alert |
| `github.com`, `raw.githubusercontent.com` and three more addresses of GitHub (`objects.`, `media.` and `release-assets.githubusercontent.com`) | The detections, when the package came without them (2.1) | An admin presses **Download and install the detections**, **Install all packs** or **Set everything up and check it** |
| `media.githubusercontent.com`, `raw.githubusercontent.com` | Test data | After you press **Install test data** |

**What leaves with it.** For the threat lists: nothing but the request itself. What each optional service receives is said in its section of
part 3. Nothing is sent to the makers of the app.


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


### 1.12 Clocks and names

* **Clocks.** Let every machine take its time from a time server. A machine whose clock is more than an hour behind sends events that lie before
  the hour the detections read, and nothing fires for them; one whose clock is ahead is read late, when that hour has come.
* **Host names.** An alert, a mute and an exclusion go by the host name. Give each machine a name that is used once.


### 1.13 Checklist to print

```text
+----------------------------------------------------------------------------------------+
|  BEFORE THE INSTALLATION                                              date: __________ |
|                                                                                        |
|  Splunk                                                                                |
|  [ ] Version read under Help > About: ____________   (run on: 9.0.0, 10.9.0.3)         |
|  [ ] Licence: trial / developer / enterprise, ______ MB a day   (not: Splunk Free)     |
|  [ ] "splunk show kvstore-status" says ready                                           |
|  [ ] I can sign in with a user that has the role admin                                 |
|  [ ] Free disk: ______ GB        CPU cores: ______        memory: ______ GB            |
|  [ ] A time for one restart is agreed: ____________                                    |
|                                                                                        |
|  Logs                                                                                  |
|  [ ] Index "wineventlog" exists                                                        |
|  [ ] First Windows machine: ____________________                                       |
|      [ ] audit settings    [ ] command lines    [ ] PowerShell script blocks           |
|      [ ] Sysmon (install-sysmon.log ends with DONE)                                    |
|      [ ] Sysmon collected as XML                                                       |
|  [ ] Linux: sign-ins, audit log                                                        |
|  [ ] Web server log      [ ] Microsoft 365 / Entra ID      [ ] other: ____________     |
|  [ ] The search "| tstats count where index=* by index sourcetype" shows them all      |
|                                                                                        |
|  People                                                                                |
|  [ ] Who works the queue: ____________________  Splunk role: ______________            |
|  [ ] Who may switch a detection off: ____________________                              |
|  [ ] Who is called when an alert is real: ____________________  phone: ____________    |
|                                                                                        |
|  Optional, can wait                                                                    |
|  [ ] Ticket system: ______________   [ ] mail server set in Splunk                     |
|  [ ] AI provider: ______________     allowed by: ______________ (alert text leaves)    |
|  [ ] Lookup keys: AbuseIPDB / VirusTotal / Shodan / GreyNoise                          |
|  [ ] Firewall opened for the threat lists (1.7)                                        |
+----------------------------------------------------------------------------------------+
```

---

[Contents](README.md) | [Back: Installation and Setup](02-installation-and-setup.md) | [Next: 2. Install](04-install.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
