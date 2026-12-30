# Sysmon for the Windows detections

Aeternae SOC, by Aeternae Research. AETERNAE is a service mark of Ashley Perez and Joshua Ragland (USPTO application
serial no. 99917733). The name, logo and attribution stay in every copy: `BRANDING.md`, `LICENSING.md`.

Most Windows detections of the app read what Microsoft's free Sysmon records. These scripts install it with a
configuration that fits, on the Windows machine you want to watch. Sysmon itself is not in this folder.

| File | What it does |
|---|---|
| `install-sysmon.cmd` | Asks for administrator rights, downloads Sysmon from Microsoft (`download.sysinternals.com`), refuses it unless it is signed by Microsoft, installs it with `sysmonconfig-export.xml`, turns on the Task Scheduler log and makes the Sysmon log 256 MB. |
| `upgrade-sysmon-config.cmd` | Switches an installed Sysmon to `sysmonconfig-modular.xml`, which also records image loads and process access, far more named pipes, and more of the rest. About 245 detections read those three. Keeps the old configuration, and puts it back if Sysmon refuses the new one. The log becomes 512 MB. |

Start with the first; add the second when you have seen how much one machine sends. Both write a `.log` file next to
themselves. Expect the second to send clearly more events: on a 500 MB licence try it on one machine.

Sysmon only writes to the Windows event log. To get the events into Splunk, collect the channel
`Microsoft-Windows-Sysmon/Operational` with a Universal Forwarder, rendered as XML (`renderXml = true`).

By using Sysmon you accept Microsoft's licence for it: `install-sysmon.ps1` passes `-accepteula` for you.

## Whose configurations these are

| File | From | Licence |
|---|---|---|
| `sysmonconfig-export.xml` | [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config), version 74, unchanged | Creative Commons Attribution 4.0 (`licenses/CC-BY-4.0.txt`) |
| `sysmonconfig-modular.xml` | [olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular), the "balanced" configuration as taken in December 2026 | MIT (`licenses/MIT-sysmon-modular.txt`); it names SwiftOnSecurity's configuration as the source of some rules |

Newer versions are on the two project pages. To use one, put it in this folder under the same name.
