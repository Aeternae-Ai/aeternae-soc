[Contents](README.md) | [Back: Page: Service report](22-page-service-report.md) | [Next: Page: Triage queue](24-page-triage-queue.md)

## Page: Telemetry

`aeternae_threat_hunting/default/data/ui/views/aeternae_overview.xml`, 4 searches.


### Windows events (24 hours)

*Line 22. One number*

**What it shows.** Is Windows data coming in at all? The number should look like yesterday's. Zero means that forwarding has stopped, and that a quiet alert queue proves nothing.

**How it works.** `tstats count` on the macro `aeternae_win_all` (index wineventlog). The range stands in the search itself (`earliest=-24h`), so no time picker changes it. Cheap: it reads only the index files. If your Windows logs lie in another index, change the macro.

```spl
| tstats count where `aeternae_win_all` earliest=-24h
```


### Do the important Windows logs arrive? (7 days)

*Line 31. Table. Time: -7d to now*

**What it shows.** Would you see an attack at all? Each row is a log the detections depend on. Missing in red: nothing of that kind came in, and Setup has the commands that switch it on. None seen: the log arrives, but this event did not happen, or Windows is not set to record it.

**How it works.** Runs the saved report `AETH - Audit coverage` over seven days and renames its columns. The report counts with `tstats`, so it is cheap. The text under the table says how to check with `auditpol` whether failed logons are recorded.

```spl
| savedsearch "AETH - Audit coverage" | rename signal as Log, events as Events, status as Status | table Log Events Status
```


### Alerts in Splunk's own list

*Line 46. Table*

**What it shows.** What has Splunk itself noted under Activity, Triggered Alerts for this app? It is a cross-check for the triage queue. Empty does not mean that nothing fired: Splunk forgets these entries, and you see only the ones you may see.

**How it works.** `rest` asks this search head for the fired alerts of the app. `splunk_server=local` keeps it from asking every indexer. The entry named - is Splunk's own total and is left out. No events are searched.

```spl
| rest /servicesNS/-/aeternae_threat_hunting/alerts/fired_alerts splunk_server=local | where title!="-" | table title triggered_alert_count | rename title as Alert, triggered_alert_count as "Times fired" | sort - "Times fired"
```


### Windows events by log (30 days)

*Line 56. Chart. Time: -30d@d to now*

**What it shows.** How much does each Windows log send per day? The bars should have about the same height every day. A log that disappears, or one that suddenly towers over the others, is a reason to look: the Optimizer page shows who makes it.

**How it works.** `tstats` counts index wineventlog by day and source type. `replace` shortens names such as WinEventLog:Microsoft-Windows-Sysmon/Operational to Sysmon. The second `stats` is needed, because the XML and the classic form of one log then have the same name. `xyseries` makes one column per log.

```spl
| tstats count where `aeternae_win_all` by _time sourcetype span=1d | eval log=replace(replace(sourcetype,"(?i)^(Xml)?WinEventLog:(Microsoft-Windows-)?",""),"/Operational$","") | stats sum(count) as count by _time log | xyseries _time log count
```

---

[Contents](README.md) | [Back: Page: Service report](22-page-service-report.md) | [Next: Page: Triage queue](24-page-triage-queue.md)

Aeternae SOC Community Edition, version 0.11.0 build 175. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
