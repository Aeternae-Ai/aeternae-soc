[Contents](README.md) | [Back: Tests](32-tests.md) | [Next: File inventory](34-file-inventory.md)

# Settings encyclopedia

What the app's configuration files define.


## Alert actions

1 entry in `aeternae_threat_hunting/default/alert_actions.conf`.

| Line | Name | What it is for |
|---|---|---|
| 16 | `aeth_queue` | Defines the alert action that runs `aeth_queue.py`: it turns search results into alerts in the triage queue and writes evidence and audit events. Used by the detection packs, installed packs, the built-in alerts and alerts made in Setup. With `param.replay = 1` it only files rows that earlier runs had to hold. |


## App definition

5 entries in `aeternae_threat_hunting/default/app.conf`.

| Line | Name | What it is for |
|---|---|---|
| 16 | `install` | Marks a new install as not configured, so Splunk opens Setup first, and holds the build number (193) that browsers and Splunk use to tell versions apart. `check_app.py` refuses a package where it is wrong. |
| 21 | `launcher` | Gives the author, the description and the version (0.11.0) that Splunk shows for the app in its app list and launcher. The author line names the owners' company and, as `app.conf.spec` asks of an app on Splunkbase, the splunk.com user name it is published under. `check_app.py` compares this version with the one in `[id]`. |
| 26 | `ui` | Makes the app visible in Splunk Web (`is_visible = 1`: Splunk's rules for apps ask for 0 or 1) under the name Aeternae SOC Community Edition and names `aeternae_setup` as the page Splunk sends a new admin to. |
| 32 | `package` | Names the app's folder id, `aeternae_threat_hunting`, for Splunk's packaging and leaves Splunk's look for updates of the app on: Splunkbase refuses a package that switches it off, and so does `check_app.py`. |
| 38 | `id` | Repeats the app's name and version where Splunk 10 and AppInspect read them. Both versions in the file are raised together; `check_app.py` compares them. |


## KV collections

21 entries in `aeternae_threat_hunting/default/collections.conf`.

| Line | Name | What it is for |
|---|---|---|
| 17 | `aeth_alerts` | Holds the triage queue, one record per alert: rule, severity, status, owner, entity, client, ticket, AI verdict and OSINT note. Written by the alert action, the triage page, `aethticket` and `aethai`; read by nearly every page. |
| 61 | `aeth_notes` | Holds the notes on alerts, one record per note tied by `alert_id`, with author and kind. Written by the triage page, `aethticket` and `aethai`; shown on the triage page and added to tickets. |
| 72 | `aeth_validation` | Holds one check result per detection: does it parse, hits on BOTS v3 and local logs, unit test result. Written by `browser_validate.js`, exported for the pipeline build, and read by the Engine health page for its unit test count. |
| 87 | `aeth_enrich_cache` | Keeps answers of AbuseIPDB, GreyNoise, VirusTotal and Shodan for 24 hours, keyed by provider and value, so `aethenrich` does not use up rate limits. The nightly backup leaves it out. |
| 93 | `aeth_tickets` | Holds the tickets of the built-in `local` ticket system, for sites with no outside tool: status, summary, description and comments. Written by `aeth_ticket.py` when an alert is escalated, commented or closed. |
| 104 | `aeth_settings` | Holds the app's settings, one record per topic, such as `access`, `ai`, `ticketing`, `queue`, `hudson`, `okta` and `attackdata`. Mostly saved by Setup and read by the pages and commands; keys and passwords are never kept here. |
| 108 | `aeth_rule_state` | Lists detections switched off for everyone. Every detection pack looks a hit's rule up here and drops it when the state is off. Written by the triage page, the AI chat and Setup, undone on the Tuning page. |
| 116 | `aeth_suppress` | Holds mutes: one detection kept silent for one entity until a date, for all clients or one. Written by the triage page and the AI chat, applied by `aeth_queue.py`, listed on Tuning and Engine health. |
| 127 | `aeth_chat` | Keeps the last messages of each analyst's AI chat, one record per user name, so the conversation follows them from page to page. Read and written by the AI box in `dashboard.js`. |
| 134 | `aeth_groups` | Holds the groups made in Setup, Users and groups: name, kind (SOC or client team), its Splunk role, its clients and what its members may do. The gate reads it to decide what a client user is allowed. |
| 144 | `aeth_hudson` | Holds one record per credential that Hudson Rock found in infostealer logs: account, domain, computer and dates, never the password. Written by `aethhudson`; the stolen-account alert looks open alerts up in it. |
| 157 | `aeth_jobs` | Holds the tasks of the Job board: title, detail, owner, status, priority, due date, alert and client. Written by the board and by `aethai`, whose swarm works the tasks owned by the AI. |
| 165 | `aeth_job_log` | Holds the log of what the AI swarm said and did on each task, by `job_id` and time. Written by `aethai` and shown under the task on the Job board. |
| 172 | `aeth_tuning` | Holds tunings: exclusions that drop result rows matching every condition, and severity changes. Written by the Tuning page and the AI chat, applied and counted by `aeth_queue.py` when alerts are opened. |
| 181 | `aeth_clients` | Holds the client (tenant) registry: name, index, host, sourcetype and server patterns, roles, Jira project, domains and evidence index. Saved in Setup, Clients; read by the gate, the queue, tickets, the AI and the pages. |
| 204 | `aeth_client_index` | Maps an exact index name to its client. Written by `AETH Clients - Rebuild map` and read by the `aeth_client` macros first, so the number of clients does not slow the detection packs. |
| 213 | `aeth_client_rules` | Lists detections switched off for one client only, keyed by client and rule id. Written by the triage page, the AI chat and the noise governor in `aeth_queue.py`, which also applies it. |
| 227 | `aeth_audit_outbox` | Holds audit events left by people who may not write to an index. A scheduled search moves them to `aeth_audit` every 5 minutes; the engine watchdog alerts when they get stuck. |
| 237 | `aeth_packs` | Holds one record per detection pack installed in Setup: version, author, licence, counts of live and parked detections, its searches and whether it is off. Written and read by `aeth_packs.js`. |
| 252 | `aeth_pack_rules` | Holds every detection of the installed packs: title, severity, ATT&CK ids, search, state and the reason it is parked. Written by `aeth_packs.js`; the packs' own searches and the Detections page read it. |
| 272 | `aeth_optimizer` | Holds the Optimizer's records: settings, last state, findings, usual hours, the running check, and one per change with the old values so it can be undone. Read and written by `aeth_optimize.py`; the backup (`aeth_backup.py`) copies it and can bring it back. |


## Search commands

12 entries in `aeternae_threat_hunting/default/commands.conf`.

| Line | Name | What it is for |
|---|---|---|
| 18 | `aethenrich` | Registers the search command that looks IPs, hashes and domains up at AbuseIPDB, GreyNoise, VirusTotal and Shodan with the keys saved in Setup. Run by Enrich IP on an alert, through `aeth_enrich_ip`, or by hand. |
| 24 | `aethticket` | Registers the search command that opens a ticket for an alert, comments on it, closes it or reads its status. Run by the triage page, by Hudson Rock's auto ticket and by Setup's connection check for Jira. Marked as risky: Splunk Web asks before it runs it from a link. |
| 31 | `aethai` | Registers the AI command: questions from the AI box, triage in burnout mode, the swarm on the Job board, confirmed changes, and moving the audit outbox. Used by the pages, Setup and three scheduled searches. Marked as risky: Splunk Web asks before it runs it from a link. |
| 38 | `aethhudson` | Registers the search command that pulls stolen credentials from Hudson Rock, tests the key and domains, and opens tickets for new ones. Run by two scheduled searches and by the Setup page. Marked as risky: Splunk Web asks before it runs it from a link. |
| 45 | `aethbrand` | Registers the search command that compares the SHA-256 of the app's brand files with the list in `aeth_brand.json` and returns one row per file. For anyone who wants to check an install; it changes nothing. |
| 51 | `aethdata` | Registers the admin's command that installs the test data: status, start, pause, and run, which downloads and indexes one batch of Splunk's attack_data. Used by Setup, Test data, and its scheduled search. Marked as risky: Splunk Web asks before it runs it from a link. |
| 58 | `aethbackup` | Registers the admin's command that backs the app's KV collections up to a file, lists backups, restores one collection, and deletes old closed alerts. Run by two saved searches, or by hand for a restore. Marked as risky: Splunk Web asks before it runs it from a link. |
| 65 | `aethdetections` | Registers `aethdetections`, run by `aeth_detections.py`: says whether the detections are installed, and fetches and installs them (`action=status` or `action=install`). For admins only; Setup > Detection packs and the first run call it. Marked as risky: Splunk Web asks before it runs it from a link. |
| 72 | `aethq` | Registers the search command that reads a queue collection as the caller may see it: straight from the KV store for the SOC, through the gate for client users. The dashboards use it through `aeth_my_alerts`. |
| 78 | `aethreplay` | Registers the admin's command that runs detections before and after a change and compares the rows. Its pairs come from `replay-plan` in the pipeline; developers use it, and it writes nothing. Marked as risky: Splunk Web asks before it runs it from a link. |
| 85 | `aethmine` | Registers the search command that keeps only rows whose `alert_id` belongs to an alert the caller may see, and adds client and other alert fields. The Command center, triage and ATT&CK pages put it after audit searches. |
| 91 | `aethoptimize` | Registers the Optimizer's command: status, check, apply, undo, ignore, mode and the hourly watch. Used by the Optimizer page and its two scheduled searches; the SOC roles may only read the status. Marked as risky: Splunk Web asks before it runs it from a link. |


## Event types

8 entries in `aeternae_threat_hunting/default/eventtypes.conf`.

| Line | Name | What it is for |
|---|---|---|
| 20 | `aeth_cim_process` | Selects program starts (Sysmon event 1 and Security event 4688) so that `tags.conf` can tag them for the CIM Endpoint data model. Used where Splunk's CIM add-on is installed, by the `cim` detection packs. |
| 23 | `aeth_cim_network` | Selects Sysmon network connections (event 3) so that they get the CIM Network Traffic tags. Used by the add-on's data model and the `cim` detection packs that read it. |
| 26 | `aeth_cim_dns` | Selects Sysmon DNS queries (event 22) so that they get the CIM Network Resolution tags. Used by the add-on's data model and the `cim` detections about DNS. |
| 29 | `aeth_cim_registry` | Selects Sysmon registry events (12, 13 and 14) so that they are tagged for the Registry part of the CIM Endpoint data model, which the `cim` detections about registry changes search. |
| 32 | `aeth_cim_filesystem` | Selects Sysmon file events (11 created, 23 and 26 deleted) so that they are tagged for the Filesystem part of the CIM Endpoint data model, which the `cim` file detections search. |
| 35 | `aeth_cim_authentication` | Selects successful and failed Windows logons (Security events 4624 and 4625) so that they get the CIM Authentication tag. Used by the data model and the `cim` logon detections. |
| 38 | `aeth_cim_change` | Selects Windows account and group changes in the Security log, from account created (4720) to group deleted, so that they are tagged for the CIM Change data model and the `cim` detections on it. |
| 41 | `aeth_cim_web` | Selects web server access logs (`access_combined`) so that they get the CIM Web tag. Used by the add-on's Web data model and the `cim` detections that search it. |


## Indexes

2 entries in `aeternae_threat_hunting/default/indexes.conf`.

| Line | Name | What it is for |
|---|---|---|
| 18 | `aeth_audit` | Defines the index for the audit trail and the evidence of alerts, kept for two years. Written by the alert action, the commands and the outbox search; read by the triage, Command center, Investigate and ATT&CK pages. |
| 26 | `aeternae` | Defines the index for what the app itself collects: status events of the threat lists and, once it is set up, the Okta System Log. Sets only the paths, so an index of this name made earlier keeps its own settings. |


## Inputs

8 entries in `aeternae_threat_hunting/default/inputs.conf`.

| Line | Name | What it is for |
|---|---|---|
| 17 | `aeth_osint` | Sets Python 3 for every `aeth_osint` input. These inputs run `aeth_osint.py`, which downloads one free list each, rebuilds the lookup files and writes a status event `aeth:osint`. |
| 21 | `aeth_osint://tor` | Downloads the Tor exit node list every 6 hours into the lookup `aeth_osint_ip`, where alerts, the OSINT page and the outbound connection alert look addresses up. |
| 28 | `aeth_osint://spamhaus_drop` | Downloads the Spamhaus DROP list of hijacked and criminal networks once a day into `aeth_osint_ip`. The two listed-network alerts, the OSINT page and alert enrichment use it. |
| 35 | `aeth_osint://firehol_l1` | Downloads the FireHOL Level 1 list of attacking networks once a day into `aeth_osint_ip`, for alert enrichment, the OSINT page and the outbound connection alert. Private ranges in it are skipped. |
| 42 | `aeth_osint://feodo` | Downloads abuse.ch's Feodo Tracker list of botnet control servers every 6 hours into `aeth_osint_ip`. The two listed-network alerts, the OSINT page and alert enrichment use it; an empty list is accepted. |
| 49 | `aeth_osint://sslbl` | Downloads abuse.ch's SSLBL list of botnet control servers every 6 hours into `aeth_osint_ip`, for the two listed-network alerts, the OSINT page and alert enrichment. |
| 56 | `aeth_osint://iptoasn` | Downloads the IP-to-network table of iptoasn.com once a week into the lookups `aeth_asn` and `aeth_asn_name`, so alerts and the OSINT page can say whose network an address belongs to. |
| 66 | `script://$SPLUNK_HOME/etc/apps/aeternae_threat_hunting/bin/aeth_okta.py` | Runs `aeth_okta.py` every 2 minutes to fetch new Okta System Log events into index `aeternae` as `OktaIM2:log`. Does nothing until Setup has a tenant address and an API token. |


## Search macros

39 entries in `aeternae_threat_hunting/default/macros.conf`.

| Line | Name | What it is for |
|---|---|---|
| 25 | `aeth_client` | Adds `aeth_client` to each event: the id of the client it belongs to, or - for this site. A client's own evidence index comes first, then server, host and sourcetype rules, then an exact index, then a wildcard index. Used inside detection packs before grouping, and by built-in alerts. Of an index, host or sourcetype with two values only Splunk's own, the first, counts. |
| 29 | `aeth_client_tstats` | Does the same as `aeth_client` for rows that come from `tstats`, which may carry only the index. Written into tstats detections by the pipeline's `tenancy.py`. |
| 35 | `aeth_client_cap` | Stands for `aeth_client` and nothing more. No pack uses it since 0.10.0; it stays so that a pack of the release before still runs in the middle of an upgrade. |
| 42 | `aeth_client_tail` | Ends every detection pack, shipped or installed: a row that is still an event gets its client from its own index, host and sourcetype, by the order of `aeth_client`, whatever the event says; a summary row keeps the label its rule gave it. |
| 47 | `aeternae_win_security` | Says where the Windows Security log is. No page and no search of this build uses it any more: the detections read the `aeth_ls_` macros. It stays for searches of your own. |
| 51 | `aeternae_win_system` | Says where the Windows System log is. No page and no search of this build uses it any more: the detections read the `aeth_ls_` macros. It stays for searches of your own. |
| 55 | `aeternae_win_powershell` | Says where the log of Windows PowerShell 5 is (Operational channel). No page and no search of this build uses it any more: the detections read the `aeth_ls_` macros. It stays for searches of your own. |
| 59 | `aeternae_win_pwsh7` | Says where the log of PowerShell 7 is (`PowerShellCore/Operational`). No page and no search of this build uses it any more: the detections read the `aeth_ls_` macros. It stays for searches of your own. |
| 63 | `aeternae_win_powershell_classic` | Says where the old `Windows PowerShell` log is. No page and no search of this build uses it any more: the detections read the `aeth_ls_` macros. It stays for searches of your own. |
| 67 | `aeternae_win_defender` | Says where the Microsoft Defender log is. No page and no search of this build uses it any more: the detections read the `aeth_ls_` macros. It stays for searches of your own. |
| 71 | `aeternae_win_rdp_sessions` | Says where the Remote Desktop session log is (`LocalSessionManager`). No page and no search of this build uses it any more: the detections read the `aeth_ls_` macros. It stays for searches of your own. |
| 75 | `aeternae_win_wmi` | Says where the WMI-Activity log is. No page and no search of this build uses it any more: the detections read the `aeth_ls_` macros. It stays for searches of your own. |
| 79 | `aeternae_win_bits` | Says where the log of the Background Intelligent Transfer Service is. No page and no search of this build uses it any more: the detections read the `aeth_ls_` macros. It stays for searches of your own. |
| 83 | `aeternae_win_firewall` | Says where the log of the Windows Firewall is. No page and no search of this build uses it any more: the detections read the `aeth_ls_` macros. It stays for searches of your own. |
| 87 | `aeternae_win_codeintegrity` | Says where the Windows Code Integrity log is. No page and no search of this build uses it any more: the detections read the `aeth_ls_` macros. It stays for searches of your own. |
| 91 | `aeternae_sysmon` | Says where the Sysmon log is, in XML form. No page and no search of this build uses it any more: the detections read the `aeth_ls_` macros. It stays for searches of your own. |
| 95 | `aeternae_win_all` | Selects every Windows event, by index only. Used by the Telemetry, Command center, Investigate and Setup pages and by the report `AETH - Audit coverage` to see which logs arrive. |
| 100 | `aeternae_service_accounts` | Lists the built-in Windows accounts that log on as services, such as SYSTEM. No page and no search of this build uses it any more; it stays for searches of your own. |
| 105 | `aeternae_bots_win_security` | Selects the Windows Security log in Splunk's practice data BOTS v3. Used by the BOTS v3 lab page for suspicious process launches, event 4688. |
| 109 | `aeternae_bots_sysmon` | Selects the Sysmon log in the BOTS v3 practice data. Used by three panels of the BOTS v3 lab page: process launches, rare programs and rare outbound connections. |
| 113 | `aeternae_bots_dns` | Selects the DNS traffic that Splunk Stream recorded in the BOTS v3 practice data. Used by the BOTS v3 lab page to list the rarest names queried. |
| 117 | `aeternae_bots_http` | Selects the HTTP traffic that Splunk Stream recorded in the BOTS v3 practice data. Used by the BOTS v3 lab page to list the rarest user agents. |
| 121 | `aeternae_bots_cloudtrail` | Selects the AWS CloudTrail events in the BOTS v3 practice data. Used by the BOTS v3 lab page for denied calls and identity or storage changes. |
| 125 | `aeternae_bots_o365` | Selects the Office 365 management events in the BOTS v3 practice data. Used by the BOTS v3 lab page for sharing, anonymous links and uploads. |
| 129 | `aeternae_bots_web` | Selects the web server access log in the BOTS v3 practice data. Used by two panels of the BOTS v3 lab page: clients by errors, and attack probes. |
| 134 | `aeternae_lolbin_flags(3)` | Marks a program start with known attacker signs, such as an encoded PowerShell command or an Office program that starts a shell. Used by the searches for suspicious launches (4688 and Sysmon) and the BOTS v3 lab page. |
| 155 | `aeternae_web_probe_flags` | Marks a web request in the field `probe` when its address or user agent looks like scanning or an attack: WordPress, secrets, admin panels, traversal, SQL injection, XSS, commands. Used by the attack probe searches and the BOTS v3 lab page. |
| 11224 | `aeth_enrich_ip(1)` | Adds everything the app can find out about an IP address: threat lists, network owner, place, and the answers of the keyed services through `aethenrich`. Behind Enrich IP on an alert and Full lookup on the OSINT page. |
| 11230 | `aeth_enrich_ip_local(1)` | Adds threat lists, network owner and place to an IP address from local tables only, with no call outside. Used by `aeth_queue.py` for new alerts with a public source address and by the Investigate and OSINT pages. |
| 11236 | `aeth_to_queue(2)` | Sends the results of any search to the triage queue under a given rule name and severity, by calling the alert action `aeth_queue`. For analysts to put at the end of a search of their own; no page calls it. |
| 11242 | `aeth_private_ip(1)` | Tests whether an address is private, loopback, link-local, multicast or shared carrier space, which never belongs on a threat list match. Used by the two alerts on listed networks. |
| 11252 | `aeth_my_alerts` | Reads the alert queue as the person running the search may see it, by calling `aethq`. Every dashboard that shows alerts starts with it: Command center, Service report, Investigate, OSINT and triage. |
| 11260 | `aeth_reason_text` | Turns the catalogue's reason code into words (field `why`), such as `ready: starts when its log source is switched on in Setup`. Used by the Detections, Engine health and Command center pages. |
| 11264 | `aeth_rule_state_text` | Turns a detection's reason into one of four states: live, waiting for data, waiting for the CIM add-on, or parked. Used by every page that counts detections, so they all count alike. |
| 11269 | `aeth_source_text` | Turns the source tag of a detection into the name people know (field `from`), such as Sigma or Splunk Security Content. Used by the Detections and Engine health pages. |
| 11276 | `aeth_detections_now` | Lists the detection catalogue as this Splunk stands: a detection that waited for its log source counts as live once its macro points at data. Used by the Detections, ATT&CK, Engine health, Command center and Setup pages. |
| 11282 | `aeth_sources_now` | Lists the log sources as this Splunk stands: switched on or not, what the macro reads, and how many detections are live, waiting or parked. The Data sources page is built on it. |
| 11290 | `aeth_audit_idx` | Names every index that holds audit events and evidence: `aeth_audit` and each client's own `_aeth` index. Used by the Command center, triage, Investigate and ATT&CK pages; Setup rewrites it when a client's index has another name. |
| 11301 | `aeth_mine` | Keeps the rows of the clients the caller may work; admin and SOC roles keep all. Works for SOC roles only since 0.10.15, so no page uses it now: they use `aeth_my_alerts` and `aethmine`. It is a filter, not a lock. |


## Source types and extractions

59 entries in `aeternae_threat_hunting/default/props.conf`.

| Line | Name | What it is for |
|---|---|---|
| 16 | `xmlwineventlog:microsoft-windows-sysmon/operational` | Reads fields out of Sysmon XML for the lower-case sourcetype name that Splunk's BOTS v3 practice data uses, so the lab page and the pipeline's checks see the same fields as live data. |
| 71 | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | Reads fields out of Sysmon XML, turns escaped characters back, and adds the CIM names (`process_name`, `dest_ip`, `registry_path` and so on). Needed by all Sysmon detections and the CIM event types. |
| 126 | `aeth:audit` | Reads the queue's audit trail: one JSON object per line, with the time from its `time` field. Written by the alert action, the commands and the outbox search; read by the pages through `aeth_audit_idx`. |
| 139 | `aeth:evidence` | Reads the evidence rows the alert action saves for each alert: one JSON object per line with its `alert_id`. Read by the triage and Investigate pages, by tickets and by the AI. |
| 151 | `WinEventLog:Security` | Adds the Sigma, Sysmon and CIM field names to Windows Security events in the classic text format, such as `CommandLine`, `TargetUserName` and `action`. Needed by the Security log detections. |
| 189 | `wineventlog:security` | Adds CIM and Sysmon-style names (such as `process`, `user`, `action`, `TargetUserName`) to the lower-case Security log sourcetype of the BOTS v3 practice data, for the lab page and the pipeline's checks. |
| 227 | `WinEventLog:System` | Adds the XML field names (`ServiceName`, `ImagePath`, `StartType`, `Computer`) to classic Windows System events, so detections on service installs read either format. |
| 230 | `wineventlog:system` | Adds names such as `ServiceName`, `ImagePath`, `StartType`, `Computer` and `dest` to the lower-case System log sourcetype of the BOTS v3 practice data, which the pipeline checks detections against. |
| 233 | `WinEventLog:Microsoft-Windows-PowerShell/Operational` | Takes `ScriptBlockText`, `Payload` and `ContextInfo` out of the message text of PowerShell 5 events, the fields that the script block and module detections search. |
| 238 | `WinEventLog:PowerShellCore/Operational` | Takes `ScriptBlockText`, `Payload` and `ContextInfo` out of PowerShell 7 events, so the script block and module detections cover that version too. |
| 243 | `wineventlog:microsoft-windows-powershell/operational` | Takes the script block and module fields out of PowerShell events under the lower-case sourcetype of the BOTS v3 practice data, for the pipeline's checks. |
| 248 | `WinEventLog:Windows PowerShell` | Takes `HostApplication`, the command line PowerShell was started with, out of the old Windows PowerShell log. Used by the detections on classic PowerShell starts. |
| 253 | `access_combined` | Adds the CIM Web names (`url`, `http_method`, `http_user_agent`, `src`, `dest`) to web server access logs, for the web server detections and the CIM Web data model. |
| 267 | `source::XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | Gives Sysmon events the same fields when Splunk's Sysmon or Windows add-on has renamed the sourcetype: it selects by the name of the log in `source`. A copy of the stanza by sourcetype. |
| 317 | `source::WinEventLog:Security` | Gives classic Security events the detection field names on installs with Splunk's Windows add-on, where the sourcetype is only `WinEventLog` and the log's name is in `source`. |
| 355 | `source::WinEventLog:System` | Gives classic System events the service field names on installs with Splunk's Windows add-on, which leaves the name of the log only in `source`. |
| 358 | `source::WinEventLog:Microsoft-Windows-PowerShell/Operational` | Takes the script block and module fields out of PowerShell 5 events on installs with Splunk's Windows add-on. A copy of the stanza by sourcetype. |
| 363 | `source::WinEventLog:PowerShellCore/Operational` | Takes the script block and module fields out of PowerShell 7 events where Splunk's Windows add-on has renamed the sourcetype to `WinEventLog`. |
| 368 | `source::WinEventLog:Windows PowerShell` | Takes `HostApplication` out of the old Windows PowerShell log where Splunk's Windows add-on has renamed the sourcetype. A copy of the stanza by sourcetype. |
| 374 | `XmlWinEventLog` | Splits files of Windows event XML into one event each, only where the next `<Event` begins, and takes the time from the event. Matters for exported or replayed files, such as the test data; live inputs split events themselves. |
| 391 | `source::XmlWinEventLog:Security` | Reads Security events collected as XML and gives them the classic field names, such as `Account_Name` and `New_Process_Name`, and the CIM names, so the same detections work on both formats. |
| 427 | `sysmon:linux` | Reads fields out of Sysmon for Linux, XML inside a syslog line, and adds the CIM names. Lets the Linux process, network and file detections run with no add-on. |
| 455 | `source::XmlWinEventLog:System` | Reads System events collected as XML and gives them the classic service names, such as `Service_File_Name`, so detections on service installs read either format. |
| 461 | `source::XmlWinEventLog:Microsoft-Windows-PowerShell/Operational` | Reads PowerShell events collected as XML and turns escaped characters back in `ScriptBlockText`, `Payload` and `ContextInfo`, for the script block and module detections. |
| 473 | `aws:cloudtrail` | Parses AWS CloudTrail events as JSON even without Splunk's AWS add-on. Read by the CloudTrail detections and by the BOTS v3 lab page. |
| 476 | `o365:management:activity` | Parses Microsoft 365 audit events as JSON without the Microsoft add-on and lets `Operation` answer to `eventName` too. Read by the Microsoft 365 detections. |
| 481 | `azure:monitor:aad` | Parses Entra ID logs from Azure Monitor as JSON and gives sign-in fields the names the detections use, such as `Username` and `RiskState`. Read by the Azure sign-in and audit detections. |
| 486 | `azure:monitor:activity` | Parses Azure activity logs from Azure Monitor as JSON even without the Microsoft add-on. Read by the Azure activity detections. |
| 489 | `ms:aad:signin` | Parses Entra ID sign-in events as JSON and gives them names such as `ResultType` and `Username` that the Azure sign-in detections filter on. |
| 494 | `ms:aad:audit` | Parses Entra ID audit events as JSON and maps names such as `activity` to `OperationName` for the Azure audit detections. |
| 499 | `gws:reports:login` | Parses Google Workspace login reports as JSON even without the Google add-on. Read by the detections on Workspace logins. |
| 502 | `gws:reports:admin` | Parses Google Workspace admin reports as JSON even without the Google add-on. Read by the Splunk Security Content detection for multi-factor sign-in switched off. |
| 505 | `github:enterprise:audit` | Parses the audit log of GitHub Enterprise as JSON, so the GitHub audit detections find the field names GitHub documents. |
| 508 | `github:cloud:audit` | Parses the audit log of GitHub organizations as JSON. Read by the GitHub audit detections and by those of Splunk Security Content for GitHub organizations. |
| 511 | `kube:apiserver:audit` | Parses the audit events of a Kubernetes API server as JSON, so the Kubernetes detections find the fields. Not tried on real events here. |
| 514 | `kube:audit` | Parses Kubernetes audit events that arrive under this second sourcetype name as JSON, for the same Kubernetes detections as `kube:apiserver:audit`. |
| 517 | `zeek:http:json` | Parses Zeek's HTTP log in JSON form. Read by the Zeek HTTP detections of Sigma and Splunk Security Content. |
| 520 | `zeek:dns:json` | Parses Zeek's DNS log in JSON form. Read by the Zeek DNS detections, through the macro `aeth_ls_zeek_dns` once Setup has switched it on. |
| 523 | `zeek:conn:json` | Parses Zeek's connection log in JSON form, so its fields can be searched without an add-on. No log source of the app names this sourcetype. |
| 526 | `bro:http:json` | Parses the HTTP log of Zeek under its older name Bro as JSON. Read by the same detections as `zeek:http:json`. |
| 529 | `bro:dns:json` | Parses the DNS log of Zeek under its older name Bro as JSON. Read by the same detections as `zeek:dns:json`. |
| 532 | `bro:conn:json` | Parses the connection log of Zeek under its older name Bro as JSON. No log source of the app names it; Setup's scan knows its fields from the table of documented data. |
| 535 | `crowdstrike:events:sensor` | Parses CrowdStrike Falcon's raw endpoint events as JSON. No log source of the app names this sourcetype; Setup can still recognise the data by its documented fields. |
| 538 | `cisco:duo:administrator` | Parses the administrator log of Cisco Duo as JSON even without Cisco's app. Read by the detections on Duo policy and admin changes. |
| 541 | `o365:graph:api` | Parses answers of the Microsoft Graph API as JSON. Read by the Splunk Security Content detections on Microsoft 365 Copilot and Graph. |
| 552 | `OktaIM2:log` | Reads the Okta System Log as `aeth_okta.py` writes it: one JSON object per line, time from `published`, and `target` fields under the names the Okta detections use. |
| 564 | `google:gcp:pubsub:message` | Parses Google Cloud audit events that come through Pub/Sub as JSON and adds `gcp.audit.method_name`, the name 14 detections use for the method. |
| 569 | `google:gcp:pubsub:audit:admin_activity` | Parses Google Cloud admin activity audit logs as JSON and adds the name `gcp.audit.method_name`. Matched by the log source `gcp_audit`, which the Google Cloud detections read. |
| 574 | `google:gcp:pubsub:audit:data_access` | Parses Google Cloud data access audit logs as JSON and adds the name `gcp.audit.method_name`, for the Google Cloud detections on `gcp_audit`. |
| 579 | `google:gcp:pubsub:audit:system_event` | Parses Google Cloud system event audit logs as JSON with the method name the detections expect. The log source `gcp_audit` takes in every sourcetype of this family. |
| 584 | `google:gcp:pubsub:audit:policy_denied` | Parses the Google Cloud audit log of calls that policy refused as JSON, with the method name the `gcp_audit` detections filter on. |
| 589 | `opencanary` | Parses events of OpenCanary, a honeypot, as JSON. Read by the OpenCanary detections. Not tried on real events here. |
| 592 | `bitbucket:audit` | Parses the Bitbucket audit log as JSON. Read by the Bitbucket audit detections. Not tried on real events here. |
| 595 | `fortigate_event` | Reads the key=value pairs of FortiGate event logs. Used by the FortiGate event detections and the one on Fortinet's SSL VPN. |
| 598 | `fgt_event` | Reads the key=value pairs of FortiGate event logs that arrive under this shorter sourcetype name, for the same detections as `fortigate_event`. |
| 602 | `aws:cloudtrail:lake` | Gives CloudTrail events that come under this sourcetype, with names like `api.operation`, the CloudTrail names the AWS detections filter on, such as `eventName`. The mapping was drafted by a model and not checked per rule. |
| 605 | `mscs:azure:audit` | Gives Azure audit events from the Microsoft Cloud Services add-on the names `category`, `operationName` and `resourceId` that the Azure activity detections use. |
| 608 | `stream:http` | Gives HTTP events of Splunk Stream the web proxy names `cs-cookie` and `cs-uri-stem`, so the proxy detections can read them. |
| 611 | `zeek:http` | Gives Zeek HTTP events from the Zeek add-on the names `c-uri` and `c-useragent`, and flattens two list fields, for the Zeek HTTP detections. |


## REST endpoint

1 entry in `aeternae_threat_hunting/default/restmap.conf`.

| Line | Name | What it is for |
|---|---|---|
| 17 | `script:aeth_gate` | Registers the REST endpoint `/services/aeth/gate`, which `aeth_gate.py` answers for signed-in users with the system's session at hand. Client users reach the queue only through it. Splunk reads this when it starts. |


## Saved searches and alerts

18 entries in `aeternae_threat_hunting/default/savedsearches.conf`.

| Line | Name | What it is for |
|---|---|---|
| 20 | `default` | Sets what every saved search of the app starts from unless it says otherwise: the last 7 days, results as a table, opened in this app's Search page, and no schedule. |
| 28 | `AETH - Audit coverage` | Counts the Windows events that matter most, such as 4688, 4625 and 4104, plus Sysmon and Defender, and says for each: collecting, none seen or missing. Names its own time, the last seven days. Used by the Telemetry page. |
| 50 | `AETH Alert - Outbound connection to a listed network` | Opens a high alert per host and address when a Windows program connected out to an address on a free threat list in the last hour. Private and reserved ranges are left out. Runs hourly. |
| 69 | `AETH Alert - Listed network reached a sign-in or admin page` | Opens a medium alert per address on a botnet or hijacked-network list that got an answer below HTTP 400 to a POST on any path, or to any request for a sign-in, owner or admin page of the web server. Runs hourly. |
| 88 | `AETH Clients - Rebuild map` | Builds the two tables that tell which client an event belongs to from the client registry: exact indexes, where a client's evidence index is marked with a key that begins with `ev:`, and patterns, most specific first. Has no schedule; Setup runs it whenever clients are saved. |
| 107 | `AETH Alert - SOC engine problem` | Opens a high alert when the app itself fails: no detection pack finished in 70 minutes, over 20 pack runs were skipped, audit events are stuck in the outbox, rows were not filed and are not tried again, or held rows have waited more than 10 minutes. Runs every 30 minutes. |
| 134 | `AETH Backup - Nightly copy of the queue` | Runs `aethbackup` every night at 03:17, which writes the app's KV collections, all but two that only pass things on, to one compressed file on the server and keeps the last 14. For the admin, who restores from it by hand. |
| 145 | `AETH Backup - Delete old closed alerts` | Deletes alerts closed more than 365 days ago, with their notes, after writing a backup. Ships switched off; once an admin turns it on it runs every Sunday. |
| 155 | `AETH Data - Install test data` | Runs `aethdata` every 10 minutes to download and index the next files of Splunk's attack_data into `aeth_attackdata`. Does nothing unless the install was started in Setup, Test data. |
| 167 | `AETH Audit - Move analysts' audit events` | Runs `aethai` every 5 minutes to move audit events from the outbox, where people without index rights leave them, to the index `aeth_audit`. Does nothing when the outbox is empty. |
| 178 | `AETH Queue - File held rows` | Files, every 5 minutes, the rows that alert runs had to hold because Splunk's KV store did not answer. It finds nothing itself: its one row only starts the alert action `aeth_queue` with `replay = 1`. In a search head cluster it files only what waits on the member it runs on. |
| 195 | `AETH AI - Burnout shift` | Runs `aethai` every 10 minutes to let the AI model triage the newest alerts nobody has taken. Does nothing unless burnout mode is on; what the model may do is limited in `aeth_ai.py`. |
| 206 | `AETH Alert - Hudson Rock: credentials in infostealer logs` | Asks Hudson Rock every 6 hours for stolen credentials on the watched domains and opens an alert for each new one, 200 a run at most. Does nothing until Hudson Rock is switched on in Setup. |
| 226 | `AETH Alert - Detection on an account found in infostealer logs` | Opens a high alert when an open alert names an account whose password Hudson Rock knows to be stolen, within the same client. Runs hourly over the queue. |
| 245 | `AETH Hudson - Auto ticket` | Runs `aethhudson` every 15 minutes to open a ticket for each new Hudson Rock alert, ten a run at most. Does nothing unless the automatic ticket is ticked in Setup. |
| 256 | `AETH Optimizer - Watch` | Runs the Optimizer's hourly look: a log source far above its usual hour, or on course to use up the licence, opens a low alert, three a day at most. In fix mode it also applies the safe fixes. |
| 268 | `AETH Optimizer - Daily check` | Runs the Optimizer's full check every night at 02:33 over the last 24 hours, for the Optimizer page. Changes nothing, except in fix mode, where it applies the fixes marked safe. |
| 280 | `AETH AI - Swarm worker` | Runs `aethai` every 5 minutes to let a team of AI profiles investigate one AI-owned task of the Job board. In burnout mode it first posts open high and critical alerts there. Needs an AI provider. |


## Tags

8 entries in `aeternae_threat_hunting/default/tags.conf`.

| Line | Name | What it is for |
|---|---|---|
| 16 | `eventtype=aeth_cim_process` | Tags program starts as `process`, `report` and `endpoint`, so the Endpoint data model of Splunk's CIM add-on takes them in as processes. |
| 21 | `eventtype=aeth_cim_network` | Tags Sysmon network connections as `network` and `communicate`, the tags by which the CIM Network Traffic data model picks its events. |
| 25 | `eventtype=aeth_cim_dns` | Tags Sysmon DNS queries as `network`, `resolution` and `dns`, the tags by which the CIM Network Resolution data model picks its events. |
| 30 | `eventtype=aeth_cim_registry` | Tags Sysmon registry events as `endpoint` and `registry`, so the CIM Endpoint data model takes them in as registry changes. |
| 34 | `eventtype=aeth_cim_filesystem` | Tags Sysmon file events as `endpoint` and `filesystem`, so the CIM Endpoint data model takes them in as file changes. |
| 38 | `eventtype=aeth_cim_web` | Tags web server access logs as `web`, so the CIM Web data model takes them in. Needed only where Splunk's CIM add-on is installed. |
| 41 | `eventtype=aeth_cim_authentication` | Tags Windows logons, successful and failed, as `authentication`, so the CIM Authentication data model takes them in. |
| 44 | `eventtype=aeth_cim_change` | Tags Windows account and group changes as `change` and `account`, so the CIM Change data model takes them in as account management. |


## Lookups and transforms

29 entries in `aeternae_threat_hunting/default/transforms.conf`.

| Line | Name | What it is for |
|---|---|---|
| 16 | `aeth_xml_eventdata` | Turns every `Data Name` element of Windows event XML, written with single quotes, into a field of that name. Used by the Sysmon, Security, System and PowerShell stanzas in `props.conf`. |
| 21 | `aeth_xml_eventdata_dq` | Does the same for XML written with double quotes, as Sysmon for Linux writes it. Used by the `sysmon:linux` stanza only. |
| 27 | `aeth_xml_eventid` | Reads the `EventID` element of Windows event XML into the field `EventCode`, the name every detection filters on. Used by all XML stanzas in `props.conf`. |
| 31 | `aeth_xml_computer` | Reads the `Computer` element of Windows event XML into the field `Computer`, from which `dest` is made. Used by all XML stanzas in `props.conf`. |
| 36 | `aeth_alerts` | Makes the alert queue readable as a lookup. Used by the stolen-account alert, `aeth_ticket.py` and searches the AI writes; its field list also tells `aethq` which columns to return. |
| 41 | `aeth_rule_state` | Makes the list of switched-off detections usable in a search. Every detection pack looks its hits up in it and drops those of a rule that is off; Engine health lists it. |
| 46 | `aeth_suppress` | Gives the mutes as a lookup. Its field list tells `aethq` which columns to return, which is how the Engine health page shows them. |
| 51 | `aeth_tickets` | Makes the tickets of the built-in `local` system readable as a lookup, for searches by the SOC. No page or saved search of the app uses it. |
| 56 | `aeth_notes` | Makes the notes on alerts readable as a lookup. The AI is told about it for its own searches; the pages read the collection itself. |
| 61 | `aeth_detections` | Makes the detection catalogue searchable: one row per rule with title, severity, ATT&CK ids, search, state and reason. The packs name their hits from it; the Detections, ATT&CK and Setup pages read it. |
| 65 | `aeth_validation` | Makes the results of the detection checks readable as a lookup. Used by the Engine health page and by `browser_validate.js`, which skips rules that already have a result. |
| 71 | `aeth_osint_ip` | Matches an address against the networks of the free threat lists, up to 10 hits. The file is written by `aeth_osint.py`; used by the enrichment macros, the listed-network alerts, Investigate and OSINT. |
| 76 | `aeth_asn` | Matches an address to the number of the network (ASN) it belongs to. Written by the weekly `iptoasn` input; used by the enrichment macros and the OSINT page. |
| 81 | `aeth_asn_name` | Gives the owner and country of a network number. Kept apart from `aeth_asn` so that file stays small enough for matching by range; used right after it. |
| 86 | `aeth_attack` | Gives the name, tactic and platforms of a MITRE ATT&CK technique (v20.1). Used by the ATT&CK coverage page and the Command center's chart by tactic. |
| 92 | `aeth_sources` | Lists the log sources the detections read: macro, signature and counts of rules, one row each. Written by the pipeline build; used by `aeth_sources_now` and by the scan in Setup. |
| 96 | `aeth_tests` | Holds the unit tests of the app's own rules as searches that carry their sample events, with the expected matches. Written by the pipeline build, run by `browser_validate.js` and `validate`. |
| 437 | `aeth_hudson` | Makes the stolen credentials known from Hudson Rock usable in a search, passwords never included. Used by the alert on detections that name such an account. |
| 443 | `aeth_jobs` | Makes the tasks of the Job board readable as a lookup. Its field list also gives `aethq` its columns; the board itself reads the collection. |
| 453 | `aeth_clients` | Makes the client registry readable as a lookup. Used by `AETH Clients - Rebuild map`, which builds the matching tables from it, and by the `aeth_mine` macro. |
| 458 | `aeth_client_map` | Finds the client of an event from patterns for index, host, sourcetype and server; the first row wins. Used by the `aeth_client` macros. Setup points it at `aeth_client_map_local.csv`, so an upgrade keeps a site's map. |
| 464 | `aeth_client_index` | Finds the client of an event from its exact index name, with no patterns. Written by `AETH Clients - Rebuild map`, read by the `aeth_client` macros in every detection pack. |
| 469 | `aeth_client_rules` | Gives the detections switched off for one client as a lookup. Its field list tells `aethq` which columns to return; no search reads it by name. |
| 475 | `aeth_unsplittable` | Lists detections that use join, transaction or append and so cannot be split per client. Written by the pipeline build; Setup reads it to offer holding them while clients exist. |
| 479 | `aeth_settings` | Shows only the SOC roles of the settings records to a search. Read by the `aeth_mine` macro to tell who works every client. |
| 485 | `aeth_attack_manifest` | Lists the files of Splunk's attack_data the app was tested with: path, size, sourcetype and source. `aeth_data.py` reads the file itself to know what to download. |
| 489 | `aeth_audit_outbox` | Lets a search count the audit events that wait in the outbox. Used by `AETH Alert - SOC engine problem`, which warns when some are older than 30 minutes; only an admin may read it. |
| 494 | `aeth_pack_rules` | Makes the detections of installed packs usable in a search. The packs' own scheduled searches take title, severity and techniques from it; the Detections, triage and Setup pages read it. |
| 499 | `aeth_packs` | Makes the list of installed detection packs readable as a lookup. No shipped search uses it; Setup reads the collection itself. |


## Pages

15 entries in `aeternae_threat_hunting/default/data/ui/views/`.

| Line | Name | What it is for |
|---|---|---|
| 1 | `aeternae_bots` | Gives analysts practice on Splunk's public Boss of the SOC v3 data (page BOTS v3 lab), with panels on process launches, rare programs, DNS, HTTP, AWS, Office 365 and web probes. Says how to get the data when it is missing. |
| 1 | `aeternae_overview` | Shows, on the Telemetry page, how many Windows events arrive, whether the logs that matter are collected (`AETH - Audit coverage`), the alerts in Splunk's own list and the events of each log per day for 30 days. |
| 1 | `aeternae_setup` | Lets the admin set the app up: finds the logs and switches detections on, then clients, users, access, lookup keys, Hudson Rock, tickets, the AI, detection packs, Windows auditing and test data. Driven by `setup_token.js`. |
| 1 | `aeth_attack` | Shows which MITRE ATT&CK techniques for Windows have a live detection, a waiting or parked one, or none, and the alerts per technique in 30 days. A click opens the detections or alerts. |
| 1 | `aeth_detections` | Lists every detection of the app with origin, severity, state and why it does not run, and below it those of installed packs. Live detections come first, the severest first within each state and the titles from A to Z. A click opens its description and search (`aeth_detections.js`). Its five numbers read 0 while the catalogue is empty (build 192). |
| 1 | `aeth_health` | Shows whether the detection searches run, fail or take long, queue errors, unit tests, detections that are parked, muted or switched off, and how fresh the threat lists are. Refreshes every 10 minutes. |
| 1 | `aeth_investigate` | Takes a host, user, address, file, hash or domain and shows its alerts, evidence, threat list entries, processes, logons, network, scripts, web requests and files on one page. Web requests and activity over time also match a host name kept only in Splunk's host field (build 191). |
| 1 | `aeth_jobs` | Shows the Job board: tasks for people and for the AI in three columns, to do, in progress and done, each free or tied to an alert. Drawn by `aeth_jobs.js` from the collection `aeth_jobs`. |
| 1 | `aeth_optimize` | Shows what floods this Splunk with logs, searches and alerts, who causes it and what it costs, and switches a noise off or back on. Drawn by `aeth_optimize.js`; the work is done by `aethoptimize`. |
| 1 | `aeth_osint` | Looks up an address in the free threat lists with its network and country, and shows web visitors and outbound connections that are on a list and alerts with such findings. |
| 1 | `aeth_service` | Reports alerts opened and closed in a period, times to pick up and to close, figures per client, and the open alerts the next shift inherits. Counts only the clients the reader may work. |
| 1 | `aeth_soc` | Shows the whole SOC on the app's start page, the Command center: open alerts, live detections, alerts by severity and tactic, the most urgent alerts, the busiest hosts and rules, and the state of the engine and its data. Reloads itself. |
| 1 | `aeth_sources` | Lists every log source the detections can read, whether it is switched on here, what its macro reads and how many detections run or wait on it, the switched-on ones first and their names from A to Z, plus what this Splunk received in 24 hours. The four tiles at the top show 0, not an empty box, when no source is listed (build 191). |
| 1 | `aeth_triage` | Lets analysts work the triage queue: claim, close, mute, note, escalate to a ticket, or hand alerts to the AI. Drawn by `aeth_triage.js`; also sends a saved search's results to the queue and charts the week's activity. |
| 1 | `aeth_tuning` | Lists every exclusion, mute and switched-off detection with who made it, why and how much it removed, each with Undo, and has the form for a new exclusion. Drawn by `aeth_tuning.js`. |


## Web exposure

2 entries in `aeternae_threat_hunting/default/web.conf`.

| Line | Name | What it is for |
|---|---|---|
| 16 | `expose:aeth_gate` | Lets the app's pages reach the gate at `aeth/gate` through Splunk Web with GET, POST and DELETE. Without it, client users' browsers could not read the queue. Read when Splunk starts. |
| 20 | `expose:aeth_gate_path` | Lets the pages reach addresses below `aeth/gate/` through Splunk Web with the same three methods as the gate itself. Read when Splunk starts. |


## Workflow actions

3 entries in `aeternae_threat_hunting/default/workflow_actions.conf`.

| Line | Name | What it is for |
|---|---|---|
| 17 | `aeth_investigate` | Adds `AETH: investigate` to the menu of a host, user, address, file, domain or hash field in Splunk Search. Opens the Investigate page on that value in a new tab. For analysts. |
| 26 | `aeth_osint_lookup` | Adds `AETH: OSINT for` to the menu of an address field in Splunk Search. Opens the OSINT page on that address in a new tab. For analysts. |
| 35 | `aeth_queue_alerts_for` | Adds `AETH: alerts mentioning` to the menu of a host, user or address field in Splunk Search. Opens the triage queue, closed alerts included, filtered by that value. For analysts. |


## Generated by the pipeline

The pipeline writes these parts between marker comments; nobody edits them by hand. `macros.conf` holds 2,761 generated macros (lines 169 to 11218), `transforms.conf` 60 generated lookup definitions (lines 101 to 429), and `savedsearches.conf` 516 hourly detection packs.

| Generated macros | How many | Lines |
|---|---|---|
| `aeth_escu_..._filter` | 2,038 | 1976 to 10335 |
| `aeth_ls_...` | 253 | 169 to 1177 |
| `aeth_cimx_...` | 220 | 10341 to 11218 |
| `aeth_escu_src_...` | 99 | 1184 to 1968 |
| `aeth_escu_bots_...` | 99 | 1188 to 1972 |
| `aeth_escu_...` | 52 | 2004 to 9731 |

| Line | Hourly detection pack | Schedule | Detections |
|---|---|---|---|
| 292 | AETHD Pack 001 - escu_amazon_security_lake | 7 * * * * | 20 |
| 311 | AETHD Pack 002 - escu_amazon_security_lake | 14 * * * * | 7 |
| 330 | AETHD Pack 003 - escu_appdynamics_security | 21 * * * * | 1 |
| 349 | AETHD Pack 004 - escu_applocker | 28 * * * * | 2 |
| 368 | AETHD Pack 005 - escu_aws_bedrock_claude | 35 * * * * | 6 |
| 387 | AETHD Pack 006 - escu_aws_cloudwatchlogs_eks | 42 * * * * | 2 |
| 406 | AETHD Pack 007 - escu_azure_audit | 49 * * * * | 3 |
| 425 | AETHD Pack 008 - escu_azure_monitor_aad | 56 * * * * | 20 |
| 444 | AETHD Pack 009 - escu_azure_monitor_aad | 3 * * * * | 20 |
| 463 | AETHD Pack 010 - escu_azure_monitor_aad | 10 * * * * | 10 |
| 482 | AETHD Pack 011 - escu_azure_monitor_activity | 17 * * * * | 5 |
| 501 | AETHD Pack 012 - escu_bootloader_inventory | 24 * * * * | 1 |
| 520 | AETHD Pack 013 - escu_capi2_operational | 31 * * * * | 2 |
| 539 | AETHD Pack 014 - escu_certificateservices_lifecycle | 38 * * * * | 1 |
| 558 | AETHD Pack 015 - escu_cisco_ai_defense | 45 * * * * | 2 |
| 577 | AETHD Pack 016 - escu_cisco_asa | 52 * * * * | 13 |
| 596 | AETHD Pack 017 - escu_cisco_duo_activity | 59 * * * * | 4 |
| 615 | AETHD Pack 018 - escu_cisco_duo_administrator | 6 * * * * | 10 |
| 634 | AETHD Pack 019 - escu_cisco_ios | 13 * * * * | 9 |
| 653 | AETHD Pack 020 - escu_cisco_isovalent | 20 * * * * | 1 |
| 672 | AETHD Pack 021 - escu_cisco_isovalent_process_connect | 27 * * * * | 1 |
| 691 | AETHD Pack 022 - escu_cisco_isovalent_process_exec | 34 * * * * | 8 |
| 710 | AETHD Pack 023 - escu_cisco_network_visibility_module_flowdata | 41 * * * * | 16 |
| 729 | AETHD Pack 024 - escu_cisco_networks | 48 * * * * | 5 |
| 748 | AETHD Pack 025 - escu_cisco_sd_wan_service_proxy_access | 55 * * * * | 2 |
| 767 | AETHD Pack 026 - escu_cisco_sd_wan_syslog | 2 * * * * | 4 |
| 786 | AETHD Pack 027 - escu_cisco_secure_access_dns | 9 * * * * | 1 |
| 805 | AETHD Pack 028 - escu_cisco_secure_access_proxy | 16 * * * * | 1 |
| 824 | AETHD Pack 029 - escu_cisco_secure_endpoint | 23 * * * * | 18 |
| 843 | AETHD Pack 030 - escu_cisco_secure_firewall | 30 * * * * | 20 |
| 862 | AETHD Pack 031 - escu_cisco_secure_firewall | 37 * * * * | 16 |
| 881 | AETHD Pack 032 - escu_cloudtrail | 44 * * * * | 20 |
| 900 | AETHD Pack 033 - escu_cloudtrail | 51 * * * * | 20 |
| 919 | AETHD Pack 034 - escu_cloudtrail | 58 * * * * | 20 |
| 938 | AETHD Pack 035 - escu_cloudtrail | 5 * * * * | 1 |
| 957 | AETHD Pack 036 - escu_cloudwatchlogs_vpcflow | 12 * * * * | 1 |
| 976 | AETHD Pack 037 - escu_crowdstrike_identities | 19 * * * * | 6 |
| 995 | AETHD Pack 038 - escu_crowdstrike_stream | 26 * * * * | 3 |
| 1014 | AETHD Pack 039 - escu_crushftp | 33 * * * * | 3 |
| 1033 | AETHD Pack 040 - escu_driverinventory | 40 * * * * | 1 |
| 1052 | AETHD Pack 041 - escu_esxi_syslog | 47 * * * * | 20 |
| 1071 | AETHD Pack 042 - escu_esxi_syslog | 54 * * * * | 3 |
| 1090 | AETHD Pack 043 - escu_github_enterprise | 1 * * * * | 12 |
| 1109 | AETHD Pack 044 - escu_github_organizations | 8 * * * * | 6 |
| 1128 | AETHD Pack 045 - escu_google_gcp_pubsub_message | 15 * * * * | 3 |
| 1147 | AETHD Pack 046 - escu_gsuite_calendar | 22 * * * * | 1 |
| 1166 | AETHD Pack 047 - escu_gsuite_drive | 29 * * * * | 3 |
| 1185 | AETHD Pack 048 - escu_gsuite_gmail | 36 * * * * | 4 |
| 1204 | AETHD Pack 049 - escu_gws_reports_admin | 43 * * * * | 1 |
| 1223 | AETHD Pack 050 - escu_gws_reports_login | 50 * * * * | 4 |
| 1242 | AETHD Pack 051 - escu_iis_get_webglobalmodule | 57 * * * * | 1 |
| 1261 | AETHD Pack 052 - escu_iis_operational_logs | 4 * * * * | 1 |
| 1280 | AETHD Pack 053 - escu_ivanti_vtm_audit | 11 * * * * | 1 |
| 1299 | AETHD Pack 054 - escu_kube_audit | 18 * * * * | 15 |
| 1318 | AETHD Pack 055 - escu_kube_container_falco | 25 * * * * | 1 |
| 1337 | AETHD Pack 056 - escu_kube_objects_events | 32 * * * * | 1 |
| 1356 | AETHD Pack 057 - escu_kubernetes_container_controller | 39 * * * * | 2 |
| 1375 | AETHD Pack 058 - escu_linux_auditd | 46 * * * * | 20 |
| 1394 | AETHD Pack 059 - escu_linux_auditd | 53 * * * * | 20 |
| 1413 | AETHD Pack 060 - escu_linux_auditd | 0 * * * * | 20 |
| 1432 | AETHD Pack 061 - escu_linux_auditd | 7 * * * * | 12 |
| 1451 | AETHD Pack 062 - escu_linux_syslog | 14 * * * * | 7 |
| 1470 | AETHD Pack 063 - escu_m365_copilot_graph_api | 21 * * * * | 4 |
| 1489 | AETHD Pack 064 - escu_m365_exported_ediscovery_prompt_logs | 28 * * * * | 4 |
| 1508 | AETHD Pack 065 - escu_mcp_server | 35 * * * * | 5 |
| 1527 | AETHD Pack 066 - escu_moveit_sftp_logs | 42 * * * * | 2 |
| 1546 | AETHD Pack 067 - escu_ms365_defender_incident_alerts | 49 * * * * | 1 |
| 1565 | AETHD Pack 068 - escu_ms_defender | 56 * * * * | 6 |
| 1584 | AETHD Pack 069 - escu_ms_defender_atp_alerts | 3 * * * * | 1 |
| 1603 | AETHD Pack 070 - escu_msexchange_management | 10 * * * * | 1 |
| 1622 | AETHD Pack 071 - escu_nginx_access_logs | 17 * * * * | 2 |
| 1641 | AETHD Pack 072 - escu_o365_graph | 24 * * * * | 1 |
| 1660 | AETHD Pack 073 - escu_o365_management_activity | 31 * * * * | 20 |
| 1679 | AETHD Pack 074 - escu_o365_management_activity | 38 * * * * | 20 |
| 1698 | AETHD Pack 075 - escu_o365_management_activity | 45 * * * * | 20 |
| 1717 | AETHD Pack 076 - escu_o365_management_activity | 52 * * * * | 14 |
| 1736 | AETHD Pack 077 - escu_o365_messagetrace | 59 * * * * | 4 |
| 1755 | AETHD Pack 078 - escu_okta | 6 * * * * | 11 |
| 1774 | AETHD Pack 079 - escu_ollama_server | 13 * * * * | 6 |
| 1793 | AETHD Pack 080 - escu_osquery_macro | 20 * * * * | 3 |
| 1812 | AETHD Pack 081 - escu_osquery_process (events) | 27 * * * * | 2 |
| 1831 | AETHD Pack 082 - escu_papercutng | 34 * * * * | 1 |
| 1850 | AETHD Pack 083 - escu_pingid | 41 * * * * | 4 |
| 1869 | AETHD Pack 084 - escu_powershell | 48 * * * * | 20 |
| 1888 | AETHD Pack 085 - escu_powershell | 55 * * * * | 20 |
| 1907 | AETHD Pack 086 - escu_powershell | 2 * * * * | 20 |
| 1926 | AETHD Pack 087 - escu_powershell | 9 * * * * | 20 |
| 1945 | AETHD Pack 088 - escu_powershell | 16 * * * * | 20 |
| 1964 | AETHD Pack 089 - escu_powershell | 23 * * * * | 20 |
| 1983 | AETHD Pack 090 - escu_powershell | 30 * * * * | 6 |
| 2002 | AETHD Pack 091 - escu_printservice | 37 * * * * | 2 |
| 2021 | AETHD Pack 092 - escu_remoteconnectionmanager | 44 * * * * | 1 |
| 2040 | AETHD Pack 093 - escu_secureapp_attack | 51 * * * * | 1 |
| 2059 | AETHD Pack 094 - escu_stream_dns | 58 * * * * | 1 |
| 2078 | AETHD Pack 095 - escu_stream_http | 5 * * * * | 4 |
| 2097 | AETHD Pack 096 - escu_subjectinterfacepackage | 12 * * * * | 1 |
| 2116 | AETHD Pack 097 - escu_suricata | 19 * * * * | 7 |
| 2135 | AETHD Pack 098 - escu_sysmon | 26 * * * * | 20 |
| 2154 | AETHD Pack 099 - escu_sysmon | 33 * * * * | 20 |
| 2173 | AETHD Pack 100 - escu_sysmon | 40 * * * * | 20 |
| 2192 | AETHD Pack 101 - escu_sysmon | 47 * * * * | 20 |
| 2211 | AETHD Pack 102 - escu_sysmon | 54 * * * * | 20 |
| 2230 | AETHD Pack 103 - escu_sysmon | 1 * * * * | 20 |
| 2249 | AETHD Pack 104 - escu_sysmon | 8 * * * * | 12 |
| 2268 | AETHD Pack 105 - escu_sysmon_linux | 15 * * * * | 1 |
| 2287 | AETHD Pack 106 - escu_windchill_log4j | 22 * * * * | 2 |
| 2306 | AETHD Pack 107 - escu_windows_exchange_iis | 29 * * * * | 1 |
| 2325 | AETHD Pack 108 - escu_wineventlog_application | 36 * * * * | 7 |
| 2344 | AETHD Pack 109 - escu_wineventlog_appxdeploymentserver | 43 * * * * | 4 |
| 2363 | AETHD Pack 110 - escu_wineventlog_appxpackaging | 50 * * * * | 1 |
| 2382 | AETHD Pack 111 - escu_wineventlog_rdp | 57 * * * * | 1 |
| 2401 | AETHD Pack 112 - escu_wineventlog_security | 4 * * * * | 20 |
| 2420 | AETHD Pack 113 - escu_wineventlog_security | 11 * * * * | 20 |
| 2439 | AETHD Pack 114 - escu_wineventlog_security | 18 * * * * | 20 |
| 2458 | AETHD Pack 115 - escu_wineventlog_security | 25 * * * * | 20 |
| 2477 | AETHD Pack 116 - escu_wineventlog_security | 32 * * * * | 20 |
| 2496 | AETHD Pack 117 - escu_wineventlog_security | 39 * * * * | 10 |
| 2515 | AETHD Pack 118 - escu_wineventlog_system | 46 * * * * | 16 |
| 2534 | AETHD Pack 119 - escu_wineventlog_task_scheduler | 53 * * * * | 1 |
| 2553 | AETHD Pack 120 - escu_wmi | 0 * * * * | 1 |
| 2572 | AETHD Pack 121 - escu_zeek_files | 7 * * * * | 1 |
| 2591 | AETHD Pack 122 - escu_zeek_http | 14 * * * * | 7 |
| 2610 | AETHD Pack 123 - escu_zeek_http_post_body | 21 * * * * | 4 |
| 2629 | AETHD Pack 124 - escu_zeek_rpc | 28 * * * * | 2 |
| 2648 | AETHD Pack 125 - escu_zeek_ssh | 35 * * * * | 1 |
| 2667 | AETHD Pack 126 - escu_zeek_ssl | 42 * * * * | 1 |
| 2686 | AETHD Pack 127 - escu_zeek_x509 | 49 * * * * | 1 |
| 2705 | AETHD Pack 128 - escu_zscaler_proxy | 56 * * * * | 12 |
| 2724 | AETHD Pack 129 - antivirus (events) | 3 * * * * | 9 |
| 2743 | AETHD Pack 130 - apache (events) | 10 * * * * | 2 |
| 2762 | AETHD Pack 131 - aws_cloudtrail (events) | 17 * * * * | 20 |
| 2781 | AETHD Pack 132 - aws_cloudtrail (events) | 24 * * * * | 20 |
| 2800 | AETHD Pack 133 - aws_cloudtrail (events) | 31 * * * * | 16 |
| 2819 | AETHD Pack 134 - azure_activitylogs (events) | 38 * * * * | 20 |
| 2838 | AETHD Pack 135 - azure_activitylogs (events) | 45 * * * * | 15 |
| 2857 | AETHD Pack 136 - azure_auditlogs (events) | 52 * * * * | 20 |
| 2876 | AETHD Pack 137 - azure_auditlogs (events) | 59 * * * * | 20 |
| 2895 | AETHD Pack 138 - azure_auditlogs (events) | 6 * * * * | 4 |
| 2914 | AETHD Pack 139 - azure_pim (events) | 13 * * * * | 7 |
| 2933 | AETHD Pack 140 - azure_riskdetection (events) | 20 * * * * | 19 |
| 2952 | AETHD Pack 141 - azure_signinlogs (events) | 27 * * * * | 19 |
| 2971 | AETHD Pack 142 - bitbucket_audit (events) | 34 * * * * | 14 |
| 2990 | AETHD Pack 143 - cisco_aaa (events) | 41 * * * * | 13 |
| 3009 | AETHD Pack 144 - cisco_bgp (events) | 48 * * * * | 1 |
| 3028 | AETHD Pack 145 - cisco_duo (events) | 55 * * * * | 1 |
| 3047 | AETHD Pack 146 - cisco_ldp (events) | 2 * * * * | 1 |
| 3066 | AETHD Pack 147 - cisco_syslog (events) | 9 * * * * | 1 |
| 3085 | AETHD Pack 148 - database (events) | 16 * * * * | 1 |
| 3104 | AETHD Pack 149 - django_application (events) | 23 * * * * | 1 |
| 3123 | AETHD Pack 150 - dns (events) | 30 * * * * | 13 |
| 3142 | AETHD Pack 151 - firewall (events) | 37 * * * * | 2 |
| 3161 | AETHD Pack 152 - fortigate_event (events) | 44 * * * * | 7 |
| 3180 | AETHD Pack 153 - fortios_sslvpnd (events) | 51 * * * * | 1 |
| 3199 | AETHD Pack 154 - gcp_audit (events) | 58 * * * * | 16 |
| 3218 | AETHD Pack 155 - github_audit (events) | 5 * * * * | 14 |
| 3237 | AETHD Pack 156 - gworkspace_admin (events) | 12 * * * * | 7 |
| 3256 | AETHD Pack 157 - gworkspace_login (events) | 19 * * * * | 3 |
| 3275 | AETHD Pack 158 - huawei_bgp (events) | 26 * * * * | 1 |
| 3294 | AETHD Pack 159 - juniper_bgp (events) | 33 * * * * | 1 |
| 3313 | AETHD Pack 160 - jvm_application (events) | 40 * * * * | 5 |
| 3332 | AETHD Pack 161 - kubernetes_audit (events) | 47 * * * * | 16 |
| 3351 | AETHD Pack 162 - linux_any (events) | 54 * * * * | 17 |
| 3370 | AETHD Pack 163 - linux_auditd (events) | 1 * * * * | 20 |
| 3389 | AETHD Pack 164 - linux_auditd (events) | 8 * * * * | 20 |
| 3408 | AETHD Pack 165 - linux_auditd (events) | 15 * * * * | 11 |
| 3427 | AETHD Pack 166 - linux_auth (events) | 22 * * * * | 1 |
| 3446 | AETHD Pack 167 - linux_clamav (events) | 29 * * * * | 1 |
| 3465 | AETHD Pack 168 - linux_cron (events) | 36 * * * * | 1 |
| 3484 | AETHD Pack 169 - linux_file_event (events) | 43 * * * * | 18 |
| 3503 | AETHD Pack 170 - linux_file_event | 50 * * * * | 20 |
| 3522 | AETHD Pack 171 - linux_file_event | 57 * * * * | 5 |
| 3541 | AETHD Pack 172 - linux_guacamole (events) | 4 * * * * | 1 |
| 3560 | AETHD Pack 173 - linux_network_connection (events) | 11 * * * * | 5 |
| 3579 | AETHD Pack 174 - linux_process_creation (events) | 18 * * * * | 20 |
| 3598 | AETHD Pack 175 - linux_process_creation (events) | 25 * * * * | 20 |
| 3617 | AETHD Pack 176 - linux_process_creation (events) | 32 * * * * | 20 |
| 3636 | AETHD Pack 177 - linux_process_creation (events) | 39 * * * * | 20 |
| 3655 | AETHD Pack 178 - linux_process_creation (events) | 46 * * * * | 20 |
| 3674 | AETHD Pack 179 - linux_process_creation (events) | 53 * * * * | 20 |
| 3693 | AETHD Pack 180 - linux_process_creation (events) | 0 * * * * | 20 |
| 3712 | AETHD Pack 181 - linux_process_creation (events) | 7 * * * * | 1 |
| 3731 | AETHD Pack 182 - linux_process_creation | 14 * * * * | 20 |
| 3750 | AETHD Pack 183 - linux_process_creation | 21 * * * * | 20 |
| 3769 | AETHD Pack 184 - linux_process_creation | 28 * * * * | 20 |
| 3788 | AETHD Pack 185 - linux_process_creation | 35 * * * * | 20 |
| 3807 | AETHD Pack 186 - linux_process_creation | 42 * * * * | 15 |
| 3826 | AETHD Pack 187 - linux_sshd (events) | 49 * * * * | 3 |
| 3845 | AETHD Pack 188 - linux_sudo (events) | 56 * * * * | 1 |
| 3864 | AETHD Pack 189 - linux_syslog (events) | 3 * * * * | 2 |
| 3883 | AETHD Pack 190 - linux_vsftpd (events) | 10 * * * * | 1 |
| 3902 | AETHD Pack 191 - m365_audit (events) | 17 * * * * | 20 |
| 3921 | AETHD Pack 192 - m365_audit (events) | 24 * * * * | 1 |
| 3940 | AETHD Pack 193 - macos_file_event (events) | 31 * * * * | 5 |
| 3959 | AETHD Pack 194 - macos_process_creation (events) | 38 * * * * | 20 |
| 3978 | AETHD Pack 195 - macos_process_creation (events) | 45 * * * * | 20 |
| 3997 | AETHD Pack 196 - macos_process_creation (events) | 52 * * * * | 20 |
| 4016 | AETHD Pack 197 - macos_process_creation (events) | 59 * * * * | 3 |
| 4035 | AETHD Pack 198 - macos_process_creation | 6 * * * * | 14 |
| 4054 | AETHD Pack 199 - mssql_application (events) | 13 * * * * | 10 |
| 4073 | AETHD Pack 200 - netflow (events) | 20 * * * * | 1 |
| 4092 | AETHD Pack 201 - nodejs_application (events) | 27 * * * * | 1 |
| 4111 | AETHD Pack 202 - okta (events) | 34 * * * * | 20 |
| 4130 | AETHD Pack 203 - okta (events) | 41 * * * * | 2 |
| 4149 | AETHD Pack 204 - onelogin_events (events) | 48 * * * * | 2 |
| 4168 | AETHD Pack 205 - opencanary (events) | 55 * * * * | 20 |
| 4187 | AETHD Pack 206 - opencanary (events) | 2 * * * * | 4 |
| 4206 | AETHD Pack 207 - paloalto_globalprotect (events) | 9 * * * * | 2 |
| 4225 | AETHD Pack 208 - proxy (events) | 16 * * * * | 20 |
| 4244 | AETHD Pack 209 - proxy (events) | 23 * * * * | 20 |
| 4263 | AETHD Pack 210 - proxy (events) | 30 * * * * | 16 |
| 4282 | AETHD Pack 211 - python_application (events) | 37 * * * * | 1 |
| 4301 | AETHD Pack 212 - qualys (events) | 44 * * * * | 2 |
| 4320 | AETHD Pack 213 - rpc_firewall (events) | 51 * * * * | 17 |
| 4339 | AETHD Pack 214 - ruby_on_rails_application (events) | 58 * * * * | 1 |
| 4358 | AETHD Pack 215 - spring_application (events) | 5 * * * * | 2 |
| 4377 | AETHD Pack 216 - sql_application (events) | 12 * * * * | 1 |
| 4396 | AETHD Pack 217 - velocity_application (events) | 19 * * * * | 1 |
| 4415 | AETHD Pack 218 - webserver (events) | 26 * * * * | 20 |
| 4434 | AETHD Pack 219 - webserver (events) | 33 * * * * | 20 |
| 4453 | AETHD Pack 220 - webserver (events) | 40 * * * * | 20 |
| 4472 | AETHD Pack 221 - webserver (events) | 47 * * * * | 20 |
| 4491 | AETHD Pack 222 - webserver (events) | 54 * * * * | 20 |
| 4510 | AETHD Pack 223 - webserver (events) | 1 * * * * | 18 |
| 4529 | AETHD Pack 224 - webserver | 8 * * * * | 20 |
| 4548 | AETHD Pack 225 - webserver | 15 * * * * | 20 |
| 4567 | AETHD Pack 226 - webserver | 22 * * * * | 19 |
| 4586 | AETHD Pack 227 - windows_application (events) | 29 * * * * | 20 |
| 4605 | AETHD Pack 228 - windows_application (events) | 36 * * * * | 15 |
| 4624 | AETHD Pack 229 - windows_applocker (events) | 43 * * * * | 2 |
| 4643 | AETHD Pack 230 - windows_appxdeployment_server (events) | 50 * * * * | 10 |
| 4662 | AETHD Pack 231 - windows_codeintegrity_operational (events) | 57 * * * * | 8 |
| 4681 | AETHD Pack 232 - windows_create_remote_thread (events) | 4 * * * * | 15 |
| 4700 | AETHD Pack 233 - windows_create_stream_hash (events) | 11 * * * * | 15 |
| 4719 | AETHD Pack 234 - windows_dns_client (events) | 18 * * * * | 6 |
| 4738 | AETHD Pack 235 - windows_dns_query (events) | 25 * * * * | 20 |
| 4757 | AETHD Pack 236 - windows_dns_query (events) | 32 * * * * | 20 |
| 4776 | AETHD Pack 237 - windows_dns_query (events) | 39 * * * * | 7 |
| 4795 | AETHD Pack 238 - windows_dns_query | 46 * * * * | 5 |
| 4814 | AETHD Pack 239 - windows_dns_server (events) | 53 * * * * | 4 |
| 4833 | AETHD Pack 240 - windows_dns_server_analytic (events) | 0 * * * * | 1 |
| 4852 | AETHD Pack 241 - windows_driver_load (events) | 7 * * * * | 20 |
| 4871 | AETHD Pack 242 - windows_driver_load (events) | 14 * * * * | 1 |
| 4890 | AETHD Pack 243 - windows_file_access (events) | 21 * * * * | 13 |
| 4909 | AETHD Pack 244 - windows_file_change (events) | 28 * * * * | 3 |
| 4928 | AETHD Pack 245 - windows_file_delete (events) | 35 * * * * | 18 |
| 4947 | AETHD Pack 246 - windows_file_event (events) | 42 * * * * | 20 |
| 4966 | AETHD Pack 247 - windows_file_event (events) | 49 * * * * | 20 |
| 4985 | AETHD Pack 248 - windows_file_event (events) | 56 * * * * | 20 |
| 5004 | AETHD Pack 249 - windows_file_event (events) | 3 * * * * | 20 |
| 5023 | AETHD Pack 250 - windows_file_event (events) | 10 * * * * | 20 |
| 5042 | AETHD Pack 251 - windows_file_event (events) | 17 * * * * | 20 |
| 5061 | AETHD Pack 252 - windows_file_event (events) | 24 * * * * | 20 |
| 5080 | AETHD Pack 253 - windows_file_event (events) | 31 * * * * | 20 |
| 5099 | AETHD Pack 254 - windows_file_event (events) | 38 * * * * | 20 |
| 5118 | AETHD Pack 255 - windows_file_event (events) | 45 * * * * | 20 |
| 5137 | AETHD Pack 256 - windows_file_event (events) | 52 * * * * | 20 |
| 5156 | AETHD Pack 257 - windows_file_event (events) | 59 * * * * | 20 |
| 5175 | AETHD Pack 258 - windows_file_event (events) | 6 * * * * | 20 |
| 5194 | AETHD Pack 259 - windows_file_event (events) | 13 * * * * | 20 |
| 5213 | AETHD Pack 260 - windows_file_event (events) | 20 * * * * | 20 |
| 5232 | AETHD Pack 261 - windows_file_event (events) | 27 * * * * | 20 |
| 5251 | AETHD Pack 262 - windows_file_event (events) | 34 * * * * | 15 |
| 5270 | AETHD Pack 263 - windows_file_event | 41 * * * * | 20 |
| 5289 | AETHD Pack 264 - windows_file_event | 48 * * * * | 20 |
| 5308 | AETHD Pack 265 - windows_file_event | 55 * * * * | 20 |
| 5327 | AETHD Pack 266 - windows_file_event | 2 * * * * | 1 |
| 5346 | AETHD Pack 267 - windows_file_rename (events) | 9 * * * * | 2 |
| 5365 | AETHD Pack 268 - windows_firewall_as (events) | 16 * * * * | 7 |
| 5384 | AETHD Pack 269 - windows_iis_configuration (events) | 23 * * * * | 4 |
| 5403 | AETHD Pack 270 - windows_image_load (events) | 30 * * * * | 20 |
| 5422 | AETHD Pack 271 - windows_image_load (events) | 37 * * * * | 20 |
| 5441 | AETHD Pack 272 - windows_image_load (events) | 44 * * * * | 20 |
| 5460 | AETHD Pack 273 - windows_image_load (events) | 51 * * * * | 20 |
| 5479 | AETHD Pack 274 - windows_image_load (events) | 58 * * * * | 20 |
| 5498 | AETHD Pack 275 - windows_image_load (events) | 5 * * * * | 20 |
| 5517 | AETHD Pack 276 - windows_image_load (events) | 12 * * * * | 2 |
| 5536 | AETHD Pack 277 - windows_ldap (events) | 19 * * * * | 1 |
| 5555 | AETHD Pack 278 - windows_msexchange_management (events) | 26 * * * * | 9 |
| 5574 | AETHD Pack 279 - windows_network_connection (events) | 33 * * * * | 20 |
| 5593 | AETHD Pack 280 - windows_network_connection (events) | 40 * * * * | 20 |
| 5612 | AETHD Pack 281 - windows_network_connection (events) | 47 * * * * | 20 |
| 5631 | AETHD Pack 282 - windows_network_connection (events) | 54 * * * * | 20 |
| 5650 | AETHD Pack 283 - windows_network_connection (events) | 1 * * * * | 20 |
| 5669 | AETHD Pack 284 - windows_network_connection (events) | 8 * * * * | 20 |
| 5688 | AETHD Pack 285 - windows_network_connection (events) | 15 * * * * | 20 |
| 5707 | AETHD Pack 286 - windows_network_connection (events) | 22 * * * * | 20 |
| 5726 | AETHD Pack 287 - windows_network_connection (events) | 29 * * * * | 20 |
| 5745 | AETHD Pack 288 - windows_network_connection (events) | 36 * * * * | 20 |
| 5764 | AETHD Pack 289 - windows_network_connection (events) | 43 * * * * | 20 |
| 5783 | AETHD Pack 290 - windows_network_connection (events) | 50 * * * * | 20 |
| 5802 | AETHD Pack 291 - windows_network_connection (events) | 57 * * * * | 20 |
| 5821 | AETHD Pack 292 - windows_network_connection (events) | 4 * * * * | 20 |
| 5840 | AETHD Pack 293 - windows_network_connection (events) | 11 * * * * | 20 |
| 5859 | AETHD Pack 294 - windows_ntlm (events) | 18 * * * * | 3 |
| 5878 | AETHD Pack 295 - windows_openssh (events) | 25 * * * * | 2 |
| 5897 | AETHD Pack 296 - windows_pipe_created (events) | 32 * * * * | 20 |
| 5916 | AETHD Pack 297 - windows_pipe_created (events) | 39 * * * * | 1 |
| 5935 | AETHD Pack 298 - windows_printservice_admin (events) | 46 * * * * | 1 |
| 5954 | AETHD Pack 299 - windows_printservice_operational (events) | 53 * * * * | 1 |
| 5973 | AETHD Pack 300 - windows_process_access (events) | 0 * * * * | 20 |
| 5992 | AETHD Pack 301 - windows_process_access (events) | 7 * * * * | 11 |
| 6011 | AETHD Pack 302 - windows_process_creation (events) | 14 * * * * | 20 |
| 6030 | AETHD Pack 303 - windows_process_creation (events) | 21 * * * * | 20 |
| 6049 | AETHD Pack 304 - windows_process_creation (events) | 28 * * * * | 20 |
| 6068 | AETHD Pack 305 - windows_process_creation (events) | 35 * * * * | 20 |
| 6087 | AETHD Pack 306 - windows_process_creation (events) | 42 * * * * | 20 |
| 6106 | AETHD Pack 307 - windows_process_creation (events) | 49 * * * * | 20 |
| 6125 | AETHD Pack 308 - windows_process_creation (events) | 56 * * * * | 20 |
| 6144 | AETHD Pack 309 - windows_process_creation (events) | 3 * * * * | 20 |
| 6163 | AETHD Pack 310 - windows_process_creation (events) | 10 * * * * | 20 |
| 6182 | AETHD Pack 311 - windows_process_creation (events) | 17 * * * * | 20 |
| 6201 | AETHD Pack 312 - windows_process_creation (events) | 24 * * * * | 20 |
| 6220 | AETHD Pack 313 - windows_process_creation (events) | 31 * * * * | 20 |
| 6239 | AETHD Pack 314 - windows_process_creation (events) | 38 * * * * | 20 |
| 6258 | AETHD Pack 315 - windows_process_creation (events) | 45 * * * * | 20 |
| 6277 | AETHD Pack 316 - windows_process_creation (events) | 52 * * * * | 20 |
| 6296 | AETHD Pack 317 - windows_process_creation (events) | 59 * * * * | 20 |
| 6315 | AETHD Pack 318 - windows_process_creation (events) | 6 * * * * | 20 |
| 6334 | AETHD Pack 319 - windows_process_creation (events) | 13 * * * * | 20 |
| 6353 | AETHD Pack 320 - windows_process_creation (events) | 20 * * * * | 20 |
| 6372 | AETHD Pack 321 - windows_process_creation (events) | 27 * * * * | 20 |
| 6391 | AETHD Pack 322 - windows_process_creation (events) | 34 * * * * | 20 |
| 6410 | AETHD Pack 323 - windows_process_creation (events) | 41 * * * * | 20 |
| 6429 | AETHD Pack 324 - windows_process_creation (events) | 48 * * * * | 20 |
| 6448 | AETHD Pack 325 - windows_process_creation (events) | 55 * * * * | 20 |
| 6467 | AETHD Pack 326 - windows_process_creation (events) | 2 * * * * | 20 |
| 6486 | AETHD Pack 327 - windows_process_creation (events) | 9 * * * * | 20 |
| 6505 | AETHD Pack 328 - windows_process_creation (events) | 16 * * * * | 20 |
| 6524 | AETHD Pack 329 - windows_process_creation (events) | 23 * * * * | 20 |
| 6543 | AETHD Pack 330 - windows_process_creation (events) | 30 * * * * | 20 |
| 6562 | AETHD Pack 331 - windows_process_creation (events) | 37 * * * * | 20 |
| 6581 | AETHD Pack 332 - windows_process_creation (events) | 44 * * * * | 20 |
| 6600 | AETHD Pack 333 - windows_process_creation (events) | 51 * * * * | 20 |
| 6619 | AETHD Pack 334 - windows_process_creation (events) | 58 * * * * | 20 |
| 6638 | AETHD Pack 335 - windows_process_creation (events) | 5 * * * * | 20 |
| 6657 | AETHD Pack 336 - windows_process_creation (events) | 12 * * * * | 20 |
| 6676 | AETHD Pack 337 - windows_process_creation (events) | 19 * * * * | 20 |
| 6695 | AETHD Pack 338 - windows_process_creation (events) | 26 * * * * | 20 |
| 6714 | AETHD Pack 339 - windows_process_creation (events) | 33 * * * * | 20 |
| 6733 | AETHD Pack 340 - windows_process_creation (events) | 40 * * * * | 20 |
| 6752 | AETHD Pack 341 - windows_process_creation (events) | 47 * * * * | 20 |
| 6771 | AETHD Pack 342 - windows_process_creation (events) | 54 * * * * | 20 |
| 6790 | AETHD Pack 343 - windows_process_creation (events) | 1 * * * * | 20 |
| 6809 | AETHD Pack 344 - windows_process_creation (events) | 8 * * * * | 20 |
| 6828 | AETHD Pack 345 - windows_process_creation (events) | 15 * * * * | 20 |
| 6847 | AETHD Pack 346 - windows_process_creation (events) | 22 * * * * | 20 |
| 6866 | AETHD Pack 347 - windows_process_creation (events) | 29 * * * * | 20 |
| 6885 | AETHD Pack 348 - windows_process_creation (events) | 36 * * * * | 20 |
| 6904 | AETHD Pack 349 - windows_process_creation (events) | 43 * * * * | 20 |
| 6923 | AETHD Pack 350 - windows_process_creation (events) | 50 * * * * | 20 |
| 6942 | AETHD Pack 351 - windows_process_creation (events) | 57 * * * * | 20 |
| 6961 | AETHD Pack 352 - windows_process_creation (events) | 4 * * * * | 20 |
| 6980 | AETHD Pack 353 - windows_process_creation (events) | 11 * * * * | 20 |
| 6999 | AETHD Pack 354 - windows_process_creation (events) | 18 * * * * | 20 |
| 7018 | AETHD Pack 355 - windows_process_creation (events) | 25 * * * * | 20 |
| 7037 | AETHD Pack 356 - windows_process_creation (events) | 32 * * * * | 20 |
| 7056 | AETHD Pack 357 - windows_process_creation (events) | 39 * * * * | 20 |
| 7075 | AETHD Pack 358 - windows_process_creation (events) | 46 * * * * | 20 |
| 7094 | AETHD Pack 359 - windows_process_creation (events) | 53 * * * * | 20 |
| 7113 | AETHD Pack 360 - windows_process_creation (events) | 0 * * * * | 20 |
| 7132 | AETHD Pack 361 - windows_process_creation (events) | 7 * * * * | 20 |
| 7151 | AETHD Pack 362 - windows_process_creation (events) | 14 * * * * | 20 |
| 7170 | AETHD Pack 363 - windows_process_creation (events) | 21 * * * * | 20 |
| 7189 | AETHD Pack 364 - windows_process_creation (events) | 28 * * * * | 20 |
| 7208 | AETHD Pack 365 - windows_process_creation (events) | 35 * * * * | 20 |
| 7227 | AETHD Pack 366 - windows_process_creation (events) | 42 * * * * | 20 |
| 7246 | AETHD Pack 367 - windows_process_creation (events) | 49 * * * * | 20 |
| 7265 | AETHD Pack 368 - windows_process_creation (events) | 56 * * * * | 20 |
| 7284 | AETHD Pack 369 - windows_process_creation (events) | 3 * * * * | 20 |
| 7303 | AETHD Pack 370 - windows_process_creation (events) | 10 * * * * | 20 |
| 7322 | AETHD Pack 371 - windows_process_creation (events) | 17 * * * * | 20 |
| 7341 | AETHD Pack 372 - windows_process_creation (events) | 24 * * * * | 20 |
| 7360 | AETHD Pack 373 - windows_process_creation (events) | 31 * * * * | 20 |
| 7379 | AETHD Pack 374 - windows_process_creation (events) | 38 * * * * | 20 |
| 7398 | AETHD Pack 375 - windows_process_creation (events) | 45 * * * * | 20 |
| 7417 | AETHD Pack 376 - windows_process_creation (events) | 52 * * * * | 20 |
| 7436 | AETHD Pack 377 - windows_process_creation (events) | 59 * * * * | 20 |
| 7455 | AETHD Pack 378 - windows_process_creation (events) | 6 * * * * | 20 |
| 7474 | AETHD Pack 379 - windows_process_creation (events) | 13 * * * * | 20 |
| 7493 | AETHD Pack 380 - windows_process_creation (events) | 20 * * * * | 20 |
| 7512 | AETHD Pack 381 - windows_process_creation (events) | 27 * * * * | 20 |
| 7531 | AETHD Pack 382 - windows_process_creation (events) | 34 * * * * | 20 |
| 7550 | AETHD Pack 383 - windows_process_creation (events) | 41 * * * * | 20 |
| 7569 | AETHD Pack 384 - windows_process_creation (events) | 48 * * * * | 20 |
| 7588 | AETHD Pack 385 - windows_process_creation (events) | 55 * * * * | 20 |
| 7607 | AETHD Pack 386 - windows_process_creation (events) | 2 * * * * | 20 |
| 7626 | AETHD Pack 387 - windows_process_creation (events) | 9 * * * * | 20 |
| 7645 | AETHD Pack 388 - windows_process_creation (events) | 16 * * * * | 20 |
| 7664 | AETHD Pack 389 - windows_process_creation (events) | 23 * * * * | 20 |
| 7683 | AETHD Pack 390 - windows_process_creation (events) | 30 * * * * | 20 |
| 7702 | AETHD Pack 391 - windows_process_creation (events) | 37 * * * * | 20 |
| 7721 | AETHD Pack 392 - windows_process_creation (events) | 44 * * * * | 20 |
| 7740 | AETHD Pack 393 - windows_process_creation (events) | 51 * * * * | 20 |
| 7759 | AETHD Pack 394 - windows_process_creation (events) | 58 * * * * | 20 |
| 7778 | AETHD Pack 395 - windows_process_creation (events) | 5 * * * * | 20 |
| 7797 | AETHD Pack 396 - windows_process_creation (events) | 12 * * * * | 20 |
| 7816 | AETHD Pack 397 - windows_process_creation (events) | 19 * * * * | 20 |
| 7835 | AETHD Pack 398 - windows_process_creation (events) | 26 * * * * | 20 |
| 7854 | AETHD Pack 399 - windows_process_creation (events) | 33 * * * * | 13 |
| 7873 | AETHD Pack 400 - windows_process_creation | 40 * * * * | 20 |
| 7892 | AETHD Pack 401 - windows_process_creation | 47 * * * * | 20 |
| 7911 | AETHD Pack 402 - windows_process_creation | 54 * * * * | 20 |
| 7930 | AETHD Pack 403 - windows_process_creation | 1 * * * * | 20 |
| 7949 | AETHD Pack 404 - windows_process_creation | 8 * * * * | 20 |
| 7968 | AETHD Pack 405 - windows_process_creation | 15 * * * * | 20 |
| 7987 | AETHD Pack 406 - windows_process_creation | 22 * * * * | 20 |
| 8006 | AETHD Pack 407 - windows_process_creation | 29 * * * * | 20 |
| 8025 | AETHD Pack 408 - windows_process_creation | 36 * * * * | 20 |
| 8044 | AETHD Pack 409 - windows_process_creation | 43 * * * * | 20 |
| 8063 | AETHD Pack 410 - windows_process_creation | 50 * * * * | 20 |
| 8082 | AETHD Pack 411 - windows_process_creation | 57 * * * * | 20 |
| 8101 | AETHD Pack 412 - windows_process_creation | 4 * * * * | 20 |
| 8120 | AETHD Pack 413 - windows_process_creation | 11 * * * * | 20 |
| 8139 | AETHD Pack 414 - windows_process_creation | 18 * * * * | 20 |
| 8158 | AETHD Pack 415 - windows_process_creation | 25 * * * * | 20 |
| 8177 | AETHD Pack 416 - windows_process_creation | 32 * * * * | 20 |
| 8196 | AETHD Pack 417 - windows_process_creation | 39 * * * * | 20 |
| 8215 | AETHD Pack 418 - windows_process_creation | 46 * * * * | 20 |
| 8234 | AETHD Pack 419 - windows_process_creation | 53 * * * * | 20 |
| 8253 | AETHD Pack 420 - windows_process_creation | 0 * * * * | 20 |
| 8272 | AETHD Pack 421 - windows_process_creation | 7 * * * * | 20 |
| 8291 | AETHD Pack 422 - windows_process_creation | 14 * * * * | 20 |
| 8310 | AETHD Pack 423 - windows_process_creation | 21 * * * * | 20 |
| 8329 | AETHD Pack 424 - windows_process_creation | 28 * * * * | 20 |
| 8348 | AETHD Pack 425 - windows_process_creation | 35 * * * * | 17 |
| 8367 | AETHD Pack 426 - windows_process_tampering (events) | 42 * * * * | 2 |
| 8386 | AETHD Pack 427 - windows_ps_classic_provider_start (events) | 49 * * * * | 1 |
| 8405 | AETHD Pack 428 - windows_ps_classic_start (events) | 56 * * * * | 12 |
| 8424 | AETHD Pack 429 - windows_ps_module (events) | 3 * * * * | 20 |
| 8443 | AETHD Pack 430 - windows_ps_module (events) | 10 * * * * | 17 |
| 8462 | AETHD Pack 431 - windows_ps_script (events) | 17 * * * * | 20 |
| 8481 | AETHD Pack 432 - windows_ps_script (events) | 24 * * * * | 20 |
| 8500 | AETHD Pack 433 - windows_ps_script (events) | 31 * * * * | 20 |
| 8519 | AETHD Pack 434 - windows_ps_script (events) | 38 * * * * | 20 |
| 8538 | AETHD Pack 435 - windows_ps_script (events) | 45 * * * * | 20 |
| 8557 | AETHD Pack 436 - windows_ps_script (events) | 52 * * * * | 20 |
| 8576 | AETHD Pack 437 - windows_ps_script (events) | 59 * * * * | 20 |
| 8595 | AETHD Pack 438 - windows_ps_script (events) | 6 * * * * | 20 |
| 8614 | AETHD Pack 439 - windows_ps_script (events) | 13 * * * * | 20 |
| 8633 | AETHD Pack 440 - windows_ps_script (events) | 20 * * * * | 20 |
| 8652 | AETHD Pack 441 - windows_ps_script (events) | 27 * * * * | 20 |
| 8671 | AETHD Pack 442 - windows_ps_script (events) | 34 * * * * | 20 |
| 8690 | AETHD Pack 443 - windows_ps_script (events) | 41 * * * * | 20 |
| 8709 | AETHD Pack 444 - windows_ps_script (events) | 48 * * * * | 1 |
| 8728 | AETHD Pack 445 - windows_raw_access_thread (events) | 55 * * * * | 2 |
| 8747 | AETHD Pack 446 - windows_registry_add (events) | 2 * * * * | 3 |
| 8766 | AETHD Pack 447 - windows_registry_delete (events) | 9 * * * * | 12 |
| 8785 | AETHD Pack 448 - windows_registry_event (events) | 16 * * * * | 20 |
| 8804 | AETHD Pack 449 - windows_registry_event (events) | 23 * * * * | 20 |
| 8823 | AETHD Pack 450 - windows_registry_event (events) | 30 * * * * | 20 |
| 8842 | AETHD Pack 451 - windows_registry_event (events) | 37 * * * * | 20 |
| 8861 | AETHD Pack 452 - windows_registry_event (events) | 44 * * * * | 20 |
| 8880 | AETHD Pack 453 - windows_registry_event (events) | 51 * * * * | 11 |
| 8899 | AETHD Pack 454 - windows_registry_event | 58 * * * * | 20 |
| 8918 | AETHD Pack 455 - windows_registry_event | 5 * * * * | 20 |
| 8937 | AETHD Pack 456 - windows_registry_event | 12 * * * * | 20 |
| 8956 | AETHD Pack 457 - windows_registry_event | 19 * * * * | 20 |
| 8975 | AETHD Pack 458 - windows_registry_event | 26 * * * * | 20 |
| 8994 | AETHD Pack 459 - windows_registry_event | 33 * * * * | 20 |
| 9013 | AETHD Pack 460 - windows_registry_event | 40 * * * * | 20 |
| 9032 | AETHD Pack 461 - windows_registry_event | 47 * * * * | 20 |
| 9051 | AETHD Pack 462 - windows_registry_event | 54 * * * * | 10 |
| 9070 | AETHD Pack 463 - windows_registry_set (events) | 1 * * * * | 20 |
| 9089 | AETHD Pack 464 - windows_registry_set (events) | 8 * * * * | 20 |
| 9108 | AETHD Pack 465 - windows_registry_set (events) | 15 * * * * | 20 |
| 9127 | AETHD Pack 466 - windows_registry_set (events) | 22 * * * * | 20 |
| 9146 | AETHD Pack 467 - windows_registry_set (events) | 29 * * * * | 20 |
| 9165 | AETHD Pack 468 - windows_registry_set (events) | 36 * * * * | 20 |
| 9184 | AETHD Pack 469 - windows_registry_set (events) | 43 * * * * | 20 |
| 9203 | AETHD Pack 470 - windows_registry_set (events) | 50 * * * * | 20 |
| 9222 | AETHD Pack 471 - windows_registry_set (events) | 57 * * * * | 20 |
| 9241 | AETHD Pack 472 - windows_registry_set (events) | 4 * * * * | 20 |
| 9260 | AETHD Pack 473 - windows_registry_set (events) | 11 * * * * | 20 |
| 9279 | AETHD Pack 474 - windows_registry_set (events) | 18 * * * * | 20 |
| 9298 | AETHD Pack 475 - windows_registry_set (events) | 25 * * * * | 20 |
| 9317 | AETHD Pack 476 - windows_registry_set (events) | 32 * * * * | 9 |
| 9336 | AETHD Pack 477 - windows_security (events) | 39 * * * * | 20 |
| 9355 | AETHD Pack 478 - windows_security (events) | 46 * * * * | 20 |
| 9374 | AETHD Pack 479 - windows_security (events) | 53 * * * * | 20 |
| 9393 | AETHD Pack 480 - windows_security (events) | 0 * * * * | 20 |
| 9412 | AETHD Pack 481 - windows_security (events) | 7 * * * * | 20 |
| 9431 | AETHD Pack 482 - windows_security (events) | 14 * * * * | 20 |
| 9450 | AETHD Pack 483 - windows_security (events) | 21 * * * * | 20 |
| 9469 | AETHD Pack 484 - windows_security (events) | 28 * * * * | 20 |
| 9488 | AETHD Pack 485 - windows_security (events) | 35 * * * * | 20 |
| 9507 | AETHD Pack 486 - windows_security (events) | 42 * * * * | 20 |
| 9526 | AETHD Pack 487 - windows_security (events) | 49 * * * * | 20 |
| 9545 | AETHD Pack 488 - windows_security (events) | 56 * * * * | 20 |
| 9564 | AETHD Pack 489 - windows_security (events) | 3 * * * * | 20 |
| 9583 | AETHD Pack 490 - windows_security (events) | 10 * * * * | 5 |
| 9602 | AETHD Pack 491 - windows_security_mitigations (events) | 17 * * * * | 2 |
| 9621 | AETHD Pack 492 - windows_shell_core (events) | 24 * * * * | 1 |
| 9640 | AETHD Pack 493 - windows_smbclient_connectivity (events) | 31 * * * * | 1 |
| 9659 | AETHD Pack 494 - windows_smbclient_security (events) | 38 * * * * | 1 |
| 9678 | AETHD Pack 495 - windows_sysmon (events) | 45 * * * * | 3 |
| 9697 | AETHD Pack 496 - windows_sysmon_error (events) | 52 * * * * | 1 |
| 9716 | AETHD Pack 497 - windows_sysmon_status (events) | 59 * * * * | 1 |
| 9735 | AETHD Pack 498 - windows_system (events) | 6 * * * * | 20 |
| 9754 | AETHD Pack 499 - windows_system (events) | 13 * * * * | 20 |
| 9773 | AETHD Pack 500 - windows_system (events) | 20 * * * * | 20 |
| 9792 | AETHD Pack 501 - windows_system (events) | 27 * * * * | 20 |
| 9811 | AETHD Pack 502 - windows_vhdmp (events) | 34 * * * * | 3 |
| 9830 | AETHD Pack 503 - windows_windefend (events) | 41 * * * * | 17 |
| 9849 | AETHD Pack 504 - windows_wmi_event (events) | 48 * * * * | 13 |
| 9868 | AETHD Pack 505 - zeek_dce_rpc (events) | 55 * * * * | 4 |
| 9887 | AETHD Pack 506 - zeek_dns (events) | 2 * * * * | 5 |
| 9906 | AETHD Pack 507 - zeek_http (events) | 9 * * * * | 5 |
| 9925 | AETHD Pack 508 - zeek_smb_files (events) | 16 * * * * | 7 |
| 9944 | AETHD Pack 509 - zeek_x509 (events) | 23 * * * * | 1 |
| 9963 | AETHD Pack 510 - cim | 30 * * * * | 20 |
| 9983 | AETHD Pack 511 - cim | 37 * * * * | 20 |
| 10003 | AETHD Pack 512 - cim | 44 * * * * | 20 |
| 10023 | AETHD Pack 513 - cim | 51 * * * * | 20 |
| 10043 | AETHD Pack 514 - cim | 58 * * * * | 20 |
| 10063 | AETHD Pack 515 - cim | 5 * * * * | 20 |
| 10083 | AETHD Pack 516 - cim | 12 * * * * | 9 |

---

[Contents](README.md) | [Back: Tests](32-tests.md) | [Next: File inventory](34-file-inventory.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
