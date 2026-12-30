[Contents](README.md) | [Back: About this atlas](01-about-this-atlas.md) | [Next: Architecture](03-architecture.md)

# Features, in the order they were made

232 features. The first was saved on **2026-12-20 00:41:04 UTC** (December 19, 2026, 7:41:04 PM EST), the last on **2026-12-29 06:15:48 UTC** (December 29, 2026, 1:15:48 AM EST). This book was made from the source as it stood on **2026-12-30 04:08:35 UTC** (December 29, 2026, 11:08:35 PM EST).

"First created" is the time of the commit that first brought the feature. Many were changed later; the text says what they are today. Times are UTC; Detroit was five hours behind.

| No. | First created (UTC) | Version | Feature | Area | What it is |
|---|---|---|---|---|---|
| 1 | 2026-12-20 00:41:04 | 0.1.0 build 1 | **Keys in Splunk's password store** | Foundation | Every key and token typed into Setup is saved in Splunk's encrypted credential store. A field left empty keeps the key that is saved. |
| 2 | 2026-12-20 00:41:04 | 0.1.0 build 1 | **Setup page** | Foundation | An admin sets the app up on one page inside Splunk instead of editing files. The page is readable by the admin role only (since build 184 the shipped list also names sc_admin, Splunk Cloud's admin role). |
| 3 | 2026-12-20 00:41:04 | 0.1.0 build 1 | **Splunk app package** | Foundation | One Splunk app that is installed from a single file and brings its pages, searches, commands, lookups and settings. An upgrade installs over the old version and keeps what was saved. |
| 4 | 2026-12-20 00:41:04 | 0.1.0 build 1 | **Telemetry page** | Foundation | Shows how many Windows events arrive and whether the logs that matter do: process creation, logons, PowerShell script blocks, service installs, Sysmon and Defender, each as collecting, none seen or missing. |
| 5 | 2026-12-20 00:41:04 | 0.1.0 build 1 | **Windows auditing instructions** | Foundation | Setup shows the commands that make Windows record started programs with their command lines, logons, account changes, tasks and PowerShell script blocks. |
| 6 | 2026-12-20 00:41:04 | 0.1.0 build 1 | **Windows log macros** | Foundation | Searches read Windows logs and Sysmon through macros such as aeternae_win_security, so an admin changes the index in one place. |
| 7 | 2026-12-20 00:41:04 | 0.1.0 build 1 | **Your own searches in the Hunt menu** | Foundation | A search saved in the app under a name that begins with "AETH - " appears in the Hunt menu. |
| 8 | 2026-12-20 01:40:34 | 0.3.0 build 3 | **BOTS v3 lab** | Test data and replay | A practice page over Splunk's public Boss of the SOC v3 data: suspicious processes, rare connections and DNS names, AWS, Office 365 and web attacks. |
| 9 | 2026-12-20 01:40:34 | 0.3.0 build 3 | **Sysmon XML field extraction** | Foundation | Sysmon events in XML format get their fields at search time, without Splunk's Sysmon add-on. |
| 10 | 2026-12-20 04:01:34 | 0.5.0 build 9 | **Alert action aeth_queue** | Triage | A Splunk alert action turns the results of any search into alerts, one per rule, entity and client. A repeated hit within a day updates the open alert, and up to 200 result rows are kept as evidence. |
| 11 | 2026-12-20 04:01:34 | 0.5.0 build 9 | **Audit trail** | Backup and audit | Every new alert, status change, note, ticket and AI step is written to the index aeth_audit with the alert's ID and the person or program that did it. It is kept for two years. |
| 12 | 2026-12-20 04:01:34 | 0.5.0 build 9 | **Links from an alert** | Triage | An open alert links to its evidence, its audit trail, the detection's search to run again, the Investigate page for its host or user, and a search of only its client's data. |
| 13 | 2026-12-20 04:01:34 | 0.5.0 build 9 | **Notes, owner, severity and status** | Triage | Analysts write notes, take an alert, change its severity or move it through the states. Every step has an author and a time and goes into the audit trail. |
| 14 | 2026-12-20 04:01:34 | 0.5.0 build 9 | **Send the results of a saved search to the queue** | Triage | A form on the triage page turns what a saved search found into alerts, with a severity and entity fields of your choice. |
| 15 | 2026-12-20 04:01:34 | 0.5.0 build 9 | **Triage queue** | Triage | A page where analysts pick an alert, read its evidence and decide. Alerts are filtered by state, severity, owner and text. |
| 16 | 2026-12-20 04:01:34 | 0.5.0 build 9 | **Unit tests** | Pipeline and tests | Python and Node tests that run without a Splunk cover the server scripts, the page scripts and the pipeline. |
| 17 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **App build and deploy** | Pipeline and tests | build writes the catalogue, the macros and the packs into the app and packs it; deploy installs the package with a Splunk token. Rules found in two rule sets are kept once. |
| 18 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Brief for people and coding agents** | Pipeline and tests | AGENTS.md describes the parts of the app and the rules every change has to keep. |
| 19 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Command aethenrich** | Investigation and enrichment | The search command aethenrich asks AbuseIPDB, GreyNoise, VirusTotal and Shodan about addresses, hashes and domains. Their keys are saved in Setup, and answers are kept for 24 hours. |
| 20 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Detection catalogue and Detections page** | Detections | All 7,770 detections with origin, author, licence, log source and search. The page filters them by source, state, severity, reason or text, and says in words why a detection runs or not. |
| 21 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Detection pipeline** | Pipeline and tests | A command line tool, python -m aeth_pipeline, that fetches rule sets, converts and checks them, and builds the app. |
| 22 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Enrich IP on an alert** | Investigation and enrichment | A link on the alert looks up its source address in the lists, the owner table and the keyed services. |
| 23 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Field layer for Windows and web events** | Foundation | Security, System and PowerShell events in classic format and web access logs get the field names that Sigma and Security Content rules expect, for example Image and ParentImage on event 4688. |
| 24 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Log source macros** | Detections | Each kind of log has a search macro, and every detection starts with one. So a detection works whatever the indexes are called. |
| 25 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Model jobs** | Pipeline and tests | Tasks such as fixing a conversion or writing a detection go to a language model, by its API or as a bundle to paste into a chat, and an answer counts only when it passes the same checks. The project's notes say this worker has not been run yet. |
| 26 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Public threat lists and network owners** | Investigation and enrichment | Tor exits, Spamhaus DROP, FireHOL level 1 and abuse.ch lists, and a table of network owners and countries, are downloaded on a schedule. No key is needed. |
| 27 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Rule description on the alert** | Triage | An open alert shows what its detection looks for, known false positives, author and source. This holds for detections of installed packs too. |
| 28 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Sigma converter** | Pipeline and tests | Turns Sigma rules into Splunk searches over the app's log source macros and keeps author, licence and link. |
| 29 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Sigma detections** | Detections | 3,807 detections converted from the SigmaHQ rule sets, each with its author and link. |
| 30 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Splunk Security Content detections** | Detections | 2,260 detections from Splunk's Security Content (ESCU), read through source macros so that they do not depend on index names. The lookup tables they need ship with the app. |
| 31 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Threat list hits on new alerts** | Triage | When an alert opens, its public source address is looked up in the threat lists and the network owner table, and the result stands on the alert. |
| 32 | 2026-12-20 04:22:26 | 0.6.0 build 10 | **Validation in Splunk** | Pipeline and tests | Each detection is parsed by a real Splunk, checked for fields that do not exist, counted over seven days and tried on practice data. One that fires more than 25 times in seven days is parked as too noisy. |
| 33 | 2026-12-20 05:27:38 | 0.6.6 build 16 | **Check on empty data** | Pipeline and tests | A detection that returns rows when there is no data is parked, so it cannot raise alerts out of nothing. |
| 34 | 2026-12-20 05:27:38 | 0.6.6 build 16 | **Hourly detection packs** | Detections | Live detections run once an hour in scheduled searches that hold several detections each, and send what they find to the triage queue. |
| 35 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **ATT&CK coverage page** | Detections | Shows which MITRE ATT&CK techniques for Windows have a live detection, which only have waiting or parked ones, and which have none. |
| 36 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Actions in Splunk's search** | Investigation and enrichment | The menu next to a host, user or address in any search offers to investigate it, look it up, or show alerts that mention it. |
| 37 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Aeternae original detections** | Detections | 446 detections written for this app, in seven areas such as PowerShell, persistence and web servers. Each brings test events that also run inside a real Splunk before it is switched on. |
| 38 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Alerts for listed networks** | Investigation and enrichment | Opens an alert when a machine connects to an address on a threat list, or when such an address reaches a sign-in or admin page of your web server. |
| 39 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Brand bar with open alert counts** | Look and brand | A bar on every page shows the mark, your site's name, a running pulse line and the open alerts per severity. Each number opens the triage queue. |
| 40 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Command center** | Detections | One page with open alerts, what is firing, the state of the detection engine and the telemetry behind it. Every number opens the page where the work is done. |
| 41 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Dark theme, logo and icons** | Look and brand | All pages share one dark, blood-red style with the Aeternae Research logo and app icons. Deleting the two dashboard files returns the pages to Splunk's own dark look. |
| 42 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Data model searches rewritten over raw events** | Detections | Security Content searches over one CIM data model are rewritten to read the raw events, so 955 detections need no data model. |
| 43 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Data sources page** | Detections | Lists each log source macro, whether it is switched on here, and how many detections run on it or wait for it. |
| 44 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Engine health page** | Detections | Shows whether the detection searches run, how long they take, what failed or was skipped, and why detections are not running. |
| 45 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Four more open rule sets** | Detections | 693 detections from LOLRMM (remote management tools), 347 from mdecrevoisier's Windows rules, 211 from Hayabusa and 6 from LOLDrivers. |
| 46 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Investigate page** | Investigation and enrichment | Type a host, user, address, file, hash or domain, and one page shows its alerts, processes, logons, network, DNS, PowerShell, web requests, files and registry changes. |
| 47 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Macro aeth_to_queue** | Triage | Any search can send its results to the queue by ending in the macro aeth_to_queue with a rule name and a severity. |
| 48 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **OSINT page** | Investigation and enrichment | Threat lists joined with your own logs: visitors and outbound connections on a list, the networks behind web traffic, and a lookup for one address. |
| 49 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Rule linter with offline tests** | Pipeline and tests | lint checks format and field names of the original rules and runs their test events without a Splunk. RULE_WRITING.md explains how such a rule is written. |
| 50 | 2026-12-20 07:10:12 | 0.7.0 build 18 | **Validation from the browser** | Pipeline and tests | A script does the same validation from Splunk Web when no token for the management port is at hand. |
| 51 | 2026-12-20 07:58:39 | 0.7.3 build 25 | **Close with a decision and a reason** | Triage | An alert is closed as true positive, false positive or benign, and the required reason is saved as a note. A closed alert can be reopened. |
| 52 | 2026-12-20 07:58:39 | 0.7.3 build 25 | **Escalate to a ticket** | Tickets | One button on an alert opens a ticket, stores its ID and link on the alert and sets the alert to escalated. Without an outside system the ticket is kept inside Splunk; its status can be read back. |
| 53 | 2026-12-20 07:58:39 | 0.7.3 build 25 | **Jira tickets** | Tickets | Opens issues in Jira Cloud or Data Center, adds comments and reads the status back. |
| 54 | 2026-12-20 07:58:39 | 0.7.3 build 25 | **Webhook tickets** | Tickets | Posts the ticket as JSON to an address of your choice. |
| 55 | 2026-12-20 08:20:54 | 0.7.4 build 26 | **Email tickets** | Tickets | Sends an escalated alert as an email through Splunk's own mail settings. With any other ticket system, escalations and closures can be emailed as well. |
| 56 | 2026-12-20 08:56:07 | 0.7.5 build 27 | **Check the ticket connection** | Tickets | A button in Setup signs in with the saved settings. In Jira it also creates a missing project and picks a valid issue type. |
| 57 | 2026-12-20 09:29:35 | 0.8.0 build 29 | **AI assistant on every page** | AI | A box on every page answers questions about alerts, detections and logs. On the triage page the selected alert can be sent along. |
| 58 | 2026-12-20 09:29:35 | 0.8.0 build 29 | **AI verdict on an alert** | AI | The model judges one alert with its rule, evidence and history and writes verdict, confidence and next steps as a note. |
| 59 | 2026-12-20 09:29:35 | 0.8.0 build 29 | **Burnout mode** | AI | Every 10 minutes the model works through open alerts nobody has taken and writes notes or, if you allow it, closes harmless low and medium alerts and escalates the rest. Code, not the model, sets the limits: high and critical alerts are never closed. |
| 60 | 2026-12-20 09:29:35 | 0.8.0 build 29 | **Choice of AI provider** | AI | OpenAI, Anthropic (Claude), Kimi, GLM or any OpenAI-compatible address, for example a local model. Off until an admin chooses one and saves a key. |
| 61 | 2026-12-20 09:29:35 | 0.8.0 build 29 | **Detections that wait for their data** | Detections | Detections for logs that are not collected yet are scheduled already and match nothing. They go live when Setup finds the log source, without a rebuild. |
| 62 | 2026-12-20 09:29:35 | 0.8.0 build 29 | **Logs in another Splunk** | Setup | The app can read logs of another Splunk through federated search. This has not been run against a second Splunk. |
| 63 | 2026-12-20 09:29:35 | 0.8.0 build 29 | **Mute a rule for one entity** | Triage | "Mute for this entity" stops alerts of one rule for one host, user or address for 30 days, while the rule goes on running. |
| 64 | 2026-12-20 09:29:35 | 0.8.0 build 29 | **Noise governor** | Tuning | When it is switched on, a detection that opens too many alerts for one client in 24 hours is switched off for that client, and one notice alert says so. It ships switched off. |
| 65 | 2026-12-20 09:29:35 | 0.8.0 build 29 | **Scan for log sources** | Setup | Setup looks at what this Splunk received, matches it with the 225 log sources the detections know, and lists what it found with the number of detections each one arms. |
| 66 | 2026-12-20 09:29:35 | 0.8.0 build 29 | **Switch a rule off from an alert** | Triage | "Switch rule off" stops a detection from the triage page, for one client or for everyone. |
| 67 | 2026-12-20 09:29:35 | 0.8.0 build 29 | **Switch a source on** | Setup | "Switch on" points a source's macro at the data that was found, and its detections go live. One button does it for every source that has data. |
| 68 | 2026-12-20 09:41:20 | 0.8.1 build 32 | **Data no detection reads yet** | Setup | Sourcetypes nobody claimed are compared by content with 120 documented kinds of data, and Setup suggests what they are. |
| 69 | 2026-12-20 09:41:20 | 0.8.1 build 32 | **Field coverage per source** | Setup | For each source with data, Setup samples the newest events and says how many of the fields its detections need are really there. |
| 70 | 2026-12-20 09:41:20 | 0.8.1 build 32 | **Map missing fields** | Setup | When a missing field exists under a known other name, one button writes the alias, and Setup then looks whether the field is seen. |
| 71 | 2026-12-20 10:19:33 | 0.8.2 build 35 | **AI profiles (souls)** | AI | A general assistant and four specialists: malware analyst, triage analyst, debug engineer and threat hunter. An admin can add a profile of their own in Setup; the app's safety rules stay above it. |
| 72 | 2026-12-20 10:19:33 | 0.8.2 build 35 | **Attack data tools for the pipeline** | Test data and replay | Scripts that build a manifest of Splunk's public attack recordings and fetch the files. |
| 73 | 2026-12-20 10:19:33 | 0.8.2 build 35 | **Read-only searches by the AI** | AI | The model can search this Splunk with an allow-list of commands; nothing that writes, sends, deletes or reads keys can run. Every search it ran stands under its answer as a link. |
| 74 | 2026-12-20 10:19:33 | 0.8.2 build 35 | **Web search by the AI** | AI | With OpenAI or Claude, the model can look things up with the provider's own web search. |
| 75 | 2026-12-20 12:15:24 | 0.8.4 build 40 | **Act from the chat** | AI | The AI proposes a change, such as a note, a close, a ticket or a mute, as a card. Nothing changes until an analyst presses "Do it", and it runs under that analyst's name. |
| 76 | 2026-12-20 12:15:24 | 0.8.4 build 40 | **Chat history per analyst** | AI | The last 40 messages are kept for each analyst and follow from page to page. "New chat" clears them. |
| 77 | 2026-12-20 12:15:24 | 0.8.4 build 40 | **Several clients in one console** | Clients and access | One console watches any number of clients. Every alert, ticket and task carries its client's name, and alerts are titled "Client - Rule". |
| 78 | 2026-12-20 12:15:24 | 0.8.4 build 40 | **Vendor profile jobs** | Pipeline and tests | profiles export, run and import let a model draft field mappings for a vendor's data and keep only those that match observed fields. |
| 79 | 2026-12-20 12:15:24 | 0.8.4 build 40 | **Windows logs in XML format** | Detections | Windows Security, System and PowerShell events in XML format get the classic field names, so one set of detections serves both formats. |
| 80 | 2026-12-20 12:22:11 | 0.8.4 build 42 | **Sysmon for Linux support** | Detections | Events of Sysmon for Linux are read directly, with the field names of the Linux process detections. |
| 81 | 2026-12-20 17:04:12 | 0.9.0 build 45 | **Alert: detection on an account with stolen credentials** | Investigation and enrichment | A second alert opens when any detection fires for an account whose password is known to be stolen. |
| 82 | 2026-12-20 17:04:12 | 0.9.0 build 45 | **Contribution guide** | Release | Says how to send corrections, detections and reports. |
| 83 | 2026-12-20 17:04:12 | 0.9.0 build 45 | **Evidence in tickets** | Tickets | A ticket carries the detection's search and time window, up to eight matching events, other open alerts on the same host or user, the AI verdict and the notes. |
| 84 | 2026-12-20 17:04:12 | 0.9.0 build 45 | **Hudson Rock: stolen credentials** | Investigation and enrichment | With a key, the app asks every six hours for accounts on your domains whose passwords were taken by infostealer malware and opens an alert, and a ticket if you want, for each new one. The password itself is never stored. |
| 85 | 2026-12-20 17:04:12 | 0.9.0 build 45 | **JSON parsing for cloud and appliance logs** | Detections | Cloud, identity, container and network sourcetypes such as AWS CloudTrail, Microsoft 365, Kubernetes audit and Zeek are parsed as JSON. |
| 86 | 2026-12-20 17:04:12 | 0.9.0 build 45 | **Job board** | Jobs | Investigation tasks in three columns, to do, in progress and done, with owner, priority, due date and an optional alert. |
| 87 | 2026-12-20 17:04:12 | 0.9.0 build 45 | **Licence notes and third-party notices** | Release | LICENSING.md states the terms of the app. NOTICE.md lists every project whose content it brings and that project's licence; the licence texts are in one folder and in the package. |
| 88 | 2026-12-20 17:04:12 | 0.9.0 build 45 | **Tasks from an alert or the chat** | Jobs | "Create task" on an alert opens the job board with the alert filled in. The AI can propose a task in the chat, which appears after you confirm it. |
| 89 | 2026-12-20 17:28:38 | 0.9.1 build 46 | **Agent swarm** | Jobs | A task given to the AI is worked by a team of profiles, one task every five minutes. Triage analyst, threat hunter and malware analyst each investigate, then a lead writes verdict, evidence and advice. |
| 90 | 2026-12-20 17:28:38 | 0.9.1 build 46 | **Burnout mode posts serious alerts to the board** | Jobs | In burnout mode, open high and critical alerts become tasks for the swarm by themselves, three per run. A task whose alert was closed in the meantime is put away. |
| 91 | 2026-12-20 17:28:38 | 0.9.1 build 46 | **Swarm conversation** | Jobs | What each agent found and wrote on a task can be read under the board. |
| 92 | 2026-12-20 17:28:38 | 0.9.1 build 46 | **Take over from the chat** | AI | While burnout mode is set to act, saying "take over" lets the chat carry out its own proposals at once, inside burnout mode's limits. |
| 93 | 2026-12-20 17:45:07 | 0.9.2 build 48 | **AI proposes exclusions** | AI | The model can propose a narrow exclusion for a noisy detection. The code refuses exclusions that are too broad, and those the AI makes by itself expire after 30 days. |
| 94 | 2026-12-20 17:45:07 | 0.9.2 build 48 | **Exclusions** | Tuning | A result that matches all conditions of an exclusion opens no alert. A person makes one or confirms one the AI proposes; those the AI makes by itself end after 30 days unless a person keeps them. |
| 95 | 2026-12-20 17:45:07 | 0.9.2 build 48 | **Tuning page** | Tuning | Lists everything that stops or narrows a detection, who or what made it, why, and how many result rows an exclusion removed. Everything there is undone with one press, and exclusions can be restored. |
| 96 | 2026-12-20 18:06:55 | 0.9.3 build 49 | **AI works through ticked alerts** | AI | "AI: investigate and clear" lets the triage analyst look at up to 25 ticked alerts one by one. It closes only harmless low and medium ones and leaves a verdict on the others. |
| 97 | 2026-12-20 18:06:55 | 0.9.3 build 49 | **One command for all tests** | Pipeline and tests | sh tests/run_all.sh runs every test and checks that the menu, commands, collections and lookups the code uses exist. |
| 98 | 2026-12-20 18:34:07 | 0.9.4 build 50 | **Brand check command** | Look and brand | The search command aethbrand compares the brand files with the hashes that shipped, one row per file. The top bar says so when a file was changed or is missing. |
| 99 | 2026-12-20 18:34:07 | 0.9.4 build 50 | **Branding terms and notices** | Look and brand | BRANDING.md says which names and pictures stay in every copy, every source file carries the notice, and rule files tell coding assistants to keep them. |
| 100 | 2026-12-20 18:51:14 | 0.9.5 build 54 | **AI drafts field mappings** | AI | The data source wizard and the command aethai ask the model which of a log's fields match the ones the detections need. Only names present in the data are accepted. |
| 101 | 2026-12-20 18:51:14 | 0.9.5 build 54 | **Vendor field profiles** | Detections | Search-time aliases map the field names of Entra ID, Microsoft 365, CloudTrail Lake, Okta, Google Cloud, FortiGate and others to the names the detections use. The names were drafted by a language model and checked against observed or documented fields. |
| 102 | 2026-12-20 19:39:12 | 0.9.7 build 57 | **Add a data source wizard** | Setup | Takes a sourcetype or pasted sample events, detects the format, maps the fields, shows how many detections would be armed and fire, and saves only when you press Apply. |
| 103 | 2026-12-20 23:41:48 | 0.9.8 build 59 | **Client registry** | Clients and access | Each client is a record that says which indexes, servers, hosts and sourcetypes are its own. The number of clients is not limited. |
| 104 | 2026-12-20 23:41:48 | 0.9.8 build 59 | **Client rewriter** | Pipeline and tests | The build rewrites every detection so that it keeps the client of each event, and reports those where that is not possible. |
| 105 | 2026-12-20 23:41:48 | 0.9.8 build 59 | **Detections count per client** | Clients and access | Every detection looks up the client of an event before it counts anything, so thresholds and baselines never mix two clients. |
| 106 | 2026-12-20 23:41:48 | 0.9.8 build 59 | **Paste many clients at once** | Clients and access | Setup takes a pasted list of clients, one line each, and names the lines it cannot use. |
| 107 | 2026-12-21 00:24:15 | 0.9.9 build 61 | **AI limit per client** | AI | A client can have its own limit of alerts per burnout run, and a run takes alerts from each client in turn. |
| 108 | 2026-12-21 00:24:15 | 0.9.9 build 61 | **Client life cycle** | Clients and access | A client can be switched off, which opens no alerts for its data, or removed. A removed client leaves a marker, so its ID is not used again, and it can be restored. |
| 109 | 2026-12-21 00:24:15 | 0.9.9 build 61 | **Client picker** | Clients and access | Triage, the job board and Tuning can be narrowed to one client or to several at once, and the queue can be grouped by client. |
| 110 | 2026-12-21 00:24:15 | 0.9.9 build 61 | **Jira project per client** | Tickets | A client can have its own Jira project; its tickets go there and nowhere else. |
| 111 | 2026-12-21 00:24:15 | 0.9.9 build 61 | **Job board per client** | Jobs | Tasks belong to a client and the board can be narrowed to one client or several. |
| 112 | 2026-12-21 00:24:15 | 0.9.9 build 61 | **Load more, load all** | Triage | The queue is read 500 alerts at a time. "Load all" reads the rest by key, however long it is, without skipping or repeating an alert, and can be stopped. |
| 113 | 2026-12-21 00:24:15 | 0.9.9 build 61 | **Tunings for one client or for all** | Tuning | An exclusion, a mute or a switched-off detection applies to one client, to your own site or to all clients, and its card says which. |
| 114 | 2026-12-21 01:24:36 | 0.10.0 build 63 | **Clients on their own Splunk server** | Clients and access | A client can be recognised by the search server its events come from, so two clients may use the same index name on different servers. |
| 115 | 2026-12-21 01:24:36 | 0.10.0 build 63 | **Event and summary packs** | Detections | Detections that return events and detections that count run in separate kinds of packs, so no result limit of a subsearch cuts hits off. |
| 116 | 2026-12-21 01:24:36 | 0.10.0 build 63 | **Evidence index per client** | Clients and access | A client can keep the evidence of its alerts in an index of its own. Setup can create that index and the client's log index. |
| 117 | 2026-12-21 01:24:36 | 0.10.0 build 63 | **Flood notice** | Triage | When one detection opens 500 or more new alerts for a client in one run, one notice alert says so. No alert is dropped. |
| 118 | 2026-12-21 01:24:36 | 0.10.0 build 63 | **No limits on alerts** | Clients and access | Whatever a detection finds becomes an alert: as shipped no limit per rule, client or run drops or lumps hits. A site can set one of its own (the alert action's max_alerts, 0 as shipped), and mutes, tunings, switches and the noise governor still hold hits back. |
| 119 | 2026-12-21 01:24:36 | 0.10.0 build 63 | **Search macro per client** | Clients and access | Setup writes a macro aeth_c_<client> that searches exactly that client's data, for searches, dashboards and the AI. |
| 120 | 2026-12-21 04:17:43 | 0.10.2 build 69 | **Detections that cannot be split per client** | Clients and access | 123 detections whose search cannot keep clients apart are listed, and Setup holds the live ones while clients exist. |
| 121 | 2026-12-21 04:17:43 | 0.10.2 build 69 | **SOC roles and queue lock** | Clients and access | Setup > Access names the Splunk roles whose users work every client, and can close the alert queue to everybody else. |
| 122 | 2026-12-21 04:17:43 | 0.10.2 build 69 | **Splunk role per client** | Clients and access | A button creates a Splunk role that can search only one client's indexes, for that client's own users. |
| 123 | 2026-12-21 05:17:32 | 0.10.3 build 73 | **Pages narrowed to the viewer's clients** | Clients and access | Every page shows a user only the clients their roles are assigned to. Setup is left to the admin. |
| 124 | 2026-12-21 06:37:22 | 0.10.4 build 75 | **Analysts use the admin's keys without seeing them** | AI | Analysts can use the AI, tickets and lookups with the saved keys. The keys stay on the server in a sealed file and no command returns them. |
| 125 | 2026-12-21 06:37:22 | 0.10.4 build 75 | **Audit events of analysts** | Backup and audit | Analysts may not write to an index, so their audit events wait in an outbox and the system moves them to the audit index every five minutes. |
| 126 | 2026-12-21 06:37:22 | 0.10.4 build 75 | **Install test data from Setup** | Test data and replay | Setup downloads 2,049 public recordings of attack techniques into an index of its own, in batches that can be paused. It stops by itself before the daily licence or the disk runs short. |
| 127 | 2026-12-21 20:08:44 | 0.10.5 build 81 | **Close many alerts with one reason** | Triage | "Close ticked" closes all ticked alerts with one decision and one reason, which is written on each of them. |
| 128 | 2026-12-21 20:44:32 | 0.10.6 build 86 | **Change log** | Release | CHANGELOG.md says what changed in each version and which steps an admin has to do once. |
| 129 | 2026-12-21 20:44:32 | 0.10.6 build 86 | **Claim next, assign ticked, keyboard keys** | Triage | One button takes the first unassigned alert of the list, another takes all ticked ones. j and k move through the queue and a assigns the alert to you. |
| 130 | 2026-12-21 20:44:32 | 0.10.6 build 86 | **Delete old closed alerts** | Backup and audit | An optional weekly search deletes alerts closed long ago, 90 days at least, after writing a backup. It is off as shipped. |
| 131 | 2026-12-21 20:44:32 | 0.10.6 build 86 | **Engine watchdog** | Detections | Every 30 minutes the app checks itself. It opens an alert when no detection search finished, many were skipped, audit events are stuck, rows were not filed, or held rows have waited for more than ten minutes. |
| 132 | 2026-12-21 20:44:32 | 0.10.6 build 86 | **Issue and pull request forms** | Release | Forms for a bug, a detection, an idea and "I tried it". |
| 133 | 2026-12-21 20:44:32 | 0.10.6 build 86 | **Nightly backup and restore** | Backup and audit | Every night the collections of the app are written to one compressed file on the server, without keys, and the last 14 are kept. The command aethbackup puts one collection back after you type its name to confirm. |
| 134 | 2026-12-21 20:44:32 | 0.10.6 build 86 | **Notice for new critical alerts** | Look and brand | When a new critical alert arrives the counter pulses and the tab title changes on every page. "Notify me" adds a browser notification. |
| 135 | 2026-12-21 20:44:32 | 0.10.6 build 86 | **One ticket when two people escalate** | Tickets | A claim is written on the alert before the ticket is opened, so two people who escalate at the same moment normally get one ticket. |
| 136 | 2026-12-21 20:44:32 | 0.10.6 build 86 | **Pick-up targets and overdue alerts** | Triage | Alerts show their age, and the time of pick-up is stored for reports. A new alert without an owner is overdue after 15 minutes (critical), 1 hour (high), 4 hours (medium) or 24 hours (low), and the queue can be filtered to those. |
| 137 | 2026-12-21 20:44:32 | 0.10.6 build 86 | **Repository guide** | Release | README.md says what the app does, what it needs, how to install it, what it costs and what leaves your Splunk. |
| 138 | 2026-12-21 20:44:32 | 0.10.6 build 86 | **Security policy** | Release | Says how to report a security hole and what the app sends where. |
| 139 | 2026-12-21 20:44:32 | 0.10.6 build 86 | **Service report and shift handover** | Triage | Shows for a period how many alerts were opened and closed per client, how long pick-up and closing took, how alerts were closed, and what the next shift inherits. |
| 140 | 2026-12-21 20:44:32 | 0.10.6 build 86 | **Tests on every push** | Pipeline and tests | A GitHub workflow runs the tests for each push and pull request. |
| 141 | 2026-12-21 21:57:58 | 0.10.7 build 92 | **Log text is marked as data for the AI** | AI | Alert text, notes, search results and web pages reach the model inside a marked data block, and text in it cannot close that block. |
| 142 | 2026-12-22 05:24:08 | 0.10.14 build 103 | **A ticket token belongs to one address** | Tickets | The server sends nothing while the saved token does not match the saved destination, and Setup asks for the token again when the address changes. |
| 143 | 2026-12-22 05:24:08 | 0.10.14 build 103 | **Check roles and users** | Clients and access | A button lists client roles that defeat the split between clients and client users who also hold a role that searches every index. |
| 144 | 2026-12-22 05:24:08 | 0.10.14 build 103 | **Commands aethq and aethmine** | Clients and access | aethq reads a queue collection as the person running the search may see it; all dashboards use it. aethmine keeps only the rows of alerts the caller may see. |
| 145 | 2026-12-22 05:24:08 | 0.10.14 build 103 | **Replay of detection changes** | Test data and replay | replay-plan lists the detections a change touches. The search command aethreplay runs them before and after on the data in Splunk and says whether the results are the same. |
| 146 | 2026-12-22 05:24:08 | 0.10.14 build 103 | **The gate** | Clients and access | A server endpoint gives client users their own clients' records and nothing else, so the queue itself can stay closed to them. An admin can ask it what the holder of a role would see. |
| 147 | 2026-12-22 05:24:08 | 0.10.14 build 103 | **What client logins may do** | Clients and access | Five ticks decide whether client users may change alerts, add notes, use tickets, use the job board and use the AI. The server enforces them. |
| 148 | 2026-12-22 08:46:22 | 0.10.15 build 123 | **Setup in sections** | Setup | Setup has ten sections with a button each, and a button says where its section stands. Fields that do not apply to the choices made are hidden and keep their values. |
| 149 | 2026-12-22 09:12:47 | 0.10.16 build 125 | **Nine more ticket systems, and your own without code** | Tickets | ServiceNow, Zendesk, Freshservice, SolarWinds, Request Tracker, osTicket, PagerDuty, GitHub and GitLab are described in JSON, tested against stand-ins only. Your own system is added by pasting such a description into Setup. |
| 150 | 2026-12-22 09:12:47 | 0.10.16 build 125 | **Users and groups** | Clients and access | Setup lists Splunk's users and puts them in groups. A SOC team works every client; a client team sees the ticked clients and may do what is ticked. |
| 151 | 2026-12-22 09:12:47 | 0.10.16 build 125 | **Your own alerts** | Packs | A search of yours becomes a scheduled alert in the queue from a form in Setup. It is tried first and can be switched off or deleted there. |
| 152 | 2026-12-22 10:10:20 | 0.10.16 build 128 | **Protection against patterns that stall Splunk** | Detections | The build rewrites regular expressions that can exceed Splunk's match limit, because one such rule can stop every detection in its pack. |
| 153 | 2026-12-22 16:25:23 | 0.10.17 build 131 | **Every pack detection is tried first** | Packs | Each detection must parse, find nothing where there is no data, and find at most 10 results in the last day. What fails is parked with the reason. |
| 154 | 2026-12-22 16:25:23 | 0.10.17 build 131 | **Install a pack from a file** | Packs | A pack is one JSON file of detections, which Setup shows and installs without a restart or a rebuild. A search that deletes, writes, sends or runs anything is refused. |
| 155 | 2026-12-22 16:25:23 | 0.10.17 build 131 | **MITRE CAR pack** | Packs | 42 analytics of MITRE's Cyber Analytics Repository over Sysmon. |
| 156 | 2026-12-22 16:25:23 | 0.10.17 build 131 | **Okta pack** | Packs | 48 detections by Okta itself for the Okta System Log. |
| 157 | 2026-12-22 16:25:23 | 0.10.17 build 131 | **Pack builder** | Packs | python3 -m aeth_pipeline pack makes a pack from a folder of Sigma rules, from Okta's repository or from MITRE CAR, and checks pack files offline. |
| 158 | 2026-12-22 16:25:23 | 0.10.17 build 131 | **Packs that come with the app** | Packs | Setup offers the packs that ship inside the app, with their version, says when an update is there, and does not put an older one over a newer one by itself. |
| 159 | 2026-12-22 16:25:23 | 0.10.17 build 131 | **Source mappings for cloud, network and AI service logs** | Detections | 85 Security Content sources and 39 Sigma log sources, among them Cisco, VMware ESXi, Kubernetes, GitHub and Zscaler, have a mapping. 470 detections use them as soon as the logs arrive. |
| 160 | 2026-12-22 16:25:23 | 0.10.17 build 131 | **Update, switch off and remove packs** | Packs | A newer file updates a pack and keeps its tunings. A pack can be switched off and on or removed, and an app upgrade leaves it alone. |
| 161 | 2026-12-22 17:21:49 | 0.10.17 build 134 | **Microsoft Sentinel drafts pack** | Packs | 36 draft conversions of Microsoft Sentinel rules for Entra ID, Office 365 and Azure. Splunk accepts them; nothing more has been checked. |
| 162 | 2026-12-22 17:21:49 | 0.10.17 build 134 | **Panther pack** | Packs | 162 detections for AWS CloudTrail, Okta and GitHub, converted from Panther's rules by a language model. Each brings Panther's own test events. |
| 163 | 2026-12-22 17:21:49 | 0.10.17 build 134 | **Tests inside a pack** | Packs | A detection in a pack can bring sample events and say which it must match. The install runs them and parks a detection that gets one wrong. |
| 164 | 2026-12-22 17:50:23 | 0.10.17 build 137 | **First-run report** | Setup | Says for each part of the install "as built", "differs" or "needs you", by comparing it with a file the build writes; what could not be read is "differs", with the reason. It can be copied and is kept. |
| 165 | 2026-12-22 17:50:23 | 0.10.17 build 137 | **Okta System Log collector** | Setup | With an Okta address and an API token typed in Setup, the app fetches the System Log every two minutes. The token goes to that Okta address only. |
| 166 | 2026-12-22 17:50:23 | 0.10.17 build 137 | **Set everything up and check it** | Setup | One button fetches the detections when the package came without them, switches on every source with data, installs the marked packs and compares the install with what this version should look like. |
| 167 | 2026-12-22 18:31:42 | 0.10.17 build 139 | **Detections on CIM data models** | Detections | 129 Security Content detections run on Splunk's Common Information Model. They ship switched off, and the first-run step switches them on where the CIM add-on is installed. |
| 168 | 2026-12-22 18:31:42 | 0.10.17 build 139 | **The app feeds Splunk's data models** | Detections | Process, network, DNS, registry, file, web, logon and account change events are tagged for Splunk's Common Information Model, without an add-on for Windows or Sysmon. |
| 169 | 2026-12-22 18:48:50 | 0.10.17 build 141 | **Work alongside Splunk's Windows add-ons** | Setup | Splunk's Windows and Sysmon add-ons rename source types. A switch makes the app's Windows sources find their logs next to them. |
| 170 | 2026-12-23 05:01:16 | 0.10.17 build 159 | **Try parked detections again** | Packs | An installed pack offers to try its parked detections once more without a new version. |
| 171 | 2026-12-23 16:31:26 | 0.10.17 build 162 | **Closing an alert closes its Jira ticket** | Tickets | When an alert is closed, its Jira issue takes the step of its own workflow that ends in a finished status. If there is none, the page says that the ticket is still open and why. |
| 172 | 2026-12-23 17:41:57 | 0.10.17 build 163 | **Declined questions and room to think** | AI | When a model refuses a question on its own safety rules, the app says so and leaves the alert for a person. The answer limit leaves space for the hidden thinking of current models. |
| 173 | 2026-12-23 17:41:57 | 0.10.17 build 163 | **Model list and model test** | AI | Setup shows the provider's models in a list that loads by itself. "Test the models" asks each saved model one short question and says how long it took or why it failed. |
| 174 | 2026-12-23 17:47:47 | 0.10.17 build 164 | **Switch for OpenAI Daybreak** | AI | Setup can ask OpenAI for its cyber access program with every question, and says whether OpenAI used it. It gives no access by itself. |
| 175 | 2026-12-24 06:06:24 | 0.10.17 build 168 | **Whole descriptions of detections** | Detections | Descriptions and false-positive notes are kept whole from the rule file to the page; older texts that had been cut are read again from the rules. |
| 176 | 2026-12-24 06:09:14 | 0.10.17 build 168 | **Pages that fit from 1024 pixels** | Look and brand | The menu stands in one row and nothing is cut off or runs out of its box between 1024 and 1920 pixels. |
| 177 | 2026-12-24 06:10:06 | 0.10.17 build 168 | **Optimizer page** | Optimizer | Shows what floods this Splunk with logs, program starts, searches and alerts, who makes it, what it costs and what would be lost without it. |
| 178 | 2026-12-24 06:10:20 | 0.10.17 build 168 | **Search commands on Python 3.9 to 3.14** | Foundation | The app's search commands start on newer Python versions too. All of them have run inside Splunk 10.9.0.3, which brings Python 3.13. The bundled Splunk SDK is version 2.1.1. |
| 179 | 2026-12-24 06:10:50 | 0.10.17 build 168 | **Severity and state colours in tables** | Look and brand | Tables on all pages mark severity and state with a coloured stripe, and wrap long paths and hashes instead of cutting them. |
| 180 | 2026-12-24 06:12:18 | 0.10.17 build 168 | **Package without a rebuild** | Pipeline and tests | package packs the app folder as it is, with the licence texts, and gives the same bytes every time. |
| 181 | 2026-12-24 06:12:18 | 0.10.17 build 168 | **Sysmon install and upgrade scripts** | Foundation | Command files that install Microsoft's Sysmon with a fitting configuration, or switch an installed Sysmon to the wider sysmon-modular configuration and back if it is refused. |
| 182 | 2026-12-24 06:14:59 | 0.10.17 build 168 | **Offline app checker** | Pipeline and tests | tools/check_app.py checks a finished app folder or package without a Splunk. |
| 183 | 2026-12-24 06:23:08 | 0.10.17 build 168 | **Detail panel for a detection** | Detections | A click on a row of the Detections page opens what the detection looks for, what else can set it off, its author, licence and search. |
| 184 | 2026-12-24 06:24:50 | 0.10.17 build 168 | **Filters for Splunk's own noise** | Optimizer | Leaves out only Splunk's own programs, from Splunk's own folder and started by Splunk, and only libraries with a valid signature. |
| 185 | 2026-12-24 06:24:50 | 0.10.17 build 168 | **Hourly look and nightly check** | Optimizer | Once an hour a source far above its usual amount opens one low alert, three a day at most. The full check runs once a night. |
| 186 | 2026-12-24 06:24:50 | 0.10.17 build 168 | **Lines for the forwarder** | Optimizer | Logs of other machines can only be thinned out there, so the page shows the lines for the forwarder's inputs.conf. |
| 187 | 2026-12-24 06:24:50 | 0.10.17 build 168 | **One press to stop a noise, one to undo** | Optimizer | A fix is an ordinary setting in inputs.conf, works without a restart and is taken back with one press. The command aethoptimize does the work and records the old value first. |
| 188 | 2026-12-24 06:24:50 | 0.10.17 build 168 | **Three modes** | Optimizer | Off, tell me (as shipped), or fix the safe ones by itself. A single finding can be left alone and brought back. |
| 189 | 2026-12-24 06:24:50 | 0.10.17 build 168 | **What the check looks for** | Optimizer | Programs started over and over, searches that take the most time, detections that open the most alerts, logs no detection reads, the daily licence and the disk. |
| 190 | 2026-12-24 06:25:33 | 0.10.17 build 168 | **Code of conduct** | Release | Rules for how people treat each other in the project. |
| 191 | 2026-12-24 06:26:34 | 0.10.17 build 168 | **Tests for the pages** | Pipeline and tests | A test checks every page: each part can appear, columns have plain names, times have one format, and every reason has words. |
| 192 | 2026-12-24 08:14:33 | 0.11.0 build 172 | **Notice when a log was read twice** | Optimizer | The hourly look also notices when Splunk lost its place in a Windows log and stored it a second time. |
| 193 | 2026-12-24 09:37:35 | 0.11.0 build 173 | **A model of its own for the job board** | AI | The job board and burnout mode can use another provider or model than the chat. The board names the model in use, and a finished task the one that did it. |
| 194 | 2026-12-24 09:37:35 | 0.11.0 build 173 | **Tasks wait for the AI provider** | Jobs | When the provider has no credit, is busy or down, a task keeps its place, says why, and is tried again by itself; another model starts it at once. |
| 195 | 2026-12-24 09:59:31 | 0.11.0 build 173 | **Blanks in detections are found** | Packs | A detection whose author left a placeholder to fill in is parked with that reason when its pack is installed. |
| 196 | 2026-12-24 09:59:31 | 0.11.0 build 173 | **Own alerts work like detections** | Packs | An alert made in Setup has an id: it can be muted, tuned and switched off from the queue, and shows what its author wrote about it. |
| 197 | 2026-12-24 10:35:53 | 0.11.0 build 174 | **Job board looks again before it starts** | Jobs | A run of the job board reads a task once more before it takes it, so that a task another run has finished is not worked twice. |
| 198 | 2026-12-24 11:53:52 | 0.11.0 build 174 | **Licence guard** | Release | Every source file names its owners, its licence (GPL-3.0) and the rules for whoever changes it, at its top and in full at its end; the build, the tests and the installed app check that the original licence text and the notices are there. |
| 199 | 2026-12-24 12:50:39 | 0.11.0 build 175 | **Two editions** | Release | The app says which edition it is, in its name, its top bar, the foot of the pages, its reports and its files; the public one is the Community Edition. |
| 200 | 2026-12-25 19:48:36 | 0.11.0 build 180 | **Exclusions compare every value** | Tuning | An exclusion also matches a field with several values: each value is compared. |
| 201 | 2026-12-25 19:48:36 | 0.11.0 build 180 | **Rows that sum up count what they sum up** | Triage | A result row that stands for several events says so in its field `aeth_events`, and the alert's hits count them all. |
| 202 | 2026-12-25 19:48:36 | 0.11.0 build 180 | **The AI names who asked** | AI | A note or job entry that the AI writes for a client's user carries that user's name beside the AI's. |
| 203 | 2026-12-27 19:54:55 | 0.11.0 build 180 | **Packages without the test events** | Release | `split` cuts a finished package into the app without the test events of the original rules and those events alone, for places where a virus scanner stands at the door. |
| 204 | 2026-12-27 20:39:43 | 0.11.0 build 181 | **A Python version named everywhere** | Foundation | Every part that runs Python says `python.required = 3.9, 3.13`, by which newer Splunks choose. `tools/check_app.py` refuses a part without it. |
| 205 | 2026-12-27 21:11:44 | 0.11.0 build 182 | **Package without the detections** | Release | `split` also writes the whole app without its detections, and the detections alone, which are fetched or unpacked over it. |
| 206 | 2026-12-27 22:52:33 | 0.11.0 build 183 | **Packs install on Splunk 10** | Packs | The pack installer asks Splunk's search parser with a POST, which Splunk 9.0.0 and 10.9 both take. Splunk 10 refuses the older way. |
| 207 | 2026-12-27 23:02:00 | 0.11.0 build 183 | **Install all packs** | Packs | One button installs every pack on the shelf that is missing or older, one after another, and fetches the detections first when they are missing. A newer installed version stays. |
| 208 | 2026-12-27 23:02:00 | 0.11.0 build 183 | **Setup fetches the detections** | Setup | A package that came without its detections gets them with one button in Setup > Detection packs, or by itself in the first run: from GitHub, or from a file in the app's folder `local`. No restart. |
| 209 | 2026-12-27 23:07:39 | 0.11.0 build 183 | **The files of a release in one go** | Release | `release` makes the package and the four files cut out of it under their published names, with `SHA256SUMS.txt`, and stops when the app names another file of detections. |
| 210 | 2026-12-27 23:07:39 | 0.11.0 build 183 | **aethdetections: one named file, checked before it is written** | Detections | The search command behind that button. The app names the size and SHA-256 of the one file that belongs to it; no other is installed, every name in it is checked, and a failed write is put back. Admins only. |
| 211 | 2026-12-28 00:10:56 | 0.11.0 build 183 | **The queue action waits for Splunk's store** | Triage | A run that cannot read the clients, switches, mutes, tunings or open alerts asks again for up to three minutes and opens nothing by guesswork. |
| 212 | 2026-12-28 00:10:56 | 0.11.0 build 183 | **Unreadable is not empty** | Foundation | Pages, commands and the gate tell four answers apart: there, not there, refused, and not readable right now. From the last two nothing is concluded and nothing is written; places where this does not hold yet are named in the changelog. |
| 213 | 2026-12-28 00:19:24 | 0.11.0 build 183 | **Setup looks again by itself** | Setup | While Splunk is starting, the forms of Setup stay shut and are read again by themselves for about three minutes. No form is saved over settings that were not read. |
| 214 | 2026-12-28 14:34:24 | 0.11.0 build 183 | **Read again** | Setup | A form that could not be read has a button that reads it once more, after a refusal or when the page has stopped looking. After a read that failed no reload is needed. |
| 215 | 2026-12-28 14:37:40 | 0.11.0 build 183 | **Alert runs that cannot file keep their rows** | Triage | When the store still does not answer, the rows of the system's and the admins' searches go into a file and are filed later, by the rules of that moment and for the client they were found for. At most 500 files, 200 MB and 7 days. |
| 216 | 2026-12-28 14:37:40 | 0.11.0 build 183 | **Held rows are filed every five minutes** | Triage | The search "AETH Queue - File held rows" and every later run of the system or an admin file what waits. Engine health counts it, and the search "SOC engine problem" speaks up after ten minutes. |
| 217 | 2026-12-28 14:37:40 | 0.11.0 build 183 | **One run at a time where doubles could arise** | Triage | Runs that had to wait, and runs that file held rows, take turns between reading the open alerts and saving, so that two of them rarely open the same alert. The lock holds on one server. |
| 218 | 2026-12-28 14:46:25 | 0.11.0 build 183 | **The purge says what stayed** | Backup and audit | Deleting old closed alerts goes on past one that cannot be deleted, takes the notes page by page and the alert last, keeps an alert that got a new note meanwhile, and says how many stayed and why. |
| 219 | 2026-12-28 15:25:28 | 0.11.0 build 183 | **Test data: files that may be missing** | Test data and replay | A file of which Splunk did not say whether it took it is not handed over a second time. It is counted and named as one that may be missing. |
| 220 | 2026-12-28 16:45:11 | 0.11.0 build 183 | **One batch of test data at a time** | Setup | The operating system keeps two batches of one machine apart, and a note beside each file says whether Splunk took it. A file of which that is not known is counted as may be missing. |
| 221 | 2026-12-28 16:46:44 | 0.11.0 build 183 | **A client's evidence index comes first** | Clients and access | No other client's pattern takes in a client's own evidence index, whatever host, sourcetype or server it names. The map, the search macros and the alert action keep the same order. |
| 222 | 2026-12-28 16:59:06 | 0.11.0 build 183 | **Rows whose client is not known any more are not guessed** | Triage | When the clients were changed while rows waited, rows that carry no client are set aside in the folder bad and named in the log; the other rows are filed. |
| 223 | 2026-12-28 17:18:12 | 0.11.0 build 183 | **A guard for the folder of held rows** | Triage | What a run looks at in the folder of held rows and then acts on is one step under a lock of the operating system, so that two runs cannot take one held file. The lock holds on one server. |
| 224 | 2026-12-28 17:56:21 | 0.11.0 build 183 | **A damaged list of ticket systems is shown for repair** | Setup | A saved list of your own ticket systems that is damaged is not taken for none. Setup says what is wrong, shows the text in its box, and saves no ticketing settings until it is right. |
| 225 | 2026-12-28 17:56:21 | 0.11.0 build 183 | **Setup asks for the client map to be written again** | Setup | After an update that changes how the client map is written, Setup tells a site with clients to press Save clients once. |
| 226 | 2026-12-28 18:19:23 | 0.11.0 build 183 | **Every row is filed, held or named** | Triage | A row that a run knows of becomes part of an alert, waits in a file, or is named in a log line, also when a run ends with an error or its results file is damaged. When nobody can tell whether a search found something, a log line says that. |
| 227 | 2026-12-28 18:41:42 | 0.11.0 build 183 | **Finish setup waits for the Command center** | Setup | After setup is finished the page looks at the Command center's address until the answer is a good one, comes from that address and is not Splunk's own page; Splunk 10 needs about ten seconds. After 45 seconds it opens it in any case. |
| 228 | 2026-12-28 22:09:07 | 0.11.0 build 184 | **Permissions name Splunk Cloud's admin role** | Clients and access | Every list of roles in the app's permissions that names admin names sc_admin too, the role Splunk Cloud gives a customer's administrators. The app's own checker refuses a list that names one without the other. The app has not been tried on Splunk Cloud. |
| 229 | 2026-12-29 00:08:24 | 0.11.0 build 185 | **The look for updates is on, as Splunkbase asks** | Release | app.conf leaves check_for_updates on, because Splunkbase's upload page refuses a package that switches it off. Splunk then looks on Splunkbase for a newer version of the app and offers it. The app's own checker refuses the setting switched off. |
| 230 | 2026-12-29 01:25:52 | 0.11.0 build 186 | **The package read against Splunk's written rules for apps** | Release | The package for Splunkbase was read against Splunk's page of requirements for apps, beside its checker AppInspect. Two lookups that were empty files are their line of column names again, app.conf says is_visible as 1, every search names both ends of its time, and the first-run report no longer calls Splunk 9.0.0 the version this build was tested on. The app's own checker keeps these rules, and the changelog lists where the package departs from the page and why the app is not offered for Splunk Cloud. |
| 231 | 2026-12-29 02:37:53 | 0.11.0 build 188 | **The list tables are there from the first start** | Investigation and enrichment | The threat-list input makes its three lookup files when they are missing, with their column names and no rows, before it asks for any list. On a server that cannot reach the lists the two alerts on listed networks now run and find nothing, where they failed for want of the files. A table with rows is never replaced by an empty one. |
| 232 | 2026-12-29 06:15:48 | 0.11.0 build 189 | **The first minutes of a first install** | Setup | After a first install Splunk runs the threat-list input before it has made the app's indexes, and dropped every status the input wrote in between. The input now waits with the status of a list, for two minutes at most, until Splunk says that the index is open; the list itself is written before. In Setup a pack whose replacement is cut off by closing the page is marked first and built again by the next run, "Finish setup" is off while Setup is at work, and the report says "differs" for a log source that could not be switched on and for what could not be done with the CIM add-on. |


## Versions

| First built (UTC) | Version | Build | What it brought |
|---|---|---|---|
| 2026-12-20 00:41:04 | 0.1.0 | 1 | Internal work |
| 2026-12-20 01:24:57 | 0.2.0 | 2 | Internal work |
| 2026-12-20 01:40:34 | 0.3.0 | 3 | BOTS v3 practice page and fields from Sysmon XML |
| 2026-12-20 01:56:36 | 0.4.0 | 4 | First ready-made alerts, and attack probes on the Website page |
| 2026-12-20 02:13:23 | 0.4.1 | 5 | Internal work |
| 2026-12-20 02:20:28 | 0.4.2 | 6 | Benign domains and addresses kept out of the indicators |
| 2026-12-20 02:21:54 | 0.4.2 | 7 | The benign filter copes with malformed addresses |
| 2026-12-20 02:31:18 | 0.4.3 | 8 | Internal work |
| 2026-12-20 04:01:34 | 0.5.0 | 9 | The triage queue: alerts, notes, evidence and audit trail |
| 2026-12-20 04:22:26 | 0.6.0 | 10 | Detection pipeline, detection catalogue, threat lists and aethenrich |
| 2026-12-20 05:27:38 | 0.6.6 | 16 | 2,664 validated detections run in 149 hourly packs |
| 2026-12-20 07:10:12 | 0.7.0 | 18 | Theme and logo, Command center, ATT&CK, Investigate, OSINT, Engine health and Data sources pages |
| 2026-12-20 07:48:01 | 0.7.0 | 22 | 5,138 live detections in 282 packs, with four more rule sets and 163 originals |
| 2026-12-20 07:58:39 | 0.7.3 | 25 | Close with a reason; tickets inside Splunk, in Jira or by webhook |
| 2026-12-20 08:20:54 | 0.7.4 | 26 | Email as a ticket system and as a copy next to the others |
| 2026-12-20 08:56:07 | 0.7.5 | 27 | Setup checks Jira and creates a missing project |
| 2026-12-20 09:29:35 | 0.8.0 | 29 | Setup finds log sources by itself; AI assistant and burnout mode; mute, switch off, noise governor |
| 2026-12-20 09:41:20 | 0.8.1 | 32 | Data recognised by content, field coverage per source, field mapping |
| 2026-12-20 10:19:33 | 0.8.2 | 35 | AI profiles with read-only searches and web search |
| 2026-12-20 10:55:00 | 0.8.2 | 36 | Practice data stays out of the scan |
| 2026-12-20 11:36:06 | 0.8.3 | 38 | 446 original detections; 5,342 live in 380 packs |
| 2026-12-20 11:57:49 | 0.8.3 | 39 | The text field of the AI box stays inside its panel |
| 2026-12-20 12:15:24 | 0.8.4 | 40 | Act from the chat, chat history, several clients, Security log in XML |
| 2026-12-20 12:22:11 | 0.8.4 | 42 | Sysmon for Linux read directly |
| 2026-12-20 12:23:01 | 0.8.4 | 43 | Help inside the AI box |
| 2026-12-20 17:04:12 | 0.9.0 | 45 | Hudson Rock, evidence in tickets, job board, JSON parsing for cloud logs |
| 2026-12-20 17:28:38 | 0.9.1 | 46 | Agent swarm on the job board, take over from the chat |
| 2026-12-20 17:33:20 | 0.9.1 | 47 | Burnout mode also hands escalated alerts to the swarm |
| 2026-12-20 17:45:07 | 0.9.2 | 48 | Tuning page with exclusions, undo and restore |
| 2026-12-20 18:06:55 | 0.9.3 | 49 | The AI works through ticked alerts; analysts may write to the queue |
| 2026-12-20 18:34:07 | 0.9.4 | 50 | Brand notices, brand check and BRANDING.md |
| 2026-12-20 18:39:03 | 0.9.4 | 51 | Service mark wording taken from the USPTO record |
| 2026-12-20 18:42:16 | 0.9.4 | 52 | Notices name the owners of the mark |
| 2026-12-20 18:51:14 | 0.9.5 | 54 | Vendor field profiles for Entra ID, Microsoft 365 and proxy logs |
| 2026-12-20 19:05:11 | 0.9.6 | 56 | More field profiles: CloudTrail Lake, Azure, Okta, Google Cloud, FortiGate and others |
| 2026-12-20 19:39:12 | 0.9.7 | 57 | Wizard to add a data source |
| 2026-12-20 23:41:48 | 0.9.8 | 59 | Client registry without a limit; detections keep clients apart |
| 2026-12-20 23:47:17 | 0.9.8 | 60 | Rules that still need a data model no longer stop their pack |
| 2026-12-21 00:24:15 | 0.9.9 | 61 | Tunings, mutes and switches per client; client life cycle; client picker |
| 2026-12-21 00:31:11 | 0.9.9 | 62 | Policy actions work inside Splunk again |
| 2026-12-21 01:24:36 | 0.10.0 | 63 | One client, one data set; no limits on alerts; Load all |
| 2026-12-21 01:43:01 | 0.10.0 | 65 | A client may be everything on its own Splunk server |
| 2026-12-21 02:56:32 | 0.10.0 | 67 | Fixes from two code reviews: alert identity, isolation of clients, paging |
| 2026-12-21 03:10:45 | 0.10.1 | 68 | Load all reads by key; a mark per domain for Hudson Rock |
| 2026-12-21 04:17:43 | 0.10.2 | 69 | Setup > Access: SOC roles, a role per client, queue lock |
| 2026-12-21 04:22:46 | 0.10.2 | 70 | Fixes from a review of the last round |
| 2026-12-21 05:17:32 | 0.10.3 | 73 | Setup for admins only; other users see only their clients |
| 2026-12-21 06:37:22 | 0.10.4 | 75 | Analysts use the admin's keys without seeing them; test data from Setup |
| 2026-12-21 08:45:39 | 0.10.4 | 76 | Review of 0.10.4 written down |
| 2026-12-21 19:34:37 | 0.10.5 | 79 | First fix pass after the review; the queue ships closed |
| 2026-12-21 20:08:44 | 0.10.5 | 81 | Close many alerts with one reason |
| 2026-12-21 20:44:32 | 0.10.6 | 86 | Pick-up targets, Claim next, Service report, engine watchdog, nightly backup |
| 2026-12-21 21:34:00 | 0.10.6 | 89 | Bug hunt report: 499 claims, 16 defects confirmed |
| 2026-12-21 21:57:58 | 0.10.7 | 92 | The 16 confirmed defects fixed |
| 2026-12-21 23:34:59 | 0.10.8 | 94 | Automatic fix pass, 66 edits kept |
| 2026-12-22 00:33:45 | 0.10.9 | 95 | Fixes by hand in the AI command and Setup |
| 2026-12-22 01:07:05 | 0.10.10 | 97 | Second automatic fix pass, 91 edits in 11 scripts |
| 2026-12-22 01:48:59 | 0.10.11 | 99 | Evidence index checks for clients; reference manual |
| 2026-12-22 02:42:34 | 0.10.12 | 101 | Third machine pass, 75 edits kept |
| 2026-12-22 04:16:47 | 0.10.13 | 102 | Plan for 45 open design questions; 14 more fixes by hand |
| 2026-12-22 05:24:08 | 0.10.14 | 103 | The gate for client users, aethq, and replay of detection changes |
| 2026-12-22 05:39:17 | 0.10.14 | 104 | Fix for a script error on every page |
| 2026-12-22 06:36:25 | 0.10.15 | 109 | The queue is closed to client roles and served by the gate; aethmine |
| 2026-12-22 06:48:34 | 0.10.15 | 110 | Audit coverage tells 'none seen' from 'missing' |
| 2026-12-22 07:02:42 | 0.10.15 | 111 | Client list and client macros follow Splunk's permissions |
| 2026-12-22 07:32:57 | 0.10.15 | 113 | A client taken through its whole life in Setup; the role button works again |
| 2026-12-22 07:59:02 | 0.10.15 | 116 | A client role can open Splunk Web; audit macro over all evidence indexes |
| 2026-12-22 08:46:22 | 0.10.15 | 123 | Setup rebuilt in sections with status buttons |
| 2026-12-22 08:49:12 | 0.10.15 | 124 | Drop-downs under Access show their whole text |
| 2026-12-22 09:12:47 | 0.10.16 | 125 | Users and groups, nine more ticket systems, your own alerts |
| 2026-12-22 09:25:16 | 0.10.16 | 126 | Clearer pages; reasons for detections in words |
| 2026-12-22 09:29:40 | 0.10.16 | 127 | Documents and wording |
| 2026-12-22 10:10:20 | 0.10.16 | 128 | Patterns that stall Splunk are rewritten in the build |
| 2026-12-22 16:25:23 | 0.10.17 | 131 | Install detection packs from a file; pack builder; 470 detections get a source |
| 2026-12-22 17:21:49 | 0.10.17 | 134 | Tests inside a pack; Panther and Sentinel packs |
| 2026-12-22 17:50:23 | 0.10.17 | 137 | Internal work |
| 2026-12-22 18:31:42 | 0.10.17 | 139 | Detections on CIM data models; the app tags its events for the CIM |
| 2026-12-22 18:36:13 | 0.10.17 | 140 | Fix for data model rules that begin with tstats |
| 2026-12-22 18:48:50 | 0.10.17 | 141 | Internal work |
| 2026-12-22 19:08:09 | 0.10.17 | 142 | Internal work |
| 2026-12-22 19:36:44 | 0.10.17 | 144 | Internal work |
| 2026-12-22 20:33:51 | 0.10.17 | 145 | Internal work |
| 2026-12-22 22:53:20 | 0.10.17 | 147 | Internal work |
| 2026-12-22 23:23:24 | 0.10.17 | 149 | Internal work |
| 2026-12-22 23:55:23 | 0.10.17 | 150 | Internal work |
| 2026-12-23 00:32:52 | 0.10.17 | 151 | Internal work |
| 2026-12-23 01:03:52 | 0.10.17 | 153 | Process tree page (a page of the owners' edition; not in the Community Edition) |
| 2026-12-23 02:21:34 | 0.10.17 | 154 | Internal work |
| 2026-12-23 02:47:27 | 0.10.17 | 155 | Internal work |
| 2026-12-23 02:53:26 | 0.10.17 | 156 | Internal work |
| 2026-12-23 04:03:59 | 0.10.17 | 157 | Internal work |
| 2026-12-23 04:13:48 | 0.10.17 | 158 | Process tree shows the Windows evidence (a page of the owners' edition; not in the Community Edition) |
| 2026-12-23 05:01:16 | 0.10.17 | 159 | Internal work |
| 2026-12-23 08:56:50 | 0.10.17 | 160 | Internal work |
| 2026-12-23 16:11:08 | 0.10.17 | 161 | Website probes raise an alert only when they were answered |
| 2026-12-23 16:31:26 | 0.10.17 | 162 | Closing an alert closes its Jira ticket |
| 2026-12-23 17:41:57 | 0.10.17 | 163 | AI model chosen from a real list, model test, declined questions |
| 2026-12-23 17:47:47 | 0.10.17 | 164 | Switch for OpenAI Daybreak |
| 2026-12-23 18:18:14 | 0.10.17 | 165 | Internal work |
| 2026-12-23 19:52:50 | 0.10.17 | 166 | Every Setup control and every search tried; 18 Panther detections repaired |
| 2026-12-24 03:08:20 | 0.10.17 | 167 | Internal work |
| 2026-12-24 04:12:04 | 0.10.17 | 168 | Internal work |
| 2026-12-24 06:35:36 | 0.11.0 | 169 | The Optimizer, whole descriptions, polished pages |
| 2026-12-24 06:50:56 | 0.11.0 | 170 | Community release script and documents merged |
| 2026-12-24 07:06:09 | 0.11.0 | 171 | Live detections counted as this Splunk has them |
| 2026-12-24 08:14:33 | 0.11.0 | 172 | The hourly look notices a log that was read twice |
| 2026-12-24 09:16:31 | 0.11.0 | 173 | The job board gets a model of its own; faults found while the atlas was written |
| 2026-12-24 13:18:52 | 0.11.0 | 175 | First community release |
| 2026-12-24 13:38:33 | 0.11.0 | 176 | The licence notice in the source files and in the files coding agents read |
| 2026-12-25 19:48:36 | 0.11.0 | 180 | Faults found while the code was read line by line |
| 2026-12-27 20:47:54 | 0.11.0 | 181 | What Splunk's AppInspect refused |
| 2026-12-27 21:11:44 | 0.11.0 | 182 | The app can come without its detections |
| 2026-12-27 22:52:33 | 0.11.0 | 183 | Run on a Splunk 10; what cannot be read is no longer taken for empty; alert runs that cannot file wait |
| 2026-12-28 22:09:07 | 0.11.0 | 184 | The permissions name Splunk Cloud's admin role beside admin |
| 2026-12-29 00:08:24 | 0.11.0 | 185 | The look for updates is on, as Splunkbase asks; the app's README and one AI profile say what the code does |
| 2026-12-29 01:25:52 | 0.11.0 | 186 | The package read against Splunk's written rules for apps: two lookups were empty files, and the first-run report no longer calls 9.0.0 the tested version |
| 2026-12-29 02:07:58 | 0.11.0 | 187 | The author line names the Splunkbase account beside the company |
| 2026-12-29 02:37:53 | 0.11.0 | 188 | What an independent reading of the package found: the list tables are there from the first start, and the README says what the app connects to and keeps |
| 2026-12-29 06:15:48 | 0.11.0 | 189 | The first minutes of a first install: the status of the threat lists waits for its index, a pack that was cut off is built again, and the report of Setup says what failed |
| 2026-12-29 16:13:15 | 0.11.0 | 190 | Nothing in Setup starts on top of the guided run or of Finish: the pack buttons, “Work alongside” and Okta Save share one lock, and two lists that Splunk's sort read backwards now read A to Z |
| 2026-12-29 20:08:39 | 0.11.0 | 191 | A change that stops half way says so, Finish waits for the clients' access work, the guided run scans again before it switches sources on, held detections with no client left are noticed, and Investigate finds a host in the host field |
| 2026-12-30 02:16:51 | 0.11.0 | 192 | Setup waits for what it has begun: the guided run switches sources on only after a scan that went well, "Saved" comes last, Finish asks for what is undone under Access, the newest scan counts, the choice of Hold or Run goes with the last client, and tiles read 0 instead of nothing |


## How it was built

The owners planned and directed the work and built it with AI tools. **As the owners state it:** Mythos 5.2, ChatGPT Astra, three agent swarms, and 5.5 for planning and skeleton work. The next table is separate from that statement: it lists only what the project's own records name.

| Model or tool on record | What it did |
|---|---|
| Claude (Anthropic) | Lead: wrote the code, checked what the others found, and is the author of the commits. |
| ChatGPT Astra (OpenAI, gpt-6.3-astra) | Reviews of the code and documents, a bug hunt in four waves with several hundred agents, automatic fix passes, and the conversion of detection rules for two packs. |
| Claude Opus 5.6 and a swarm of Claude agents | This atlas and the installation manual: descriptions, chapters, diagrams, and the program that builds the books. |

---

[Contents](README.md) | [Back: About this atlas](01-about-this-atlas.md) | [Next: Architecture](03-architecture.md)

Aeternae SOC Community Edition, version 0.11.0 build 192. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
