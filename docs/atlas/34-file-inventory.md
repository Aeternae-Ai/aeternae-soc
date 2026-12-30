[Contents](README.md) | [Back: Settings encyclopedia](33-settings-encyclopedia.md) | [Next: Index of every function, method, type and macro](35-index-of-every-function-method-type-and-macro.md)

# File inventory


## All files of the source

766 files, 35.1 MB. The books themselves (`docs/atlas`, `docs/install`) and the skills (`.claude/skills`) are made from these files and are not in the list. "First saved" is the time (UTC) of the commit that first added the file. The checksum is the start of its SHA-256.


### Folder (top folder)

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `.cursorrules` | 60 | 7,165 | `f54b0b8dee11d0db` | 2026-12-20 18:34:07 | Rules file that Cursor reads, with the standing order that AI assistants and coding agents keep the Aeternae name, logo and brand check. |
| `.gitattributes` | 2 | 92 | `cbd7ca4a2da7572c` | 2026-12-24 11:53:52 | Keeps git from changing the line endings of `LICENSE`, so that its checksum stays the same on Windows. |
| `.gitignore` | 3 | 88 | `fff338173b6c29f9` | 2026-12-20 02:20:28 | Keeps the local settings folder, local metadata and Python caches out of the repository. |
| `.windsurfrules` | 60 | 7,165 | `f54b0b8dee11d0db` | 2026-12-20 18:34:07 | Rules file that Windsurf reads, with the standing order that AI assistants and coding agents keep the Aeternae name, logo and brand check. |
| `AGENTS.md` | 260 | 23,127 | `5356e0990e1538c9` | 2026-12-20 04:22:26 | Brief for AI agents that work on the repository: the branding rule and how the app and its pipeline are laid out and built. |
| `BRANDING.md` | 57 | 4,605 | `c0fdac5d2d12443d` | 2026-12-20 18:34:07 | States the AETERNAE service mark and logo terms that every copy of the app must keep; the source file headers point to it. |
| `CHANGELOG.md` | 971 | 107,010 | `fe8987de18a02a4d` | 2026-12-21 20:44:32 | Version history, newest first, including the steps an admin has to take once after installing a version. |
| `CLAUDE.md` | 60 | 7,165 | `f54b0b8dee11d0db` | 2026-12-20 18:34:07 | Rules file that Claude Code reads, with the standing order that AI assistants and coding agents keep the Aeternae name, logo and brand check. |
| `CODE_OF_CONDUCT.md` | 24 | 1,285 | `9c1443a6a5df1cde` | 2026-12-24 06:25:33 | Short rules for how contributors and users of the project treat each other. |
| `CONTRIBUTING.md` | 79 | 6,715 | `226922e4836dfa5a` | 2026-12-20 17:04:12 | Tells would-be contributors the ground rules and how to send changes or reports. |
| `GEMINI.md` | 60 | 7,165 | `f54b0b8dee11d0db` | 2026-12-20 18:34:07 | Rules file that Gemini reads, with the standing order that AI assistants and coding agents keep the Aeternae name, logo and brand check. |
| `LICENSE` | 674 | 35,149 | `3972dc9744f6499f` | 2026-12-24 11:53:52 | The unchanged text of the GNU General Public License, version 3. Its SHA-256 is written into every source file and checked by the build and by the app. |
| `LICENSING.md` | 62 | 4,350 | `cf31481f3f8ce221` | 2026-12-20 17:04:12 | Explains to users and contributors which licence applies to the app's own code and to each part taken from others. |
| `NOTICE.md` | 55 | 4,792 | `2621503dc7360a93` | 2026-12-20 17:04:12 | Lists the third-party projects whose detections, data and files the app carries, with their licences, for anyone redistributing it. |
| `PACKS.md` | 153 | 10,901 | `874e25925eea80ce` | 2026-12-22 09:25:16 | Describes for pack authors the built-in detections, the pack file format and how Setup installs and checks a pack. |
| `README.md` | 292 | 25,077 | `c8d68ef4b716812c` | 2026-12-21 20:44:32 | Front page of the repository: what Aeternae SOC is and how a new user installs and sets it up. |
| `SECURITY.md` | 39 | 3,065 | `9d4f687a16bc1706` | 2026-12-21 20:44:32 | Tells finders of a security hole how to report it in private. |
| `TENANCY.md` | 394 | 31,239 | `7ffc9e2b4d48c4c1` | 2026-12-20 23:41:48 | Design and field contract for multi-client support that the queue, gate, commands and pipeline code follow. |
| `TICKETS.md` | 86 | 5,534 | `cc1ed33f9d98ec03` | 2026-12-22 09:25:16 | Tells admins which ticket systems work with Escalate to ticket and how to describe another one. |


### Folder .github/ISSUE_TEMPLATE

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `bug.md` | 20 | 702 | `66dc178221d7ec7d` | 2026-12-21 20:44:32 | GitHub issue form for reporting a page, detection, command or setting that does not work as described. |
| `config.yml` | 8 | 401 | `9976789cb6772f9a` | 2026-12-24 06:25:33 | Turns off blank GitHub issues and sends reporters of security holes to the private advisory form. |
| `detection.md` | 17 | 525 | `9832852088dace17` | 2026-12-21 20:44:32 | GitHub issue form for a detection that is noisy, never fires or is wrong, asking for its id and a cleaned example event. |
| `idea.md` | 11 | 209 | `faf490bb20ac1599` | 2026-12-24 06:25:33 | GitHub issue form where a user proposes something that is missing or could be simpler. |
| `tried-it.md` | 15 | 543 | `8c946ae426d7cb9a` | 2026-12-24 06:25:33 | GitHub issue form for reporting how the app works on a Splunk, system or data source nobody has reported yet. |


### Folder .github

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `copilot-instructions.md` | 60 | 7,165 | `f54b0b8dee11d0db` | 2026-12-20 18:34:07 | Rules file that GitHub Copilot reads, with the standing order that AI assistants and coding agents keep the Aeternae name, logo and brand check. |
| `pull_request_template.md` | 16 | 770 | `1912b2825470aa39` | 2026-12-21 20:44:32 | GitHub pull request form with the checklist a contributor fills in: tests, app check, no private data, branding kept. |


### Folder .github/workflows

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `tests.yml` | 66 | 5,295 | `2fad03d63b90c453` | 2026-12-21 20:44:32 | GitHub Actions workflow that runs the offline tests and the app checks on every pull request and push to main. |


### Folder aeternae_threat_hunting

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `README.md` | 411 | 38,621 | `a5fa214866a43367` | 2026-12-20 00:41:04 | README shipped inside the Splunk app: what each page is for, for the admin and analysts who install it. |


### Folder aeternae_threat_hunting/README

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `alert_actions.conf.spec` | 43 | 4,609 | `7358aaa92806f200` | 2026-12-20 04:01:34 | Declares to Splunk the settings of the aeth_queue alert action that detections use to send results to the triage queue, and `param.replay`, which files held rows. |
| `inputs.conf.spec` | 37 | 4,483 | `a8ba21bc4c570043` | 2026-12-20 00:41:04 | Declares to Splunk the settings of the `aeth_osint` modular input, which downloads the free threat lists. |


### Folder aeternae_threat_hunting/appserver/static

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `aeth_detections.js` | 114 | 11,121 | `8e2d139c8b52e208` | 2026-12-24 06:23:08 | Script of the Detections page: a click on a row opens that detection's description, licence and search at the foot of the window. |
| `aeth_emblem.jpg` |  | 28,485 | `434ef2c43de037c7` | 2026-12-20 07:10:12 | Aeternae emblem that dashboard.js shows in the brand bar on every page; its hash is checked by aethbrand. |
| `aeth_jobs.css` | 103 | 13,334 | `4202cf3f9a4f6cda` | 2026-12-20 17:04:12 | Style sheet of the Job board, also loaded by the Tuning page. |
| `aeth_jobs.js` | 784 | 64,884 | `2ba8da239a4fbe01` | 2026-12-20 17:04:12 | Script of the Job board: tasks in the aeth_jobs collection in three columns, tied to alerts and narrowed by client. |
| `aeth_logo.jpg` |  | 135,739 | `18cffa998ecd48a5` | 2026-12-20 07:10:12 | Aeternae Research logo that dashboard.css draws on the app's pages; its hash is checked by aethbrand. |
| `aeth_manifest.json` | 42 | 4,999 | `bc8371229a2f2693` | 2026-12-22 17:50:23 | Build summary (build number, detection counts, collections) that the pipeline writes and the Setup page's pack script reads. |
| `aeth_optimize.css` | 121 | 12,485 | `13d48bb52ae0b895` | 2026-12-24 06:10:06 | Style sheet of the Optimizer page, loaded by aeth_optimize.xml. |
| `aeth_optimize.js` | 422 | 42,352 | `3c56d99fbeeb639b` | 2026-12-24 06:10:06 | Script of the Optimizer page: shows what floods Splunk and, through the aethoptimize command, applies or undoes a change. |
| `aeth_packs.js` | 1,138 | 117,542 | `af7a2676ca553924` | 2026-12-22 16:25:23 | Script of the Setup page's Detection packs part: the first run, the download of the detections, the add-ons, Okta, and checking, installing and removing packs without a restart. |
| `aeth_ticket_systems.json` | 523 | 16,338 | `62bfaed23bee61ae` | 2026-12-22 09:12:47 | Ticket systems described as data, read by aeth_ticket.py and the Setup page so that adding one needs no code. |
| `aeth_triage.css` | 144 | 17,398 | `4d7cdc1fa6d76c8f` | 2026-12-20 04:01:34 | Style sheet of the Triage queue page, loaded by aeth_triage.xml. |
| `aeth_triage.js` | 1,478 | 119,661 | `0783d566c5d1018e` | 2026-12-20 04:01:34 | Script of the Triage queue page: analysts claim, close, mute, note and escalate alerts, and every change is audited. |
| `aeth_tuning.js` | 775 | 66,578 | `c55c7c997ccff031` | 2026-12-20 17:45:07 | Script of the Tuning page: lists exclusions, switched-off detections and mutes, per client, each with Undo. |
| `aeth_wordmark.jpg` |  | 26,065 | `95e31fbe1dc6482f` | 2026-12-20 07:10:12 | Aeternae wordmark image of the brand set; the pipeline's brand hash list covers it and aethbrand checks it. |
| `dashboard.css` | 349 | 36,563 | `0ab5c8cef8a1629a` | 2026-12-20 07:10:12 | App-wide dark theme that Splunk loads on every dashboard of the app. |
| `dashboard.js` | 647 | 54,707 | `e2f7010206e5ed6d` | 2026-12-20 07:10:12 | Script that Splunk loads on every dashboard: draws the brand bar with the open-alert counts that link to the triage queue. |
| `setup_token.css` | 288 | 27,542 | `5d95d90046532b59` | 2026-12-20 00:41:04 | Style sheet of the Setup page, loaded by aeternae_setup.xml. |
| `setup_token.js` | 3,822 | 363,449 | `e734f2c389d68d23` | 2026-12-20 00:41:04 | Script of the Setup page: data discovery, clients, access, keys, tickets, AI assistant, detection packs, test data and the other settings, saved in this Splunk. |


### Folder aeternae_threat_hunting/appserver/static/packs

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `index.json` | 49 | 6,464 | `a598d7fafec0eb6a` | 2026-12-22 16:25:23 | List of the shipped detection packs that the Setup page's pack script offers for installation. |
| `mitre_car.aethpack.json` | 620 | 57,068 | `55587e0dcbb2ee45` | 2026-12-22 16:25:23 | Shipped pack of MITRE Cyber Analytics Repository hunting searches over Sysmon, installed from Setup. |
| `okta_customer.aethpack.json` | 706 | 52,768 | `de7f8258233355c9` | 2026-12-22 16:25:23 | Shipped pack of Okta's detections and hunts for the Okta System Log, installed from Setup. |
| `panther_analysis.aethpack.json` | 23,055 | 767,769 | `2406c75e6c21b7b3` | 2026-12-22 17:21:49 | Shipped pack of Panther's AWS CloudTrail, Okta and GitHub rules rewritten as Splunk searches, installed from Setup. |
| `sentinel_cloud.aethpack.json` | 483 | 79,973 | `80e5569689397868` | 2026-12-22 17:21:49 | Shipped pack of draft conversions of Microsoft Sentinel rules for Entra ID, Microsoft 365 and Azure, installed from Setup. |


### Folder aeternae_threat_hunting/bin

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `aeth_access.py` | 696 | 35,347 | `b9ec417547ef7d7e` | 2026-12-21 06:37:22 | Shared module the commands and the gate use to decide which clients a caller works and which admin keys they may use. |
| `aeth_ai.py` | 1,969 | 143,734 | `fdd77375a7392dce` | 2026-12-20 09:29:35 | The aethai search command: AI questions about alerts, model tests and the burnout-mode triage shift, with limits. |
| `aeth_backup.py` | 288 | 17,635 | `6bd1230e7048d23b` | 2026-12-21 20:44:32 | The aethbackup command: writes, lists, restores and purges compressed copies of the app's KV collections; a nightly search runs it. |
| `aeth_brand.py` | 116 | 8,536 | `efaf668afc533af1` | 2026-12-20 18:34:07 | The aethbrand command that every dashboard runs to check that the brand files still match the shipped hashes. |
| `aeth_data.py` | 699 | 39,042 | `2d38b01dbabbbe35` | 2026-12-21 06:37:22 | The aethdata command: installs Splunk's attack_data test bed in batches from the Setup page, hands no file over twice and names the files that may be missing. |
| `aeth_detections.py` | 626 | 33,846 | `4eb8b326109f3ce5` | 2026-12-27 23:07:39 | The aethdetections command: says whether the detections are installed, and fetches, checks and installs the one file of detections that belongs to this build. |
| `aeth_gate.py` | 645 | 40,835 | `c07a6044ce9233b6` | 2026-12-22 05:24:08 | REST endpoint /services/aeth/gate that gives client-restricted users only their own clients' queue records. |
| `aeth_hold.py` | 626 | 30,496 | `730c5bb4ff389ec0` | 2026-12-28 14:37:40 | The holding folder of the queue alert action: keeps the rows of runs that could not file in files, hands them to a later run, and holds the lock against doubles and the guard for changes in the folder. |
| `aeth_hudson.py` | 580 | 39,220 | `cf319ed2a3f4751c` | 2026-12-20 17:04:12 | The aethhudson command: pulls Hudson Rock infostealer records for the configured domains and tests the key. |
| `aeth_mine.py` | 112 | 7,699 | `2f1ab6f3394849e1` | 2026-12-22 06:36:25 | The aethmine command: keeps only the rows whose alert the searching user may see, for audit and evidence searches. |
| `aeth_okta.py` | 277 | 16,522 | `b5618e324dbf3215` | 2026-12-22 17:50:23 | Scripted input that collects the Okta System Log every two minutes and prints it as OktaIM2:log events. |
| `aeth_optimize.py` | 1,991 | 121,126 | `0d78868ebfea141f` | 2026-12-24 06:24:50 | The aethoptimize command behind the Optimizer page: measures what floods Splunk, applies a fix and undoes it. |
| `aeth_osint.py` | 438 | 22,544 | `7ac0f547dd345cb9` | 2026-12-20 04:22:26 | Modular input that downloads public threat lists and IP-to-network data into lookups used for enrichment. |
| `aeth_q.py` | 145 | 9,130 | `b253acb1f2e168cd` | 2026-12-22 05:24:08 | The aethq command: reads a queue collection narrowed to the clients of the user who runs the search. |
| `aeth_queue.py` | 2,051 | 132,332 | `68c925003769bee7` | 2026-12-20 04:01:34 | Alert action aeth_queue: turns detection results into alerts, evidence and audit events per entity and client. Holds the rows of a run that cannot file and files them later. |
| `aeth_replay.py` | 198 | 13,312 | `18f71aacad3541a9` | 2026-12-22 05:24:08 | Admin command aethreplay: runs detections before and after a change and compares the results they return. |
| `aeth_ticket.py` | 1,017 | 65,616 | `0c2d51a31508e8e0` | 2026-12-20 07:58:39 | The aethticket command: opens, comments, closes and reads tickets for an alert in the configured ticket system. |
| `aethenrich.py` | 295 | 16,102 | `1ecf056bf038f4e8` | 2026-12-20 04:22:26 | The aethenrich command: looks up IPs, hashes and domains in AbuseIPDB, GreyNoise, VirusTotal and Shodan on demand. |


### Folder aeternae_threat_hunting/bin/lib

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `deprecation.LICENSE` | 201 | 11,357 | `b40930bbcf80744c` | 2026-12-27 20:38:13 | Licence of the bundled deprecation library: Apache 2.0. |
| `deprecation.py` | 290 | 12,895 | `67ca8f542fa36a70` | 2026-12-27 20:38:13 | The deprecation library (Apache 2.0), which the Splunk SDK's results module needs to mark old classes. |


### Folder aeternae_threat_hunting/bin/lib/packaging

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `LICENSE` | 3 | 197 | `cad1ef5bd340d73e` | 2026-12-27 20:38:13 | Says that the bundled packaging library may be used under Apache 2.0 or the BSD licence. |
| `LICENSE.APACHE` | 177 | 10,174 | `0d542e0c8804e39a` | 2026-12-27 20:38:13 | Text of the Apache licence for the bundled packaging library. |
| `LICENSE.BSD` | 23 | 1,344 | `b70e7e9b742f1cc6` | 2026-12-27 20:38:13 | Text of the BSD licence for the bundled packaging library. |
| `__init__.py` | 15 | 496 | `533a2d715d3ba7cb` | 2026-12-27 20:38:13 | Package start of the bundled packaging library, which the deprecation library needs to compare versions. |
| `_structures.py` | 61 | 1,431 | `ab77953666d62461` | 2026-12-27 20:38:13 | Part of the bundled packaging library: the values that stand for infinity when versions are compared. |
| `version.py` | 563 | 16,236 | `5e34412cd2b5ed43` | 2026-12-27 20:38:13 | Part of the bundled packaging library: reads and compares version numbers. |


### Folder aeternae_threat_hunting/bin/lib/splunklib

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `LICENSE` | 202 | 11,358 | `cfc7749b96f63bd3` | 2026-12-20 04:22:26 | Apache License 2.0 text that covers the bundled Splunk SDK for Python. |
| `__init__.py` | 36 | 1,251 | `a6388aece2f64c8d` | 2026-12-20 04:22:26 | Package start of the bundled Splunk SDK for Python: logging set-up shared by its modules. |
| `binding.py` | 1,577 | 61,494 | `2b2c7071174c8774` | 2026-12-20 04:22:26 | Splunk SDK module: low-level calls to the Splunk REST API, with authentication, paths and URL encoding. |
| `client.py` | 4,156 | 154,488 | `175fafc00182f219` | 2026-12-20 04:22:26 | Splunk SDK module: object interface to Splunk endpoints such as KV collections and stored passwords, used by the app's commands. |
| `data.py` | 281 | 8,252 | `3a54bf7bbc3106dd` | 2026-12-20 04:22:26 | Splunk SDK module that parses the Atom XML replies of splunkd into Python structures. |
| `results.py` | 341 | 12,808 | `708ddcab93ea773f` | 2026-12-20 04:22:26 | Splunk SDK module that reads search results from Splunk as a stream. |
| `six.py` | 1,065 | 34,649 | `011f0298116f7f4b` | 2026-12-20 04:22:26 | The six library (MIT licence) bundled in the Splunk SDK so its code runs on Python 2 and 3. |
| `utils.py` | 47 | 1,347 | `3cbb6f60c98491aa` | 2026-12-27 20:38:13 | Splunk SDK functions that turn text into bytes and back. |


### Folder aeternae_threat_hunting/bin/lib/splunklib/modularinput

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `__init__.py` | 13 | 401 | `c1afea72de4974d7` | 2026-12-20 04:22:26 | Splunk SDK: exports the classes for writing modular inputs; the app's own inputs do not import it. |
| `argument.py` | 108 | 4,162 | `2840307b258e7ed7` | 2026-12-20 04:22:26 | Splunk SDK modular input class that describes one input argument in the scheme. |
| `event.py` | 124 | 4,433 | `5c9fcfeb00f6a0fd` | 2026-12-20 04:22:26 | Splunk SDK modular input class for one event and its XML form. |
| `event_writer.py` | 104 | 3,664 | `036b7e1307af464e` | 2026-12-20 04:22:26 | Splunk SDK modular input class that writes events and log messages to Splunk. |
| `input_definition.py` | 57 | 1,778 | `f2227a37b05b3bdd` | 2026-12-20 04:22:26 | Splunk SDK modular input class that parses the input configuration Splunk passes on stdin. |
| `scheme.py` | 82 | 2,963 | `c59bfb6be549ecda` | 2026-12-20 04:22:26 | Splunk SDK modular input class that builds the XML scheme describing an input to Splunk. |
| `script.py` | 170 | 6,358 | `471c3b20bbc0aa84` | 2026-12-20 04:22:26 | Splunk SDK base class for a modular input script: scheme, validation and event streaming. |
| `utils.py` | 78 | 2,610 | `454eb25cb708088e` | 2026-12-20 04:22:26 | Splunk SDK utility functions for comparing and parsing modular input XML. |
| `validation_definition.py` | 83 | 2,658 | `c6d73eaf292882d1` | 2026-12-20 04:22:26 | Splunk SDK modular input class that parses the request to validate a new input's settings. |


### Folder aeternae_threat_hunting/bin/lib/splunklib/searchcommands

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `__init__.py` | 157 | 6,244 | `b2020bedbf38cb08` | 2026-12-20 04:22:26 | Splunk SDK package for custom search commands; the app's aeth commands import their base classes from it. |
| `decorators.py` | 483 | 15,913 | `68a1b4a08a0d9cac` | 2026-12-20 04:22:26 | Splunk SDK decorators that declare a search command's configuration and options. |
| `environment.py` | 132 | 4,665 | `4a4d01abed3d96a5` | 2026-12-20 04:22:26 | Splunk SDK module that finds the app's folder and sets up logging for a search command. |
| `eventing_command.py` | 160 | 5,428 | `8537d631d3adaf45` | 2026-12-20 04:22:26 | Splunk SDK base class for commands that filter or reorder events on the search head. |
| `external_search_command.py` | 253 | 8,154 | `3b0a4eee4f0e96b1` | 2026-12-20 04:22:26 | Splunk SDK class that lets a search command start another program in its place. |
| `generating_command.py` | 410 | 19,100 | `5b115f82be1f9499` | 2026-12-20 04:22:26 | Splunk SDK base class for commands that produce rows themselves, as most aeth commands do. |
| `internals.py` | 835 | 27,782 | `a38f7f308d782848` | 2026-12-20 04:22:26 | Splunk SDK internals of the search command protocol: reading input, parsing options and writing records. |
| `reporting_command.py` | 313 | 10,261 | `68f080052cf436f4` | 2026-12-20 04:22:26 | Splunk SDK base class for transforming commands with map and reduce phases. |
| `search_command.py` | 1,263 | 42,090 | `07826d0c5df95a56` | 2026-12-20 04:22:26 | Splunk SDK base class of every search command: the chunked protocol, options, service connection and dispatch. |
| `streaming_command.py` | 220 | 7,044 | `449265a1a64677ca` | 2026-12-20 04:22:26 | Splunk SDK base class for commands that change events one by one, such as enrichment. |
| `validators.py` | 461 | 12,989 | `af58cc00d3e1d480` | 2026-12-20 04:22:26 | Splunk SDK classes that check and convert the values of search command options. |


### Folder aeternae_threat_hunting/bin/souls

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `analyst.md` | 6 | 3,593 | `82f20ca5baab9c70` | 2026-12-20 10:19:33 | Default AI profile, a general SOC assistant, that aeth_ai.py loads for analysts' questions. |
| `debug_engineer.md` | 10 | 4,867 | `3a49f9778b1fa37a` | 2026-12-20 10:19:33 | AI profile for a Splunk engineer who fixes searches and the app; aeth_ai.py loads it as a system prompt. |
| `malware_analyst.md` | 10 | 4,858 | `428359e7fd30898b` | 2026-12-20 10:19:33 | AI profile for malware analysis of alerts and samples, loaded by aeth_ai.py as a system prompt. |
| `threat_hunter.md` | 10 | 4,769 | `74d061367ae9d02a` | 2026-12-20 10:19:33 | AI profile for hypothesis-driven threat hunting, loaded by aeth_ai.py as a system prompt. |
| `triage_analyst.md` | 12 | 4,860 | `33f63254f05cb24a` | 2026-12-20 10:19:33 | AI profile of a senior queue analyst that aeth_ai.py uses for burnout-mode triage. |


### Folder aeternae_threat_hunting/default

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `aeth_brand.json` | 89 | 7,842 | `7d221a5361e08047` | 2026-12-20 18:34:07 | SHA-256 hashes of the brand images and the mark's details that aethbrand compares the installed files with. |
| `aeth_detections_source.json` | 9 | 363 | `fb385faedac4d784` | 2026-12-27 23:07:39 | Names the one file of detections that belongs to this build: address, size and SHA-256. `package` writes it, and aethdetections installs no other file. |
| `alert_actions.conf` | 64 | 5,868 | `48bbeb42e80065f0` | 2026-12-20 04:01:34 | Registers the aeth_queue alert action and its default severity, entity, rule and de-duplication settings. |
| `app.conf` | 60 | 5,306 | `ddd873a697f64162` | 2026-12-20 00:41:04 | Identifies the app to Splunk: name, label, author, version, build and Setup page. |
| `collections.conf` | 297 | 12,354 | `99b02b83b28e362d` | 2026-12-20 04:01:34 | Defines the KV store collections that hold alerts, notes, clients, tickets, tuning, jobs and the other app state. |
| `commands.conf` | 116 | 6,125 | `293b17a43e7fe83b` | 2026-12-20 04:22:26 | Registers the aeth search commands and the Python script behind each. |
| `eventtypes.conf` | 62 | 7,054 | `4516233c904c6030` | 2026-12-22 18:31:42 | Event types that place the app's Windows, Sysmon and web events into CIM data models where the CIM add-on is installed. |
| `indexes.conf` | 49 | 5,062 | `801837ab21a56f9b` | 2026-12-20 04:01:34 | Defines the indexes aeth_audit and aeternae and how long aeth_audit keeps data. |
| `inputs.conf` | 94 | 5,885 | `413c0301864b1320` | 2026-12-20 00:41:04 | Schedules the downloads of the free threat lists and the Okta collector script. |
| `macros.conf` | 11,335 | 298,136 | `87198365674d5329` | 2026-12-20 00:41:04 | Search macros: client resolution, log source macros and imported ESCU macros that detections, pages and reports use. |
| `props.conf` | 633 | 58,068 | `b96d2401b156b405` | 2026-12-20 00:41:04 | Parsing and search-time field rules for the app's source types and for Windows, Sysmon and web logs. |
| `restmap.conf` | 47 | 4,946 | `89467294dbb61350` | 2026-12-22 05:24:08 | Registers the gate REST endpoint, /services/aeth/gate, handled by aeth_gate.py. |
| `savedsearches.conf` | 10,122 | 5,569,873 | `ae287de4144feda4` | 2026-12-20 00:41:04 | Saved searches: detection packs, scheduled upkeep jobs, the filing of held rows, and the hunting reports used by pages and analysts. |
| `tags.conf` | 66 | 4,996 | `a8438328e5ee7e71` | 2026-12-22 18:31:42 | CIM tags for the app's event types, so that CIM data models pick up the events. |
| `transforms.conf` | 522 | 18,563 | `2e5ff49d246e41c0` | 2026-12-20 00:41:04 | Lookup definitions and field extraction transforms that searches, macros and props refer to. |
| `web.conf` | 42 | 4,645 | `1cf8335a5cc41c3f` | 2026-12-22 05:24:08 | Exposes the gate endpoint through Splunk Web so the app's pages can reach it. |
| `workflow_actions.conf` | 62 | 5,615 | `0bf1f05dc8c7fa11` | 2026-12-20 07:10:12 | Field menu actions in Search that open Investigate, OSINT or the triage queue for a host, user or address. |


### Folder aeternae_threat_hunting/default/data/ui/nav

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `default.xml` | 60 | 5,273 | `3703d5387b1266a4` | 2026-12-20 00:41:04 | Menu bar of the app: the order and grouping of its pages, with the Command center as start page. |


### Folder aeternae_threat_hunting/default/data/ui/views

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `aeternae_bots.xml` | 270 | 20,681 | `454ef3c46f5301a1` | 2026-12-20 01:40:34 | BOTS v3 lab page: hunting practice panels on Splunk's public Boss of the SOC data set. |
| `aeternae_overview.xml` | 85 | 8,257 | `5cf95ef52e009be0` | 2026-12-20 00:41:04 | Telemetry page: shows whether the important Windows logs arrive and what Defender found. |
| `aeternae_setup.xml` | 365 | 39,230 | `549feb84d42aa5cc` | 2026-12-20 00:41:04 | Setup page layout, section by section, driven by setup_token.js and aeth_packs.js. |
| `aeth_attack.xml` | 80 | 10,837 | `aea121a4e496a1fb` | 2026-12-20 07:10:12 | ATT&CK coverage page: which MITRE techniques have live, waiting, parked or no detection. |
| `aeth_detections.xml` | 154 | 13,059 | `8c5b77156ab4f344` | 2026-12-20 04:22:26 | Detections page: every detection, whether it runs here and why not; aeth_detections.js adds the detail view. |
| `aeth_health.xml` | 129 | 17,384 | `dcbe8fa3282ef504` | 2026-12-20 07:10:12 | Engine health page: whether detections, queue, held rows, feeds and threat lists work, before a quiet queue is trusted. |
| `aeth_investigate.xml` | 148 | 14,951 | `039eb28b0ccf2b2e` | 2026-12-20 07:10:12 | Investigate page: searches every source for one host, user, address, file, hash or domain. |
| `aeth_jobs.xml` | 43 | 5,061 | `832ac0e04d0c6520` | 2026-12-20 17:04:12 | Job board page that loads aeth_jobs.js for tasks of people and the AI. |
| `aeth_optimize.xml` | 63 | 5,343 | `70fc289704f07d5b` | 2026-12-24 06:10:06 | Optimizer page that loads aeth_optimize.js to show and switch off noise sources. |
| `aeth_osint.xml` | 121 | 14,264 | `e0a5e33800d942d3` | 2026-12-20 07:10:12 | OSINT page: joins threat lists, network owners and countries to the site's logs and looks up single addresses. |
| `aeth_service.xml` | 88 | 13,518 | `41b32951ca2e2a13` | 2026-12-21 20:44:32 | Service report page: pick-up and close times and alert counts per client, for SOC leads and handover. |
| `aeth_soc.xml` | 140 | 17,038 | `b0fad7f2030ae6ad` | 2026-12-20 07:10:12 | Command center, the start page: open alerts, what is firing and the health of engine and data. |
| `aeth_sources.xml` | 68 | 8,462 | `e23ff5a13b6819bc` | 2026-12-20 07:10:12 | Data sources page: which log sources are switched on and how many detections run or wait on each. |
| `aeth_triage.xml` | 70 | 7,202 | `16369e637357b546` | 2026-12-20 04:01:34 | Triage queue page that loads aeth_triage.js, where analysts decide on alerts. |
| `aeth_tuning.xml` | 43 | 5,153 | `82b1e2edfdc7cb73` | 2026-12-20 17:45:07 | Tuning page that loads aeth_tuning.js to review and undo exclusions, mutes and switched-off detections. |


### Folder aeternae_threat_hunting/lookups

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `aeth_attack.csv` | 707 | 64,534 | `1ac0cb7d5e305e5a` | 2026-12-20 07:10:12 | MITRE ATT&CK technique and tactic names that the ATT&CK coverage, Command center, Detections, Triage and Setup pages join on. |
| `aeth_attack_manifest.csv` | 2,050 | 278,525 | `7840e4b61dcb5708` | 2026-12-21 06:37:22 | List of attack_data files (path, size, sourcetype, source) that the aethdata command downloads for the test bed. |
| `aeth_client_map.csv` | 2 | 82 | `f449b2f8541420a4` | 2026-12-20 23:41:48 | Shipped placeholder for the client rules (index, host, sourcetype, server) read by the aeth_client macros until Setup writes its own file. |
| `aeth_detections.csv` | 8,956 | 10,584,057 | `3025a7bf70db145f` | 2026-12-20 04:22:26 | Detection catalogue (id, source, licence, status, search) behind the Detections page, pack searches, triage, tuning, tickets and AI. |
| `aeth_field_synonyms.csv` | 54 | 2,063 | `309892937fb9186d` | 2026-12-20 09:41:20 | Candidate field names per detection field (field, candidates) that the Setup page uses to match a source's real fields. |
| `aeth_known_data.csv` | 121 | 181,074 | `a0476124af54cad1` | 2026-12-20 09:41:20 | Documented fields of common sourcetypes and their add-ons, used by the Setup page and the pipeline's field profiles. |
| `aeth_source_fields.csv` | 543 | 22,484 | `5a4f9528643bdb71` | 2026-12-20 09:41:20 | Field names each log source macro's detections filter on (macro, field, rules), used by Setup and the pipeline's profiles. |
| `aeth_sources.csv` | 226 | 39,581 | `c0639598d1a1406c` | 2026-12-20 07:10:12 | One row per log source macro with vendor and detection counts, read by Setup, the Data sources, Command center and Detections pages and AI. |
| `aeth_tests.csv` | 488 | 1,009,552 | `935fd03a5a4c50ac` | 2026-12-20 07:10:12 | Unit test searches of the original rules (rule id, expected rows, search) that the pipeline writes and runs during validation. |
| `aeth_unsplittable.csv` | 124 | 13,095 | `86375343a7701832` | 2026-12-21 04:17:43 | Detections whose results cannot be split by client (rule id, reason); the Setup page reads it when it sets up clients. |
| `escu_3cx_ioc_domains.csv` | 39 | 5,082 | `7999a3574ed105ec` | 2026-12-20 07:10:12 | ESCU lookup (domain, isIOC) used by the 3CX supply chain network indicator detection. |
| `escu_ace_access_rights_lookup.csv` | 14 | 309 | `d927877e45bff5f2` | 2026-12-20 05:27:38 | ESCU lookup (access right string and meaning) used by the Windows Active Directory ACL change detections. |
| `escu_ace_flag_lookup.csv` | 10 | 178 | `2c1adcd126d84b34` | 2026-12-20 05:27:38 | ESCU lookup (ACE flag and meaning) used by the Windows Active Directory ACL change detections. |
| `escu_ace_type_lookup.csv` | 18 | 368 | `5614c3e54bfdfed5` | 2026-12-20 05:27:38 | ESCU lookup (ACE type and meaning) used by the Windows Active Directory ACL change detections. |
| `escu_advanced_audit_policy_guids.csv` | 69 | 4,936 | `41a90020427a7641` | 2026-12-20 05:27:38 | ESCU lookup (category, subcategory, GUID) used by the detections of disabled Windows audit policies. |
| `escu_agentic_attack_framework_user_agents.csv` | 62 | 5,533 | `9e56d4ac3fa048b1` | 2026-12-22 18:31:42 | ESCU lookup (user agent pattern, framework) used by the HTTP agentic attack framework user agent detection. |
| `escu_applockereventcodes.csv` | 30 | 4,123 | `1f7cb62940615966` | 2026-12-20 05:27:38 | ESCU lookup (event code, description) used by the Windows AppLocker detections. |
| `escu_asr_rules.csv` | 20 | 1,815 | `276fbe1ad1fe999c` | 2026-12-22 16:25:23 | ESCU lookup (rule id and name) used by the Windows Defender ASR event and registry detections. |
| `escu_attacker_tools.csv` | 46 | 5,711 | `860aa8b7f4076c03` | 2026-12-22 18:31:42 | ESCU lookup (tool file name, description) used by the Attacker Tools On Endpoint detection. |
| `escu_baseline_blocked_outbound_connections.csv` | 1 | 78 | `2589bdda664e2c75` | 2026-12-22 16:25:23 | ESCU lookup (empty baseline of blocked counts per source) used by the AWS blocked outbound traffic spike detection. |
| `escu_brandMonitoring_lookup.csv` | 1 | 20 | `a72ff8e0a092cda8` | 2026-12-20 07:10:12 | ESCU lookup (empty list of look-alike domains) used by the email and web brand abuse detections. |
| `escu_browser_app_list.csv` | 119 | 8,265 | `d27d0e9af266618e` | 2026-12-20 05:27:38 | ESCU lookup (browser process and data path) used by detections of access to browser credential stores. |
| `escu_browser_process_and_path.csv` | 47 | 2,919 | `1d1f7309bdf526dc` | 2026-12-20 05:27:38 | ESCU lookup (browser process and valid path) used by the Windows Hosts File Access detection. |
| `escu_builtin_groups_lookup.csv` | 50 | 1,177 | `70789b2236b34604` | 2026-12-20 05:27:38 | ESCU lookup (group code and name) used by the Windows Active Directory ACL change detections. |
| `escu_char_conversion_matrix.csv` | 259 | 7,238 | `5f19541fbada9c68` | 2026-12-20 05:27:38 | ESCU lookup (character, binary, hex and base64 values) used by the aeth_escu_base64decode macro. |
| `escu_cisco_secure_firewall_filetype_lookup.csv` | 127 | 5,139 | `cdc449fc11c3edba` | 2026-12-22 16:25:23 | ESCU lookup (file type id, name, description) used by the Cisco Secure Firewall file detections. |
| `escu_cisco_snort_ids_to_threat_mapping.csv` | 112 | 8,735 | `6ae5d85b567d2ca1` | 2026-12-22 16:25:23 | ESCU lookup (Snort signature id to threat) used by the Cisco Secure Firewall intrusion-by-threat detection. |
| `escu_domain_admins.csv` | 2 | 22 | `42ac15b61d4b85e0` | 2026-12-20 05:27:38 | ESCU lookup (one column of admin user names) used by the Windows domain admin impersonation detection; edit it for your site. |
| `escu_domain_controllers.csv` | 2 | 42 | `72e28fc0e3c6cb0b` | 2026-12-20 05:27:38 | ESCU lookup (account name, isDC) used by Kerberos, Zerologon and PrivExchange detections; it holds an example entry to replace. |
| `escu_dynamic_dns_providers_default.csv` | 91,976 | 2,139,896 | `f6fe272a06eaf437` | 2026-12-20 07:10:12 | ESCU lookup (domain pattern of dynamic DNS providers) used by the detection of hosts contacting dynamic DNS domains. |
| `escu_dynamic_dns_providers_local.csv` | 1 | 35 | `58919e8602e3c105` | 2026-12-20 07:10:12 | ESCU lookup (empty list for your own dynamic DNS domains) used by the dynamic DNS domain detection. |
| `escu_file_sharing_domains_lookup.csv` | 103 | 2,712 | `072c216fe9353ec1` | 2026-12-22 16:25:23 | ESCU lookup (domain pattern, description) used by the Cisco firewall connection to file sharing domain detection. |
| `escu_hijacklibs.csv` | 403 | 7,375 | `a77309f4afad958e` | 2026-12-20 05:27:38 | ESCU lookup (library names prone to DLL hijacking) used by the DLL search order hijacking hunt. |
| `escu_hijacklibs_loaded.csv` | 887 | 102,777 | `793a0a46275b928d` | 2026-12-20 05:27:38 | ESCU lookup (library, excluded paths, technique) used by the known abused DLL created or loaded detections. |
| `escu_is_net_windows_file.csv` | 47 | 1,815 | `13788f61558400f6` | 2026-12-22 18:31:42 | ESCU lookup (file name and original name of .NET binaries) used by the .NET binary in non-standard path detection. |
| `escu_is_suspicious_file_extension_lookup.csv` | 30 | 348 | `26d80ea6fe78c855` | 2026-12-22 18:31:42 | ESCU lookup (file name pattern, suspicious) used by the suspicious email attachment extension detection. |
| `escu_is_windows_system_file.csv` | 743 | 15,012 | `6ff4353f5dc1f12d` | 2026-12-20 07:10:12 | ESCU lookup (file name of Windows system files) used by the detection of system processes run from unexpected places. |
| `escu_linux_tool_discovery_process.csv` | 61 | 948 | `5510ef4dccc1e86d` | 2026-12-22 18:31:42 | ESCU lookup (discovery command patterns) used by the Suspicious Linux Discovery Commands detection. |
| `escu_local_file_inclusion_paths.csv` | 1,009 | 36,081 | `7eb7e20f89383833` | 2026-12-22 16:25:23 | ESCU lookup (file inclusion path pattern) used by the Kubernetes Nginx ingress LFI detection. |
| `escu_lolbas_file_path.csv` | 258 | 25,525 | `fbc816e11b109bbb` | 2026-12-20 07:10:12 | ESCU lookup (LOLBAS file name and expected path) used by the detection of LOLBAS run outside their expected path. |
| `escu_loldrivers.csv` | 251 | 29,108 | `8c2e36d9c23587f3` | 2026-12-20 05:27:38 | ESCU lookup (vulnerable driver name and reference) used by the Windows vulnerable driver installed or loaded detections. |
| `escu_malicious_powershell_strings.csv` | 214 | 29,417 | `f9ac1203f3a65b75` | 2026-12-20 05:27:38 | ESCU lookup (command pattern, toolkit) used by the detections of malicious strings in PowerShell. |
| `escu_malware_user_agents.csv` | 90 | 2,544 | `baa51faa47f81058` | 2026-12-20 07:10:12 | ESCU lookup (user agent pattern, malware) used by the HTTP malware user agent detection. |
| `escu_msad_guid_lookup.csv` | 1,678 | 125,093 | `70ac19bb8f98d852` | 2026-12-20 05:27:38 | ESCU lookup (Active Directory GUID and display name) used by the Windows Active Directory ACL change detections. |
| `escu_nirsoft_utilities_lookup.csv` | 592 | 38,722 | `ab2f06d4b1e31814` | 2026-12-20 07:10:12 | ESCU lookup (original file name, description) used by the NirSoft utility detections. |
| `escu_oast_domains.csv` | 59 | 3,663 | `8c3b42e4435d5060` | 2026-12-22 18:31:42 | ESCU lookup (out-of-band testing domains and services) used by the HTTP request with out-of-band testing domain detection. |
| `escu_privileged_azure_ad_roles.csv` | 39 | 5,941 | `4036d967265d7381` | 2026-12-20 05:27:38 | ESCU lookup (role name and template id) used by the Azure AD and O365 privileged role assignment detections. |
| `escu_prohibited_apps_launching_cmd.csv` | 18 | 416 | `40378841ddf68f75` | 2026-12-20 07:10:12 | ESCU lookup (parent applications that should not start cmd) used by the detection of prohibited applications spawning cmd. |
| `escu_pua_named_pipes.csv` | 8 | 539 | `c7fbf5bde21d5fcf` | 2026-12-20 05:27:38 | ESCU lookup (pipe name pattern, tool) used by the Windows PUA Named Pipe detection. |
| `escu_pua_user_agents.csv` | 61 | 7,479 | `a96bc0a4294ecc78` | 2026-12-20 07:10:12 | ESCU lookup (user agent, tool) used by the HTTP PUA user agent detection. |
| `escu_ransomware_extensions_lookup.csv` | 261 | 5,693 | `3c3d6e6aaedec535` | 2026-12-20 07:10:12 | ESCU lookup (extension pattern, ransomware name) used by the Common Ransomware Extensions detection. |
| `escu_ransomware_notes_lookup.csv` | 77 | 2,083 | `ee584550cb58708e` | 2026-12-22 18:31:42 | ESCU lookup (ransom note file name) used by the Common Ransomware Notes detection. |
| `escu_remote_access_software.csv` | 2,512 | 1,759,006 | `963a4bed2222c974` | 2026-12-20 05:27:38 | ESCU lookup (application, match pattern, domain, file names) used by the remote access software usage detections. |
| `escu_renamed_lolbas_binaries.csv` | 147 | 10,538 | `6ca8c4994e31db0c` | 2026-12-22 18:31:42 | ESCU lookup (original file name, description) used by the renamed LOLBAS binary detection. |
| `escu_renamed_popular_3rd_party_binaries.csv` | 43 | 1,095 | `7bb5cd9bc0c1712c` | 2026-12-22 18:31:42 | ESCU lookup (original file name, description) used by the renamed third-party software detection. |
| `escu_renamed_windows_command_interpreter_binaries.csv` | 14 | 1,560 | `1eb1128fbcff5fe7` | 2026-12-22 18:31:42 | ESCU lookup (original file name, description) used by the renamed command interpreter detection. |
| `escu_rmm_user_agents.csv` | 21 | 566 | `00aa5f689910771d` | 2026-12-20 07:10:12 | ESCU lookup (user agent, tool) used by the HTTP RMM user agent detection. |
| `escu_scripting_tools_user_agents.csv` | 80 | 2,045 | `b1d8918a4127e257` | 2026-12-20 07:10:12 | ESCU lookup (tool, user agent pattern) used by the HTTP scripting tool user agent detection. |
| `escu_security_services_lookup.csv` | 126 | 6,307 | `68f52e05f09ca80a` | 2026-12-20 07:10:12 | ESCU lookup (service name, description) used by the detection of attempts to stop a security service. |
| `escu_sslbl_ssl_certificate_blacklist.csv` | 6,795 | 501,306 | `e71d676d91913aef` | 2026-12-22 16:25:23 | ESCU lookup (certificate SHA1, reason) used by the Cisco firewall blacklisted certificate detection. |
| `escu_suspicious_c2_named_pipes.csv` | 62 | 3,494 | `bb684c9aaa8a8925` | 2026-12-20 05:27:38 | ESCU lookup (pipe name pattern, tool) used by the Windows suspicious C2 named pipe detection. |
| `escu_suspicious_c2_user_agents.csv` | 79 | 10,898 | `2384f509ae04ee6e` | 2026-12-20 07:10:12 | ESCU lookup (user agent pattern, tool) used by the HTTP C2 framework user agent detection. |
| `escu_suspicious_named_pipes.csv` | 111 | 9,599 | `03a686a4988ccd56` | 2026-12-20 05:27:38 | ESCU lookup (pipe name pattern, tool, type) used by the Windows Suspicious Named Pipe detection. |
| `escu_suspicious_ports_list.csv` | 86 | 5,053 | `cd8c02403e78d730` | 2026-12-22 16:25:23 | ESCU lookup (port, comment, confidence) used by the Cisco NVM outbound connection to suspicious port detection. |
| `escu_suspicious_rmm_named_pipes.csv` | 57 | 3,862 | `1835c251d0ae4bf7` | 2026-12-20 05:27:38 | ESCU lookup (pipe name pattern, tool) used by the Windows RMM Named Pipe detection. |
| `escu_threat_snort_count.csv` | 14 | 2,618 | `890b47032fff8636` | 2026-12-22 16:25:23 | ESCU lookup (threat, number of Snort signatures) used by the Cisco firewall intrusion-by-threat detection. |
| `escu_typo_squatted_python_packages.csv` | 569 | 58,765 | `3e0100648295721a` | 2026-12-22 16:25:23 | ESCU lookup (look-alike package name, official address) used by the Cisco NVM typosquatted Python package detection. |
| `escu_windows_protocol_handlers.csv` | 205 | 5,143 | `67467e20e340aaf2` | 2026-12-20 07:10:12 | ESCU lookup (protocol handler pattern) used by the Windows Identify Protocol Handlers detection. |
| `escu_windows_suspicious_services.csv` | 84 | 18,095 | `26634839aaf3f2e5` | 2026-12-20 05:27:38 | ESCU lookup (service name, path, tool, severity) used by the suspicious service name detection. |
| `escu_windows_suspicious_tasks.csv` | 128 | 26,359 | `3f230d328d66677b` | 2026-12-20 05:27:38 | ESCU lookup (task name, command, tool, severity) used by the suspicious scheduled task name and command detections. |


### Folder aeternae_threat_hunting/metadata

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `default.meta` | 179 | 11,275 | `a03e60ee610ed055` | 2026-12-20 00:41:04 | Sets who may read and write the app's objects and which of them are shared with other Splunk apps. |


### Folder aeternae_threat_hunting/static

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `appIcon.png` |  | 3,119 | `c51e1251a41d84de` | 2026-12-20 07:10:12 | App icon that Splunk shows for the app; aethbrand checks its hash. |
| `appIconAlt.png` |  | 3,119 | `c51e1251a41d84de` | 2026-12-20 07:10:12 | Alternate app icon for Splunk; its hash is checked by aethbrand. |
| `appIconAlt_2x.png` |  | 11,306 | `dab00ee771ea9921` | 2026-12-20 07:10:12 | High resolution alternate app icon; its hash is checked by aethbrand. |
| `appIcon_2x.png` |  | 11,306 | `dab00ee771ea9921` | 2026-12-20 07:10:12 | High resolution app icon for Splunk; its hash is checked by aethbrand. |
| `appLogo.png` |  | 14,841 | `627285dca62393eb` | 2026-12-20 07:10:12 | App logo that Splunk shows in its bar inside the app; aethbrand checks its hash. |
| `appLogo_2x.png` |  | 52,119 | `3f40412de5d75016` | 2026-12-20 07:10:12 | High resolution app logo for Splunk; its hash is checked by aethbrand. |
| `screenshot.png` |  | 339,951 | `dd3ad10c306b9da2` | 2026-12-20 07:10:12 | Picture of the app for Splunk's app pages and the top of the README; its hash is checked by aethbrand. |


### Folder docs

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `README.md` | 30 | 2,603 | `8dd8bdd7a1574ad5` | 2026-12-24 13:12:12 | The way into the documentation: which book or skill answers which question. |
| `RELEASE-NOTES.md` | 155 | 13,797 | `8fa80b4af791009e` | 2026-12-30 05:10:22 | What changed in the newest build, what was worked on since the last release, what was tested and where, what was not tested, and the files of the release with their checksums. |
| `STORY.md` | 53 | 4,422 | `0e8381f60f33e262` | 2026-12-24 13:12:12 | Who makes the app, which problem it is meant to solve, how it was made, and what is coming as a separate product. |


### Folder docs/pictures

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `demo.gif` |  | 2,607,126 | `6aafa529ebb985d8` | 2026-12-26 17:28:21 | Moving picture of the app for the front page of the repository. |


### Folder licenses

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `Apache-2.0.txt` | 201 | 11,357 | `c71d239df91726fc` | 2026-12-24 06:12:18 | Apache License 2.0 text, covering the parts taken from projects under it, shipped with the app package. |
| `CC-BY-4.0.txt` | 156 | 17,023 | `d557539df68e771c` | 2026-12-24 06:12:18 | Creative Commons Attribution 4.0 text, covering material such as the SwiftOnSecurity Sysmon configuration. |
| `CC0-1.0.txt` | 121 | 7,048 | `a2010f343487d3f7` | 2026-12-24 06:12:18 | Creative Commons CC0 1.0 public domain dedication for third-party material released under it. |
| `DRL-1.1.md` | 17 | 1,896 | `d5f4c36a0528e01c` | 2026-12-24 06:12:18 | Detection Rule License 1.1 text, covering the Sigma detection rules the app converts. |
| `MIT-Microsoft-Azure-Sentinel.txt` | 21 | 1,162 | `27ebda9d51f0a56b` | 2026-12-24 06:12:18 | MIT licence of Microsoft's Azure Sentinel rules, from which the sentinel_cloud pack is converted. |
| `MIT-six.txt` | 20 | 1,175 | `e265c6b8d0c2a112` | 2026-12-24 06:12:18 | MIT licence of the six library bundled inside the Splunk SDK. |
| `MIT-sysmon-modular.txt` | 9 | 1,174 | `861e4ff15e59d66f` | 2026-12-24 06:12:18 | MIT licence of sysmon-modular, the source of the fuller Sysmon configuration. |
| `MITRE-ATTACK.txt` | 20 | 1,354 | `738144f7fb054722` | 2026-12-24 06:12:18 | MITRE's licence for the ATT&CK names and technique data the app uses. |
| `NOTICE-MITRE-CAR.txt` | 18 | 751 | `a6ee559435b776c8` | 2026-12-24 06:12:18 | MITRE's Apache 2.0 notice for the Cyber Analytics Repository analytics in the mitre_car pack. |


### Folder packs

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `mitre_car.aethpack.json` | 620 | 57,068 | `55587e0dcbb2ee45` | 2026-12-22 16:25:23 | Source copy of the MITRE Cyber Analytics Repository pack that is copied into the app's pack shelf. |
| `okta_customer.aethpack.json` | 706 | 52,768 | `de7f8258233355c9` | 2026-12-22 16:25:23 | Source copy of the pack converted from Okta's customer detections, copied into the app's pack shelf. |
| `panther_analysis.aethpack.json` | 23,055 | 767,769 | `2406c75e6c21b7b3` | 2026-12-22 17:21:49 | Source copy of the pack rewritten from Panther's rules, copied into the app's pack shelf. |
| `sentinel_cloud.aethpack.json` | 483 | 79,973 | `80e5569689397868` | 2026-12-22 17:21:49 | Source copy of the pack converted from Microsoft Sentinel cloud rules, copied into the app's pack shelf. |


### Folder pipeline

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `.gitignore` | 4 | 38 | `c0a5c85b971b5847` | 2026-12-20 04:22:26 | Keeps the pipeline's local settings, state folder and Python caches out of the repository. |
| `ASTRA_GPT_INSTRUCTIONS.md` | 17 | 1,491 | `7b5c9c337915e632` | 2026-12-20 04:22:26 | Instructions to paste into a GPT so that it works on task bundles exported by the pipeline. |
| `README.md` | 100 | 7,553 | `d6710356ba4016b0` | 2026-12-20 04:22:26 | Explains to developers how the pipeline turns open rule sets and Aeternae's rules into validated detections. |
| `RULE_WRITING.md` | 90 | 10,540 | `cbb9335442fa3065` | 2026-12-20 07:10:12 | Guide for writing Aeternae's original detections as Sigma YAML with unit tests. |
| `config.example.toml` | 81 | 6,063 | `544d99ec333564eb` | 2026-12-20 04:22:26 | Example pipeline settings that a developer copies to config.toml; keys come from environment variables. |
| `requirements.txt` | 37 | 4,441 | `84452093a3f174d3` | 2026-12-20 04:22:26 | Python packages the pipeline needs: pySigma, its Splunk backend and PyYAML. |


### Folder pipeline/aeth_pipeline

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `__init__.py` | 34 | 4,387 | `08da02589df89d89` | 2026-12-20 04:22:26 | Empty file that makes aeth_pipeline a Python package. |
| `__main__.py` | 503 | 30,007 | `5f89ed1944daa988` | 2026-12-20 04:22:26 | Command line of the detection pipeline: fetch, convert, validate, build, package, split, release, pack and related commands. |
| `build.py` | 720 | 44,103 | `2f456e3f3c5085fd` | 2026-12-20 04:22:26 | Writes the app's generated parts: detection catalogue, macros, detection pack searches and lookups. |
| `escu_import.py` | 493 | 31,409 | `0421d6d7257e1497` | 2026-12-20 04:22:26 | Imports Splunk Security Content detections and renames their macros to aeth_escu names. |
| `lint.py` | 139 | 8,691 | `be82a1880d5d01c7` | 2026-12-20 07:10:12 | Checks and unit-tests the original rules before they are converted. |
| `llm.py` | 147 | 8,999 | `40bc7464af00190a` | 2026-12-20 04:22:26 | Chat client for the optional model providers; keys come from environment variables. |
| `logsources.py` | 330 | 27,490 | `9f03f1a4f21936e3` | 2026-12-20 04:22:26 | Table of log source macros and field renames that lets converted detections run in any environment. |
| `package.py` | 434 | 32,926 | `9912d238cc9a880b` | 2026-12-24 06:12:18 | Makes the installable .tgz of the app with notices and licences, reproducibly, names the file of detections that belongs to it, and cuts out the smaller packages of a release. |
| `packs.py` | 455 | 26,930 | `472c17dd68d336dd` | 2026-12-22 16:25:23 | Checks detection pack files and converts Sigma, Okta and other rule folders into packs. |
| `profiles.py` | 170 | 12,648 | `6199337721f72ecd` | 2026-12-20 12:15:24 | Maps field names seen in real data to the names detections filter on, with a model's help. |
| `replay.py` | 260 | 15,106 | `b33956b59e85309d` | 2026-12-22 05:24:08 | Plans a comparison of changed detections before and after, which the aethreplay command then runs. |
| `schema.py` | 103 | 8,833 | `eaed754497d3ba9a` | 2026-12-20 07:10:12 | Lists the field names a rule may use for each log source; lint and conversion rely on it. |
| `sigma_convert.py` | 204 | 12,878 | `b1840fd334a2b510` | 2026-12-20 04:22:26 | Converts SigmaHQ and original Sigma rules into SPL over the log source macros. |
| `sigma_eval.py` | 118 | 7,705 | `a5bf58aca4cdb893` | 2026-12-20 07:10:12 | Small offline Sigma matcher that unit-tests rules against sample events without Splunk. |
| `splunk.py` | 136 | 10,407 | `750c96f1c3a27934` | 2026-12-20 04:22:26 | Splunk REST client with token authentication that the pipeline uses to validate searches. |
| `tenancy.py` | 673 | 30,443 | `97e79c20811b5848` | 2026-12-20 23:41:48 | Rewrites detection searches so that every result row keeps its client. |
| `texts.py` | 189 | 10,984 | `709cf8796d38a306` | 2026-12-24 06:06:24 | Keeps detection descriptions and false-positive notes whole, cutting only runaway texts at sentence ends. |
| `worker.py` | 278 | 18,906 | `9a7810ae8914b5ed` | 2026-12-20 04:22:26 | Resumable queue of model jobs whose answers are accepted only after the same checks as imported rules. |


### Folder pipeline/tools/astra_packs

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `vendor_case.py` | 107 | 8,562 | `668e612c66420987` | 2026-12-23 19:52:50 | Restores the vendor's capitalisation of field names in converted Panther rules and their tests. |


### Folder pipeline/tools/attack_data

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `README.md` | 13 | 1,109 | `8495906fa8862423` | 2026-12-20 10:19:33 | Explains how developers build the attack_data test bed of real events. |
| `build_manifest.py` | 61 | 5,729 | `f30287d6eb98d1f3` | 2026-12-20 10:19:33 | Lists the attack_data files that have a sourcetype, with size and source, as a manifest. |
| `fetch_attack_data.py` | 73 | 6,426 | `aeba84aade3a5c9a` | 2026-12-20 10:19:33 | Downloads the attack_data files in the manifest, resuming where it stopped. |


### Folder pipeline/tools

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `browser_validate.js` | 147 | 13,986 | `ed9e9056af230153` | 2026-12-20 07:10:12 | Validator pasted into the browser console that checks converted detections when port 8089 is unreachable. |


### Folder sysmon

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `README.md` | 29 | 2,294 | `8ab13c7c66a52815` | 2026-12-24 06:12:18 | Tells users how the scripts here install Sysmon with a configuration that fits the Windows detections. |
| `install-sysmon.cmd` | 37 | 4,792 | `9c7a6c83e825d5eb` | 2026-12-24 06:12:18 | Asks for administrator rights and runs install-sysmon.ps1. |
| `install-sysmon.ps1` | 91 | 8,477 | `9d805dfeb6c44155` | 2026-12-24 06:12:18 | Installs Sysmon with the SwiftOnSecurity configuration and turns on the Task Scheduler log. |
| `sysmonconfig-export.xml` | 1,200 | 123,257 | `055febc600e6d744` | 2026-12-24 06:12:18 | SwiftOnSecurity Sysmon configuration (CC BY 4.0) that install-sysmon.ps1 applies. |
| `sysmonconfig-modular.xml` | 4,249 | 360,048 | `64bec37ba849c5f2` | 2026-12-24 06:12:18 | sysmon-modular configuration by Olaf Hartong that the upgrade script switches Sysmon to. |
| `upgrade-sysmon-config.cmd` | 37 | 4,828 | `64492a110b3926be` | 2026-12-24 06:12:18 | Asks for administrator rights and runs upgrade-sysmon-config.ps1. |
| `upgrade-sysmon-config.ps1` | 82 | 8,013 | `4ae174e33c08d3c1` | 2026-12-24 06:12:18 | Switches an installed Sysmon to the fuller sysmon-modular configuration and keeps the old one. |


### Folder tests

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `run_all.sh` | 85 | 8,637 | `a13896117a27b1a2` | 2026-12-20 18:06:55 | Runs every offline check (Python tests, page logic, pages on a failing Splunk, syntax and view XML) for developers and CI. |
| `splunk_parser_9_0_0.json` | 270 | 7,399 | `cdb1ba6397ca0ef5` | 2026-12-24 09:37:35 | What the search parser of Splunk 9.0.0 answered for 19 searches, recorded for the test of the AI's search tool. |
| `test_0106.py` | 73 | 8,419 | `d74b865ddb1af485` | 2026-12-21 20:44:32 | Static checks that hold on to page code and configuration fixes made in 0.10.6. |
| `test_0113.py` | 106 | 8,190 | `39d01b8d4fac2c72` | 2026-12-22 04:16:47 | Regression tests for the hand fixes of 0.10.13. |
| `test_0114.py` | 246 | 20,998 | `fb4ce2e8b6651ac3` | 2026-12-22 05:24:08 | Regression tests for the decisions of 0.10.14 and the command side of the gate. |
| `test_access.py` | 521 | 50,383 | `e86bde2cf0223292` | 2026-12-21 06:37:22 | Tests aeth_access.py: a caller's clients, admin keys for analysts, the audit outbox and aethai's use of them. |
| `test_ai.py` | 418 | 38,895 | `271c0da5bf1d572b` | 2026-12-20 09:29:35 | Offline tests of the aethai command and the burnout-mode limits. |
| `test_backup.py` | 182 | 16,980 | `3537e49d22a8e2a5` | 2026-12-21 20:44:32 | Tests the aethbackup command: what is written, kept, restored and purged. |
| `test_check_app.py` | 225 | 20,418 | `8c9828fac8365fb3` | 2026-12-27 20:35:31 | Tests the app checker: stanzas and keys that stand twice, Python versions, the lists of roles in the permissions, REST names in savedsearches.conf and the file that names the detections. |
| `test_data.py` | 607 | 48,672 | `245a098e162d9333` | 2026-12-21 06:37:22 | Tests the attack_data test bed installer: its limits, the notes beside the files, and one batch at a time. |
| `test_detections.py` | 387 | 42,313 | `6beabd19add69ccf` | 2026-12-27 23:07:39 | Tests aethdetections: download, checks against damaged and hostile files, writing all or nothing, the lock and the leftovers of a killed install. |
| `test_discover.js` | 1,886 | 235,965 | `695ec624ae117175` | 2026-12-20 09:29:35 | Tests with Node the data discovery matching of the Setup page script. |
| `test_first_install.js` | 425 | 62,650 | `d714c008b2dac566` | 2026-12-29 05:47:21 | Tests with Node the first minutes of a first install in Setup: a pack whose replacement is cut off by closing the page, a log source that could not be switched on, "Finish setup" pressed while Setup is at work, writes for the CIM add-on that Splunk refuses, and an answer that is not JSON. Runs the whole of `aeth_packs.js` and `setup_token.js` in the stand-ins of `test_packs_failures.js` and `test_setup_failures.js`. |
| `test_fixpass.py` | 715 | 63,596 | `943710ce3c2fda4e` | 2026-12-21 02:56:32 | Regression tests for defects fixed in the queue action, AI and Hudson Rock commands. |
| `test_gate.py` | 373 | 37,176 | `5c004706a96495f5` | 2026-12-22 05:24:08 | Tests who gets which records from the gate, against a stand-in Splunk. |
| `test_governor.py` | 73 | 7,526 | `3c7db9f6577aec43` | 2026-12-20 09:29:35 | Tests the noise governor and mutes of the queue action. |
| `test_hudson.py` | 71 | 7,070 | `be8e643e9464bf64` | 2026-12-20 17:04:12 | Tests the Hudson Rock command's handling of records. |
| `test_jobboard.py` | 174 | 18,705 | `726939f94bb8e674` | 2026-12-24 09:37:35 | Runs job board tasks from the board to the result against stand-ins for each AI provider and for Splunk: done, waiting, declined, stopped, another model. |
| `test_licence.py` | 158 | 19,280 | `a7e1345f391e748d` | 2026-12-24 11:53:52 | Checks the licence guard: the original licence text, the notice and the rules in every file, a second stamping changes nothing, and what the installed app says when the licence or a notice is missing. |
| `test_okta.py` | 166 | 14,881 | `27a07307959ec0c8` | 2026-12-22 17:50:23 | Tests the Okta collector's address check, paging and handling of Okta's answers. |
| `test_optimize.py` | 652 | 73,747 | `442e5d0c63931f0f` | 2026-12-24 06:24:50 | Tests the Optimizer command's measurements, filters and undo against a made-up day of logs. |
| `test_optimize_ui.js` | 168 | 22,540 | `cebecd84824e166a` | 2026-12-24 06:11:30 | Tests the Optimizer page script with Node. |
| `test_osint.py` | 269 | 18,405 | `87c949509102feca` | 2026-12-29 02:34:13 | Tests the threat-list input: its three lookup files are made when they are missing, also when no list can be reached, and a table with rows is never replaced by an empty one. And the wait after a first install: the status of a list is written only when a stand-in for Splunk says that its index is open, the list is fetched and written once, a refusal or no answer ends the wait, and an answer that never ends does not hold the input. |
| `test_packs.py` | 198 | 22,543 | `53cb49643f3ab346` | 2026-12-21 01:24:36 | Tests the offline pack checker and the converters in packs.py. |
| `test_packs_failures.js` | 357 | 59,866 | `349f80423a026814` | 2026-12-28 00:10:59 | Tests with Node the pack section of Setup while Splunk is starting, refuses, does not answer or gives something else than asked. |
| `test_pages_failures.js` | 329 | 48,793 | `813a9e58d556023b` | 2026-12-28 00:13:04 | Tests with Node the triage, job board, Tuning and Optimizer pages and the AI box while Splunk cannot answer. |
| `test_pipeline.py` | 189 | 18,122 | `683090f905b0abb1` | 2026-12-20 07:10:12 | Offline tests of the pipeline's conversion and gating code. |
| `test_python_versions.py` | 135 | 12,310 | `d386724e7e768f2e` | 2026-12-24 06:10:20 | Checks that the app's commands run on the Python versions supported Splunk releases bring. |
| `test_queue.py` | 121 | 13,339 | `c389042c4d277aff` | 2026-12-20 04:01:34 | Tests the queue alert action against a fake splunkd. |
| `test_queue_hold.py` | 971 | 97,346 | `210179f7c4f2ff3b` | 2026-12-28 14:37:40 | Tests the alert action's holding of rows: a store that is away, comes back, loses an answer or dies half way, clients that were changed, damaged results, two runs at once, the locks and the limits. |
| `test_replay.py` | 115 | 12,099 | `4782ea33895a102b` | 2026-12-22 05:24:08 | Tests the replay plan and the aethreplay command. |
| `test_setup_failures.js` | 644 | 112,327 | `34347fedc5c27da1` | 2026-12-28 00:19:24 | Tests with Node the forms of Setup while Splunk cannot answer: fields stay shut, nothing is written, Read again works. |
| `test_tenancy.py` | 410 | 35,885 | `10db789ea50c776b` | 2026-12-20 23:41:48 | Tests the client-preserving rewrite of detection searches and the pack builder. |
| `test_tenancy_policy.py` | 437 | 41,277 | `c2e791c251d9102d` | 2026-12-21 00:24:15 | Tests per-client tuning, mutes, switched-off detections and client lifecycle in the queue action. |
| `test_tenancy_queue.py` | 483 | 46,648 | `e8dc38e8dd6a6912` | 2026-12-20 23:41:48 | Tests client resolution and per-client alert splitting in the queue action. |
| `test_tenancy_services.py` | 882 | 88,282 | `a5d63f241edc1002` | 2026-12-21 00:24:15 | Tests per-client tickets, Hudson Rock records and AI shares. |
| `test_tenancy_volume.py` | 704 | 63,799 | `f04fa07cdcbc88b0` | 2026-12-21 01:24:36 | Tests the queue action at high volume: no caps, batched saves and fallbacks. |
| `test_texts.py` | 99 | 9,605 | `0701f56717d983cb` | 2026-12-24 06:06:24 | Tests that descriptions and false-positive notes reach the app whole. |
| `test_ticket.py` | 317 | 30,792 | `26d063d19eaf6b1b` | 2026-12-20 07:58:39 | Offline tests of the ticket escalation command. |
| `test_ticket_systems.py` | 198 | 15,217 | `6ee84914245f7f59` | 2026-12-22 09:12:47 | Checks the shipped ticket system descriptions and the generic provider that carries them out. |
| `test_tuning.py` | 56 | 6,087 | `f33e584f72da0ff5` | 2026-12-20 17:45:07 | Tests that tuning exclusions apply as intended in the queue action. |
| `test_views.py` | 204 | 18,904 | `c8dea4a39b281439` | 2026-12-24 06:26:34 | Checks the dashboards' promises to readers, such as column names, time format and captions. |
| `test_worker.py` | 98 | 9,436 | `8d40b8313f431c7c` | 2026-12-20 04:22:26 | Tests the pipeline's model job queue with a fake Splunk. |


### Folder tools

| File | Lines | Bytes | SHA-256 | First saved (UTC) | What it is for |
|---|---|---|---|---|---|
| `check_app.py` | 344 | 26,411 | `dd0be49e90a89700` | 2026-12-24 06:14:59 | Checks the app folder or package offline against AppInspect-like rules; developers and CI run it. |


### Folder pipeline/rules/aeth: the 446 detections of our own

| File | Lines | Bytes | SHA-256 | First saved (UTC) | Detection (severity) |
|---|---|---|---|---|---|
| `_example/proc_creation_certutil_urlcache_split_flags.yml` | 68 | 5,207 | `356d1fe4e32e21f8` | 2026-12-20 07:10:12 | Certutil Download With Split Or Renamed Flags (high) |
| `persistence_privesc/create_stream_hash_script_named_alternate_data_stream.yml` | 67 | 5,743 | `72719199579946a7` | 2026-12-20 11:36:06 | Alternate Data Stream Named Like A Script Or Program (high) |
| `persistence_privesc/create_stream_hash_stream_attached_to_system_directory.yml` | 78 | 5,833 | `a3c986538ed1298f` | 2026-12-20 11:36:06 | Alternate Data Stream Attached To A System Or Shared Directory (high) |
| `persistence_privesc/create_stream_hash_stream_contents_hold_script_commands.yml` | 90 | 6,430 | `dd04c69b70331488` | 2026-12-20 11:36:06 | Alternate Data Stream Contents Hold Script Or Download Commands (high) |
| `persistence_privesc/create_stream_hash_stream_written_by_copy_or_unpack_lolbin.yml` | 77 | 5,817 | `f193a45e7e8eec52` | 2026-12-20 11:36:06 | Alternate Data Stream Written By A Built-In Copy Or Unpack Utility (high) |
| `persistence_privesc/create_stream_hash_zone_identifier_rewritten_to_trusted_zone.yml` | 81 | 6,178 | `3e983ff7d3fc32c3` | 2026-12-20 11:36:06 | Zone Identifier Stream Rewritten To A Trusted Zone By A Script Tool (high) |
| `persistence_privesc/file_delete_scheduled_task_definition_removed_by_unusual_process.yml` | 76 | 5,649 | `4abd2e0241ea6462` | 2026-12-20 11:36:06 | Scheduled Task Definition File Deleted By A Process Other Than The Scheduler (medium) |
| `persistence_privesc/file_delete_zone_identifier_removed_from_executable_by_script_tool.yml` | 101 | 6,467 | `539e4eb950bd843d` | 2026-12-20 11:36:06 | Internet Zone Marker Removed From An Executable Or Macro File By A Script Tool (medium) |
| `persistence_privesc/file_event_accessibility_binary_overwritten.yml` | 76 | 5,656 | `199705c5740aa910` | 2026-12-20 11:36:06 | Accessibility Program In System32 Overwritten Outside Windows Servicing (high) |
| `persistence_privesc/file_event_amsi_dll_created_outside_system_folders.yml` | 78 | 5,857 | `9df9e9cbfed79623` | 2026-12-20 11:36:06 | File Named Amsi.dll Created Outside The Windows System Folders (high) |
| `persistence_privesc/file_event_defender_sideload_dll_name_outside_defender_folders.yml` | 83 | 5,833 | `831cf4a9815ea784` | 2026-12-20 11:36:06 | Defender Client DLL Name Written Outside The Defender Folders (high) |
| `persistence_privesc/file_event_dll_dropped_in_user_windowsapps_path_folder.yml` | 65 | 5,295 | `8ac380091a8ef411` | 2026-12-20 11:36:06 | DLL Dropped Into The Per-User WindowsApps PATH Folder (high) |
| `persistence_privesc/file_event_dll_planted_in_windows_root_for_explorer_hijack.yml` | 84 | 5,748 | `6ce912829565f32e` | 2026-12-20 11:36:06 | System DLL Name Dropped Into The Windows Root Folder (high) |
| `persistence_privesc/file_event_driver_file_written_by_script_host_or_download_tool.yml` | 78 | 5,541 | `a6f6f5c51332ae2f` | 2026-12-20 11:36:06 | Kernel Driver File Written By A Script Host Or Download Utility (medium) |
| `persistence_privesc/file_event_iis_inetsrv_dll_dropped_by_unusual_process.yml` | 69 | 5,292 | `4296925065364c8a` | 2026-12-20 11:36:06 | DLL Written To The IIS Server Folder Outside Servicing Or MSI (high) |
| `persistence_privesc/file_event_known_sideload_dll_name_in_user_writable_folder.yml` | 104 | 6,618 | `3c9be7aedfa2cab9` | 2026-12-20 11:36:06 | Frequently Sideloaded Vendor DLL Name Created In A User Writable Folder (high) |
| `persistence_privesc/file_event_local_group_policy_registry_pol_written_by_unusual_process.yml` | 70 | 5,513 | `cd84d57f4e00bedb` | 2026-12-20 11:36:06 | Local Group Policy Registry.pol Written By An Unusual Process (medium) |
| `persistence_privesc/file_event_local_group_policy_script_folder_write.yml` | 73 | 5,690 | `0c92d60440a1d0e9` | 2026-12-20 11:36:06 | File Written To Local Group Policy Script Folders Outside The Policy Editor (medium) |
| `persistence_privesc/file_event_mandatory_profile_ntuser_man_created.yml` | 69 | 5,145 | `bc34de554e941052` | 2026-12-20 11:36:06 | Mandatory Profile Hive NTUSER.MAN Created In A Local User Profile (high) |
| `persistence_privesc/file_event_office_global_template_written_by_non_office_process.yml` | 76 | 5,725 | `67c51420390e288c` | 2026-12-20 11:36:06 | Office Global Template Replaced By A Non-Office Process (medium) |
| `persistence_privesc/file_event_openssh_authorized_keys_written.yml` | 68 | 5,253 | `9c9924c64c2ee0b0` | 2026-12-20 11:36:06 | OpenSSH Authorized Keys File Created Or Replaced On Windows (medium) |
| `persistence_privesc/file_event_phantom_system_dll_planted_for_service_hijack.yml` | 77 | 5,700 | `9cb9b47d1873101c` | 2026-12-20 11:36:06 | Missing System DLL Name Planted For Service Or Shell Hijack (high) |
| `persistence_privesc/file_event_pinned_or_browser_shortcut_rewritten_by_script_host.yml` | 84 | 6,120 | `c16164dde2f8ea30` | 2026-12-20 11:36:06 | Pinned Or Browser Shortcut Rewritten By A Script Host (medium) |
| `persistence_privesc/file_event_print_processor_dll_dropped_by_unusual_process.yml` | 72 | 5,374 | `b1a4124a6dd8f4e1` | 2026-12-20 11:36:06 | DLL Written To The Print Processor Folder By A Non-Spooler Process (medium) |
| `persistence_privesc/file_event_proxy_execution_binary_drops_executable.yml` | 89 | 5,979 | `ac721f4c50c0c012` | 2026-12-20 11:36:06 | Proxy Execution Binary Writes An Executable To A User Writable Folder (medium) |
| `persistence_privesc/file_event_system_dll_name_created_in_user_writable_folder.yml` | 118 | 6,942 | `152d83d4c4a3c4ce` | 2026-12-20 11:36:06 | Non-Redistributable System DLL Name Created In A User Writable Folder (medium) |
| `persistence_privesc/registry_delete_lsa_runasppl_removed.yml` | 69 | 5,185 | `801a8ead7c1be817` | 2026-12-20 07:10:12 | LSA Protected Process Light Value Deleted (high) |
| `persistence_privesc/registry_delete_winevt_security_publisher_or_channel_removed.yml` | 95 | 6,949 | `2a2263f313302e3d` | 2026-12-20 07:10:12 | Event Log Publisher Or Channel Of A Security Data Source Deleted (high) |
| `persistence_privesc/registry_event_powershell_lockdown_policy_value_weakened.yml` | 74 | 5,688 | `5755349f0abfca0a` | 2026-12-20 11:36:06 | PowerShell Lockdown Policy Registry Value Weakened Or Deleted (high) |
| `persistence_privesc/registry_set_active_setup_stubpath_suspicious_command.yml` | 92 | 6,543 | `cc9b24df7028f1b9` | 2026-12-20 07:10:12 | Active Setup StubPath Runs A Script Host Or User Writable Binary (high) |
| `persistence_privesc/registry_set_alwaysinstallelevated_enabled.yml` | 71 | 5,454 | `9432b6aad6480066` | 2026-12-20 07:10:12 | AlwaysInstallElevated Policy Enabled (high) |
| `persistence_privesc/registry_set_appinit_dlls_loading_enabled.yml` | 82 | 6,121 | `c90d2ab27b6ea90f` | 2026-12-20 07:10:12 | AppInit DLL Loading Enabled Or Signature Requirement Removed (medium) |
| `persistence_privesc/registry_set_com_hijack_hkcu_inproc_untrusted_path.yml` | 83 | 6,181 | `5436b12ca581519b` | 2026-12-20 07:10:12 | Per-User COM InprocServer32 Registered From A Temp Or Public Folder (high) |
| `persistence_privesc/registry_set_com_hijack_hkcu_localserver_lolbin.yml` | 87 | 6,376 | `65ca780c1b895076` | 2026-12-20 07:10:12 | Per-User COM LocalServer32 Runs A Script Host Or Proxy Binary (high) |
| `persistence_privesc/registry_set_com_hijack_hkcu_shell_autoload_clsid.yml` | 77 | 6,345 | `ca4d24c9265dce4f` | 2026-12-20 07:10:12 | User Hive Override Of A System CLSID Loaded By Explorer Or Logon Tasks (high) |
| `persistence_privesc/registry_set_control_panel_cpl_untrusted_path.yml` | 81 | 6,089 | `b625190384be2bd4` | 2026-12-20 07:10:12 | Control Panel Item Registered From A Non-Standard Folder (high) |
| `persistence_privesc/registry_set_defender_asr_rules_disabled.yml` | 79 | 6,138 | `78bb9751e0848f5c` | 2026-12-20 07:10:12 | Defender Attack Surface Reduction Rules Switched Off (high) |
| `persistence_privesc/registry_set_display_calibrator_hijack.yml` | 74 | 5,624 | `6ba9231b795ac70f` | 2026-12-20 07:10:12 | Display Calibrator Command Replaced (high) |
| `persistence_privesc/registry_set_driver_service_imagepath_user_writable.yml` | 92 | 6,479 | `6a65897b505e063e` | 2026-12-20 11:36:06 | Driver Service ImagePath Value Points Into A User Writable Folder (medium) |
| `persistence_privesc/registry_set_env_runtime_startup_hook_untrusted_path.yml` | 96 | 6,640 | `9d6cf4a2a84de409` | 2026-12-20 11:36:06 | Runtime Startup Hook Environment Variable Loads Code From A User Writable Path (medium) |
| `persistence_privesc/registry_set_eventlog_maxsize_shrunk_below_one_megabyte.yml` | 84 | 6,285 | `f38f770e50fdd321` | 2026-12-20 11:36:06 | Security Relevant Event Log Size Limit Shrunk Below One Megabyte (high) |
| `persistence_privesc/registry_set_excludefromknowndlls_modified.yml` | 76 | 5,608 | `79db20723e8a3ef1` | 2026-12-20 07:10:12 | ExcludeFromKnownDlls List Modified (high) |
| `persistence_privesc/registry_set_file_type_open_command_hijack_interpreter.yml` | 94 | 6,332 | `9d97ca867800440c` | 2026-12-20 11:36:06 | Text, Batch Or Registry File Open Command Replaced With An Interpreter (high) |
| `persistence_privesc/registry_set_ifeo_debugger_blocks_security_tool.yml` | 114 | 7,286 | `30e0792d009ead09` | 2026-12-20 07:10:12 | IFEO Debugger Set On A Security Or Diagnostic Tool (high) |
| `persistence_privesc/registry_set_ifeo_debugger_interpreter_or_user_path.yml` | 96 | 6,730 | `885290f2ee841ee6` | 2026-12-20 07:10:12 | IFEO Debugger Points To An Interpreter Or A User Writable Path (high) |
| `persistence_privesc/registry_set_ifeo_verifier_dll_injection.yml` | 78 | 5,849 | `fb6af75866a82bf9` | 2026-12-20 07:10:12 | Application Verifier Provider DLL Registered For A Process (high) |
| `persistence_privesc/registry_set_kerberos_allowtgtsessionkey_enabled.yml` | 71 | 5,474 | `2fe29d819a201cea` | 2026-12-20 07:10:12 | Kerberos TGT Session Key Export Enabled (medium) |
| `persistence_privesc/registry_set_lsa_runasppl_disabled.yml` | 78 | 5,615 | `3798087dbebcf16c` | 2026-12-20 07:10:12 | LSA Protected Process Light Turned Off In The Registry (high) |
| `persistence_privesc/registry_set_office_startup_or_template_path_redirected.yml` | 97 | 6,646 | `f8ad0218993e3a58` | 2026-12-20 11:36:06 | Office Startup Or Template Folder Redirected To An Untrusted Location (medium) |
| `persistence_privesc/registry_set_point_and_print_restrictions_weakened.yml` | 80 | 6,012 | `315205c85cee2f92` | 2026-12-20 07:10:12 | Point And Print Driver Installation Restrictions Weakened (medium) |
| `persistence_privesc/registry_set_portproxy_admin_port_or_ipv6_forward.yml` | 87 | 5,980 | `bbe2a4ce3aa0d309` | 2026-12-20 11:36:06 | Port Proxy Forwards To A Remote Administration Port Or Uses An IPv6 Mode (high) |
| `persistence_privesc/registry_set_print_port_named_as_executable_file.yml` | 80 | 5,674 | `297d951076527ccc` | 2026-12-20 07:10:12 | Printer Port Created With An Executable File Path As Its Name (high) |
| `persistence_privesc/registry_set_print_processor_driver_unusual.yml` | 91 | 6,386 | `c585e02c50d3e612` | 2026-12-20 07:10:12 | Print Processor DLL Registered Outside The Spooler Or With A Path (medium) |
| `persistence_privesc/registry_set_printer_copyfiles_module_dll.yml` | 77 | 5,747 | `81856b45d11c917f` | 2026-12-20 07:10:12 | Printer CopyFiles Module Set To A Non-Default DLL (high) |
| `persistence_privesc/registry_set_process_cmdline_auditing_disabled.yml` | 70 | 5,482 | `43349e9d7d2aa00c` | 2026-12-20 07:10:12 | Command Line Capture In Process Creation Auditing Disabled (high) |
| `persistence_privesc/registry_set_rdp_additional_listener_port.yml` | 78 | 5,890 | `298010aee01e3895` | 2026-12-20 11:36:06 | Additional Remote Desktop Listener Configured Beside RDP-Tcp (high) |
| `persistence_privesc/registry_set_rdp_client_addin_dll_untrusted_path.yml` | 81 | 6,063 | `77ecbf5d61debb25` | 2026-12-20 11:36:06 | Remote Desktop Client Add-In DLL Registered From A Non-Standard Folder (high) |
| `persistence_privesc/registry_set_remote_uac_token_filter_disabled.yml` | 73 | 5,619 | `e9587801e98c662a` | 2026-12-20 07:10:12 | Remote UAC Filtering Disabled For Local Accounts (medium) |
| `persistence_privesc/registry_set_sam_user_record_written_outside_lsass.yml` | 79 | 5,627 | `a7a49e9b3f9e4db0` | 2026-12-20 11:36:06 | SAM User Account Record Written By A Process Other Than LSASS (high) |
| `persistence_privesc/registry_set_security_or_logging_service_start_disabled.yml` | 114 | 7,277 | `81ec261258de16ba` | 2026-12-20 07:10:12 | Security Or Logging Service Disabled Through Its Start Value (high) |
| `persistence_privesc/registry_set_service_failure_command_configured.yml` | 75 | 5,579 | `665bea7b9bf3d386` | 2026-12-20 07:10:12 | Service Failure Recovery Command Configured (medium) |
| `persistence_privesc/registry_set_service_imagepath_direct_write_by_script_tool.yml` | 85 | 5,989 | `451c2097ecfb48e0` | 2026-12-20 07:10:12 | Service ImagePath Written Directly By A Registry Or Script Tool (medium) |
| `persistence_privesc/registry_set_service_performance_library_hijack.yml` | 84 | 6,083 | `2e1c1f744e6f2354` | 2026-12-20 07:10:12 | Service Performance Counter Library Points To An Untrusted DLL (high) |
| `persistence_privesc/registry_set_smartscreen_disabled.yml` | 91 | 6,386 | `1f63848db962557e` | 2026-12-20 07:10:12 | SmartScreen Reputation Checks Disabled In The Registry (medium) |
| `persistence_privesc/registry_set_srp_rule_blocks_security_product.yml` | 98 | 6,474 | `adebe053e1d5d8c4` | 2026-12-20 07:10:12 | Software Restriction Policy Path Rule Targets A Security Product (high) |
| `persistence_privesc/registry_set_svchost_group_modified_by_unusual_process.yml` | 84 | 6,118 | `6e3ba3b5e7efa93f` | 2026-12-20 07:10:12 | Svchost Service Group List Changed By A Non-System Process (medium) |
| `persistence_privesc/registry_set_system_path_prepended_user_writable_dir.yml` | 82 | 6,243 | `ebf2c9ef091e3b64` | 2026-12-20 11:36:06 | Machine PATH Variable Now Begins With A User Writable Folder (medium) |
| `persistence_privesc/registry_set_winlogon_autologon_password_stored.yml` | 80 | 5,830 | `d2647b3dc865a4e6` | 2026-12-20 07:10:12 | Cleartext Autologon Password Written To Winlogon (medium) |
| `persistence_privesc/registry_set_winlogon_shell_userinit_extra_program.yml` | 94 | 6,638 | `cc2067038a47a8d2` | 2026-12-20 07:10:12 | Winlogon Shell Or Userinit Value Launches An Extra Program (high) |
| `persistence_privesc/wmi_event_binding_to_command_or_script_consumer.yml` | 79 | 5,706 | `7388db31eded4206` | 2026-12-20 11:36:06 | WMI Subscription Bound To A Command Line Or Script Consumer (high) |
| `persistence_privesc/wmi_event_consumer_command_runs_lolbin_or_user_path.yml` | 112 | 6,529 | `76e0f376f066ec87` | 2026-12-20 11:36:06 | WMI Event Consumer Command Starts A Proxy Binary Or A User Writable File (high) |
| `persistence_privesc/wmi_event_consumer_loads_payload_from_wmi_class_property.yml` | 96 | 6,328 | `7104a4050a00bde0` | 2026-12-20 11:36:06 | WMI Event Consumer Reads Its Payload From A WMI Class Property (high) |
| `persistence_privesc/wmi_event_filter_system_uptime_trigger.yml` | 82 | 6,035 | `7904af72a950a14d` | 2026-12-20 11:36:06 | WMI Event Filter Fires On A System Uptime Window After Boot (high) |
| `persistence_privesc/wmi_event_filter_triggers_on_event_log_record.yml` | 80 | 5,871 | `f050cd9435e582d6` | 2026-12-20 11:36:06 | WMI Event Filter Triggers On Windows Event Log Records (high) |
| `persistence_privesc/wmi_event_filter_triggers_on_process_start_logon_or_volume.yml` | 89 | 6,073 | `01f292eed52517bf` | 2026-12-20 11:36:06 | WMI Event Filter Triggers On Process Start, Logon Or Volume Arrival (medium) |
| `persistence_privesc/wmi_event_script_consumer_with_object_instantiation.yml` | 95 | 6,077 | `bdb87440886bdbc6` | 2026-12-20 11:36:06 | WMI Script Consumer Text Creates COM Objects Or Evaluates Code (high) |
| `powershell/ps_module_add_type_bound_source_memory_execution_apis.yml` | 121 | 8,624 | `d20daad34c8167a5` | 2026-12-20 11:36:06 | Add-Type Compiled Source Declares Memory Allocation And Code Start APIs - Module Log (high) |
| `powershell/ps_module_defender_exclusion_bound_risky_value.yml` | 126 | 8,033 | `6c791b1eaec19209` | 2026-12-20 11:36:06 | Defender Exclusion Bound To A Drive Root, User-Writable Path Or Script Host - Module Log (high) |
| `powershell/ps_module_run_key_property_bound_script_host_value.yml` | 120 | 8,238 | `57e2a8e21f585ee1` | 2026-12-20 11:36:06 | Run Key Value Bound To A Script Host Or Temp Path Command - Module Log (medium) |
| `powershell/ps_module_web_download_bound_raw_ip_url_to_executable_file.yml` | 113 | 7,854 | `aeafe1469300978f` | 2026-12-20 11:36:06 | Web Download Bound To A Raw IP URL And An Executable Output File - Module Log (medium) |
| `powershell/ps_script_accessibility_ifeo_debugger_or_silent_exit_monitor.yml` | 94 | 7,007 | `a1d740140d959fa7` | 2026-12-20 11:36:06 | Accessibility Tool Debugger Or Silent Process Exit Monitor Set From PowerShell (high) |
| `powershell/ps_script_addtype_pinvoke_shellcode_runner.yml` | 86 | 7,240 | `c994110ed038b4fc` | 2026-12-20 07:10:12 | P/Invoke Shellcode Runner With VirtualAlloc And CreateThread (high) |
| `powershell/ps_script_adsi_admincount_privileged_object_search.yml` | 74 | 6,132 | `7d78237d99d68267` | 2026-12-20 11:36:06 | Protected Privileged Accounts Enumerated With An ADSI AdminCount Filter (medium) |
| `powershell/ps_script_adsi_kerberos_delegation_search.yml` | 78 | 6,183 | `a49223410b286351` | 2026-12-20 11:36:06 | Kerberos Delegation Settings Enumerated Through An ADSI Or LDAP Search (medium) |
| `powershell/ps_script_amsi_provider_or_script_host_setting_removed.yml` | 85 | 6,368 | `fcdb84696116bb6c` | 2026-12-20 11:36:06 | AMSI Provider Registration Or Script Host AMSI Setting Removed By Script (high) |
| `powershell/ps_script_amsi_scan_function_memory_patch.yml` | 100 | 7,036 | `b5290fc43bd555eb` | 2026-12-20 07:10:12 | AMSI Scan Function Patched In Process Memory (high) |
| `powershell/ps_script_amsi_utils_field_tamper.yml` | 83 | 6,319 | `2a571a6fa5d1c81d` | 2026-12-20 07:10:12 | AMSI Disabled By Tampering With AmsiUtils Fields (high) |
| `powershell/ps_script_asrep_roastable_account_search.yml` | 73 | 5,938 | `aff55464b5cd22dd` | 2026-12-20 11:36:06 | Accounts Without Kerberos Pre-Authentication Searched By LDAP Rule Or Full Parameter Names (medium) |
| `powershell/ps_script_assembly_decoded_blob_entrypoint_invoke.yml` | 86 | 6,298 | `6d4c27cc3824db0b` | 2026-12-20 07:10:12 | Embedded .NET Assembly Decoded And Run Through Its Entry Point (high) |
| `powershell/ps_script_assembly_load_from_downloaded_bytes.yml` | 86 | 6,395 | `345837f4a991d5d6` | 2026-12-20 07:10:12 | .NET Assembly Loaded From Bytes Fetched Over The Network (high) |
| `powershell/ps_script_audit_policy_cleared_or_disabled_with_auditpol.yml` | 72 | 5,609 | `d25515bed039de60` | 2026-12-20 11:36:06 | Audit Policy Cleared Or Fully Disabled With Auditpol From PowerShell (medium) |
| `powershell/ps_script_backup_database_service_mass_stop.yml` | 112 | 7,496 | `3301af9ca7e0f723` | 2026-12-20 11:36:06 | Backup, Database And Mail Services Stopped Together By One Script (high) |
| `powershell/ps_script_bitlocker_enabled_with_script_password_or_protectors_removed.yml` | 97 | 7,114 | `b266602b77d16b22` | 2026-12-20 11:36:06 | BitLocker Turned On With A Scripted Password Or Its Key Protectors Deleted (high) |
| `powershell/ps_script_bits_transfer_download_then_launch.yml` | 98 | 6,484 | `b687d2ea49367ce3` | 2026-12-20 07:10:12 | BITS Transfer From A Web Source Into A User-Writable Folder Followed By Launch (medium) |
| `powershell/ps_script_browser_credential_store_read_or_staged.yml` | 86 | 6,502 | `50a93cf4501b19cb` | 2026-12-20 11:36:06 | Browser Credential Store Files Read Or Staged Without Copy-Item (high) |
| `powershell/ps_script_bulk_file_encryption_loop.yml` | 102 | 7,337 | `87bd896943a64218` | 2026-12-20 11:36:06 | Recursive File Enumeration With Symmetric Encryption And Original File Replacement (high) |
| `powershell/ps_script_call_operator_on_format_reassembled_name.yml` | 68 | 5,571 | `db03388eef8987f7` | 2026-12-20 07:10:12 | Call Operator Applied To A Name Reassembled With The Format Operator (high) |
| `powershell/ps_script_certutil_remote_fetch_inside_script.yml` | 77 | 5,600 | `bb0fcfd6ab1fee00` | 2026-12-20 07:10:12 | Certutil Remote File Fetch Issued From A PowerShell Script (high) |
| `powershell/ps_script_char_code_literal_sequence_execution.yml` | 79 | 6,018 | `499e4083b6539148` | 2026-12-20 07:10:12 | Command Text Built From Literal Character Codes And Executed (medium) |
| `powershell/ps_script_clipboard_monitor_loop.yml` | 96 | 6,275 | `b876d7201b3fe4df` | 2026-12-20 11:36:06 | Clipboard Read Repeatedly In An Endless Sleep Loop (medium) |
| `powershell/ps_script_com_hijack_hkcu_clsid_server_write.yml` | 88 | 6,672 | `4da269f5b5a6dd33` | 2026-12-20 11:36:06 | Per-User COM Class Server Registered From PowerShell (high) |
| `powershell/ps_script_com_http_object_response_execute.yml` | 99 | 6,707 | `1626c023292674f7` | 2026-12-20 07:10:12 | COM HTTP Object Response Executed Or Saved By Script (high) |
| `powershell/ps_script_compressed_base64_blob_decompress_execute.yml` | 90 | 6,568 | `ede117e89b22056a` | 2026-12-20 07:10:12 | Base64 Blob Decompressed In Memory And Executed (high) |
| `powershell/ps_script_credential_prompt_capture_and_store.yml` | 95 | 7,574 | `dc01e921950baf94` | 2026-12-20 11:36:06 | Credential Prompt With Password Capture And Storage Or Raw CredUI Call (medium) |
| `powershell/ps_script_credential_vault_native_api_enumeration.yml` | 94 | 7,505 | `b670c39ad189229a` | 2026-12-20 11:36:06 | Windows Vault Or Credential Manager Enumerated Through Native APIs (high) |
| `powershell/ps_script_data_sent_to_chat_webhook_or_request_catcher.yml` | 106 | 7,219 | `2870df2018b39411` | 2026-12-20 11:36:06 | File Or Command Output Sent To A Chat Webhook, Bot API Or Request Catcher (medium) |
| `powershell/ps_script_dcom_application_object_command_execution.yml` | 85 | 6,293 | `b4e5f80e743d7686` | 2026-12-20 11:36:06 | Command Execution Through MMC, Excel Or Outlook DCOM Application Objects (high) |
| `powershell/ps_script_dcsync_replication_rights_granted.yml` | 87 | 6,568 | `bd7a9e412000e6c8` | 2026-12-20 11:36:06 | Directory Replication Rights Granted To A Principal By Script (high) |
| `powershell/ps_script_defender_disabled_through_policy_or_service_registry.yml` | 75 | 6,682 | `369773eca605b62e` | 2026-12-20 11:36:06 | Defender Disabled Through Policy Or Service Registry Values Written By Script (high) |
| `powershell/ps_script_defender_exclusion_via_wmi_class_splat_or_registry.yml` | 99 | 7,125 | `9d2cf5fc6202e9fd` | 2026-12-20 11:36:06 | Defender Exclusion Added Through The WMI Class, A Splatted Hashtable Or The Registry (medium) |
| `powershell/ps_script_dns_lookup_loop_with_encoded_chunk_labels.yml` | 101 | 7,040 | `f86f4d56ebb7fd7b` | 2026-12-20 11:36:06 | DNS Lookups In A Loop With Encoded Data Chunks As Host Labels (medium) |
| `powershell/ps_script_dns_txt_record_payload_execution.yml` | 93 | 6,328 | `f3031a44cd981273` | 2026-12-20 07:10:12 | DNS TXT Record Content Executed As PowerShell (high) |
| `powershell/ps_script_domain_trust_enumeration_dotnet_or_ldap.yml` | 74 | 5,819 | `2415f99fc4f24797` | 2026-12-20 11:36:06 | Domain And Forest Trusts Enumerated Through .NET Or An LDAP Trust Filter (medium) |
| `powershell/ps_script_dpapi_unprotect_browser_or_credential_blobs.yml` | 90 | 6,673 | `6e93905698af65f7` | 2026-12-20 11:36:06 | DPAPI Unprotect Applied To Browser Or Stored Credential Data (high) |
| `powershell/ps_script_emitted_delegate_native_api_resolution.yml` | 97 | 9,253 | `4aefdf91c86f8639` | 2026-12-20 07:10:12 | Native API Resolved With GetProcAddress And Called Through An Emitted Delegate (high) |
| `powershell/ps_script_env_variable_char_index_command_build.yml` | 72 | 5,760 | `749a0b4e8be1021b` | 2026-12-20 07:10:12 | Command Name Built By Indexing Characters Out Of Environment Variables (medium) |
| `powershell/ps_script_etw_event_write_memory_patch.yml` | 88 | 6,483 | `a2e1cfdc8310c85f` | 2026-12-20 07:10:12 | ETW Event Writing Function Patched In Process Memory (high) |
| `powershell/ps_script_etw_provider_reflection_disable.yml` | 74 | 6,030 | `ee59d77eec99c42e` | 2026-12-20 07:10:12 | PowerShell ETW Provider Switched Off Through Reflection (high) |
| `powershell/ps_script_eventlog_service_thread_termination.yml` | 83 | 6,622 | `cfda01414de60f57` | 2026-12-20 11:36:06 | Event Log Service Threads Terminated From PowerShell (high) |
| `powershell/ps_script_firewall_disabled_or_rules_bulk_removed.yml` | 98 | 6,690 | `54b29c69717e8f4b` | 2026-12-20 11:36:06 | Windows Firewall Switched Off Or Its Rules Removed In Bulk By Script (medium) |
| `powershell/ps_script_gpp_cpassword_sysvol_search.yml` | 94 | 7,003 | `6d5edb6dd7e1320d` | 2026-12-20 11:36:06 | Group Policy Preference Passwords Searched Or Decrypted By Script (medium) |
| `powershell/ps_script_httpclient_fetch_and_execute.yml` | 88 | 6,395 | `a220ecdfa3592277` | 2026-12-20 07:10:12 | Script Fetched With .NET HttpClient And Executed In Memory (medium) |
| `powershell/ps_script_internet_explorer_com_download_cradle.yml` | 97 | 6,430 | `a690772c59b0c3dc` | 2026-12-20 07:10:12 | Internet Explorer COM Object Used As A Download Cradle (high) |
| `powershell/ps_script_kerberoast_spn_user_account_search.yml` | 88 | 6,475 | `436de26e05f871cf` | 2026-12-20 11:36:06 | User Accounts With Service Principal Names Searched Through LDAP Or AD Cmdlets (medium) |
| `powershell/ps_script_keylogger_key_state_polling_or_hook.yml` | 109 | 8,622 | `7d673c2322792dc7` | 2026-12-20 11:36:06 | Keystroke Capture With Key State Polling Or A Low-Level Keyboard Hook (high) |
| `powershell/ps_script_laps_password_attribute_bulk_read.yml` | 96 | 6,604 | `aeac7bfd73cd0a23` | 2026-12-20 11:36:06 | LAPS Password Attribute Read In Bulk Through LDAP Or AD Cmdlets (medium) |
| `powershell/ps_script_local_account_hidden_from_logon_screen.yml` | 79 | 6,176 | `c9b16d4c39a75d4f` | 2026-12-20 11:36:06 | Local Account Hidden From The Logon Screen By Script (high) |
| `powershell/ps_script_lsass_dump_comsvcs_minidump.yml` | 73 | 5,884 | `6057f61be249d30b` | 2026-12-20 11:36:06 | Process Memory Dump Through Comsvcs MiniDump Issued From PowerShell (high) |
| `powershell/ps_script_minidump_via_wer_native_methods_or_dbghelp.yml` | 85 | 7,001 | `f965184988aa1e96` | 2026-12-20 11:36:06 | MiniDumpWriteDump Reached Through WER Reflection Or A Dbghelp Import (high) |
| `powershell/ps_script_payload_from_paste_or_tunnel_service_executed.yml` | 121 | 7,240 | `c37a4395bcf0eb50` | 2026-12-20 07:10:12 | Content Pulled From A Paste, Chat CDN Or Tunnel Service And Executed (high) |
| `powershell/ps_script_powershell_logging_policy_registry_disable.yml` | 79 | 6,786 | `e7b2fb2baab981b9` | 2026-12-20 07:10:12 | PowerShell Logging Policy Turned Off In The Registry From A Script (medium) |
| `powershell/ps_script_powershell_profile_write_with_download_or_encoded_payload.yml` | 109 | 7,185 | `af8f53c8dadf6c11` | 2026-12-20 11:36:06 | PowerShell Profile Written With A Download Or Encoded Command (medium) |
| `powershell/ps_script_ppid_spoofing_proc_thread_attribute.yml` | 85 | 7,986 | `5b53b04709db1356` | 2026-12-20 07:10:12 | Parent Process Spoofing Through Process Thread Attribute List (high) |
| `powershell/ps_script_process_hollowing_api_sequence.yml` | 92 | 7,015 | `51cb6d768abbcdcf` | 2026-12-20 07:10:12 | Process Hollowing API Sequence In A Script Block (high) |
| `powershell/ps_script_process_injection_section_map_or_apc.yml` | 105 | 8,382 | `11f4985f3377baf1` | 2026-12-20 07:10:12 | Process Injection Using Section Mapping, APC Queueing Or Native Thread Creation (high) |
| `powershell/ps_script_raw_socket_command_loop_shell.yml` | 116 | 7,654 | `89ceae67b8f4e46c` | made for the release | Raw TCP Or UDP Socket Command Loop In PowerShell (high) |
| `powershell/ps_script_registry_credential_hive_save.yml` | 81 | 5,984 | `035d18eef5f2d918` | 2026-12-20 11:36:06 | SAM Or SECURITY Registry Hive Saved To A File From PowerShell (high) |
| `powershell/ps_script_remote_execution_inline_plaintext_credential.yml` | 89 | 6,408 | `017255f054bbf22d` | 2026-12-20 11:36:06 | Remote Command Execution With A Credential Built From A Plain-Text Password (medium) |
| `powershell/ps_script_remote_scheduled_task_registration.yml` | 89 | 6,679 | `6cfee2eb2b36f05d` | 2026-12-20 11:36:06 | Scheduled Task Registered On A Remote Host From PowerShell (medium) |
| `powershell/ps_script_remote_service_creation_wmi_or_remoting.yml` | 92 | 6,755 | `2e0ded7a66d896bd` | 2026-12-20 11:36:06 | Service Created On A Remote Host Through WMI Or A Remoting Session (medium) |
| `powershell/ps_script_reversed_powershell_keyword_strings.yml` | 86 | 6,091 | `92d4f7bdf1e7e1b5` | 2026-12-20 07:10:12 | Reversed PowerShell Download Or Execution Keywords In Script Block (high) |
| `powershell/ps_script_run_key_written_with_script_host_or_staging_path.yml` | 70 | 6,656 | `7714e5247364b539` | 2026-12-20 11:36:06 | Run Key Written From PowerShell With A Script Host Or Staging Path Value (medium) |
| `powershell/ps_script_scheduled_task_action_encoded_or_cradle.yml` | 88 | 6,694 | `c86f3b532e4a4d4b` | 2026-12-20 11:36:06 | Scheduled Task Created With An Encoded Command Or Download Cradle Action (high) |
| `powershell/ps_script_scriptblock_logging_reflection_bypass.yml` | 77 | 6,158 | `fc102671ae7bebb4` | 2026-12-20 07:10:12 | Script Block Logging Bypassed Through Engine Reflection (high) |
| `powershell/ps_script_securestring_keyed_payload_execution.yml` | 85 | 6,644 | `888db3a92802646d` | 2026-12-20 07:10:12 | Payload Decrypted From A Keyed SecureString And Executed (medium) |
| `powershell/ps_script_security_agent_service_stop_and_disable.yml` | 80 | 6,666 | `fcfcfd75bb39d28d` | 2026-12-20 11:36:06 | Endpoint Security Or Telemetry Service Stopped And Disabled By Script (high) |
| `powershell/ps_script_security_product_wmi_fingerprint_sent_out.yml` | 88 | 6,762 | `6b21c2c771af85af` | 2026-12-20 11:36:06 | Installed Security Product Queried Through WMI And Sent Over The Network (medium) |
| `powershell/ps_script_shadow_copy_credential_file_copy.yml` | 81 | 6,377 | `943fe8f463502b56` | 2026-12-20 11:36:06 | Credential Database Copied Out Of A Volume Shadow Copy By Script (high) |
| `powershell/ps_script_shellcode_callback_api_execution.yml` | 124 | 8,349 | `27e886b22bb9885e` | 2026-12-20 07:10:12 | Shellcode Run Through A Callback-Taking Windows API (high) |
| `powershell/ps_script_smtp_attachment_sent_through_public_mail_provider.yml` | 99 | 7,037 | `54b007cf78eee4a6` | 2026-12-20 11:36:06 | Attachment Mailed Through A Public Webmail SMTP Server With Inline Credentials (medium) |
| `powershell/ps_script_startup_folder_shortcut_or_script_dropped.yml` | 85 | 6,746 | `20d6e584f2fee026` | 2026-12-20 11:36:06 | Startup Folder Shortcut To A Script Host Or Script File Dropped By PowerShell (medium) |
| `powershell/ps_script_system_recovery_inhibition_commands.yml` | 100 | 6,644 | `bb4b4c13e45aad57` | 2026-12-20 11:36:06 | System Recovery Inhibition Commands Run From A PowerShell Script (high) |
| `powershell/ps_script_tcp_port_sweep_async_connect_range.yml` | 98 | 6,439 | `5dd0881de53619c1` | 2026-12-20 11:36:06 | TCP Port Or Host Sweep With Asynchronous Socket Connects Over A Numeric Range (medium) |
| `powershell/ps_script_upload_to_anonymous_file_sharing_service.yml` | 97 | 6,348 | `a0898a2b705aaa02` | 2026-12-20 11:36:06 | File Uploaded To An Anonymous File Sharing Service From PowerShell (medium) |
| `powershell/ps_script_user_data_archived_then_uploaded.yml` | 103 | 6,914 | `3cd5bbc21262d89a` | 2026-12-20 11:36:06 | User Data Archived And Uploaded In The Same Script Block (medium) |
| `powershell/ps_script_webrequest_response_stream_execute.yml` | 87 | 6,362 | `4088f8d539dfa091` | 2026-12-20 07:10:12 | WebRequest Response Stream Read And Executed (medium) |
| `powershell/ps_script_wevtutil_bulk_or_security_log_clear.yml` | 90 | 6,400 | `4c9ff77b8b4f920c` | 2026-12-20 11:36:06 | Event Logs Cleared With Wevtutil In A Loop Or For Security-Relevant Channels (high) |
| `powershell/ps_script_wildcard_command_lookup_invocation.yml` | 70 | 5,587 | `911d21cae085ed2a` | 2026-12-20 11:36:06 | Command Resolved By Wildcard Lookup And Invoked With The Call Operator (medium) |
| `powershell/ps_script_wmi_cim_remote_process_creation.yml` | 86 | 6,351 | `03f96c331e6cfea9` | 2026-12-20 11:36:06 | Process Created On A Remote Host Through WMI Or CIM From PowerShell (medium) |
| `powershell/ps_script_wmi_event_subscription_persistence_created.yml` | 80 | 7,319 | `aafcd8163ad8e2d7` | 2026-12-20 11:36:06 | Permanent WMI Event Subscription Created From A Script Block (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_archive_of_shares_or_documents_into_staging_folder.yml` | 116 | 6,932 | `bb89fa3dd2159559` | 2026-12-20 11:36:06 | Archive Of Share Or Document Data Written To A Staging Folder (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_archiver_credential_database_packing.yml` | 99 | 6,491 | `6775e7f08556ce5c` | 2026-12-20 11:36:06 | Directory Database Or Registry Hive Copy Packed By An Archiver (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_azcopy_transfer_with_sas_token.yml` | 80 | 6,106 | `d8eccae5e95a935c` | 2026-12-20 11:36:06 | AzCopy Style Transfer To Azure Storage With A SAS Token (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_backup_file_types_mass_deletion.yml` | 102 | 6,431 | `9702799c2916d979` | 2026-12-20 11:36:06 | Recursive Deletion Of Backup File Types From A Shell (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_bitsadmin_upload_job.yml` | 77 | 5,836 | `ce5479adf90b4957` | 2026-12-20 11:36:06 | BITS Upload Job Created With Bitsadmin (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_builtin_remote_admin_tools_explicit_credentials.yml` | 97 | 6,380 | `447f4769b8de15f5` | 2026-12-20 11:36:06 | Built-in Remote Administration Utility Run With Password On Command Line (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_certutil_adcs_template_ca_enumeration.yml` | 93 | 6,151 | `7ccdf49a92c10e5b` | 2026-12-20 11:36:06 | Certificate Authority And Template Enumeration Via Certutil (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_cloud_cli_credential_file_access.yml` | 116 | 7,091 | `03fed4ce37d96756` | 2026-12-20 07:10:12 | Cloud CLI Credential Or Token File Read From Command Line (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_cmdkey_add_domain_credential_with_password.yml` | 76 | 5,788 | `f97449c4cdc2a577` | 2026-12-20 07:10:12 | Domain Credential Stored With Password Via Cmdkey Add (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_copy_or_script_via_rdp_redirected_drive.yml` | 92 | 6,130 | `41aca299abd39895` | 2026-12-20 11:36:06 | Copy, Archive Or Script Host Command Referencing An RDP Redirected Drive (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_copy_to_webdav_unc_path.yml` | 95 | 6,024 | `9e2115f8b86f26fa` | 2026-12-20 11:36:06 | Files Copied To A WebDAV Server Through A UNC Path (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_credential_file_type_search.yml` | 110 | 6,892 | `4054b2eff9e86a95` | 2026-12-20 07:10:12 | Recursive Search For Password Vault And Key Files (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_directory_replication_rights_granted.yml` | 99 | 7,248 | `ceecaadd34ac3c38` | 2026-12-20 11:36:06 | Directory Replication Rights Granted From A Command Line (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_discovery_utility_from_injection_host_parent.yml` | 111 | 6,920 | `2755d15a39ed75de` | 2026-12-20 11:36:06 | Discovery Utility Started Directly By A Common Injection Host Process (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_diskpart_script_from_user_writable_folder.yml` | 89 | 6,035 | `8ed13671c058e19a` | 2026-12-20 11:36:06 | Diskpart Run With A Script From A User Writable Folder (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_diskshadow_delete_shadows_piped_stdin.yml` | 66 | 5,205 | `e5cb6ee2f3f2f553` | 2026-12-20 11:36:06 | Shadow Copy Deletion Command Piped Into Diskshadow (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_dpapi_masterkey_credential_store_copy.yml` | 109 | 6,777 | `86423548ded613a2` | 2026-12-20 07:10:12 | DPAPI Master Key Or Credential Blob Folder Listed Or Copied (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_dsdbutil_ntds_snapshot_ifm.yml` | 76 | 5,631 | `6875a38f21790f14` | 2026-12-20 07:10:12 | NTDS Database Snapshot Or IFM Media Created Via Dsdbutil (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_dsmod_dsadd_privileged_group_membership.yml` | 92 | 6,379 | `739a553382f17f58` | 2026-12-20 11:36:06 | Privileged Group Membership Granted With Dsmod Or Dsadd (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_dsquery_unlimited_directory_enumeration.yml` | 77 | 5,573 | `d75fe772ef22b333` | 2026-12-20 11:36:06 | Unlimited Directory Object Enumeration Via Dsquery (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_earthworm_lcx_port_relay_flags.yml` | 77 | 5,384 | `9e0d1aef36f12153` | 2026-12-20 11:36:06 | EarthWorm Or LCX Style Port Relay Command Line (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_file_upload_to_chat_webhook_or_bot_api.yml` | 88 | 6,497 | `7ac1d24778f3baa4` | 2026-12-20 11:36:06 | File Sent To Telegram, Discord Or Slack API From A Command Line (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_fscan_style_network_scanner_flags.yml` | 87 | 5,714 | `4fb2c553b9e0a6ad` | 2026-12-20 11:36:06 | Fscan Style Intranet Scanner Command Line (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_gost_tunnel_listener_flags.yml` | 87 | 5,823 | `9491f9eb73ed009e` | 2026-12-20 11:36:06 | GOST Tunnel Listener Or Forward Chain Command Line (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_iis_machinekey_apphost_config_harvest.yml` | 103 | 6,668 | `6910f457d729756e` | 2026-12-20 11:36:06 | IIS ApplicationHost Configuration Or Machine Key Material Harvested (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_kerberos_ticket_file_or_blob_in_cli.yml` | 77 | 5,726 | `16fcd7c5a1f03413` | 2026-12-20 11:36:06 | Kerberos Ticket File Or Base64 Ticket Blob On A Command Line (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_klist_foreign_logon_session_tickets.yml` | 78 | 5,450 | `b5ede6161789d2e3` | 2026-12-20 07:10:12 | Kerberos Tickets Of Another Logon Session Enumerated Via Klist (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_laps_gmsa_password_attribute_query.yml` | 94 | 6,794 | `7e5f4530f47e0eec` | 2026-12-20 11:36:06 | LAPS Or gMSA Password Attribute Requested On A Command Line (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_ldap_filter_roastable_delegation_accounts.yml` | 89 | 6,708 | `875bf59b814f329e` | 2026-12-20 11:36:06 | LDAP Filter For Roastable Or Delegation Accounts On A Command Line (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_ligolo_tunnel_agent_flags.yml` | 70 | 5,494 | `ad8bc6e43140dda4` | 2026-12-20 11:36:06 | Ligolo Tunnel Agent Command Line (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_localgroup_secondary_privileged_group_member_added.yml` | 91 | 6,357 | `22a996ef5b06d21c` | 2026-12-20 11:36:06 | Member Added To A Secondary Privileged Local Group (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_loop_copy_of_document_file_types.yml` | 101 | 6,293 | `167a0c5642e48a32` | 2026-12-20 11:36:06 | Forfiles Or For Loop Copying Document File Types Recursively (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_lsass_pid_lookup.yml` | 112 | 7,174 | `0887937245b4202a` | 2026-12-20 07:10:12 | LSASS Process Id Lookup Via Tasklist, WMIC Or PowerShell (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_manage_bde_forced_recovery_or_lockout.yml` | 88 | 6,071 | `8f0726d4aa543e95` | 2026-12-20 11:36:06 | BitLocker Volume Forced Into Recovery Or Locked Via Manage-bde (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_mega_command_line_client_upload.yml` | 96 | 6,332 | `d697d1f6f7a6dc07` | 2026-12-20 11:36:06 | MEGA Command Line Client Login, Upload Or Sync (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_mountvol_efi_system_partition.yml` | 85 | 5,792 | `881f9941b6c1c27a` | 2026-12-20 11:36:06 | EFI System Partition Mounted Via Mountvol (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_net_accounts_password_policy_weakened.yml` | 89 | 5,911 | `5e7cd228660d8af0` | 2026-12-20 11:36:06 | Password Or Lockout Policy Weakened Via Net Accounts (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_net_group_privileged_domain_group_member_added.yml` | 106 | 6,618 | `890c12643a3594ab` | 2026-12-20 11:36:06 | Member Added To A Privileged Domain Group From Command Line (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_net_share_drive_root_everyone_full.yml` | 95 | 6,020 | `362bc0fc371c51a3` | 2026-12-20 11:36:06 | Drive Root Shared With Full Access For Everyone Via Net Share (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_netsh_wlan_export_profile_clear_key.yml` | 71 | 5,313 | `4e62757e4a3117d0` | 2026-12-20 07:10:12 | Wireless Profiles Exported With Clear Text Keys Via Netsh (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_outlook_data_file_copy.yml` | 95 | 6,432 | `ab2dbe9577ac6e0d` | 2026-12-20 11:36:06 | Outlook Mailbox Data File Copied Or Archived From Command Line (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_ping_sweep_loop.yml` | 91 | 6,078 | `59d0b4b59c57b9b5` | 2026-12-20 11:36:06 | Subnet Ping Sweep Loop From Cmd Or PowerShell (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_powershell_forced_gpupdate_all_computers.yml` | 73 | 5,665 | `cd17e34b0ce2bc19` | 2026-12-20 11:36:06 | Forced Group Policy Refresh Pushed To Enumerated Domain Computers (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_powershell_stop_all_hyperv_vms_forced.yml` | 84 | 5,874 | `738f8a8cbb6c7384` | 2026-12-20 11:36:06 | All Hyper-V Virtual Machines Force Stopped From A PowerShell Command Line (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_program_run_from_rdp_redirected_drive.yml` | 66 | 5,172 | `02d6a7ce86709283` | 2026-12-20 11:36:06 | Program Executed From An RDP Redirected Client Drive (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_pscp_psftp_password_on_command_line.yml` | 79 | 5,835 | `38dfd15ea643a59b` | 2026-12-20 11:36:06 | PuTTY SCP Or SFTP Client Run With A Password Argument (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_psexec_custom_remote_service_name.yml` | 96 | 6,163 | `dc52f43a2c4535ea` | 2026-12-20 11:36:06 | PsExec Remote Execution With Custom Service Name (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_psexec_host_list_mass_execution.yml` | 101 | 6,464 | `62b70240ffa8a5cb` | 2026-12-20 11:36:06 | PsExec Run Against A Host List File With Copy Or Detach Switches (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_rclone_flags_from_renamed_binary.yml` | 95 | 6,296 | `e0a7838e3892246e` | 2026-12-20 11:36:06 | Rclone Transfer Syntax From A Binary Not Named Rclone (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_rdp_client_history_registry_query.yml` | 85 | 5,876 | `717ea605b8cf6bd6` | 2026-12-20 11:36:06 | RDP Client Connection History Read From The Registry (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_reg_remote_registry_write_or_hive_save.yml` | 88 | 5,934 | `97dbccf882870283` | 2026-12-20 11:36:06 | Registry Of A Remote Host Written Or Saved Via Reg (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_remcom_or_random_service_binary_spawning_shell.yml` | 88 | 6,115 | `b2474aa9d98217ae` | 2026-12-20 11:36:06 | Shell Spawned By RemCom Service Or Random Eight Letter Binary In Windows Folder (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_remote_access_client_session_file_access.yml` | 108 | 6,783 | `f22f96c0412ea16d` | 2026-12-20 07:10:12 | Remote Access Client Saved Session File Read Or Copied (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_remote_session_enumeration_quser_qwinsta.yml` | 83 | 5,586 | `f8b69ca1b002b9ad` | 2026-12-20 11:36:06 | Logon Sessions Of A Remote Host Enumerated Via Quser Or Qwinsta (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_robocopy_document_types_into_staging_folder.yml` | 100 | 6,460 | `d7e342268472a88a` | 2026-12-20 11:36:06 | Robocopy Pulling Document File Types Into A Staging Folder (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_rundll32_minidump_ordinal_renamed_library.yml` | 88 | 6,209 | `524d501dedd3bbbf` | 2026-12-20 11:36:06 | Rundll32 MiniDump Export Called On A Library Not Named Comsvcs (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_safeboot_set_and_reboot_one_liner.yml` | 79 | 5,716 | `6b6d9935b177f714` | 2026-12-20 11:36:06 | Safe Mode Boot Configured And Reboot Issued In One Command (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_sc_remote_registry_service_enabled_remotely.yml` | 84 | 5,641 | `f39a162b87e2174a` | 2026-12-20 11:36:06 | Remote Registry Service Enabled Or Started On Another Host Via Sc (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_sc_remote_service_create_or_binpath_change.yml` | 94 | 6,328 | `3c91d769da91b7ef` | 2026-12-20 11:36:06 | Service Created Or Repointed On A Remote Host Via Sc (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_schtasks_remote_task_creation.yml` | 84 | 6,216 | `d3a26f785aaaa1c0` | 2026-12-20 11:36:06 | Scheduled Task Created Or Repointed On A Remote Host Via Schtasks (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_smbexec_style_service_shell_non_loopback.yml` | 81 | 6,291 | `9cc651944c604118` | 2026-12-20 11:36:06 | Service Launched Echo-To-Batch Command Shell Without Loopback Share (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_ssh_dynamic_or_bundled_reverse_forward.yml` | 78 | 6,038 | `59636c828c18b286` | 2026-12-20 11:36:06 | OpenSSH Client SOCKS Or Reverse Forward In Bundled, Attached Or Option Form (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_ssh_private_key_file_access.yml` | 104 | 6,385 | `b6cc7bafcf2b47a0` | 2026-12-20 07:10:12 | SSH Private Key Or Host Key Read Or Copied From Command Line (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_sshd_from_user_writable_path_or_config.yml` | 101 | 6,554 | `9003497cca843d3a` | 2026-12-20 11:36:06 | SSH Server Started From A User Writable Folder Or With A Staged Config (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_sysvol_script_password_search.yml` | 95 | 6,394 | `402373f108d5b438` | 2026-12-20 11:36:06 | Password String Search Across SYSVOL Or NETLOGON Scripts (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_taskkill_database_backup_virtualisation_processes.yml` | 105 | 6,385 | `9296438bf0fec4d0` | 2026-12-20 11:36:06 | Forced Kill Of Database, Backup Or Hypervisor Processes Via Taskkill (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_unattend_sysprep_answer_file_read.yml` | 92 | 6,033 | `21b21b7ffd49c6e9` | 2026-12-20 11:36:06 | Windows Setup Answer File Read From Command Line (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_upload_to_anonymous_file_host_api.yml` | 105 | 6,897 | `0ee8a19e988a14cc` | 2026-12-20 11:36:06 | Upload To Anonymous File Hosting API From Any Command Line (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_vshadow_delete_shadow_copies.yml` | 76 | 5,376 | `62aa54b74adce06b` | 2026-12-20 11:36:06 | Shadow Copies Deleted With Vshadow (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_wbadmin_disable_backup_or_stop_job.yml` | 72 | 5,378 | `aedc370eb6781ffa` | 2026-12-20 11:36:06 | Scheduled Windows Backup Disabled Or Running Backup Stopped Via Wbadmin (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_winrm_trustedhosts_modified.yml` | 75 | 5,894 | `6f691b73f0728094` | 2026-12-20 11:36:06 | WinRM Client TrustedHosts List Changed From Command Line (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_winrs_remote_command_execution.yml` | 78 | 5,550 | `27d946bd1f8bbc5f` | 2026-12-20 11:36:06 | Command Run On A Remote Host Via Winrs (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_wmic_product_call_install_remote_package.yml` | 84 | 5,801 | `16e7e6c521af8535` | 2026-12-20 11:36:06 | MSI Package Installed Through WMIC Product Call Install (medium) |
| `proc_discovery_creds_lateral_impact/proc_creation_wmic_remote_process_create_credentials_or_hostlist.yml` | 97 | 6,646 | `3989460320a75726` | 2026-12-20 11:36:06 | WMIC Remote Process Creation With Credentials, Host List Or Loopback Decoy (high) |
| `proc_discovery_creds_lateral_impact/proc_creation_wmic_useraccount_enable_or_rename.yml` | 86 | 6,052 | `ab128b4606dd343a` | 2026-12-20 11:36:06 | Local Account Enabled, Renamed Or Relaxed Via WMIC Useraccount (medium) |
| `proc_exec_evasion/proc_creation_amsi_provider_removed_or_hijacked_from_command_line.yml` | 92 | 6,430 | `5c60c09caafbe37f` | 2026-12-20 11:36:06 | AMSI Provider Registration Removed Or AMSI COM Class Hijacked From Command Line (high) |
| `proc_exec_evasion/proc_creation_autoit_interpreter_in_staging_folder.yml` | 96 | 6,492 | `99d8c4a268c34c36` | 2026-12-20 11:36:06 | AutoIt Interpreter Running From Staging Folder (high) |
| `proc_exec_evasion/proc_creation_bcdedit_driver_signature_enforcement_disabled.yml` | 94 | 6,322 | `49630601ab19f05c` | 2026-12-20 11:36:06 | Driver Signature Enforcement Or Virtualization Security Disabled Via Bcdedit (high) |
| `proc_exec_evasion/proc_creation_browser_spawns_script_host_other_browsers.yml` | 88 | 6,379 | `0eacc83e0bfe01c5` | 2026-12-20 11:36:06 | Firefox, Brave, Opera Or Other Browser Spawns Script Host (high) |
| `proc_exec_evasion/proc_creation_clipup_ppl_file_overwrite.yml` | 83 | 6,052 | `af8a2093086e81a5` | 2026-12-20 07:10:12 | ClipUp Protected Process Write To Program File (high) |
| `proc_exec_evasion/proc_creation_cmd_copy_binary_reassembly.yml` | 98 | 6,687 | `4461a26918202891` | 2026-12-20 11:36:06 | Binary File Reassembled With Copy /B Into Executable Or From Parent-Folder Fragments (medium) |
| `proc_exec_evasion/proc_creation_curl_wget_output_piped_to_interpreter.yml` | 97 | 6,141 | `18f044eb42aa729f` | 2026-12-20 11:36:06 | Curl Or Wget Output Piped Straight Into Command Interpreter (high) |
| `proc_exec_evasion/proc_creation_defender_cloud_and_ransomware_protection_disabled.yml` | 83 | 6,227 | `fe6fc88af7c5178c` | 2026-12-20 11:36:06 | Defender Cloud, Folder, Network Or PUA Protection Disabled Via Set-MpPreference (medium) |
| `proc_exec_evasion/proc_creation_defender_exclusion_broad_target.yml` | 118 | 7,783 | `34ea876ad08b6956` | 2026-12-20 11:36:06 | Defender Exclusion For Drive Root, Staging Folder, Executable Type Or Interpreter (high) |
| `proc_exec_evasion/proc_creation_defender_folder_redirect_or_permission_takeover.yml` | 101 | 6,532 | `6bc1de8bc0c8cef9` | 2026-12-20 11:36:06 | Defender Program Folder Redirected, Renamed Or Taken Over (high) |
| `proc_exec_evasion/proc_creation_defender_preference_changed_via_wmi_class.yml` | 96 | 6,634 | `3ea021d0246a950f` | 2026-12-20 11:36:06 | Defender Preferences Changed Through MSFT_MpPreference WMI Class In PowerShell (high) |
| `proc_exec_evasion/proc_creation_defender_set_mppreference_alias_or_colon_syntax.yml` | 104 | 7,018 | `c396990711c38a6f` | 2026-12-20 11:36:06 | Defender Protection Disabled Via Parameter Alias, Colon Syntax Or Lesser-Known Switch (high) |
| `proc_exec_evasion/proc_creation_dotnet_etw_disabled_via_registry_command.yml` | 78 | 5,679 | `5a625ca2f2374c5b` | 2026-12-20 11:36:06 | .NET Runtime ETW Disabled Through Registry Command (high) |
| `proc_exec_evasion/proc_creation_dotnet_utility_started_without_arguments.yml` | 151 | 8,891 | `addbadeba4a71e51` | 2026-12-20 07:10:12 | .NET Framework Utility Started Without Arguments (high) |
| `proc_exec_evasion/proc_creation_event_log_files_deleted_from_command_line.yml` | 82 | 5,807 | `fa81b01fb6849a65` | 2026-12-20 11:36:06 | Event Log Files Deleted From Command Line (high) |
| `proc_exec_evasion/proc_creation_executable_in_root_of_profile_or_programdata.yml` | 85 | 6,192 | `0e74cdeec759c528` | 2026-12-20 11:36:06 | Program Running Directly From Root Of Profile, AppData Or ProgramData (medium) |
| `proc_exec_evasion/proc_creation_execution_from_internet_cache.yml` | 87 | 6,473 | `f70d57ad7b006832` | 2026-12-20 11:36:06 | Program, Library Or Script Executed From Internet Cache Folder (high) |
| `proc_exec_evasion/proc_creation_execution_from_public_media_folder.yml` | 76 | 5,616 | `b795c8d70bcabbf1` | 2026-12-20 11:36:06 | Program Running From Public Music, Videos, Pictures Or Libraries Folder (high) |
| `proc_exec_evasion/proc_creation_execution_from_rdp_redirected_drive.yml` | 92 | 6,148 | `f69558447f2c2c18` | 2026-12-20 11:36:06 | Program Or Script Executed From RDP Redirected Drive (medium) |
| `proc_exec_evasion/proc_creation_execution_from_windows_data_only_folder.yml` | 101 | 6,700 | `a939aed849d42ef9` | 2026-12-20 11:36:06 | Program Running From Windows Data-Only Or World-Writable System Folder (high) |
| `proc_exec_evasion/proc_creation_firewall_block_rule_for_security_agent.yml` | 117 | 7,061 | `0c3241b412f39275` | 2026-12-20 11:36:06 | Firewall Block Rule Created For Security Or Logging Agent (high) |
| `proc_exec_evasion/proc_creation_firewall_default_inbound_policy_set_to_allow.yml` | 79 | 5,929 | `b65bdd83348cfe1f` | 2026-12-20 11:36:06 | Firewall Default Inbound Policy Set To Allow (medium) |
| `proc_exec_evasion/proc_creation_firewall_disabled_via_registry_command.yml` | 85 | 6,096 | `9cc869fc2e4cf058` | 2026-12-20 11:36:06 | Windows Firewall Profile Disabled Through Registry Command (high) |
| `proc_exec_evasion/proc_creation_hosts_file_sinkhole_entry_added.yml` | 85 | 5,970 | `6b99d51889fb9c9c` | 2026-12-20 11:36:06 | Hosts File Sinkhole Entry Added From Command Line (medium) |
| `proc_exec_evasion/proc_creation_installutil_assembly_in_staging_folder.yml` | 105 | 7,058 | `872771b26170ae14` | 2026-12-20 07:10:12 | InstallUtil Runs Assembly From Staging Folder Or With Odd Extension (medium) |
| `proc_exec_evasion/proc_creation_logman_provider_removed_or_defender_trace_stopped.yml` | 86 | 6,039 | `4a6cb88f73856100` | 2026-12-20 11:36:06 | Logman Removes Provider From Live Trace Or Stops Defender Trace Session (high) |
| `proc_exec_evasion/proc_creation_mail_client_spawns_script_host_or_shell.yml` | 91 | 6,382 | `efc8c3cc981e5d35` | 2026-12-20 11:36:06 | Third-Party Or New Mail Client Spawns Shell Or Script Host (high) |
| `proc_exec_evasion/proc_creation_mark_of_the_web_removed_from_command_line.yml` | 101 | 6,713 | `a224719af435b7ab` | 2026-12-20 11:36:06 | Mark-Of-The-Web Stripped From File Via Command Line (medium) |
| `proc_exec_evasion/proc_creation_messenger_app_spawns_script_host.yml` | 89 | 6,348 | `57f54a16cc26d5ce` | 2026-12-20 11:36:06 | Desktop Messenger Spawns Script Host Or PowerShell (medium) |
| `proc_exec_evasion/proc_creation_minifilter_altitude_changed_from_command_line.yml` | 79 | 5,736 | `93b966fe087dd099` | 2026-12-20 11:36:06 | Minifilter Driver Altitude Changed From Command Line (high) |
| `proc_exec_evasion/proc_creation_mmc_console_file_from_untrusted_folder.yml` | 87 | 6,134 | `8294ec1adf0f1938` | 2026-12-20 07:10:12 | MMC Opens Console File From Download, Temp Or Mail Folder (high) |
| `proc_exec_evasion/proc_creation_mock_trusted_windows_directory_created.yml` | 79 | 5,945 | `3d267879d0f86753` | 2026-12-20 11:36:06 | Fake Windows Directory With Trailing Space Created Or Populated (high) |
| `proc_exec_evasion/proc_creation_msbuild_project_in_user_writable_path.yml` | 115 | 7,898 | `2f84e236fbb0cb94` | 2026-12-20 07:10:12 | MSBuild Builds Project From User-Writable Or Staging Folder (medium) |
| `proc_exec_evasion/proc_creation_msbuild_spawns_shell_or_lolbin.yml` | 97 | 6,865 | `86b3f780878a7445` | 2026-12-20 07:10:12 | MSBuild Directly Spawns Shell, Script Host Or Transfer Tool (medium) |
| `proc_exec_evasion/proc_creation_msiexec_remote_transform_file.yml` | 88 | 6,351 | `916c06243ac99281` | 2026-12-20 07:10:12 | Msiexec Install With Remote Transform File (high) |
| `proc_exec_evasion/proc_creation_nslookup_output_executed.yml` | 96 | 6,492 | `fafef0803c42169b` | 2026-12-20 11:36:06 | Nslookup Output Fed Into Command Interpreter (high) |
| `proc_exec_evasion/proc_creation_office_spawns_transfer_or_discovery_tool.yml` | 128 | 7,433 | `60100532927f23b8` | 2026-12-20 11:36:06 | Office Application Spawns File Transfer, Archive Or Discovery Utility (high) |
| `proc_exec_evasion/proc_creation_pdf_reader_spawns_shell_or_script_host.yml` | 94 | 6,455 | `9d8d59e83177ae29` | 2026-12-20 11:36:06 | PDF Reader Spawns Shell, Script Host Or Download Tool (high) |
| `proc_exec_evasion/proc_creation_powershell_elevation_prompt_loop.yml` | 83 | 6,094 | `878854551bf884e9` | 2026-12-20 11:36:06 | PowerShell Repeats Elevation Prompt Until Accepted (high) |
| `proc_exec_evasion/proc_creation_powershell_executes_registry_stored_payload.yml` | 101 | 6,850 | `278242600dc9969f` | 2026-12-20 11:36:06 | PowerShell Command Line Runs Payload Stored In Registry (high) |
| `proc_exec_evasion/proc_creation_powershell_extract_archive_and_launch.yml` | 101 | 6,849 | `c8fdce318b918683` | 2026-12-20 11:36:06 | PowerShell One-Liner Unpacks Archive Into Profile Folder And Launches It (medium) |
| `proc_exec_evasion/proc_creation_powershell_file_timestamp_modification.yml` | 94 | 6,582 | `46e16326fcf6bebb` | 2026-12-20 11:36:06 | File Timestamps Rewritten From PowerShell Command Line (medium) |
| `proc_exec_evasion/proc_creation_powershell_lockdown_policy_variable_tamper.yml` | 80 | 5,900 | `4ccfd54caabb3c23` | 2026-12-20 11:36:06 | PowerShell Language Mode Lockdown Variable Changed (high) |
| `proc_exec_evasion/proc_creation_powershell_registry_provider_defender_policy_tamper.yml` | 104 | 7,000 | `08ee56f45f0bd097` | 2026-12-20 11:36:06 | Defender Policy Registry Values Written With PowerShell Registry Provider (high) |
| `proc_exec_evasion/proc_creation_powershell_scriptblock_create_cradle.yml` | 85 | 6,185 | `eb3671cbb6777b40` | 2026-12-20 11:36:06 | PowerShell Script Block Built From Downloaded Or Decoded Content (medium) |
| `proc_exec_evasion/proc_creation_powershell_stdin_command_from_script_host_parent.yml` | 101 | 6,678 | `45d7685d309fdae9` | 2026-12-20 11:36:06 | PowerShell Reads Commands From Standard Input Under Script Host Or Office Parent (high) |
| `proc_exec_evasion/proc_creation_prefetch_files_deleted_from_command_line.yml` | 79 | 5,467 | `33c2cd89978a7815` | 2026-12-20 11:36:06 | Prefetch Files Deleted From Command Line (medium) |
| `proc_exec_evasion/proc_creation_psreadline_history_saving_disabled.yml` | 70 | 5,515 | `0ada31c94acb8be7` | 2026-12-20 11:36:06 | PowerShell Command History Saving Turned Off (medium) |
| `proc_exec_evasion/proc_creation_rdp_client_connection_history_cleared.yml` | 82 | 5,802 | `477a14b89c408e32` | 2026-12-20 11:36:06 | Remote Desktop Client Connection History Cleared (medium) |
| `proc_exec_evasion/proc_creation_renamed_proxy_execution_lolbin.yml` | 134 | 7,600 | `3ebab0004d0214d6` | 2026-12-20 11:36:06 | Renamed Proxy-Execution Or Transfer LOLBin (high) |
| `proc_exec_evasion/proc_creation_renamed_system_administration_utility.yml` | 126 | 7,083 | `8c109c67d3b45d31` | 2026-12-20 11:36:06 | Renamed System Administration Utility (high) |
| `proc_exec_evasion/proc_creation_schtasks_manual_run_of_silentcleanup.yml` | 78 | 5,761 | `444246c2dd7a8cbb` | 2026-12-20 11:36:06 | SilentCleanup Scheduled Task Started By Hand (high) |
| `proc_exec_evasion/proc_creation_scr_or_com_image_in_user_writable_folder.yml` | 81 | 5,634 | `679aa2be8121aee0` | 2026-12-20 11:36:06 | Screensaver Or COM File Executed From User-Writable Folder (medium) |
| `proc_exec_evasion/proc_creation_script_host_engine_override_non_script_file.yml` | 94 | 6,350 | `eadfca7f04199bd4` | 2026-12-20 11:36:06 | Windows Script Host Forced Engine On File Without Script Extension (medium) |
| `proc_exec_evasion/proc_creation_security_agent_vendor_cli_disable_or_uninstall.yml` | 120 | 7,456 | `3bdeab46298371d5` | 2026-12-20 11:36:06 | Security Agent Disabled Or Removed With Its Own Vendor Command-Line Tool (high) |
| `proc_exec_evasion/proc_creation_security_product_process_killed_from_command_line.yml` | 139 | 7,621 | `61f1543fe9b3c7d7` | 2026-12-20 11:36:06 | Security Product Process Terminated From Command Line (high) |
| `proc_exec_evasion/proc_creation_system_binary_name_outside_windows_folders.yml` | 140 | 8,167 | `429ce3d49a1cb1b4` | 2026-12-20 11:36:06 | Windows Binary Name Running Outside Windows Folders (high) |
| `proc_exec_evasion/proc_creation_system_helper_process_unexpected_parent.yml` | 124 | 7,826 | `404420d9653ab69b` | 2026-12-20 11:36:06 | Windows Helper Process Started By Unexpected Parent (medium) |
| `proc_exec_evasion/proc_creation_tftp_client_file_transfer.yml` | 77 | 5,544 | `10a516c1e80ecc2b` | 2026-12-20 11:36:06 | TFTP Client File Transfer (medium) |
| `proc_exec_evasion/proc_creation_uac_autoelevate_gui_tool_spawns_shell.yml` | 106 | 6,981 | `9082ed7876147d3a` | 2026-12-20 11:36:06 | Auto-Elevating Control Panel Tool Spawns Shell Or Program From Writable Folder (high) |
| `proc_exec_evasion/proc_creation_uac_autoelevate_settings_binary_started_by_script.yml` | 89 | 6,210 | `fae2b46437833198` | 2026-12-20 11:36:06 | Auto-Elevating Settings Binary Started By Shell Or Script Host (high) |
| `proc_exec_evasion/proc_creation_uac_bypass_shell_command_hijack_other_classes.yml` | 87 | 6,320 | `643d236e63ed5aaf` | 2026-12-20 11:36:06 | Per-User Shell Open Command Set For Class Used By Auto-Elevating Program (high) |
| `proc_exec_evasion/proc_creation_uac_bypass_user_environment_windir_override.yml` | 99 | 6,533 | `358977490b49edc9` | 2026-12-20 11:36:06 | Per-User Windir Or SystemRoot Environment Variable Overridden (high) |
| `proc_exec_evasion/proc_creation_uac_prompt_policy_disabled_from_command_line.yml` | 92 | 6,331 | `1e04676b7cb7ea3c` | 2026-12-20 11:36:06 | UAC Disabled Or Consent Prompt Weakened Through Registry Command (high) |
| `proc_exec_evasion/proc_creation_wdac_policy_changed_from_command_line.yml` | 87 | 6,439 | `d194c788b0174a41` | 2026-12-20 07:10:12 | App Control Policy Updated Or Removed From Command Line (medium) |
| `proc_exec_evasion/proc_creation_webdav_path_in_interpreter_or_lolbin_command.yml` | 105 | 6,531 | `d982685382b6221e` | 2026-12-20 11:36:06 | WebDAV Share Path In Shell, Script Host Or LOLBin Command Line (medium) |
| `proc_exec_evasion/proc_creation_windows_sandbox_scripted_launch.yml` | 104 | 7,035 | `0b5fbc8c3fd13bc7` | 2026-12-20 07:10:12 | Windows Sandbox Started From Script, Task Or Staging Folder (medium) |
| `proc_exec_evasion/proc_creation_wmic_unexpected_child_process.yml` | 79 | 5,984 | `a3f9a3d5c24384d4` | 2026-12-20 07:10:12 | WMIC Spawned A Child Process (high) |
| `proc_exec_evasion/proc_creation_wsl_download_pipe_or_reverse_shell.yml` | 93 | 6,188 | `833c2b23fa5f6aa0` | 2026-12-20 07:10:12 | WSL Command Line With Download-To-Shell Or Reverse Shell (medium) |
| `sysmon_telemetry/dns_query_chat_webhook_api_unexpected_process.yml` | 135 | 7,588 | `4e1b182d3b5f96a2` | 2026-12-20 07:10:12 | DNS Query For Chat Platform API By Process Other Than Its Client (medium) |
| `sysmon_telemetry/dns_query_crypto_mining_pool_non_browser.yml` | 127 | 7,028 | `60b3e8699a8f70a3` | 2026-12-20 07:10:12 | DNS Query For Cryptocurrency Mining Pool By Non-Browser Process (high) |
| `sysmon_telemetry/dns_query_dead_drop_resolver_staging_path.yml` | 136 | 7,526 | `23e1146d7f8ac4b3` | 2026-12-20 07:10:12 | Social Platform Dead Drop Lookup By Binary In User-Writable Folder Or .NET Utility (high) |
| `sysmon_telemetry/dns_query_doh_resolver_hostname_non_browser.yml` | 137 | 7,474 | `845d18b837ae08e3` | 2026-12-20 07:10:12 | DNS Query For DNS-over-HTTPS Resolver Host By Unexpected Process (medium) |
| `sysmon_telemetry/dns_query_dotnet_utility_external_domain.yml` | 127 | 7,152 | `6e2726fbbe723bc2` | 2026-12-20 07:10:12 | .NET Framework Utility Resolving Non-Certificate Domain (high) |
| `sysmon_telemetry/dns_query_dynamic_dns_provider_non_browser.yml` | 208 | 9,562 | `4fffa27c6966192c` | 2026-12-20 07:10:12 | DNS Query For Dynamic DNS Provider Domain By Non-Browser Process (medium) |
| `sysmon_telemetry/dns_query_file_drop_service_non_browser.yml` | 143 | 7,499 | `cd67a6fe4f0780f9` | 2026-12-20 07:10:12 | DNS Query For Anonymous File Drop Service By Non-Browser Process (medium) |
| `sysmon_telemetry/dns_query_lolbin_low_reputation_tld.yml` | 146 | 7,207 | `2425d3a0cce3f5e7` | 2026-12-20 07:10:12 | Script Host Or Proxy-Execution Binary Resolving Domain On Abuse-Heavy TLD (medium) |
| `sysmon_telemetry/dns_query_lolbin_serverless_hosting_domain.yml` | 139 | 7,627 | `be234ac7254e602a` | 2026-12-20 07:10:12 | Script Host, LOLBin Or Office Process Resolving Serverless Or Free Hosting Domain (medium) |
| `sysmon_telemetry/dns_query_long_hex_label_tunnelling.yml` | 84 | 5,917 | `4e8e46aaee126e9d` | 2026-12-20 07:10:12 | DNS Query With Very Long Hexadecimal Label (medium) |
| `sysmon_telemetry/dns_query_mshta_external_domain.yml` | 99 | 5,991 | `cee5f4ffd9715acb` | 2026-12-20 07:10:12 | Mshta Resolving External Domain (high) |
| `sysmon_telemetry/dns_query_never_network_system_binary.yml` | 99 | 6,264 | `d7951db21eda968f` | 2026-12-20 07:10:12 | DNS Query By Windows Binary That Has No Network Function (high) |
| `sysmon_telemetry/dns_query_ngrok_domains_non_browser.yml` | 107 | 6,542 | `13939c19112673c2` | 2026-12-20 07:10:12 | DNS Query For Ngrok Tunnel Or Agent Domain By Non-Browser Process (medium) |
| `sysmon_telemetry/dns_query_oast_callback_domains.yml` | 129 | 7,235 | `f3707e014078dcd4` | 2026-12-20 07:10:12 | DNS Query For Out-Of-Band Interaction Or Request Capture Domain (high) |
| `sysmon_telemetry/dns_query_paste_service_non_browser.yml` | 138 | 7,340 | `990b983d1f274e0e` | 2026-12-20 07:10:12 | DNS Query For Paste Service By Non-Browser Process (medium) |
| `sysmon_telemetry/dns_query_reverse_tunnel_services.yml` | 143 | 7,516 | `c6ff6bc469c551b3` | 2026-12-20 07:10:12 | DNS Query For Reverse Tunnel Or Port Forwarding Service (medium) |
| `sysmon_telemetry/dns_query_tor_project_non_browser.yml` | 97 | 6,224 | `01c907a5cab2e3c1` | 2026-12-20 07:10:12 | DNS Query For Tor Project Infrastructure By Non-Browser Process (medium) |
| `sysmon_telemetry/net_connection_doh_resolver_ip_non_browser.yml` | 122 | 6,763 | `8eb5ed5303d796e2` | 2026-12-20 07:10:12 | Encrypted DNS To Public Resolver Address By Unexpected Process (medium) |
| `sysmon_telemetry/net_connection_dotnet_utility_public_address.yml` | 128 | 7,278 | `d8f389ce62deff26` | 2026-12-20 07:10:12 | .NET Framework Utility Connecting To Public Address (high) |
| `sysmon_telemetry/net_connection_download_lolbin_public.yml` | 132 | 7,111 | `f8a8973707fae54f` | 2026-12-20 07:10:12 | Rarely Networked Download LOLBin Connecting To Public Address (high) |
| `sysmon_telemetry/net_connection_ftp_public_unusual_process.yml` | 135 | 7,292 | `bb978e62228452ea` | 2026-12-20 07:10:12 | FTP Control Connection To Public Address By Unusual Process (medium) |
| `sysmon_telemetry/net_connection_inbound_to_script_host_or_lolbin.yml` | 117 | 6,709 | `1033c128ce28204c` | 2026-12-20 07:10:12 | Inbound Network Connection Accepted By Script Host Or LOLBin (high) |
| `sysmon_telemetry/net_connection_java_jndi_callback_public.yml` | 104 | 6,187 | `3c32816ce394458e` | 2026-12-20 07:10:12 | Java Process Connecting To Public LDAP Or RMI Port (high) |
| `sysmon_telemetry/net_connection_lateral_ports_from_staging_path.yml` | 120 | 6,855 | `bf9c600cb30b3b1c` | 2026-12-20 07:10:12 | Internal SMB, RPC Or WinRM Connection From Binary In Staging Folder (medium) |
| `sysmon_telemetry/net_connection_ldap_cleartext_public_unusual_process.yml` | 107 | 6,440 | `26efeba125f55d12` | 2026-12-20 07:10:12 | Cleartext LDAP Or Global Catalog Connection To Public Address (medium) |
| `sysmon_telemetry/net_connection_mshta_public_address.yml` | 93 | 5,770 | `81b1d31f308d754d` | 2026-12-20 07:10:12 | Mshta Outbound Connection To Public Address (high) |
| `sysmon_telemetry/net_connection_never_network_system_binary.yml` | 138 | 7,449 | `a1af181ba9b9421e` | 2026-12-20 07:10:12 | Windows Binary That Never Uses The Network Connecting To Public Address (high) |
| `sysmon_telemetry/net_connection_office_lolbin_internal_lateral_ports.yml` | 130 | 6,970 | `8679108d9728e820` | 2026-12-20 07:10:12 | Office Application Or LOLBin Connecting To Internal Remote Administration Port (high) |
| `sysmon_telemetry/net_connection_plain_http_from_temp_binary.yml` | 117 | 6,851 | `99fb892edb0afde4` | 2026-12-20 07:10:12 | Plain HTTP To Unnamed Public Address From Binary In Temp Or Roaming Folder (medium) |
| `sysmon_telemetry/net_connection_rpc_endpoint_mapper_public.yml` | 91 | 5,840 | `6c32566ea16de12a` | 2026-12-20 07:10:12 | Outbound RPC Endpoint Mapper Connection To Public Address (medium) |
| `sysmon_telemetry/net_connection_smb_to_public_address.yml` | 101 | 6,046 | `6c96edabb4c65b26` | 2026-12-20 07:10:12 | Outbound SMB Connection To Public Address (medium) |
| `sysmon_telemetry/net_connection_socks_proxy_port_staging_path.yml` | 109 | 6,322 | `6865187c301fe257` | 2026-12-20 07:10:12 | Binary In User-Writable Folder Connecting To Public SOCKS Or Proxy Port (medium) |
| `sysmon_telemetry/net_connection_ssh_client_web_port_public.yml` | 114 | 6,488 | `0523e4c87011e7b8` | 2026-12-20 07:10:12 | SSH Client Connecting To Public Address On Web Or DNS Port (medium) |
| `sysmon_telemetry/net_connection_tor_relay_ports_public.yml` | 103 | 6,071 | `8f002e72343146d3` | 2026-12-20 07:10:12 | Outbound Connection To Tor Relay Port (medium) |
| `sysmon_telemetry/net_connection_tor_socks_loopback.yml` | 89 | 5,735 | `60cbe7ed930be2ad` | 2026-12-20 07:10:12 | Local Connection To Tor SOCKS Or Control Port By Unexpected Process (medium) |
| `sysmon_telemetry/net_connection_wer_binary_non_web_port.yml` | 98 | 5,959 | `8b3370fba28f6ea8` | 2026-12-20 07:10:12 | Windows Error Reporting Binary Connecting To Public Address On Non-Web Port (high) |
| `webserver/webserver_adminer_remote_database_server.yml` | 146 | 8,062 | `ff6364c6fc7b2d44` | 2026-12-20 07:10:12 | Adminer Session Opened Against A Remote Database Server (medium) |
| `webserver/webserver_antsword_webshell_client_useragent.yml` | 101 | 6,003 | `be264d7f6c043851` | 2026-12-20 07:10:12 | AntSword Web Shell Client User-Agent (high) |
| `webserver/webserver_apache_server_status_exposed.yml` | 132 | 7,070 | `7fa86f4fcbcea678` | 2026-12-20 07:10:12 | Apache Server Status Or Server Info Page Exposed (medium) |
| `webserver/webserver_application_config_source_served.yml` | 147 | 7,625 | `301c078c58a7cb7a` | 2026-12-20 07:10:12 | Application Configuration File Served As Text (medium) |
| `webserver/webserver_application_log_file_served.yml` | 141 | 7,492 | `b2a9b93939ee6fc4` | 2026-12-20 07:10:12 | Application Or Server Log File Served (medium) |
| `webserver/webserver_backup_archive_served.yml` | 168 | 8,040 | `af7e725a3bda7922` | 2026-12-20 07:10:12 | Site Backup Archive Downloaded From The Web Root (high) |
| `webserver/webserver_cloud_tool_credential_file_served.yml` | 146 | 7,535 | `4e9f859594ee59cf` | 2026-12-20 07:10:12 | Cloud Or Developer Tool Credential File Served (high) |
| `webserver/webserver_cpanel_home_directory_file_served.yml` | 145 | 7,560 | `2999af0e0b082b51` | 2026-12-20 07:10:12 | cPanel Account Home Directory File Served (high) |
| `webserver/webserver_database_dump_served.yml` | 132 | 6,968 | `1ecae6caa149ec8b` | 2026-12-20 07:10:12 | Database Dump Or Database File Downloaded (high) |
| `webserver/webserver_debug_profiler_endpoint_served.yml` | 135 | 7,536 | `aaf3d140d9671201` | 2026-12-20 07:10:12 | Framework Debug Or Profiler Endpoint Served (medium) |
| `webserver/webserver_dotenv_file_served.yml` | 118 | 6,603 | `f79fb5fe6bd2ad55` | 2026-12-20 07:10:12 | Environment File Served To A Web Client (high) |
| `webserver/webserver_ds_store_file_served.yml` | 103 | 5,959 | `4167c1225c9b09fb` | 2026-12-20 07:10:12 | macOS .DS_Store Directory Index Served (medium) |
| `webserver/webserver_git_repository_internals_served.yml` | 125 | 6,922 | `da3da54226bf427c` | 2026-12-20 07:10:12 | Git Repository Internals Served From The Web Root (high) |
| `webserver/webserver_ide_deploy_credential_file_served.yml` | 142 | 7,640 | `75f6dbd5f5a14cd4` | 2026-12-20 07:10:12 | IDE Or Deployment Tool Credential File Served (high) |
| `webserver/webserver_known_webshell_filename_success.yml` | 180 | 8,897 | `938e007c65e87784` | 2026-12-20 07:10:12 | Well Known Web Shell Or Mailer Kit File Name Answered With Success (high) |
| `webserver/webserver_p0wny_shell_feature_requests.yml` | 119 | 7,175 | `466874c4a108bcaa` | 2026-12-20 07:10:12 | p0wny Web Shell Feature Requests (high) |
| `webserver/webserver_php_code_in_query_string_success.yml` | 169 | 8,723 | `b9ba1c4b5709076c` | 2026-12-20 07:10:12 | PHP Code Passed In The Query String To A Script That Answered 200 (medium) |
| `webserver/webserver_php_double_extension_file_executed.yml` | 154 | 8,044 | `3004692e9800b898` | 2026-12-20 07:10:12 | File With Upload Filter Bypass Name Answered With Success (high) |
| `webserver/webserver_php_executed_from_well_known_directory.yml` | 118 | 6,822 | `fac2e5ceec8707ac` | 2026-12-20 07:10:12 | PHP Script Executed From The .well-known Directory (high) |
| `webserver/webserver_php_executed_from_wp_core_asset_directory.yml` | 131 | 7,763 | `78430de9e6cb423d` | 2026-12-20 07:10:12 | PHP Script Executed From A WordPress Core Asset Directory (high) |
| `webserver/webserver_php_executed_from_wp_uploads.yml` | 122 | 7,062 | `a035f0f6518cd448` | 2026-12-20 07:10:12 | PHP Script Executed From The WordPress Uploads Directory (high) |
| `webserver/webserver_php_rare_handler_extension_executed.yml` | 128 | 6,899 | `03bd31a7945700b9` | 2026-12-20 07:10:12 | Request To A Rarely Used PHP Handler Extension Answered With Success (medium) |
| `webserver/webserver_php_source_backup_served.yml` | 144 | 7,377 | `ea065b3dc9453b65` | 2026-12-20 07:10:12 | PHP Source Backup Or Editor Swap File Served (high) |
| `webserver/webserver_phpinfo_page_served.yml` | 129 | 6,900 | `7f78af376e12af58` | 2026-12-20 07:10:12 | phpinfo Output Page Served (medium) |
| `webserver/webserver_post_to_php_in_static_content_directory.yml` | 147 | 7,759 | `dbe1b0db9189f9f1` | 2026-12-20 07:10:12 | POST To A PHP Script Inside A Static Content Directory (medium) |
| `webserver/webserver_private_key_file_served.yml` | 147 | 7,562 | `c89a2c96e8b540a8` | 2026-12-20 07:10:12 | Private Key Or Key Store Served To A Web Client (high) |
| `webserver/webserver_search_crawler_useragent_post_to_php.yml` | 141 | 7,674 | `764a8934bec3d2c6` | 2026-12-20 07:10:12 | Search Engine Crawler User-Agent Posting To A PHP Script (medium) |
| `webserver/webserver_server_filesystem_path_in_php_parameter.yml` | 142 | 8,275 | `7aa5c09aba849cef` | 2026-12-20 07:10:12 | Absolute Server Path Passed To A PHP Script (medium) |
| `webserver/webserver_shell_history_or_profile_served.yml` | 129 | 6,873 | `a8f2e9e6dc81b851` | 2026-12-20 07:10:12 | Shell History Or Profile Dotfile Served (high) |
| `webserver/webserver_svn_hg_metadata_served.yml` | 118 | 6,674 | `f5c82cfbc696cb6a` | 2026-12-20 07:10:12 | Subversion, Mercurial Or CVS Metadata Served From The Web Root (high) |
| `webserver/webserver_symlink_cross_account_file_read.yml` | 120 | 7,305 | `e66e66a6b8d09ecb` | 2026-12-20 07:10:12 | Other Hosting Account Files Read Through A Symlink Path (high) |
| `webserver/webserver_webshell_linux_command_in_parameter.yml` | 222 | 9,751 | `7a6b57e1504ef9a6` | 2026-12-20 07:10:12 | Linux Shell Command Passed As A Parameter To A PHP Script (high) |
| `webserver/webserver_wp_config_backup_served.yml` | 121 | 6,866 | `4241dce8fa77f9bf` | 2026-12-20 07:10:12 | WordPress Configuration Backup Or Copy Served (high) |
| `windows_channels/application_aspnet_viewstate_invalid_after_valid_mac.yml` | 64 | 5,672 | `8602c7fb709b248a` | 2026-12-20 11:36:06 | ASP.NET ViewState Rejected As Invalid After Passing The Integrity Check (high) |
| `windows_channels/application_lsass_process_crash.yml` | 64 | 5,814 | `209f94a27c6dbb9d` | 2026-12-20 11:36:06 | LSASS Process Crash Reported In The Application Log (high) |
| `windows_channels/application_msi_remote_management_tool_installed.yml` | 91 | 6,251 | `a3b4f756b78667e1` | 2026-12-20 11:36:06 | Remote Management Tool Installed Through Windows Installer (medium) |
| `windows_channels/application_mssql_code_execution_feature_enabled.yml` | 75 | 5,677 | `79216ea1a0933611` | 2026-12-20 11:36:06 | SQL Server Code Execution Feature Enabled Through Configuration (medium) |
| `windows_channels/application_mssql_xp_cmdshell_first_execution.yml` | 63 | 5,354 | `8417537dacb54efc` | 2026-12-20 11:36:06 | SQL Server Loaded The Extended Procedure Library For Xp_cmdshell (medium) |
| `windows_channels/security_account_builtin_guest_enabled_or_password_set.yml` | 74 | 5,110 | `b09f0cb77c446a43` | 2026-12-20 07:10:12 | Dormant Built-in Account Enabled Or Given A Password By A User (high) |
| `windows_channels/security_account_created_builtin_lookalike_name.yml` | 102 | 6,151 | `033482912ea8919b` | 2026-12-20 07:10:12 | User Account Created With Name Imitating A Built-in Account (high) |
| `windows_channels/security_account_delegation_flag_enabled.yml` | 78 | 5,459 | `e17e2340936a721f` | 2026-12-20 11:36:06 | Kerberos Delegation Flag Enabled On An Account (medium) |
| `windows_channels/security_account_renamed_to_builtin_lookalike.yml` | 85 | 5,601 | `b3d4cbf688ffd9e1` | 2026-12-20 11:36:06 | Account Renamed To Imitate A Built-in Account (high) |
| `windows_channels/security_ds_adidns_wildcard_or_wpad_record_created.yml` | 75 | 5,526 | `06bab62f4b8c58a0` | 2026-12-20 11:36:06 | Wildcard Or WPAD DNS Record Created In AD-Integrated DNS By A User (high) |
| `windows_channels/security_ds_adminsdholder_security_descriptor_modified.yml` | 80 | 5,891 | `995f3746461958d5` | 2026-12-20 11:36:06 | AdminSDHolder Security Descriptor Modified (high) |
| `windows_channels/security_ds_alt_security_identities_added.yml` | 84 | 5,936 | `e36ee6f4243dc445` | 2026-12-20 11:36:06 | Explicit Certificate Mapping Added To An Account (medium) |
| `windows_channels/security_ds_certificate_template_enrollee_supplies_subject.yml` | 87 | 6,243 | `ae581d6bbae39ca7` | 2026-12-20 11:36:06 | Certificate Template Changed To Let The Requester Supply The Subject (high) |
| `windows_channels/security_ds_computer_account_made_domain_controller.yml` | 86 | 5,636 | `387671e4c92b6fad` | 2026-12-20 11:36:06 | Computer Account Flagged As A Domain Controller (high) |
| `windows_channels/security_ds_control_access_domain_object_user_account.yml` | 90 | 6,018 | `04ba88bf1fb0cdb1` | 2026-12-20 11:36:06 | Extended Right Exercised On The Domain Object By A User Account (medium) |
| `windows_channels/security_ds_dmsa_predecessor_link_set.yml` | 84 | 6,007 | `e5bbe5094e6590e7` | 2026-12-20 11:36:06 | Delegated Managed Service Account Linked To A Predecessor Account (high) |
| `windows_channels/security_ds_gpo_file_path_redirected.yml` | 83 | 6,138 | `09f84e7e0350ddfd` | 2026-12-20 11:36:06 | Group Policy Object File Path Redirected Outside SYSVOL (high) |
| `windows_channels/security_ds_member_added_to_privileged_group.yml` | 95 | 6,369 | `815229f6f3b06a0a` | 2026-12-20 11:36:06 | Member Added To A Privileged Active Directory Group (medium) |
| `windows_channels/security_ds_primary_group_set_to_privileged_group.yml` | 87 | 5,859 | `7e253eacd66cdbbb` | 2026-12-20 11:36:06 | Primary Group Of An Account Set To A Privileged Domain Group (high) |
| `windows_channels/security_ds_user_principal_name_spoofing.yml` | 86 | 5,915 | `71ff0e314dd1c756` | 2026-12-20 11:36:06 | User Principal Name Changed To A Bare Or Machine-Style Name (high) |
| `windows_channels/security_explicit_credential_logon_from_proxy_binary.yml` | 95 | 6,166 | `8af73d604d08e746` | 2026-12-20 07:10:12 | Explicit Credential Logon By Script Host Or Proxy Execution Binary (medium) |
| `windows_channels/security_explicit_credential_logon_from_staging_path.yml` | 88 | 5,936 | `5c8564f675496dac` | 2026-12-20 07:10:12 | Explicit Credential Logon By Binary In Staging Directory (medium) |
| `windows_channels/security_kerberos_des_ticket_issued.yml` | 80 | 5,390 | `8b5193a15bd7c2c2` | 2026-12-20 07:10:12 | Kerberos Ticket Issued With DES Encryption (medium) |
| `windows_channels/security_kerberos_pkinit_tgt_user_account.yml` | 79 | 5,368 | `4db4b9d601a63e9c` | 2026-12-20 11:36:06 | Certificate-Based Kerberos TGT Request For A User Account (medium) |
| `windows_channels/security_kerberos_tgt_request_proxiable_tool_options.yml` | 77 | 5,368 | `c54f75b8d4a5562e` | 2026-12-20 07:10:12 | Kerberos TGT Request With Ticket Options Used By Offensive Kerberos Libraries (high) |
| `windows_channels/security_kerberos_tgt_request_rc4_user_account.yml` | 81 | 5,583 | `b70539df8bdef2ae` | 2026-12-20 07:10:12 | Kerberos TGT Issued With RC4 Encryption For A User Account (medium) |
| `windows_channels/security_local_group_membership_enumerated_remotely.yml` | 75 | 5,362 | `9d7ddcde819f15c5` | 2026-12-20 11:36:06 | Local Group Membership Enumerated Remotely By A User Account (medium) |
| `windows_channels/security_logon_advapi_from_script_host_or_staging_path.yml` | 138 | 7,491 | `b9e4cf09e595b190` | 2026-12-20 07:10:12 | LogonUser Credential Logon From Script Host Or Staging Directory (medium) |
| `windows_channels/security_logon_interactive_builtin_guest_or_default_account.yml` | 98 | 5,963 | `ac2a4f00a405ed27` | 2026-12-20 07:10:12 | Interactive Or Remote Desktop Logon By Dormant Built-in Account (high) |
| `windows_channels/security_logon_interactive_service_named_account.yml` | 108 | 6,279 | `610b115fee57e76c` | 2026-12-20 07:10:12 | Interactive Or Remote Desktop Logon By Service-Named Account (medium) |
| `windows_channels/security_logon_ntlm_offensive_distro_workstation_name.yml` | 102 | 6,061 | `f79530ec98ca7958` | 2026-12-20 07:10:12 | NTLM Network Logon From Offensive Distribution Hostname (high) |
| `windows_channels/security_per_user_audit_policy_changed_by_user.yml` | 59 | 4,706 | `29a138583b82f334` | 2026-12-20 11:36:06 | Per-User Audit Policy Changed By A User Account (high) |
| `windows_channels/security_service_installed_from_staging_directory.yml` | 98 | 6,224 | `d35120d0572597fe` | 2026-12-20 11:36:06 | Service Installed From A Staging Directory - Security Log (medium) |
| `windows_channels/security_share_admin_browser_credential_store_access.yml` | 87 | 5,831 | `c59477b305af27fe` | 2026-12-20 11:36:06 | Browser Credential Database Read Through Admin Share (high) |
| `windows_channels/security_share_admin_dpapi_credential_store_access.yml` | 87 | 5,990 | `19264ae02719f283` | 2026-12-20 11:36:06 | DPAPI Master Key Or Credential Store Read Through Admin Share (high) |
| `windows_channels/security_share_admin_key_and_history_file_access.yml` | 103 | 6,387 | `e47cfb2ca8f2f688` | 2026-12-20 11:36:06 | Private Key, Cloud Credential Or Shell History Read Through Admin Share (medium) |
| `windows_channels/security_share_admin_phantom_service_dll_write.yml` | 97 | 6,065 | `90be0d0fe56ccad8` | 2026-12-20 11:36:06 | Phantom Service DLL Name Accessed Through Admin Share (high) |
| `windows_channels/security_share_admin_root_executable_write.yml` | 97 | 5,991 | `e7e0176e4145f560` | 2026-12-20 11:36:06 | Executable Written To The Root Of ADMIN$ By A User Account (high) |
| `windows_channels/security_share_admin_startup_folder_payload.yml` | 94 | 5,974 | `d356c66fd7cbec20` | 2026-12-20 11:36:06 | Autostart File Placed In Startup Folder Through Admin Share (high) |
| `windows_channels/security_share_admin_webroot_script_write.yml` | 100 | 6,072 | `e38a098c5dd17a19` | 2026-12-20 11:36:06 | Server-Side Script Written To Web Root Through Admin Share (medium) |
| `windows_channels/security_share_coercion_rpc_pipe_user_account.yml` | 81 | 5,477 | `44a2910b7ee7ed4a` | 2026-12-20 11:36:06 | Coercion-Prone RPC Pipe Opened Over IPC$ By A User Account (medium) |
| `windows_channels/security_share_impacket_exec_output_file.yml` | 102 | 6,255 | `a42ffc9cd416d1ee` | 2026-12-20 11:36:06 | Impacket Remote Execution Output File On Admin Share (high) |
| `windows_channels/security_share_null_session_management_pipe.yml` | 91 | 5,654 | `6400a365dc300458` | 2026-12-20 11:36:06 | Null Session Access To Account Or Service Management Pipe (medium) |
| `windows_channels/security_share_remote_registry_pipe_user_account.yml` | 96 | 5,966 | `90fd4466de7bacce` | 2026-12-20 11:36:06 | Remote Registry Pipe Opened Over IPC$ By A User Account (medium) |
| `windows_channels/security_share_sysvol_gpo_settings_file_write.yml` | 84 | 6,061 | `a32484115b8626f7` | 2026-12-20 11:36:06 | Group Policy Settings File Modified In SYSVOL By A User Account (medium) |
| `windows_channels/security_share_sysvol_netlogon_executable_write.yml` | 91 | 5,692 | `9d4f5a66cfb03cd8` | 2026-12-20 11:36:06 | Executable Or Script Written To SYSVOL Or NETLOGON By A User Account (medium) |
| `windows_channels/security_task_created_download_cradle_or_encoded_command.yml` | 88 | 6,717 | `bff2382be886ef7d` | 2026-12-20 11:36:06 | Scheduled Task Created With Download Cradle Or Encoded Command (high) |
| `windows_channels/security_task_created_impacket_atexec_pattern.yml` | 75 | 6,291 | `40d08b53c2e4acb1` | 2026-12-20 11:36:06 | Scheduled Task Matching The Impacket Atexec Pattern (high) |
| `windows_channels/security_task_created_in_windows_namespace_by_user.yml` | 76 | 5,537 | `33c5280fa71b6836` | 2026-12-20 11:36:06 | Scheduled Task Registered Under The Windows Task Folder By A User (medium) |
| `windows_channels/security_wfp_desktop_utility_connection_to_public_address.yml` | 97 | 6,338 | `16f14ed29f77555d` | 2026-12-20 11:36:06 | Offline Desktop Utility Allowed To Connect To A Public Address (high) |
| `windows_channels/security_wfp_outbound_smb_to_public_address.yml` | 91 | 5,870 | `566f95829022e1fd` | 2026-12-20 11:36:06 | SMB Connection Allowed To A Public IPv4 Address (medium) |
| `windows_channels/security_wfp_proxy_binary_connection_to_public_address.yml` | 102 | 6,294 | `2172a8d7d7dd910c` | 2026-12-20 11:36:06 | Proxy Execution Binary Allowed To Connect To A Public Address (medium) |
| `windows_channels/system_kdc_ticket_full_pac_signature_invalid.yml` | 65 | 4,985 | `ed141e3183fb23f7` | 2026-12-20 11:36:06 | KDC Received A Ticket With An Invalid Full PAC Signature (medium) |
| `windows_channels/system_netlogon_vulnerable_secure_channel_denied.yml` | 65 | 4,803 | `0c0b120b51c9b7db` | 2026-12-20 11:36:06 | Netlogon Denied A Vulnerable Secure Channel Connection (medium) |
| `windows_channels/system_sam_builtin_administrator_lockout_threshold.yml` | 66 | 4,967 | `84fc9ef98fa2dfa0` | 2026-12-20 11:36:06 | Built-in Administrator Exceeded The Lockout Threshold (medium) |
| `windows_channels/system_service_binary_on_remote_unc_path.yml` | 92 | 5,996 | `18f33ea744b7212a` | 2026-12-20 11:36:06 | Service Image Path Points To A Remote UNC Location (high) |
| `windows_channels/system_service_binary_with_data_file_extension.yml` | 103 | 6,077 | `cdfe118da8c3960a` | 2026-12-20 11:36:06 | Service Image Path Is A File With A Data Or Document Extension (high) |
| `windows_channels/system_service_commercial_tunnel_agent.yml` | 93 | 6,143 | `3b41c43286d3541c` | 2026-12-20 11:36:06 | Internet Tunnel Agent Installed As A Service (medium) |
| `windows_channels/system_service_image_path_runs_admin_command.yml` | 106 | 6,380 | `ff8e775f0da87e15` | 2026-12-20 11:36:06 | Service Installed To Run An Account, Registry Or Recovery Tampering Command (high) |
| `windows_channels/system_service_kernel_driver_nonstandard_path.yml` | 102 | 6,604 | `be93a68a45441f6d` | 2026-12-20 11:36:06 | Kernel Driver Service Installed From Outside The System Driver Locations (medium) |
| `windows_channels/system_service_new_svchost_hosted_service.yml` | 79 | 5,641 | `d438aa840fbfa0ad` | 2026-12-20 11:36:06 | New Service Registered To Run Inside Svchost (medium) |
| `windows_channels/system_service_offensive_tunneling_tool.yml` | 100 | 6,134 | `731f21bc5bdf7eef` | 2026-12-20 11:36:06 | Offensive Tunneling Or Pivoting Tool Installed As A Service (high) |
| `windows_channels/system_service_system_process_name_outside_system32.yml` | 108 | 6,431 | `c9cb2fc76a46cdc3` | 2026-12-20 11:36:06 | Service Binary Named Like A Windows System Process Outside System32 (high) |
| `windows_channels/windefend_asr_office_blocked_launching_interpreter.yml` | 92 | 5,931 | `9ea1c13692495d10` | 2026-12-20 11:36:06 | Attack Surface Reduction Blocked Office From Launching An Interpreter (high) |
| `windows_channels/windefend_default_threat_action_set_to_allow.yml` | 66 | 5,170 | `52fc340f9fc1fa53` | 2026-12-20 11:36:06 | Defender Default Threat Action Set To Allow Or No Action (high) |
| `windows_channels/windefend_detection_c2_framework_implant.yml` | 87 | 5,674 | `1726556245075f5b` | 2026-12-20 11:36:06 | Defender Detection Of A Command And Control Framework Implant (critical) |
| `windows_channels/windefend_detection_credential_or_directory_attack_tool.yml` | 109 | 6,330 | `64a20fc5e48f2f75` | 2026-12-20 11:36:06 | Defender Detection Of A Credential Theft Or Directory Attack Tool (high) |
| `windows_channels/windefend_detection_in_sysvol_or_netlogon.yml` | 71 | 5,111 | `fe69b310f857849c` | 2026-12-20 11:36:06 | Defender Detection Inside SYSVOL Or NETLOGON (high) |
| `windows_channels/windefend_detection_web_shell_or_web_server_content.yml` | 98 | 6,087 | `220426c65d524c5f` | 2026-12-20 11:36:06 | Defender Detection Of A Web Shell Or Inside Web Server Content (high) |
| `windows_channels/windefend_exclusion_added_executable_type_or_interpreter.yml` | 106 | 6,899 | `6aaa0fa7c4a25393` | 2026-12-20 11:36:06 | Defender Exclusion Added For Executable File Types Or System Interpreters (high) |
| `windows_channels/windefend_exclusion_added_staging_path_or_drive_root.yml` | 83 | 5,794 | `925c5a0f8a78aa16` | 2026-12-20 11:36:06 | Defender Path Exclusion Added For A Staging Directory Or Whole Drive (high) |
| `windows_channels/windefend_protection_components_disabled_by_config.yml` | 78 | 6,184 | `0001719c981cc7b0` | 2026-12-20 11:36:06 | Defender Protection Component Switched Off Through Configuration (high) |
| `windows_channels/windefend_threat_remediation_failed.yml` | 67 | 5,009 | `66b4a1c8996659b4` | 2026-12-20 11:36:06 | Defender Could Not Remediate A Detected Threat (high) |

---

[Contents](README.md) | [Back: Settings encyclopedia](33-settings-encyclopedia.md) | [Next: Index of every function, method, type and macro](35-index-of-every-function-method-type-and-macro.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
