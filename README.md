# Aeternae SOC Community Edition

A security operations center inside your own Splunk, free for everyone, by Aeternae Research. This is the public edition: all of it is here, under the
GNU General Public License, version 3, and **issues, fixes and new detections are welcome** ("Help" and "Helping", below).

**[Join us on Discord](https://discord.gg/V7rcbYpMHk)** to ask, talk or show what you built. Faults go into an [issue](https://github.com/Aeternae-Ai/aeternae-soc/issues/new/choose), so that they are not lost.

[![Aeternae SOC Community Edition, a first install with made-up data, each of the five install steps with its number written under the picture: Splunk's Install App From File, the restart, Setup fetching the detections from GitHub and checking the install, who works the queue, then the first alerts in the triage queue and an investigation](docs/pictures/demo.gif)](https://aeternaeresearch.com/soc#demo)

The picture is the Community Edition itself: a first install of build 188 on a Splunk Enterprise 10.9.0.3 test copy, from Splunk's own Install App From File to alerts in the
queue, with the five steps of "Install" below written under it. 46 seconds, and it repeats. The data in it is made up: every machine, person and address is invented.

**[Watch the whole walk-through](https://aeternaeresearch.com/soc#demo)**: 14 minutes, no sound, with a list of the pages to jump to. It was recorded in our own Splunk, on the owners' edition: the
process tree, the page "Indicators and KEV" and the sensor part of Setup in that film are not in the Community Edition.

![Aeternae Research](aeternae_threat_hunting/static/screenshot.png)

Splunk collects logs. This app turns them into work a person can do:

* **Detections.** 7,770 of them, converted from open rule sets (Sigma, Splunk Security Content, Hayabusa and others) and
  446 written for this app, each with test events. It looks at what your Splunk already receives and switches on those that
  can read it. The rest wait and say what they are waiting for.
* **A queue.** What a detection finds becomes an alert with its evidence, and a repeat within a day is added to the open one. Assign it,
  write notes, close it with a reason, or send it to Jira, another ticket system or e-mail. Every step is kept in an audit trail.
* **Investigation.** One page per host, user or address; ATT&CK coverage; who is behind an address.
* **Tuning with an undo.** Exclude, mute or switch off a detection, see what that removed, and take it back.
* **Several clients in one console**, each with its own data, for people who look after more than one organisation.
* **An AI assistant, if you want one**, with your own key for the provider you choose. Off until you switch it on.

It is for people who defend something and have no budget for it: small organisations, schools, clubs, volunteers, home labs.

> **Made on one Splunk Enterprise 9.0.0 on Windows, and tested there up to build 180. Builds 183 to 193 were also run on Splunk Enterprise 10.9.0.3 on Linux, on a test copy:
> install, Setup, every page, the packs; since build 190 with public practice data. No other version was tried.** What was tested on build 193 and what was not:
> [release notes](docs/RELEASE-NOTES.md). First community release, version 0.11.0. If you use it, on any version,
> please [open an issue](https://github.com/Aeternae-Ai/aeternae-soc/issues/new/choose) as soon as something is off, and also when it works.

Everything else is said below as what it is: tried, checked on paper, or not tried. Who we are, the problem we are trying to solve, and how this was made (with a lot of AI, and we say so):
[docs/STORY.md](docs/STORY.md).

**An endpoint sensor of our own is coming, as a separate commercial product.** It is not in here, it is not open source and will not be, and it is not ready yet. Trial runs will come
soon: **[join the waiting list](https://aeternaeresearch.com/soc/waitlist)**, or write to director@aeternaeresearch.com. Nothing in the Community Edition depends on it.

## Working with an AI assistant

This repository teaches an AI assistant how the app works, so that it can help you install it, search the queue, write detections or change the code
without guessing. Six skills are in `.claude/skills/`. Start with **`aeternae-soc`**: it is the index and sends you to the right one.

| Skill | For |
|---|---|
| [aeternae-soc](.claude/skills/aeternae-soc/SKILL.md) | the index: what you want, which skill, which page. Start here. |
| [aeternae-soc-setup](.claude/skills/aeternae-soc-setup/SKILL.md) | installing, setting up, repairing |
| [aeternae-soc-queries](.claude/skills/aeternae-soc-queries/SKILL.md) | searches over alerts, notes, tickets, tunings and the audit trail; reports |
| [aeternae-soc-detections](.claude/skills/aeternae-soc-detections/SKILL.md) | detection packs, alerts of your own, Sigma rules; checks a pack file |
| [aeternae-soc-clients](.claude/skills/aeternae-soc-clients/SKILL.md) | several organisations in one app |
| [aeternae-soc-developer](.claude/skills/aeternae-soc-developer/SKILL.md) | changing, reviewing and testing the source |

Claude Code finds them by itself when you open this repository. For the Claude app, take the `.skill` files from the Releases page. Other assistants
can be pointed at the folder ([more](docs/README.md#skills-the-same-knowledge-for-an-ai-assistant)).

`AGENTS.md` describes the insides, for people and for coding agents; its rules hold for both. `CLAUDE.md`, `GEMINI.md`, `.cursorrules` and
`.windsurfrules` are there for the assistants that look for those files. A change made with an assistant is checked like any other:
`sh tests/run_all.sh` before you send it in.

## What you need

| | |
|---|---|
| Splunk Enterprise | Run on 9.0.0 (up to build 180) and on 10.9.0.3 (builds 183 to 193, a test copy). **The versions in between have not been tried**; see "Splunk 10" below. One server (search head and indexer in one); a search head cluster has not been tried. **Not for Splunk Cloud:** the app installs its detections into its own folders, which Splunk Cloud does not allow (`CHANGELOG.md`, build 186, lists this and the other places where the package departs from Splunk's rules for Cloud apps). |
| Operating system | Windows (with Splunk 9.0.0, up to build 180) and Linux (with Splunk 10.9.0.3, builds 183 to 193: install, Setup, every page, the packs). Builds 181 to 193 were not installed on Windows. |
| The KV store | Has to run (it does unless somebody switched it off). |
| Logs | Best with Windows event logs and Sysmon, which most detections read. `sysmon/` has scripts that install Microsoft's Sysmon with a fitting configuration. |
| Rights | You install and set up as a Splunk admin. |
| Way out to the internet | Only for the public threat lists and what you switch on yourself. The app works without it. |

### Which Splunk licence

What Splunk's own documentation says ([licence types](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configure-splunk-licenses/types-of-splunk-enterprise-licenses),
[Splunk Free](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.4/configure-splunk-licenses/about-splunk-free)), and what it means here:

| Licence | Per day | For this app |
|---|---|---|
| Enterprise Trial (comes with every new install) | 500 MB, for 60 days | Everything works except Setup > Test data, which needs more than 1 GB a day. |
| **Splunk Free** (after the trial) | 500 MB, no end date | **The alert queue does not fill by itself.** Splunk Free does not trigger alerts, and the queue is filled by an alert action. There are also no users and roles: whoever can open Splunk Web is an administrator, so never let it be reached from a network you do not trust, and do not use the app's client logins or access rules. Pages, the detection catalogue and searches run by hand do not depend on alerts. Nobody has tried the app on Splunk Free yet; if you do, tell us what you find. |
| Developer | 10 GB, for 6 months, can be renewed | Everything works. Splunk allows it for developing and testing, not for production. |
| Enterprise | what you bought | Everything works. |

**Leave some room.** When an app is installed or an input is changed, Splunk restarts its reader of the Windows logs. In about 180 such
restarts here it lost its place once and read most of a day of Sysmon again: 600 MB, stored twice. On a 500 MB licence that is a day
over the limit. The hourly look of the Optimizer tells you when it happens.

Go over the daily amount on three days within 30 and Splunk Free stops searching until the count drops; it goes on collecting.

## Install

The short way is here; the long one, with every step and what to do when it goes wrong, is in the [manual](docs/install/README.md).

1. **Download** the complete app (`aeternae-soc-community-0.11.0-build<N>.tgz`, the newest build on the Releases page) and
   `SHA256SUMS.txt` beside it, and compare the checksum: `sha256sum -c SHA256SUMS.txt --ignore-missing` on Linux,
   `Get-FileHash <the file>` in PowerShell.
2. **Install it** in Splunk Web as an admin: the gear next to Apps, **Install app from file**, choose the file, **Upload**.
3. **Restart Splunk** once, also when it does not ask (Settings > Server controls). The part that serves logins with limited
   rights is read only when Splunk starts.
4. **Open the app.** It opens on **Setup**. Press **Set everything up and check it**: it looks for your logs, switches on
   the detections that can read them, installs the packs that come with the app and compares the result with what this version
   should look like. This can take several minutes; the page says what it is doing.
5. **Say who works the queue**: **Setup > Access**, choose the roles, press **Save access** and wait until the line under it says "Saved".
   On your own, `admin` is enough.
6. **Press Finish setup and open the Command center**: **Setup > Data**, beside **Scan again**. Nothing else marks the app as set up.

To remove it: `splunk remove app aeternae_threat_hunting` on the command line, or delete the folder
`etc/apps/aeternae_threat_hunting`; then restart. Its indexes
(`aeth_audit` and `aeternae`) stay on disk until you delete them.

**Emergency stop.** Too much load, or anything else you do not like: disable the app under Apps > Manage apps. Its scheduled
searches stop with it. Nothing is lost.

### The packages for Splunkbase: without the detections, and without the test events

A detection is text that says what an attack looks like: thousands of command lines, script fragments and names of malware. Every
detection of our own also comes with test events, command lines of real attacks written out as text. Virus scanners read the text
of a package and take all of that for the attacks themselves: Splunkbase's upload check turned 0.11.0 away with "Malware detected
in the uploaded package", and ClamAV and others name `default/savedsearches.conf` and the detection catalogue. So the package that
goes to Splunkbase comes without the detections, and they are a download of their own:

| File | What it is | Where |
|---|---|---|
| `aeternae-soc-community-0.11.0-build<N>.tgz` | the complete app, detections and test events included | this repository, Releases |
| `...-without-detections.tar.gz` | the app without detections and test events: what goes to Splunkbase | [aeternae-soc-without-tests](https://github.com/Aeternae-Ai/aeternae-soc-without-tests) |
| `...-detections.tar.gz` | the detections, the lookups of the imported rules and the packs, with their licences | [aeternae-soc-without-tests](https://github.com/Aeternae-Ai/aeternae-soc-without-tests) |
| `...-tests.tar.gz` | the test events alone, with the licence | [aeternae-soc-test-events](https://github.com/Aeternae-Ai/aeternae-soc-test-events) |

Install the app, open Setup and press **Set everything up and check it**. It fetches the detections from GitHub, checks that they
are the file this build was made with, installs them and goes on. That needs no command line, and as a rule no second restart: Setup says so
when Splunk has to be restarted once more. **Download and install the detections** under Setup > Detection packs does that step alone. You have to be an admin, and Splunk needs write access to the
app's own folder. If your Splunk reaches the internet through a proxy, it has to be in the environment Splunk is started with
(`HTTPS_PROXY`).

**A Splunk that cannot reach GitHub:** fetch `...-detections.tar.gz` of the same version and build on another computer, put it under its own name
into `$SPLUNK_HOME/etc/apps/aeternae_threat_hunting/local/` on the Splunk server, and press the same button.
When Setup says that the file "is not at its address on GitHub (yet)", GitHub was reached and the file is not published there yet: press the button again
later, or bring the file in the same way.

**Without the button:** unpack the detections over the app (`tar -xzf ...-detections.tar.gz -C "$SPLUNK_HOME/etc/apps"`), restart
Splunk, then press **Set everything up and check it**.

Until then the app has its pages, its queue and its commands and no detection, and Setup says so. When the installed detections belong to another build, Setup says
"Detections of another build are in place. Install the detections to get the ones that belong to this build." With the detections in place the
app is the complete one, byte for byte, but for the test events: no page, no search and no detection of the installed app reads
those, they are for whoever works on detections (`python3 -m aeth_pipeline validate` runs them in a Splunk).
`python3 -m aeth_pipeline release` makes all the files, and `SHA256SUMS.txt` in the two repositories has the checksums.

## The first hour

| Do this | You should see |
|---|---|
| **Command center** | How many detections run, how many wait for data, and whether anything is failing. |
| **Setup > Data** | One line for each kind of log it knows, with how many of the needed fields are really there. A gap here is a detection that cannot fire. |
| After an hour or so, look at **Triage** | Each group of detections runs once an hour. The first alerts are mostly your own software doing ordinary things. |
| Open an alert, read the evidence, close it | Choose "false positive" or "benign" when it is harmless. If it comes back every hour, **Mute for this entity** or make an exclusion. |
| **Detect > Tuning** | Everything you muted or excluded, how much it removed, and an Undo for each. |
| **Detect > Engine health** | Whether every search ran. Read it before you trust a quiet queue. |

No logs from other machines yet? Start with the Windows event logs of one PC and Sysmon on it. Want to see detections fire
without waiting for an attack? **Setup > Test data** downloads recordings of real attack techniques that Splunk publishes
(9 GB in all, spread over days to stay inside your licence) into an index of its own. It needs a licence of more than 1 GB a day.

## What it costs

* **CPU.** About 510 scheduled searches run every hour, spread over the hour, each over one hour of logs. Splunk's rule of
  thumb is that a running search uses up to one CPU core, and its [reference machine](https://help.splunk.com/en/splunk-enterprise/get-started/deployment-capacity-manual/9.4/performance-reference/reference-hardware)
  has 12 cores and 12 GB of memory. A smaller machine works with less data; **Detect > Engine health** shows searches that were
  skipped or slow. If there are any, switch off sources you do not need in **Setup > Data**.
* **Disk.** The app itself takes about 30 MB, plus the public lists it downloads. The audit trail and evidence are kept for two
  years, unless you change that in `indexes.conf`. A copy of the queue is written every night, the
  last 14 are kept.
* **Licence.** What the app writes into its own indexes (evidence of each alert, the audit trail and status lines)
  is indexed like any other data. Evidence is a small sample for each alert.
* **Money.** None for the app. An AI provider charges you for what you ask it, if you use one.

## What leaves your Splunk

From the first day the app downloads public block lists (Tor exits, Spamhaus DROP, FireHOL, abuse.ch, IP-to-ASN). It sends
nothing about you to fetch them beyond the request itself. Everything else waits until an admin sets it up or somebody asks for it:

| What | Goes to | When |
|---|---|---|
| Alert text, evidence and your questions | The AI provider you chose, or your own address | Somebody uses the AI, or "burnout mode" is on (the AI works through the queue by itself) |
| Web lookups by the AI | The same provider's web search | The AI decides to look something up |
| A public address you look up | GreyNoise, which answers without a key, and AbuseIPDB, VirusTotal and Shodan once you saved a key for them | Somebody presses **Enrich IP** on an alert or **Full lookup with your keys** on the OSINT page, or runs `aethenrich` |
| A domain or file hash you look up | VirusTotal, once you saved a key for it | Somebody runs `aethenrich` |
| Your company's domain names | Hudson Rock | You switched it on and saved a key |
| Ticket text with evidence | Your Jira, other ticket system, webhook or mail server | Somebody escalates, or automatic tickets are on |
| A request for your own System Log | Your Okta organisation | You entered its address and a token |
| Downloads of test data | GitHub | You start Setup > Test data |

Nothing is ever sent to Aeternae Research.

## Splunk 10

Builds 183 to 193 were run on Splunk Enterprise 10.9.0.3 on Linux, on a test copy: install, Setup, every page, the packs; since
build 190 with public practice data. Checked apart from that, without a Splunk: the search commands start on Python 3.9, 3.11, 3.12, 3.13 and 3.14
(Splunk 9.0 brings 3.7, Splunk 10 3.9, and since [10.9](https://help.splunk.com/en/splunk-enterprise/get-started/install-and-upgrade/10.9/upgrade-or-migrate-splunk-enterprise/about-upgrading-to-10.9-read-this-first)
apps run on 3.13); all pages are version 1.1 (jQuery 3); there are no Node.js, CherryPy or Mako parts. The Command center and
Engine health reload themselves, for which 10.4 and newer want the capability `auto_refresh_dashboards` for users who are not admins. Try
it on a test server first, and please report what happens, good or bad.

## When the logs flood: the Optimizer

**Detect > Optimizer** finds what floods this Splunk: log sources, programs that are started over and over, searches,
alerts, disk. It says who makes the noise, what it costs and what you would no longer see, and most of it goes away with
one press. **Undo** puts the old setting back.

* "Check now" takes about a minute and changes nothing. The same check runs once a night.
* Many Windows servers log Splunk itself: every index clean-up, search and settings check, with every library loaded.
  The filters for that only leave out Splunk's own programs from Splunk's own folder, started by Splunk, and only signed
  libraries. Whatever else Splunk starts (`python3.exe`, `cmd.exe`, `powershell.exe`) stays in the log.
* A change is an ordinary setting in `inputs.conf`: a `blacklist` value of a Windows event log input, or `disabled = 1`.
  It works within seconds, without a restart. Filters that somebody else wrote are never touched.
* Logs that a forwarder sends can only be thinned out on the forwarder: the page shows the lines for its `inputs.conf`.
* Three modes. **Off**: no hourly look. **Tell me** (as shipped): a source far above its usual hour, or a log that
  Splunk has read twice, opens one low alert a day, three alerts a day at most. **Fix the safe ones**: it also applies the fixes marked safe by itself.
* Reading the page needs a SOC role, changing something needs an admin.

## Make it your own

| You want | Do this |
|---|---|
| An alert of your own | Setup > Detection packs, "Your own alerts": one search, a severity, how often. |
| More detections | A pack is one JSON file, installed in Setup without a restart: `PACKS.md`. Any folder of Sigma rules can be turned into one. |
| Another log source or format | The wizard at the end of Setup > Data maps your fields to the ones the detections use. |
| Another ticket system | A few lines of JSON in Setup > Tickets, no code: `TICKETS.md`. |
| Hunts of your own | Save a search in this app under a name that begins with `AETH - `; it shows up in the Hunt menu. |
| Several clients | `TENANCY.md`. |
| To change the app | `CONTRIBUTING.md`, and `AGENTS.md` for how it works inside. |

## Before you give a client's staff a login

**Client users can be given logins since 0.10.15, with care.** Splunk's KV store has no permissions for single records, so the
app keeps the queue closed to everyone but the SOC roles and serves client users through a gate of its own, which gives them
their own records and nothing else (`TENANCY.md`, "The gate"). It was tried with a
client login on one Splunk 9.0.0 (0.10.15) and on one Splunk 10.9.0.3 (build 193), not more. So:

* keep the lock on (Setup > Access) and press **Check** next to "Check roles and users";
* give each client its own Splunk role with its own indexes, the one Setup makes, and no other. Splunk's own `user` and
  `power` roles search every index;
* know what is not closed: the settings record (there are no secrets in it) can be read by every role that can open the app;
* removing a client does not delete its Splunk role. Delete it yourself, or its users keep searching the index.

## Backup and upgrade

Every night the app writes its records (alerts, notes, tickets, tunings, settings) to `$SPLUNK_HOME/var/aeternae_backup/` and
keeps 14 files. `| aethbackup action=list` shows them, `| aethbackup action=run` writes one now, and
`| aethbackup action=restore file=<name> collection=aeth_alerts confirm=aeth_alerts` brings one collection back. Keys are not in
them. Protect that folder: it holds everything your analysts wrote.

To upgrade: write a backup, install the new package over the old one with "Upgrade app" ticked, restart Splunk, read
`CHANGELOG.md` and do what its "Do once" lines say ([release notes](docs/RELEASE-NOTES.md) has them in one list). After an update with the package that comes without its detections (the one
from Splunkbase), press **Set everything up and check it** in Setup: until then the detections are out. To go back, install the
previous package the same way and bring back the detections of that build: from build 183 on with the same button, for build
182 by unpacking its detections file over the app as its notes say. Old closed alerts are kept for ever unless you switch on
the saved search **AETH Backup - Delete old closed alerts**.

## Help

* A question, or something is broken: open an issue. Say which version (`default/app.conf`), which Splunk and which operating
  system, and leave out names, addresses and log lines that are yours.
* A quick question, or company: [Discord](https://discord.gg/V7rcbYpMHk). The same goes there: no names, keys or log lines of real systems.
* A security hole: never as an issue, and not on Discord. `SECURITY.md` says how.
* How to install it, set it up and get it running again: the [installation and setup manual](docs/install/README.md).
* How it is built, down to every search and function: the [application atlas](docs/atlas/README.md). All documents: [docs/](docs/README.md).
* With an AI assistant: six skills in `.claude/skills/` teach it the app; `aeternae-soc` is the index of the others ([which ones](docs/README.md#skills-the-same-knowledge-for-an-ai-assistant)).

There is no support contract behind this project and no promise of an answer by a certain day.

## Helping

Tell us what happened on your Splunk: version, operating system, licence, what worked. That is the most useful thing right now.
Corrections, detections, translations of vendor field names and better words are welcome too: `CONTRIBUTING.md`. Be kind:
`CODE_OF_CONDUCT.md`.

## Licence, names and credits

Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com

Aeternae SOC is free software under the GNU General Public License, version 3 (`LICENSE`), without any warranty. You may use and change it. When you pass it
on, changed or not: the licence, the copyright line and the notices stay, the full source goes along under the same licence, and you say what you
changed. `LICENSING.md` says it in plain words, with the additional terms. The detections and data the app brings from others keep their own licences and
authors: `NOTICE.md` and `licenses/`. The author and source of every imported rule are shown with it.

AETERNAE is a service mark of Ashley Perez and Joshua Ragland (USPTO application serial no. 99917733). A modified version may
use the name only together with the logo, unchanged, and with your own name next to them; there is a field for it in Setup.
The whole rule is in `BRANDING.md`. Splunk is a trademark of its owner; this project is not made, sponsored or checked by Splunk.
