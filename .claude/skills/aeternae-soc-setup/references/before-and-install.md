# Before you start, install, upgrade, remove

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

**Contents.** 1.1 What the app is; 1.2 The way of a log line to an alert; 1.3 What you need; 1.4 Which Splunk licence; 1.5 Size: CPU, memory, disk, licence; 1.6 Rights; 1.7 Ways out to the network; 1.12 Clocks and names; 1.13 Checklist to print; 2. Install; 2.1 Download and compare; 2.2 Install in Splunk Web; 2.3 Restart, and why; 2.4 First opening; 2.5 "Set everything up and check it"; 2.6 The first ten minutes after it; 2.7 Upgrade from an older version; 2.8 Remove it completely; 2.9 Emergency stop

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


## 2. Install

### 2.1 Download and compare

1. From the Releases page (https://github.com/Aeternae-Ai/aeternae-soc/releases) take two files: `aeternae-soc-community-0.11.0-build<N>.tgz` (the app, about 6 MB; `<N>` stands for the build, take the highest) and `SHA256SUMS.txt`. For Windows machines
   also `aeternae-sysmon-0.11.0.zip` (1.9, step 2).
2. Do not unpack the app. Splunk wants the `.tgz` file as it is. Some browsers unpack or rename it: the name has to end in `.tgz`.
3. Compare the checksum. It is a long number worked out from the content of the file. If one bit differs, the number is another one.

| System | Command | What you want to see |
|---|---|---|
| Linux, macOS | `sha256sum -c SHA256SUMS.txt --ignore-missing` | `aeternae-soc-community-0.11.0-build<N>.tgz: OK` |
| Windows PowerShell | `Get-FileHash aeternae-soc-community-0.11.0-build<N>.tgz`, with the number of the build for `<N>` | The same number as in `SHA256SUMS.txt` (large or small letters do not matter) |

If the numbers differ, delete the file and download it again. If they differ again, do not install it.

**The package without the detections.** Virus scanners take the text of a detection for the attack it describes, so there is also a package that comes without them, for
Splunkbase and for sites where a scanner stands at the door (`...-without-detections.tar.gz`). It installs in the same way. Its detections are a file of their own, which Setup
fetches: 2.5 does it by itself. Until then the app has its pages, its queue, its commands and a few searches of its own (two that compare your logs with the threat lists, and those that watch the app itself), but none of the 7,770 detections.

### 2.2 Install in Splunk Web

1. Sign in to Splunk Web as an admin.
2. At the top left open **Apps > Manage Apps** (or the gear next to **Apps**).
3. Press **Install app from file** at the top right.
4. **Choose File**, take the `.tgz`, press **Upload**. Leave "Upgrade app" empty on the first installation.
5. Splunk says that the app was installed. It may ask for a restart. Either way, go on with 2.3.

On the command line it is one line: `splunk install app <the .tgz file>`.

| If Splunk says | Then |
|---|---|
| The file is too large | Install on the command line. |
| The app already exists | You have it already: go to 2.7. |
| The file is not a valid package | The browser unpacked it. Download again, or use the command line. |

### 2.3 Restart, and why

Press **Settings > Server controls > Restart Splunk**, also when Splunk does not ask for it.

* The app has a small door of its own, called **the gate**, that serves people who may see one client only. Splunk reads such parts
  only when it starts.
* The new indexes and the queue's storage are there for certain after a restart.

After about two minutes sign in again. Splunk's KV store needs about a minute more: until then a page may say that something could not be read yet, and looks again by itself. If Splunk Web does not come back after ten, look into `$SPLUNK_HOME/var/log/splunk/splunkd.log`.

### 2.4 First opening

Open **Apps > Aeternae SOC Community Edition**. As long as nobody has finished the setup, Splunk shows a short note that the app is not set up yet, with a button that
leads to Setup, or it opens Setup directly.

What happens at this first opening, without a click:

* The page scans which logs arrived in the last 7 days.
* It switches on every log source it found data for. It does so at each opening until you press **Finish setup and open the Command center**
  (2.6). A source that you switched off by hand stays off; its state reads "off by hand".
* It then compares the field names of your logs with what the detections need. The list fills from the top. This can take some minutes.

You can leave the page while it works and come back.

### 2.5 "Set everything up and check it"

This button stands at the top of **Setup > Data**. Press it once now. You may press it again at any time: it repeats what is missing. A log source that you switched
off by hand stays off. A pack that the first run installs and that you removed is installed again; a pack that is there in a newer version stays as it is.
Plan 5 to 15 minutes on a small server and keep the page open; the line next to the button says where it is.

```text
  [Set everything up and check it]
        |
        v
  0 of 3: fetching the detections...
        |   only when the package came without them
        v
  1 of 3: looking at your data...
        |   scans your logs, switches on every source that has data
        |   if Splunk's add-on for Windows or Sysmon is installed:
        |   switches on "Work alongside" (3.2)
        v
  2 of 3: installing the packs that come with the app...
        |   Okta customer detections (48), Panther analysis rules (162)
        |   each detection is tried on your Splunk; what fails is parked
        v
  3 of 3: comparing this install with the build...
        |   Common Information Model add-on there?  yes: switches 7 searches on
        |                                           no:  leaves them off
        |   lets your Splunk read each detection search
        |   counts, compares, looks at the last 24 hours
        v
  the report, one line for each check:  as built | needs you | differs
```

**What it changes in Splunk**, so that you can answer when somebody asks:

| Change | Where |
|---|---|
| The definition of the search macros of the log sources it switches on | `local/macros.conf` of the app |
| The packs' detections and searches (names begin with `AETHP`) | KV store, `local/savedsearches.conf` of the app |
| The seven data-model searches on or off | `local/savedsearches.conf` of the app |
| Only in a package without detections: the detections, their lookups and the packs | The app's own folders `default`, `lookups` and `appserver/static` |
| Only with Splunk's Common Information Model add-on: six macros of that add-on that say in which indexes it looks, and only those that are empty | `local/macros.conf` of the add-on |
| The report itself | KV collection `aeth_settings`, record `first_run` |

**The report.** What differs stands at the top in full, then what needs you. What is as built is folded into one line, for example
"9 other checks as built. Checked 24.12.2026, 10:15:03." Click it to see the rest. **Copy the report** puts all of it on the clipboard as text.

| Result | Meaning |
|---|---|
| **as built** | The same as where the app was made, or a number that is allowed to differ. |
| **needs you** | Not a fault. Something only you can do or decide. |
| **differs** | Something is not as it should be. Read the sentence next to it. |

"Could not be checked: ..." can stand in any line. Then Splunk did not answer that question, and nothing is known yet: press the button again in a minute.

Every line, and what to do:

| Check | What it looks at | If it is not "as built" |
|---|---|---|
| **App** | Version and build of the installed app against the page | "this page belongs to ...": reload the page with Ctrl+F5. If it stays, install the package again and restart. |
| **Detections** | Only in a package that came without them | "This package came without its detections. ...": the rest of the line says why they could not be fetched and what to do (3.10). "Installed. ...": they are there, and one thing is left to do, mostly one restart. |
| **Splunk** | Your Splunk's version | "needs you" on everything but 10.9.0.3. It means: this build was not tried there (on 9.0.0 the builds up to 180 were). Read the other lines with more care. |
| **Detection catalogue** | 7,770 detections in the lookup `aeth_detections` | Another number means that the package was not installed whole. Install it again. |
| **Scheduled searches** | 516 searches are there | "switched off (held for a client split, or switched off by hand)": somebody disabled some. Look under Settings > Searches, reports, and alerts, app Aeternae SOC. |
| **Searches Splunk accepts** | Your Splunk's own parser reads every search | "are refused by this Splunk": these detections do not run. The first four are named with Splunk's reason. Report it with your Splunk version. "Could not be checked": press the button again. |
| **Storage** | 21 collections in the KV store | "Missing KV collections": restart Splunk once. If they stay missing, the KV store is not running (part 5). |
| **Detections that are switched on** | How many detections of the catalogue are live on this Splunk | Always "as built". The number grows with every log source that is switched on. A detection finds something only when its log arrives: see the list of log sources (3.2). |
| **Data** | The result of the scan | "differs" when the scan failed or was not finished, when a log source could not be switched on, or when the line under **Scan again** says nothing ("Not looked at"): the line says why. Read it also when it is "as built": "Found data for 31 sources" is good, 0 means that no log is there yet. |
| **Packs** | Installed packs with "N live, N parked" | "Not installed: ..." names a pack that could not be installed, with the reason. Press the button again. |
| **Last 24 hours** | Runs of the detections that failed or were skipped | "runs of the detections failed or were skipped": open **Detect > Engine health** (part 5). |
| **Data-model detections** | The 129 detections that need Splunk's Common Information Model add-on | "needs you" until it is installed: Apps > Find more apps, search for "Splunk Common Information Model", sign in with your splunk.com account. Then press the button again. "differs" when Splunk refused something: the searches could not be switched on or off, or the add-on's index settings could not be read or saved. The line says which and why; press the button again in a minute. |
| **Splunk add-ons** | Only when Splunk's Windows or Sysmon add-on is there | "Could not set "Work alongside"": press its button further down (3.2). |
| **Okta System Log** | Only when it is set up | Shows the last message of the Okta collector (3.2). |

At the end the line next to the button says one of these:

| Message | Meaning |
|---|---|
| "This install matches the build." | Done. |
| "This install matches the build; 2 things need you." | Done. Two lines are for you. |
| "3 things differ from the build, listed below." | Read these lines first. |
| "Stopped: ... Nothing was undone; press it again." | One step failed, the reason stands there. What was done stays done. |

### 2.6 The first ten minutes after it

| Do | Where | Why |
|---|---|---|
| Type your organisation's name | Setup > Data, **Name of this site**, then **Scan again** (it saves the field) | It stands in the top bar and on every alert. |
| Say who works the queue | Setup > Access, **SOC roles**, **Save access**; wait until the line under it says "Saved" | As shipped: `admin` and `power`. |
| Press **Finish setup and open the Command center** | Setup > Data | Tells Splunk that the app is set up, so it opens on the Command center from now on. On Splunk 10 the Command center comes about ten seconds later (3.1). That is what a test copy with Splunk 10.9.0.3 showed: until then, 10 to 12 seconds, it had a page of its own, which did not refresh by itself. |
| Look at **Detect > Engine health** after an hour | | "Failed or skipped runs" should be 0. |

Everything else in Setup can wait: tickets, AI, keys, clients.

### 2.7 Upgrade from an older version

**What is kept, what is replaced:**

| Kept | Replaced by the new version |
|---|---|
| Alerts, notes, tickets, tasks, tunings, mutes, switches, clients (KV store) | The shipped detections and their searches |
| Your settings and keys | The pages and scripts |
| Which log sources are on, and field mappings (folder `local`) | Everything in the folder `default` |
| Packs you installed and your own alerts | The files of the shipped packs (not the installed ones) |
| The indexes and what is in them | |

**Steps:**

1. Write a backup. In the search page: `| aethbackup action=run`. The answer names the file.
2. Read `CHANGELOG.md` of the new version. Lines that begin with "Do once" are for you.
3. Compare the checksum (2.1).
4. **Apps > Manage Apps > Install app from file**, choose the new file, **tick "Upgrade app"**, **Upload**.
5. Restart Splunk (**Settings > Server controls**).
6. Reload every open page of the app with Ctrl+F5. Browsers keep old scripts.
7. **Setup > Data**: press **Set everything up and check it** again. It installs newer versions of the packs that the first run brings and compares. After an upgrade with a package without detections it
   also fetches the detections of the new version: the upgrade took the old ones out. Sources that you switched off by hand stay off.
8. **Setup > Access**: press **Save access** once and wait until the line under it says "Saved". Splunk keeps old permission lists over an upgrade; this writes today's.
9. If you use the AI: **Setup > AI**, **Test the models**.
10. If you have clients: **Setup > Clients**, press **Save clients** once. An upgrade from a build before 183 needs it: the table that says whose log is whose is then written in the corrected order
    (C.4). Setup says so under the list: "The client map was written by an earlier version of the app: press Save clients to write it again." **Scan again** and **Finish setup** save the clients too.
    If the page names a problem in the list, put that right first; until then all three buttons stop on it. Do it when no rows wait to be filed (5.3).

**To go back**, install the older package the same way, with "Upgrade app" ticked, and restart. If it is a package without its detections, bring back
the detections of that build: from build 183 on with **Set everything up and check it** (offline: that build's own detections file in `local/` first), for
build 182 by unpacking its detections file over the app. Detections of another build are not taken. If the records themselves were damaged, bring them back
from the backup (3.13).

### 2.8 Remove it completely

Do it in this order. The first three steps cannot be done any more once the app is gone.

1. **Undo what the Optimizer changed.** Detect > Optimizer, part "Done", **Undo** on each entry. These are settings of Splunk's own inputs. They stay after the app is gone.
2. **Remove groups and client roles** if you made any: Setup > Users, **Delete** on each group; then Settings > Roles, delete the roles that
   begin with `aeth_client_` and the role `aeth_analyst`.
3. **Indexes that Setup made** (for clients, or for the test data) are defined inside this app's folder, in `local/indexes.conf`. If you want to keep
   their data, copy these definitions into another app's `indexes.conf` first. Without a definition Splunk can neither search them nor take in new events for them.
4. Remove the app: `splunk remove app aeternae_threat_hunting`, or delete the folder `$SPLUNK_HOME/etc/apps/aeternae_threat_hunting`.
5. Restart Splunk. At that restart it also drops the KV store collections of an app that is gone, so the queue goes with the app.
6. What is left on the disk, delete it by hand when you do not need it any more:

| Left over | Where |
|---|---|
| Evidence and audit trail | `$SPLUNK_DB/aeth_audit` |
| Status lines, Okta log | `$SPLUNK_DB/aeternae` |
| Test data | `$SPLUNK_DB/aeth_attackdata` |
| Backups of the queue. They hold everything your analysts wrote | `$SPLUNK_HOME/var/aeternae_backup` |
| Rows of alerts that were waiting to be filed, if there are any. They hold rows of your logs | `$SPLUNK_HOME/var/aeternae_held` |
| Files of an unfinished test data installation | `$SPLUNK_HOME/var/spool/aeternae_attackdata` |
| Six macros in the Common Information Model add-on that now read `(index=*)` | Settings > Advanced search > Search macros, app Splunk_SA_CIM |

`$SPLUNK_DB` is `$SPLUNK_HOME/var/lib/splunk`, unless somebody moved it. Sysmon and the audit settings on your Windows machines are not touched.

### 2.9 Emergency stop

From the gentle step to the hard one:

| Problem | Do this | What stops |
|---|---|---|
| The AI does something you do not want | As admin: **AI** button at the bottom right, one click on the badge **Burnout: ON**. Or Setup > AI: **Burnout mode** Off, then **Save AI settings** | The AI works no more alerts by itself. |
| One detection floods the queue | On the alert: **Switch rule off** | That detection opens no more alerts. |
| One kind of log is too much for the server | Setup > Data, **Switch off** at that source | Its detections find nothing any more and cost next to nothing. |
| The whole server is too slow | Apps > Manage Apps, line "Aeternae SOC Community Edition", **Disable** | All searches of the app stop. Alerts, settings and logs stay. **Enable** brings it back. |
| Splunk Web does not answer | On the command line: `splunk disable app aeternae_threat_hunting`, then `splunk restart` | The same. |

One warning about **Disable**: while the app is disabled, Splunk ignores its files, also the definitions of the indexes that Setup made for clients.
Events for these indexes are refused in that time. Your own indexes, `wineventlog` for example, are not affected.
