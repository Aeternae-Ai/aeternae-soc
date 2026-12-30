# Setup: the page, Data, Detection packs, Windows commands

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

**Contents.** 3.1 The page; 3.2 Data; The fields at the top; The buttons; The list of log sources; The Fields column and "Map"; Splunk's own add-ons; Okta System Log; Data no detection reads yet; Add a data source; 3.10 Detection packs; 3.11 Windows commands

### 3.1 The page

Setup is a page of the app and is for admins: nobody else sees it in the menu or can open it. It shows one section at a time. The buttons at the top
choose the section. The small line under each name says where that section stands, so one look tells you what is set up.

```text
+--------------------------------------------------------------------------------------+
| AETERNAE // SOC   <name of this site>      critical 0   high 2   medium 5   low 11   |
+--------------------------------------------------------------------------------------+
|  DATA             CLIENTS        USERS          ACCESS         KEYS                  |
|  49 on, 31 with   none           no groups      queue locked   No keys saved yet     |
|  data                                                                                |
|                                                                                      |
|  TICKETS          AI             DETECTION      (9th button)   TEST DATA     ALL     |
|  Local            not set up     PACKS          Windows        Not           one     |
|                                  5344 live of   commands       installed     page    |
|                                  7770                                                |
+--------------------------------------------------------------------------------------+
|                                                                                      |
|  the section you chose                                                               |
|                                                                                      |
+--------------------------------------------------------------------------------------+
```

The ninth button, **Endpoints**, has "Windows commands" under its name. What each section holds, in the order of the page:

```text
Data              first run | where the logs are | list of log sources | Splunk's add-ons
                  | Okta System Log | data no detection reads yet | add a data source
Clients           list of clients | noise governor
Users             groups | users
Access            SOC roles, lock | client logins | keys for analysts, held detections
Keys              lookup keys | Hudson Rock
Tickets           ticket system | what each one does | add another one
AI                provider and model | model for the job board | burnout mode | profiles
Detection packs   built-in packs | packs you installed | your own alerts
Windows commands  audit settings | Sysmon | logs in different indexes
Test data         install, pause
```

| To do | How |
|---|---|
| Open one section directly | Add its name to the address: `.../aeternae_setup#tickets`. The names: `data`, `clients`, `users`, `access`, `keys`, `tickets`, `ai`, `packs`, `test`. |
| See everything on one page | The button **All**. |
| Read a long status line | Hold the mouse over the button. |

**Four rules that hold for every form:**

1. **Nothing is saved until you press the button of that block.** Each block has its own. Leaving the page loses what you typed.
2. **A field that is not shown keeps its value.** Fields appear and disappear with the choices above them. Hidden ones stay saved.
3. **A key or password never comes back.** After saving, the field is empty and says "saved, not shown". An empty field keeps the saved key.
4. **When settings cannot be read, saving is off.** That protects what is there. After a start of Splunk the page says "Could not read the ... settings (HTTP 503).
   Splunk's store is still starting: wait a minute, this page looks again by itself…". It does so for about three minutes. Then it says "Saving is off until they are read:
   press Read again.", and the button **Read again** stands under the line. It reads once more and then goes on as when the page is opened; you need not reload the page. If it fails again, the KV store is not
   running (part 5). After "Splunk refused it: sign in again, or ask for the admin role." do that first, then press **Read again**. The fields of a form are shut until its settings are read.
   The same line and button come when the answer cannot be used: a list of keys, users or roles with an incomplete entry, or a saved value that is an object or a list. Such a value is damaged in the
   store, so reading again helps only after it was mended there.
   All this is about a read that failed. When Splunk gives no answer at all, not even an error, the fields of Setup > Data have a time limit of half a minute (3.1), and everything that is read under Access and Users one of a minute ("no answer in 60 seconds"), the list of the unsplittable detections one of four. What is written there is waited for as long as it takes, and what you press after it waits its turn. What any other form saves then stays shut without a button, and nothing that is saved changes:
   load the page again. This can happen to tickets, own ticket systems, AI, clients, the queue setting, the AI profile and Hudson Rock. New clients can still be typed or pasted in,
   but not saved. **Scan again** and **Finish setup** work as long as no newly added client waits to be saved.

"Could not save (HTTP 403). You need the admin role." means just that: you are signed in with a user that may not.

**Where settings are kept.** Settings are records of the KV collection `aeth_settings`. Every role that can open the app may read them, so no secret is
ever in there. Keys, passwords and tokens are in Splunk's own encrypted password store. Definitions of log sources are ordinary files of the app.

| Record in `aeth_settings` | Holds |
|---|---|
| `deployment` | Name of the site, where the logs are, look back |
| `queue` | Noise governor |
| `access` | SOC roles, lock, what client logins may do |
| `ticketing`, `ticket_systems` | Ticket system, descriptions of your own |
| `ai`, `soul` | AI assistant, burnout mode, profiles |
| `hudson`, `okta`, `okta_status`, `addons` | Hudson Rock, Okta, "Work alongside" |
| `first_run`, `ingest`, `attackdata` | Last report, history of added data sources, state of the test data |
| `sla` | How long an alert may wait before it counts as overdue (3.13) |

| Key | Realm and name in the password store |
|---|---|
| AI providers | `aeth_ai`, one for each provider |
| Ticket systems | `aeth_ticket`, one for each system; `webhook_url` for the webhook's address |
| Lookup services, Hudson Rock | `aeth_osint`, one for each service |
| Okta token | `aeternae_threat_hunting`, `okta_token` |

**To change a key** save the new one over it. **To remove one** there is no button. On the Splunk server run these two lines in a Linux shell, with realm and name from the table (here: VirusTotal); the second
asks for the admin's password. Then press **Check** next to "Keys for analysts" (3.5), so that the copy for analysts follows. Take the key back at the service as well.

```text
U=https://localhost:8089/servicesNS/nobody/aeternae_threat_hunting
curl -k -u admin -X DELETE "$U/storage/passwords/aeth_osint%3Avirustotal%3A"
```

(The names: `abuseipdb`, `virustotal`, `shodan`, `greynoise`, `hudsonrock`; `openai`, `anthropic`, `kimi`, `glm`, `custom`.)


### 3.2 Data

**What it is for.** Here the app learns which logs you have. It switches on the detections that can read them, and says what is missing.
**When you need it.** Right after the installation, and whenever a new kind of log arrives.

#### The fields at the top

| Field | What to enter | Default |
|---|---|---|
| **Where are the logs?** | "In this Splunk" for almost everybody. "In another Splunk, reached with federated search" when this Splunk only searches another one | In this Splunk |
| **Federated index names** | Only with the second choice: the names of the federated indexes, separated by commas. The macros then read `federated:<name>`. Written for Splunk's standard federated search, not tried against a second Splunk | empty |
| **Name of this site** | The name of your organisation. Up to 40 characters are shown in the top bar. Alerts and tickets that belong to no client carry it | empty |
| **Look back** | How far back the scan looks: 24 hours, 7 days, 30 days, "All time (labs and replayed data)" | 7 days |

Stored in `aeth_settings`, record `deployment`. **These fields have no button of their own:** they are saved by **Scan again** and by **Finish setup and
open the Command center**.

"All time" is for test beds. Only then does the scan also look at the test data (`aeth_attackdata`) and the practice data (`botsv3`).

#### The buttons

| Button | What happens |
|---|---|
| **Set everything up and check it** | See 2.5. |
| **Scan again** | Saves the fields above and unsaved clients, counts all events by index and source type, compares them with the list of known log sources, and takes new samples for the field check. |
| **Switch on everything found** | Points every source that has data at that data. Also updates sources whose logs turned up in one more index. Test data is left out. |
| **Finish setup and open the Command center** | Off while **Set everything up and check it**, **Install all packs** or the install of the detections is at work: these run in the page, and leaving it would end them in the middle. While one pack is being installed, a press only says "Setup is still working" and does nothing more. Saves the fields above and unsaved clients, waits for a **Save access** or an **Apply** (Setup > Access) that is still at work and says so after three seconds, marks the app as set up, says "Setup is finished. Opening the Command center…" and opens it as soon as Splunk shows it. Splunk 10 goes on for about ten seconds showing its own page "has not been fully configured" in place of the app's pages; Setup waits for the end of that: it looks until the address gives a successful answer (HTTP 2xx) that was not sent on to another address and is not Splunk's own page. It checks no more than that. After 45 seconds it opens the page in any case. So a sign-in or error page can come up instead: sign in, or load it again. When something under **Setup > Access** was left undone, the first press says so and stays ("Not finished yet. Under Access: ..."); a second press goes on without it. |

The line under the buttons tells the result:

| Message | Meaning and what to do |
|---|---|
| "Scanning what this Splunk receives…" | Wait. Up to 4 minutes on a large Splunk. |
| "Found data for 31 sources; 49 are switched on." | Good. The second number is the larger one, because 47 Windows and web sources ship switched on, with data or without. |
| "Switching on the rest would arm 230 more detections." | Press **Switch on everything found**. |
| "Nothing the app knows has arrived in the time it looked at: check that logs reach this Splunk, or choose a longer Look back." | Go back to 1.9, step 5. |
| "Windows logs in XML format were found (...): the Application log detections read the classic format, so set renderXml = false on that input." | Change that one input and restart Splunk or the forwarder. |
| "Type the federated index names first, then Scan again." | The field is empty. |
| "Scan failed: ..." | The rest is Splunk's own message. Often the search took longer than 4 minutes: choose 24 hours as **Look back**. |
| "The scan had no answer in four minutes, so nothing was switched on. ..." | Said by **Set everything up and check it**, which switches sources on only after a scan that went well. Choose a shorter **Look back**, or press it again when Splunk is less busy. |
| "Waiting for what is being saved under Clients and Access. ..." | You pressed **Finish setup** while something is still being saved. It goes on by itself. If the line stays for minutes, the connection is dead: reload the page and look what was saved. |
| "Not finished yet. Under Access: ..." | You pressed **Finish setup**. The rest of the line says what is undone under **Setup > Access** and which button does it. Pressing **Finish setup** again goes on without it: the app is not usable before it is marked as set up. |
| "Field check failed: ..." | The sources are listed, only the comparison of names stopped. **Scan again**. |
| "could not write ... (HTTP 403); you need the admin role" | Sign in as admin. |
| "Could not read the Data settings (...). ... looks again by itself…" | The fields, **Scan again** and **Finish setup** are shut until the settings are read. The page looks ten times, with pauses that add up to about three minutes; the time each look waits for its answer, at most 30 seconds here, comes on top, so it can take about eight minutes in all. Then the two buttons open again and **Read again** comes. A press on any of them reads the settings first. "no answer in 30 seconds" in the brackets means that Splunk did not answer at all in that time. The page looks again after this too. |
| "Could not read the saved Data settings (...), so nothing was saved: ..." | You pressed **Scan again** or **Finish setup**, and the settings could still not be read. Wait a minute, then press the button again. If it says "the answer could not be used", a saved value in the record `deployment` is not text but an object or a list: nothing is written over it until the record is put right. |
| "Waiting for the list of clients…" | The scan needs the clients, and the store does not give them yet. It goes on by itself. |
| "The Data settings were not saved (...). ..." | Splunk did not take them. The rest of the line says what to do. |

#### The list of log sources

The list shows sources that have data or are switched on. The others are behind the button **Show N more sources with no data yet**.

```text
 Source                Found: index / sourcetype     Events  Detections  Fields      State
 ----------------------------------------------------------------------------------------
 windows_process_      wineventlog / XmlWinEvent...  81,204       2,470  29 of 54    on
 creation              wineventlog / WinEventLog:S.  12,031              seen
 Microsoft Windows                                                 [Map 3]  [Switch off]
```

| Column | Meaning |
|---|---|
| **Source** | The kind of log, the maker below it. "Its field names were not checked on real data." means: mapped from the maker's documents. Take its first alerts as a test. |
| **Found: index / sourcetype, Events** | Where it was found and how many events in the look back. Three lines, more behind **Show N more**. |
| **Detections** | How many detections read this source. |
| **Fields** | How many of the fields the detections need were seen (below). |
| **State** | See the next table. |

| State | Meaning | Button |
|---|---|---|
| **on** | Switched on and data is there | **Switch off** |
| **on, no data seen** | Switched on, but nothing arrived in the look back. As shipped, the Windows sources and the web server are on from the start | **Switch off** |
| **found, off** | Data is there, the detections do not look at it yet | **Switch on** |
| **on** with the button **Add new index** | The same kind of log turned up in an index the source does not search yet | **Add new index** |
| **off by hand** | You switched it off. **Switch on everything found** and **Set everything up and check it** leave it alone | **Switch on** when you want it again |
| **off** | Neither data nor switched on | **Switch back on**, if it was on as shipped |

**What the switch does.** Each source is one search macro (`aeth_ls_...` or `aeth_escu_src_...`). Switching on writes the place of your logs into it. Switching off
writes "nothing" into it; the detections are still scheduled then, but find nothing and cost next to nothing. Nothing is deleted. The macros are listed on
the page **Detect > Data sources**, and you can edit one under Settings > Advanced search > Search macros. The change counts from the next run, without a restart.

**Turning whole kinds of detections off** is best done here: a source you do not want to be watched, switched off, silences all its detections at once.
It stays off until you press **Switch on** in its row.
To switch off **one** detection use the alert itself or the page Tuning (part 4).

#### The Fields column and "Map"

A detection asks for a field by name, for example `CommandLine`. If your log calls it `process`, the detection finds nothing, and nobody tells you. So the page takes the
newest 20,000 events of each source and looks which of the needed names are in there.

| What it says | Meaning | What to do |
|---|---|---|
| "54 of 54 seen" | Every needed field is there | Nothing. |
| "29 of 54 seen" | 25 names were not in the newest events. Hold the mouse over it: it lists them, with the number of detections that need each | Often that kind of event just did not happen, or is not recorded. Look at the names with the largest numbers. |
| Button **Map 3** | Three missing fields are there under another known name | Press it. The page writes the second name and looks again. |
| "checking…", "in the queue" | Being looked at, or waiting for its turn | Wait. |
| "not checked" | The search did not finish | **Scan again**. |
| "no events yet" | The log arrives, but no event of this kind was in the sample | Nothing. |

**Map** never overwrites a field that has a value. It writes a second name into `local/props.conf` of the app, for this source type (setting
`FIELDALIAS-aeth_auto`; for a field that Splunk works out itself a line `EVAL-<name>`, which keeps what was there first). Where a source is told apart by the name of its log, the stanza is
called `source::<log>`. To take it back, delete these lines and restart. After it you read "...: seen now in ..." or "The mapping for ... is saved, and ... is still
not seen in the newest events." In the second case the field is empty in your logs.

The samples are kept for half an hour in the browser tab, so opening the page again is quick. **Scan again** takes new ones.

#### Splunk's own add-ons

| Add-on | On this Splunk | What it means |
|---|---|---|
| Common Information Model | installed or not | 129 detections run on its data models. **Set everything up and check it** switches them on when it is there. |
| Add-on for Microsoft Windows | installed or not | Gives Windows source types other names while searching. Needs "Work alongside". |
| Add-on for Sysmon | installed or not | The same for Sysmon. |

**Switch "Work alongside" on** makes the Windows sources select by the name of the log as well, which the add-ons leave alone. The button is red when it is needed.

| Message | What to do |
|---|---|
| "A Windows add-on is installed and Work alongside is off: the Windows detections find nothing until you switch it on." | Press the button. |
| "On: 34 sources rewritten. Work alongside is on..." | Done. The number is how many macros were changed. |
| "Not changed: ..." | Nothing was written: the list of sources could not be read. Press again. |
| "Not switched on completely: ... press the button again, it does the rest." (or "off") | A write failed: you need the admin role, or somebody edits the same macro, or Splunk does not answer. The page has read again how it stands and says so behind it. Press the button again. |
| "Switched on. Only the last answer of Splunk was lost ..." (or "off") | It is done. |
| "Not switched on completely: ..., and how it stands now could not be read." (or "off") | Press **Read again**. If the button then still offers what you asked for, press it. |

It is stored in `aeth_settings`, record `addons`. For a small site: do not install the Windows add-ons just for this app; it does not need them.

#### Okta System Log

**What it is for.** The app fetches your Okta log every two minutes, into the index `aeternae` as `OktaIM2:log`. Skip it if you have no Okta, or if Splunk's own Okta
add-on collects the log already: two collectors store every event twice.

**On the Okta side:** sign in to Okta as a user with the role **Read-only Administrator**, then **Security > API > Tokens > Create token**. Copy the token; Okta shows
it once. A token has the rights of the user who made it, so do not use a full administrator.

| Field | What to enter | Limits |
|---|---|---|
| **Okta address** | `https://your-org.okta.com` | https only; hosts under okta.com, oktapreview.com, okta-emea.com, okta-gov.com; nothing after the host |
| **API token** | The token. Empty keeps the saved one | Kept in the password store, sent to that address only |
| **Collect** | Ticked: fetch | On when you set it up |
| **Save** | Stores both; the first run follows within two minutes and looks back 24 hours | At most 10,000 events a run, the rest follows in the next |

**How to check:** wait three minutes, reload the page and read the line below the form: "Last run ...: 57 new events." Then press **Scan again**; the source okta has to be there.

| Message | What to do |
|---|---|
| "It has not run yet..." | Wait two minutes. If it stays, restart Splunk once. |
| "Could not read what is saved, so nothing can be saved over it: ...", "Could not read when it last ran: ..." | Splunk's store does not answer yet. The page looks again by itself; later it offers **Read again**. |
| "Okta refused the API token (401)." | Make a new token. Okta ends a token that was not used for 30 days. |
| "The token's admin may not read the System Log (403)." | The user needs the role Read-only Administrator. |
| "Okta asked to slow down (429). The next run carries on." | Nothing. |
| "Could not reach Okta: ..." | Open the way out to your Okta address, port 443. |
| "No API token saved." | Type it and save. |

#### Data no detection reads yet

This part shows only when there is something to show: source types that no known source claims, at most 12, the busiest first. The page compares each with
120 documented source types, by the fields its events carry.

| Column | Meaning |
|---|---|
| **Looks like** | The best match and how sure it is, or "carries the fields of ...", or "nothing documented" |
| **Use it as** | A list of all sources, with the number of detections in brackets. The best guess is already chosen |
| **Use it** | Maps the fields and adds this source type to the source |

After it: "Saved: it feeds ... now, with 4 fields mapped. Undo: switch that source off above." Press **Use it** only when the name in the list describes your
log. A firewall log used as a proxy log gives you wrong alerts, not more protection.

"not read: this name has characters that cannot be put into a search safely" means that the index or source type has a strange name. Give the input another source type.

#### Add a data source

A small wizard for logs the scan did not recognise, or for a format of your own.

```text
 1 choose the data            2 what it is             3 check                 4 save
 +----------------------+     +------------------+     +-----------------+     +---------+
 | already arriving, or |     | What it is:      |     | table: needed   |     |         |
 | paste a few events   | --> | choose a source  | --> | field, your     | --> |  Apply  |
 | [Read it]            |     | [Map and preview]|     | field, example  |     |         |
 +----------------------+     +------------------+     +-----------------+     +---------+
```

| Field or button | What to enter, what happens |
|---|---|
| **Data that is already arriving** | Index and source type from the scan, the busiest 200. |
| **Or paste a few events** | One per line, or one whole JSON or XML event. |
| **Sourcetype of the pasted events** | The name they will arrive under. Needed when you paste. |
| **Read it** | Recognises the format (JSON, XML, name=value, comma-separated, plain text; also inside a syslog line) and lists the fields. |
| **What it is** | The kind of log. Filled in when the page recognised it. |
| **Map and preview** | Matches names: the same name, the same name in other letter case, a known other name. For data that is arriving it also runs up to 40 detections over your last events and says how many fired. Saves nothing. |
| **Ask the AI for the rest** | Only with the AI set up. Sends the names of the missing and the present fields with short example values to your AI provider. It may only answer with names that are in your data. Look at the example values before you go on. |
| **Apply** | Writes the format and the second names for this source type (`local/props.conf`). Data that is arriving is added to the source as well (`local/macros.conf`). A pasted sample does not say where its events will lie: when they arrive, press **Scan again**, and if the source does not find them by itself, choose them here and press **Apply** once more. |

| Message | What to do |
|---|---|
| "No fields could be read from that. Check the sample is complete events." | Paste whole events. Plain text without fields cannot be mapped here. |
| "12 of 14 fields the detections need are present; 9 of 11 detections have every field they filter on" | The second pair of numbers counts: 9 detections can fire. |
| "The catalogue does not say which fields these ... detections filter on..." | The names cannot be compared. Go by "Run against the last events: ... fired". |
| "Give the sourcetype name the data will arrive as." | Fill in the third field. |
| "Saved for this Splunk: ... now feeds ..." | Done. To undo: switch the source off above, and delete `FIELDALIAS-aeth_auto` and any `EVAL-...` added with it for this source type in `local/props.conf`. |

**For a small site:** use it for one log at a time, and only when that log is one of ranks 1 to 10 in 1.8.

**How to check the whole section:** the line reads "Found data for N sources; N are switched on" and says nothing about switching on the rest, the button **Data** at the top has a green
dot, and the column **Fields** shows large first numbers for the sources with the most detections. Do not go by the number "Live detections": it is about 5,344 even on a Splunk
without any log, because the Windows sources ship switched on.


### 3.10 Detection packs

**What it is for.** What the app detects with: its built-in packs, packs you install, and alerts of your own. The chapters "Making and installing packs" and "Your own alerts" go through all of it. In short:

| Part | What you see and do there |
|---|---|
| **Detections** | Whether the detections are installed, and of which build. When the package came without them: **Download and install the detections** (below). When they are there: **Install them again**. |
| Built-in packs | A table by origin: **Detections**, **Live** (runs now), **Waiting** (starts when its log source is switched on, or with Splunk's Common Information Model add-on), **Parked** (does not run), **Licence**. Nothing to press. |
| **Packs you installed** | Each with "N live, N parked". Click "N parked" to read why. **Switch off**, **Remove** (asks once). |
| **Packs that come with the app** | Four: Okta customer detections (48), MITRE Cyber Analytics Repository (42), Panther analysis rules (162), Microsoft Sentinel rules (36). The first run installs Okta and Panther. **Look at it** shows what is in one; **Try the parked ones again** repeats the test. **Install all packs** installs every one that is missing or older, one after another, and fetches the detections first when they are missing. A newer installed version stays. |
| **Install a pack from a file** | Choose the `.json` file, up to 8 MB. Nothing is installed until you press **Install this pack**. |
| **Your own alerts** | **+ Add an alert**: one search, a severity, how often. |

A detection of a pack is parked when your Splunk does not accept its search, when it finds something where there is no data, when it found more than 10 things in the last 24 hours, when its try took too long, or when it fails its own test. Parked means: stored, not running, harmless.

**The detections as a download.** Only when your package came without them (2.1). **Download and install the detections** fetches one file of about 5 MB from GitHub, checks that it is the very file this
build was made with, and installs it. It takes a minute or two; Splunk is not restarted. Only an admin can do it, and it leaves an event in the audit trail.

*This Splunk cannot reach GitHub?* The box names the file and its address. Fetch it on another computer, put it, under its own name, into the folder `local` of the app on the Splunk server
(`$SPLUNK_HOME/etc/apps/aeternae_threat_hunting/local/`), and press the same button: it takes the file from there. The file has to belong to the version and build you have installed.

| Message | What to do |
|---|---|
| "Installed: 7,770 detections, 516 scheduled searches and 4 packs ready to install." | Done. Then **Install all packs**, if you want them. |
| "This Splunk cannot reach GitHub: ..." | Take the way with the folder `local`, then press the button again. |
| "... It is not published at that address yet. ..." | The file of this build is not on GitHub yet. Try later. |
| "What came is not the file this build was made with. Nothing was changed. ..." | If you put a file into `local`, replace it or take it away: it goes before any download. Else try once more. |
| "Splunk may not write into its own app folder: ..." | Give the account that runs Splunk the right to write there. |
| "An install of the detections is running already. ..." | Wait a few minutes. After an install that was killed this can stay for ten minutes. |
| "There is no answer from the install any more. It may still be running: ..." | Wait a few minutes, then open the page again and look. |
| "Detections of another build are in place. ..." | They came from an older version or were unpacked by hand. Install the ones of this build. |
| "This page still reads the old list of what the app holds: restart Splunk once.", "Splunk did not read the new searches by itself: restart Splunk once." | Restart once. |

**For a small site:** leave it as the first run made it. Okta or AWS packs without these logs do no harm.


### 3.11 Windows commands

The button **Endpoints**, with "Windows commands" under its name (`#endpoints` in the address). It changes nothing in Splunk. It shows two blocks of commands, each with a **Copy** button, and says where macros are changed by hand.

| Part | What it is |
|---|---|
| **Windows auditing** | The eight commands of 1.9, step 1, for an administrator Command Prompt on each Windows machine. |
| **Sysmon (recommended)** | The command that gives an installed Sysmon a fuller configuration: `Sysmon64.exe -c sysmonconfig.xml`. It replaces the configuration Sysmon has now, so keep a copy. The scripts of 1.9, step 2 do the same with more care. |
| **Logs in different indexes?** | Where to change a macro by hand: Settings > Advanced search > Search macros. One macro `aeth_ls_...` for each log source, listed on **Detect > Data sources**. The panel "Do the important Windows logs arrive?" on Telemetry uses `aeternae_win_all`: change that one when your Windows logs are not in `wineventlog`. |

If the button says **Not copied: select it and press Ctrl+C**, the browser did not allow it. Mark the text by hand.

**How to check:** start any program on the machine. Within minutes `index=wineventlog EventCode=4688` or `EventCode=1` shows it with its command line.
