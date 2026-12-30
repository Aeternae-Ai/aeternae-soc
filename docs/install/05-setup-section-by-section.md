[Contents](README.md) | [Back: 2. Install](04-install.md) | [Next: 4. The first day and the first week](06-the-first-day-and-the-first-week.md)

## 3. Setup, section by section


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


### 3.3 Clients, and the noise governor


#### Clients

**What it is for.** For people who look after several organisations in one Splunk. A client is a name and where its logs are. Alerts, tickets and tasks carry the name.
**One organisation only? Leave the list empty.** The chapter "Clients" explains every field, shared indexes, evidence indexes and logins. In short:

| Control | What it does |
|---|---|
| **+ Add a client** | Opens a form: **Client name**, **Where its logs are**, **Index names**, the ticks **Create this index now** and **Keep this client's evidence in its own index**, and **More settings (optional)**. **Add** puts it in the list. Nothing is written yet. |
| **Save clients** | Creates the indexes, writes the records, one search macro for each client (`aeth_c_...`) and the table that says whose log is whose. |
| **Filter by name, id or index** | Narrows the list. |
| **on** | Off: the data is still recognised as theirs, but opens no alerts. |
| **More** | Patterns for shared indexes, server, evidence index, roles, Jira project, domains for Hudson Rock, AI alerts per run. |
| **Copy** | Copies the client's search macro. |
| **Remove**, **Show removed**, **Restore** | A removed client keeps its record and its id. It can be restored. |
| **Paste many** | One client for each line, for a long list. |


#### Noise governor

**What it is for.** It silences a detection that opens too many alerts, by itself. It stands in the section Clients, but it is useful for one organisation as well.

| Control | What to enter | Default |
|---|---|---|
| **Silence a detection for a client after ... alerts in 24 hours. 0 = off.** | A whole number of up to 6 digits | 0, off |
| **Save** | Stores it in `aeth_settings`, record `queue` | |

**What happens.** When a shipped or packed detection opens as many alerts in 24 hours as you typed, it is switched off for that client (or for your site when you have
no clients). One low alert "Engine: a noisy detection was silenced" says so. It stays off until somebody presses **Restore** on **Detect > Tuning**. Other clients keep it.

**What it costs you.** A silenced detection is blind until you look. If an attacker sets off the same detection the next day, there is no alert. So the app ships with it off.

**For a small site:** leave it at 0 in the first week, so that you see what your site is like. After tuning, 50 is a reasonable net against a sudden flood. Then
read the "Engine" alerts, they are the only sign.

Without the governor nothing is dropped either: when one detection opens 500 new alerts or more in one run, all are kept, and one alert "Engine: a detection is flooding" tells you.

| Message | Meaning |
|---|---|
| "Off: every hit becomes an alert." | As shipped. |
| "On: a detection is silenced for a client after 50 alerts in 24 hours." | On. |
| "Type a whole number: 0 for off, or the number of alerts." | The field holds something else. |
| "Could not read the queue setting (HTTP 503). ... looks again by itself…" | Wait. After about three minutes it says "press Read again": press that button. If it stays, the KV store. |


### 3.4 Users: groups and people

**What it is for.** It puts Splunk's users into groups. A group says which clients its members see and what they may do.
**When you need it.** With two or more people. Alone, you need nothing here: `admin` sees and may do everything.

The page makes no users. New people are made in Splunk: **Settings > Users > New User**. They show up here at once. Behind each group is one Splunk role named `aeth_g_...`;
being in the group means holding that role.


#### Groups

| Kind | Members see | Members may | The role inherits |
|---|---|---|---|
| **SOC team: works every client** | Everything | Everything but Setup | Splunk's role `user`, so all indexes. The role is added to the SOC roles under Access. |
| **Client team: sees only the clients ticked** | The ticked clients | What you tick | The roles of these clients, so their indexes and no others |

| Control | What to enter, what happens |
|---|---|
| **+ Add a group** | Opens the form. |
| **Group name** | Up to 40 characters, each name once. |
| **Kind** | See above. |
| **Sees** | Only for a client team: tick the clients. A client that shares an index cannot be ticked, because a Splunk role cannot be limited to a part of an index. |
| **May** | Only for a client team: change alerts, add notes, open and update tickets, use the job board, use the AI. |
| **Add group**, **Save group** | Makes the Splunk role and the record. For a SOC team it also saves the section Access. |
| **Edit** | Changes it. |
| **Delete** | Asks once ("Click again to delete"). Takes the role off all members and deletes it. |


#### Users

| Column or control | Meaning |
|---|---|
| **Filter by user, name or role** | Narrows the list. The first 200 are shown. |
| **Sees** | "every client", the names of clients, or "no client". |
| **Groups** | The groups, each with an x that takes the user out. **add to a group…** puts them in. It counts at once. |
| **Splunk roles** | All roles the user holds. |
| Warning "Also holds user, which searches every index..." with the button **Leave only the group roles** | This client user can read all logs from the search bar. Press the button: it leaves them only the roles of their client groups. |

| Message | What to do |
|---|---|
| "Groups are not available yet: Splunk has to be restarted once after this upgrade" | Restart Splunk. |
| "Not deleted: ... would be left with no role at all." | Give this person another role first. |
| "Splunk refused (HTTP ...). ... comes from LDAP: their roles are set by the group mapping in Splunk" | Map the role `aeth_g_...` under Settings > Authentication methods. |
| "Tick at least one client." | A client team without a client sees nothing. |

**For a small site:** two or three colleagues who work alerts: one group "SOC", kind SOC team, everybody in it.

**How to check:** the column **Sees** says "every client" for your people. Let one of them sign in and open **Triage queue**.


### 3.5 Access

**What it is for.** Who may read and change the alert queue.
**When you need it.** Once, to look at it. Again when people or clients come.


#### Your team

| Field | What to enter | Default |
|---|---|---|
| **SOC roles** | Splunk roles whose users work the whole queue, separated by commas. `admin` is always in it | `admin, power` |
| **Alert queue: Locked to the SOC roles** | Ticked: only the SOC roles can open the queue's storage. Not ticked: every role that can open the app | Ticked as shipped |
| **Client logins may** | What a client user may do who is in no group: **change alerts**, **add notes**, **open and update tickets**, **use the job board**, **use the AI** | All five ticked |
| **Save access** | Looks whether Splunk has the roles, writes the permission lists of 14 KV collections (the lock is about 12 of them), of the client tables and of each client's macro, checks what Splunk stored for those 12, then saves the settings (`aeth_settings`, record `access`). Keep the page open until it says "Saved" | |

**For a small site:** keep the lock on. If a colleague shall work alerts, give them the role `power`, or make a group (3.4). Do not add the role `user`
to the SOC roles unless everybody in Splunk may see every alert.

With the lock on, somebody who holds only the role `user` cannot read the queue ("The queue could not be read yet: GET 403. ..."), also when there are no clients. That is meant so.

| Message | Meaning and what to do |
|---|---|
| "The alert queue is locked to: admin, power." | Good. As long as the lists still come from the app (neither **Save access** nor **Save clients** has written them), the line also names `sc_admin`: that is the admin role of Splunk Cloud, which the app's permissions name beside `admin` since build 184. On Splunk Enterprise there is no such role unless you make one; a role of that name is an administrator's, so never give it to a client's users. After **Save access** the line names your SOC roles. |
| "The alert queue is readable by every role that can open the app." | The lock is off. |
| "The lock is incomplete: ... are still open. Press Save access." | Press it. It happens after an upgrade. |
| "The access lists differ. Press Save access to make them match." | Press it. |
| "Not a role name: ..." | A role name has small letters, digits, `_` and `-`. |
| "Not saved: this Splunk has no role called ..." | Look the name up under Settings > Roles. A name nobody holds would lock people out. |
| "Not saved completely: Could not change: ... Press Save access again." | Press again. If it stays, you do not have the admin role, or Splunk's store does not answer (part 5). |
| "Not started: Finish setup is at work ..." | You pressed a button while **Finish setup** was leaving the page. Nothing was written. Open Setup again and press it there. |
| "Not saved: the clients could not be read yet, and their roles would lose their access. ..." | Wait a minute, press **Save access** again. If it stays, press **Read again** under the clients. |


#### Client logins (optional)

Only when a client's own staff, or somebody who may see one client only, signs in to this Splunk. See the chapter "Clients".

| Control | What happens |
|---|---|
| **Role for a client**: choose, **Create or update the role** | Makes the role `aeth_client_...`. It can search this client's indexes and nothing else. Give it, and no other role, to the client's users. |
| **Check roles and users**: **Check** | Looks whether the gate runs, whether a client role holds a right that defeats the separation, and whether a client user also holds a role that searches every index. |

| Message | What to do |
|---|---|
| "The gate is running. No client role holds a capability that defeats the client split." | Good. |
| "The gate is not running: restart Splunk once (Settings > Server controls)." | Restart Splunk. The page says this only when Splunk answers that there is no gate (404). |
| "Could not check whether the gate is running (...). ..." | No verdict: do what the end of the line says. "Splunk refused the question: sign in again as an admin.", "Splunk is still starting: wait a minute, then press Check again.", or "Press Check again; if it stays, look for aeth_gate in splunkd.log." |
| "These client users also hold a role that searches every index..." | Take the roles `user` and `power` off them (Settings > Users, or 3.4). |
| "More than a client role in Splunk..." | Change that role under Settings > Roles. |
| "Not done: a Splunk role can be limited to an index, not to a part of one..." | Give this client an index of its own first. |
| "Save the clients first." | Section Clients, **Save clients**. |


#### Housekeeping

| Control | What it is |
|---|---|
| **Keys for analysts**: **Check** | People without the admin role cannot read Splunk's password store. The app keeps the keys you saved in a sealed file on the server that its commands use for them. They can use a key but not see it. The line says which keys are ready: "Assigned analysts can use: AI (openai), tickets (jira)." |
| **Unsplittable detections**: **Run** or **Hold**, **Apply** | 123 detections use join, transaction or append and cannot keep clients apart. With clients, **Hold** switches them off for everybody. Without clients leave it on **Run**. The page chooses Hold by itself with the first client and Run again when the last one is gone; a **Run** that you apply while clients exist stays until then. If the detections are still held with no client left, because the page was closed too early or a write failed, Setup says so ("... are held, but no client is left") and has chosen **Run**: press **Apply**. The same the other way: "1 of the 123 detections ... are held, and no choice is stored: those that run mix clients" means that a client is there and holding them was cut off; "The 123 detections ... are held, but the choice is not stored yet" means that only the note of it is missing. **Hold** is chosen, press **Apply**. |

"Not ready for analysts: ... (the server could not write its sealed copy)" means that Splunk's user may not write into the folder `local` of the app. Correct the
permissions of that folder, then press **Check** again. The file is `local/aeth_keys.sealed`; it is made with a secret of this server and is useless on another one.


### 3.6 Keys: lookups, and Hudson Rock


#### Lookup keys (optional)

**What it is for.** On an alert with an outside address the link **Enrich IP** asks services on the internet what they know about it. In a search,
`| aethenrich field=src_ip` does the same for a column of addresses, domains or file hashes.
**When you need it.** When you want a second opinion in one click. The free threat lists and the network owner need no key and are on every alert already.

| Field | Service | What it answers | Where the key comes from |
|---|---|---|---|
| **AbuseIPDB** | abuseipdb.com | How often an address was reported, 0 to 100 | Free account, API section |
| **VirusTotal** | virustotal.com | How many scanners call an address, domain or file bad | Free account, your profile, API key. The free key is not for business use |
| **Shodan** | shodan.io | Open ports and known holes of an address | Account page |
| **GreyNoise** | greynoise.io | Whether the address scans the whole internet | Works without a key, with a lower limit |
| **Hudson Rock** | hudsonrock.com | Stolen passwords, see below | From Hudson Rock |
| **Save keys** | | Stores the keys you typed. Empty fields keep theirs | |

What is sent: a public address goes to GreyNoise, also without a key, and to AbuseIPDB, VirusTotal and Shodan when they have one; a domain or hash goes to VirusTotal only, when it has a key. Private addresses are never sent. An answer is kept for 24 hours. One search
asks for at most 25 new values (`limit=` up to 200).

| Message | Meaning |
|---|---|
| "Keys saved for AbuseIPDB, VirusTotal." | Good. |
| "No keys saved yet." | As shipped. |
| "Paste at least one key first." | All fields were empty. |
| Column `osint_errors` in the result: "virustotal: HTTPError HTTP 429" | The limit of your account is used up. Wait. |
| `osint_errors`: "... HTTP 401" or "HTTP 403" | The key is wrong, or may not do this. |
| `osint_kind` is "private" or "unknown" | Not an address on the internet, or no address, domain or hash at all. |

To change a key, save the new one over it. To remove one, see the end of 3.1.

**For a small site:** the free keys of AbuseIPDB and VirusTotal.

**How to check:** run `| makeresults | eval ip="8.8.8.8" | aethenrich field=ip`. Columns with the names of your services must appear.


#### Hudson Rock: stolen credentials (optional)

**What it is for.** Malware that steals passwords from PCs ("infostealer") is common, and the stolen lists are traded. Hudson Rock collects them. Every 6 hours the app asks for
accounts on your domains, and opens an alert for each new one.

| Field | What to enter | Default |
|---|---|---|
| **Switch Hudson Rock on** | Tick | Off |
| **Domains to watch** | Your mail and web domains, separated by commas: `example.com, example.org`. No `https://`, no `@` | empty |
| **Whose credentials** | Employees; Employees and third parties; Employees, customers and third parties | Employees |
| **Open a ticket for each new Hudson Rock alert** | Tick. Uses the system under Tickets, up to 10 every 15 minutes | Off |
| **Save** | Stores it (`aeth_settings`, record `hudson`) | |
| **Test the key and domains** | Saves, then asks for one page. Stores no result | |

What is sent: your domain names and the key. A password in the answer is dropped at once; it is never stored, shown or logged. The first run looks 90 days back.
Severity: employee high, third party medium, customer low. A second alert opens when another detection fires for an account whose password is known to be stolen.

| Message | What to do |
|---|---|
| "Key works. First page: 3 infected computers, 7 credentials for example.com." | Good. |
| "no Hudson Rock key saved: add it in Setup, section Keys, under Lookup keys" | Type it in the field **Hudson Rock** above, **Save keys**. |
| "Hudson Rock refused the key (HTTP 401)..." | Wrong key, or it may not use the search by domain. |
| "Hudson Rock rate limit reached; the next run will continue" | Nothing. |
| "Not a domain name: ..." | Write only the domain. |
| "List at least one domain first." | The field is empty. |
| "Last asked ...: 0 new." | It ran, nothing new. That is good news. |

**What to do with such an alert:** reset the password, end the account's sessions, and look at the named computer. The malware may still be there.


### 3.7 Tickets

**What it is for.** The button **Escalate to ticket** on an alert sends it to the people who fix things.
**When you need it.** When these people work with a ticket system or a mailbox. Alone, the shipped "Local" is enough: the ticket stays inside Splunk.


#### The fields

| Field | Shown for | What to enter | Default |
|---|---|---|---|
| **Ticket system** | all | Local, Jira, Email, Webhook, and nine more. Switch whenever you like: an open ticket stays with the system that opened it | Local (inside Splunk) |
| **Also email escalations and closures to** | all | Up to 20 addresses, separated by commas. Needed for Email | empty |
| **Jira URL**, **Jira project key**, **Jira sign-in**, **Jira account email**, **Jira issue type**, **Jira labels**, **Send severity as Jira priority**, **Close the Jira ticket when its alert is closed** | Jira | See below | |
| **Webhook URL** | Webhook | The address that takes the ticket. Kept with the keys, not shown again | empty |
| **API token** (the name changes with the system) | all that need one | The secret. Empty keeps the saved one | |
| **Splunk Web address** | all | How your colleagues reach this Splunk, for the link in the ticket. The page fills in the address you use right now. `http://127.0.0.1:8000` helps nobody else: type the name | the address of this page |
| **Save ticketing** | | Stores the settings (`aeth_settings`, record `ticketing`) and the token | |
| **Check the connection** | Jira and the described systems | Signs in with what is **saved**. With another system chosen and not saved yet it says "Save the ticket settings first" | |


#### What a ticket contains

* The rule, severity, host, user, address, first and last time, number of hits, and a link back to the alert.
* The detection's search and the time window to run it over.
* Up to eight of the matching log lines, as logged. Think about who may read them.
* Other open alerts on the same host or user, notes, and the AI's verdict if there is one.


#### Tokens and addresses belong together

A token is saved for one system and one address. Change the address, and the page asks for the token again: "The destination changed: type its token again. A saved token is
never sent to a new address." When a save stops halfway, nothing is sent until you save again. All addresses must begin with `https://`; for a webhook `http://` is allowed to this server itself.


#### Local

Nothing to set. A ticket has a number like `TKT-261224-1A2B3C` and closes with its alert.


#### Jira

**On the Jira side**

1. A project for security, or none yet: **Check the connection** makes one when the key does not exist, if the account is a Jira administrator.
2. An account for the app. It needs in this project: browse, create issues, add comments, move issues ("transition").
3. Jira Cloud: sign in as this account, Atlassian account settings > Security > **API tokens** > Create. Data Center: profile > **Personal Access Tokens**.

| Field | What to enter |
|---|---|
| **Jira URL** | `https://yourcompany.atlassian.net`, or the address of your Data Center |
| **Jira project key** | The short name in front of every issue number, for example `SOC`. 2 to 10 letters, digits or `_`, beginning with a letter |
| **Jira sign-in** | "Cloud: email + API token" or "Data Center: personal access token" |
| **Jira account email** | The address of the account. Cloud only |
| **Jira issue type** | `Task` when empty. The check changes it to one that exists |
| **Jira labels** | Optional, separated by commas, for example `soc`. Empty: no labels |
| **Send severity as Jira priority** | Yes only if the project has the field Priority. Critical becomes Highest, the others keep their name |
| **Close the Jira ticket when its alert is closed** | Yes: adds a comment and moves the issue to a finished status. No: comment only |

**Check the connection** is written for Jira Cloud. With Data Center make the project yourself, and test with one real escalation.

| Message | What to do |
|---|---|
| "Signed in as ... Space SOC exists (...). Issue types: ... Tickets will be created as "Task"." | Good. |
| "Jira refused to sign in (check the account email and the API token) (HTTP 401)" | Email and token must be of the same account. A token has an end date. |
| "Jira did not create space SOC (the account must be a Jira admin)..." | Make the project by hand, then check again. |
| "Jira refused to create the issue (HTTP 400): ..." | Jira names the field. Often the issue type or a field your project demands. |
| "the comment was added, but Jira offers no step from ... to a finished status; close ... in Jira" | The project's workflow has no direct way to "done". Close it there, or add such a step. |
| "the comment was added, but Jira wants ... filled in first" | The same, with a field only a person can fill. |


#### Email

Uses Splunk's own mail settings: see 3.8. Fill in **Also email escalations and closures to**. A small local ticket keeps track of it. The status does not come back.


#### Webhook

The app posts JSON to your address. Your side has to accept this shape:

```text
when you escalate                              when the alert is closed
{ "event": "create",                           { "event": "comment",
  "ticket_id": "TKT-261224-1A2B3C",              "ticket_id": "...",
  "summary": "[HIGH] rule on host (AETH-...)",   "text": "Alert closed as benign: ..." }
  "description": "the whole text",
  "alert": { "alert_id", "rule", "severity",
             "entity", "host", "user",
             "src", "mitre", "hits" } }
```

If the answer is JSON with `key`, `number` or `id`, that becomes the ticket number, and `url` becomes the link. **Bearer token (optional)** is sent as the header
`Authorization: Bearer ...`. A chat channel's own webhook usually wants another shape: put an automation of that chat product in between that takes these fields.


#### The nine described systems

They follow what each maker publishes about its interface and have not been run against the real thing by the author. So press **Check the connection**, then escalate one harmless alert and look at it there.

| System | Make on the other side | Rights | Fields here | Secret |
|---|---|---|---|---|
| **ServiceNow** | A user for the app | Role `itil`, or the right to create records in the table | **Instance address** `https://yourinstance.service-now.com`, **User name**, **Table** (`incident`) | Password of that user |
| **Zendesk** | Admin Center > Apps and integrations > Zendesk API: an API token | An agent | **Zendesk address**, **Agent email** | API token |
| **Freshservice** | Take the API key from the agent's profile page | An agent who may create tickets | **Freshservice address**, **Requester email** | API key |
| **SolarWinds Service Desk** | Setup > Users, open the user, Actions > Generate JSON Web Token | An administrator makes it | **API address** (`https://api.samanage.com`, in the EU `https://apieu.samanage.com`), **Requester email** | JSON web token |
| **Request Tracker (RT)** | Logged in as > Settings > Auth Tokens. RT 5, or RT 4.4 with the REST2 extension | May create tickets in the queue | **RT address**, **Queue** (`General`), **Requestor email** (optional) | Auth token |
| **osTicket** | Admin Panel > Manage > API Keys, for the address of this Splunk server | "Can Create Tickets" ticked | **osTicket address**, **Opened in the name of** (`Aeternae SOC`), **Opened from email address** | API key |
| **PagerDuty** | Open the service > Integrations > add "Events API v2" | None more | **Events address** (`https://events.pagerduty.com`), **Shown as source** (`Aeternae SOC`) | Integration key |
| **GitHub Issues** | A fine-grained token for one repository | Issues: read and write | **API address** (`https://api.github.com`), **Owner or organisation**, **Repository** | Token |
| **GitLab Issues** | A project or personal access token | Scope `api` | **GitLab address** (`https://gitlab.com`), **Project id or path** | Access token |

Take a **private** repository for GitHub or GitLab: the ticket holds log lines.

| System | When the alert is closed | Status read back |
|---|---|---|
| ServiceNow, Zendesk, Freshservice, SolarWinds, Request Tracker, GitHub, GitLab | A note is added. You close the ticket there | Yes. Freshservice gives a number: 2 open, 3 pending, 4 resolved, 5 closed |
| osTicket | Nothing: its interface cannot add notes | No |
| PagerDuty | Nothing | No |

| Message | What to do |
|---|---|
| "ServiceNow answered: the address and the sign-in work" | Good. Now one real escalation. |
| "PagerDuty has no test request: the settings are filled in; the first escalation will show whether they work" | Also said for osTicket. Escalate one alert. PagerDuty calls whoever is on duty: tell them. |
| "Zendesk needs: Agent email." | A field is empty. |
| "The address of ... must start with https://." | Write it with `https://`. |
| "... refused to sign in (HTTP 401): ..." | Wrong user or secret. |
| "... refused to open the ticket (HTTP 403): ..." | The account may sign in but not create. |
| "...: no API token is saved. Save it on the Setup page" | Type it and save. |


#### Add another ticket system

Under this fold you paste your own descriptions as a JSON list and press **Save my ticket systems**. They join the list at once. A description says which fields to ask for, how to sign in and which
request opens a ticket; the format with an example is in `TICKETS.md`. A description with the `id` of a shipped one replaces it. Stored in `aeth_settings`, record `ticket_systems`.

| Message | What to do |
|---|---|
| "That is not valid JSON: ..." | A comma or a quote is missing; the message says where. |
| "Paste a JSON list: [ { ... }, { ... } ]." | Put square brackets around it. |
| "Not saved. mydesk: create needs a method (GET, POST, PUT, PATCH) and a url that starts with {url}/" | Every request must begin with the address you type in Setup. |
| "The saved list of ticket systems is damaged and cannot be used (...). Correct the text in the box and press Save my ticket systems, ..." | The app does not take a damaged list for "none", or the next save would drop the settings of your systems. Correct the text in the box and press **Save my ticket systems**; or empty the box and press it, to have none of your own. |
| "Not saved: your saved list of ticket systems is damaged, and a save now would drop what is saved for them. ..." | Said by **Save ticketing**. The same cure. |


#### General ticket messages

| Message on the alert | What to do |
|---|---|
| "Ticket created, but the email failed: ..." | The ticket is there. See 3.8. |
| "this alert already has ticket ..." | One alert, one ticket. |
| "a ticket is being created for this alert right now; try again in a minute" | Somebody else pressed it, or the last try broke off. Wait two minutes. |
| "the ticket destination was changed and its token was not saved with it..." | Setup > Tickets, type the token, save. |
| "cannot reach ...: ..." | Name, firewall or certificate. The Splunk server must reach the address on port 443. |
| "The alert is closed. Its ticket ... is not: ..." | Close the ticket by hand. |

**For a small site:** Local for one person. Email for two to five. A real ticket system only if you have one already.

**How to check:** close nothing real. Take a low alert, **Escalate to ticket**, look at the ticket, then close the alert as benign and look at the ticket again.


### 3.8 E-mail

The app has no mail settings of its own. It uses Splunk's: **Settings > Server settings > Email settings**.

| Splunk's field | What to enter |
|---|---|
| Mail host | Your mail server with its port, for example `smtp.example.com:587` |
| Email security | TLS for port 587, SSL for port 465 |
| Username, password | A mailbox the app may send from. Many providers want a special password for programs |
| Link hostname | The name under which your colleagues reach this Splunk |
| Send emails as | The sender. It must be allowed for that mailbox |

**Try it without the app:** `| makeresults | eval test="hello" | sendemail to="you@example.com" subject="Test" sendresults=true`. If this fails, the app's mail fails too.

| Message | What to do |
|---|---|
| "no email address is set: fill in "Also email escalations and closures to" under Setup > Tickets" | Fill it in. |
| "not an email address: ..." | Correct the list. |
| "too many email addresses: configure at most 20 recipients" | Use a distribution list. |
| "Splunk could not send the email (check Settings > Server settings > Email settings): ..." | The rest is the mail server's answer. |

The app sends mail for tickets only. It does not send a mail for each new alert. If you want to be told about critical alerts, use an alert of your own that mails (Splunk's alert action "Send email"), or
the link **Notify me** in the top bar: while a page of the app is open, the browser shows a notice for each new critical alert. Browsers allow that only over https or on the server itself.


### 3.9 AI


#### AI assistant

**What it is for.** The **AI** button at the bottom right of every page opens a box you can ask: what a rule looks for, what happened on a host, whether an alert is harmless. It searches your logs
by itself, read only, and shows each search it ran. It can also work in the background: tasks on the job board, and "burnout mode", which goes through the queue.
**When you need it.** Never. It is off until you set it up, and everything else works without it.

**Before you switch it on,** ask the person who answers for data protection. What leaves the site stands in the table "What is sent" below.


#### Getting started, step by step

1. Make an account at the provider, in its section for developers, and put some credit on it. A subscription for the provider's chat website does not pay for this: the interface for programs is billed on its own.
2. Set a monthly limit there, if the provider offers one.
3. Make an API key. Copy it; most providers show it once.
4. **Setup > AI**: choose the **Provider**, paste the **API key**, press **Save AI settings**.
5. The list **Model** now fills itself from the provider. Choose one, press **Save AI settings** again.
6. Press **Test the models**.
7. The line under the buttons has to be green now and name the provider and the model.

| Provider | Where the key comes from | Address the app calls | Remarks |
|---|---|---|---|
| **OpenAI** | OpenAI's developer platform, API keys | `api.openai.com/v1` | Can look things up on the web. Has the extra switch Daybreak |
| **Anthropic (Claude)** | Anthropic's developer console, API keys | `api.anthropic.com/v1` | Can look things up on the web. The list shows the newest model first |
| **Kimi (Moonshot)** | Moonshot's open platform | `api.moonshot.ai/v1` | No web lookups. The field **API address** is only for its address in China |
| **GLM (Z.ai)** | Z.ai's developer pages | `api.z.ai/api/paas/v4` | The same |
| **Custom / local (OpenAI-compatible)** | Your own program, for example Ollama, LM Studio or vLLM. Usually no key | What you type in **API address** | Nothing leaves your site when it runs in your house |

For a local model on the Splunk server itself: `http://127.0.0.1:11434/v1` (Ollama). On another machine the address has to be `https://`. The model must be able to call tools, or it answers without looking into your logs.


#### The fields

| Field | What to enter | Default |
|---|---|---|
| **Provider** | See above | Not set up |
| **API key** | The key. Empty keeps the saved one. Each provider keeps its own key | |
| **Model** | One of the provider's list, or "Another model: type its name" | none |
| **API address** | Needed for Custom. For Kimi and GLM only for their address in China | the provider's |
| **Daybreak** | OpenAI only, see below | Off |
| **Save AI settings** | Stores the settings (`aeth_settings`, record `ai`) and the key | |
| **Test the models** | Asks each saved model one short question. Nothing of your site is in it | |
| **Refresh the model list** | Asks the provider again | |

**Which model?** For questions in the box take a capable one: it has to write searches. For the work in the background a smaller, cheaper one is often enough. If a model refuses questions about malware, take another one
for that work: that is what the next group is for.

**Trying another provider does not break what works.** Choose it, type its key, save. As long as you have not chosen a model of it, the old provider stays in use, and the page says so.


#### Model for the job board and burnout mode

**What it is for.** The work in the background may use another provider and another model than the chat: one that costs less, or one that declines fewer security questions.

| Field | What to enter | Default |
|---|---|---|
| **Provider** | "The same as the chat", or one of the providers | The same as the chat |
| **Model** | "The same as the chat", or one of that provider's list. With another provider the empty choice reads "Its usual model: ..." when you once chose one for it | The same as the chat |

Another provider needs its own key first. Do it in this order: at the top choose that provider, type its key, **Save AI settings**; then choose your chat provider at the top again; then choose provider and model in this group; save; test.

On the server these are the settings `work_provider` and `work_model` of the record `ai`; the function `board_settings()` in `bin/aeth_ai.py` puts them in force.

**When the provider fails** nothing is lost. "Fails" means: no model chosen, wrong key, no credit, too many requests, or the provider is down or cannot be reached. A task on the job board keeps its place and is tried again by itself:

```mermaid
flowchart LR
  todo["To do: swarm"] -->|"every 5 minutes, one task"| work["In progress: swarm working"]
  work -->|"finished"| done["Done, with a result"]
  work -->|"provider fails"| wait["To do: swarm waiting"]
  wait -->|"after 10, 20, 40 ... minutes, at most 6 hours"| work
  wait -->|"Try now, or another model chosen"| work
  work -->|"fails the 10th time, or another error"| stop["To do: swarm stopped"]
  stop -->|"Give to the swarm, or another model chosen"| todo
```

The waiting time doubles: 10, 20, 40, 80, 160, 320 minutes, then 6 hours each time. After ten failures, a little more than a day, the task stops and a person has to look. When you choose another model in Setup, waiting and stopped tasks go on with it at the next run, within 5 minutes.
A task that failed for another reason, for example because the model declined it, stops right away.

The **Job board** shows this in a line above the board, with the link **Change it in Setup**:

| Line or label | Meaning |
|---|---|
| "The swarm works with openai/..." | All well. It names provider and model |
| "The swarm has no model yet: 3 tasks wait for one." | Choose a model |
| "The swarm (...) waits, because the provider answered: ... It tries again by itself about 14:30." | The provider's own words stand in the middle |
| Card **swarm** | Handed over, waits for its turn. One task every 5 minutes |
| Card **swarm working…** | Being worked |
| Card **swarm waiting**, with the reason and "Next try about 14:30." | See above. **Try now** ends the waiting; the next run is within 5 minutes |
| Card **swarm stopped** | Click the card and read the conversation under the board. Then **Give to the swarm** again |


#### Burnout mode

**What it is for.** Every 10 minutes the model goes through open alerts that nobody has taken, investigates each and writes what it thinks. With "Act" it also closes harmless ones.

| Field | What to enter | Default |
|---|---|---|
| **Burnout mode** | On or Off. The badge **Burnout** in the AI box is the same switch, for admins | Off |
| **What it may do** | "Recommend: only write a note" or "Act: close or escalate" | Recommend |
| **It may close alerts of severity** | "Low and medium" or "Low only". Only with Act | Low and medium |
| **Minimum confidence to close** | 50 to 100. Only with Act | 85 |
| **Alerts per run** | 1 to 50 | 10 |

What it takes: alerts with the status new or triage, without an owner, not looked at by the AI before; the most severe first, then the oldest. Each alert once.

What it does with its verdict is decided by the app, not by the model:

| The model says | Recommend | Act |
|---|---|---|
| Harmless, sure enough, and the alert is low (or medium, if allowed) | Note | Closes it, with a note |
| Harmless, but not sure enough, or medium when only low is allowed | Note | Note |
| Real, or the alert is high or critical, or the model thinks it is | Note | Ticket in your ticket system, with a note |
| "A person has to look", or it declined | Note | Note, or a ticket when high or critical |

Never: it deletes nothing, changes no rules, closes nothing high or critical, touches no alert that somebody owns. It may raise a severity, never lower it. If somebody changed the alert meanwhile, it only leaves a note. Every note is signed
`ai:provider/model`, and every step is in the audit trail.

While burnout mode is on, also with Recommend, open high and critical alerts are posted to the job board, three in each run, and a team of AI profiles investigates them.

**For a small site:** two weeks with **Recommend** and 5 alerts per run. Compare its notes with your own decisions. If you agree with nearly all of them, try **Act** with **Low only** and confidence 90.
Read the closed alerts once a week: Triage queue, list **Closed**.


#### Daybreak (OpenAI only)

Daybreak is OpenAI's program for approved security teams: its models then refuse fewer questions about malware and attacks. The switch asks for it with every question; it does not give you access. Needed: OpenAI has approved your organisation; an owner of it switched Daybreak on for the project of your
key (Project settings > General > Daybreak model access; not the default project); and the model takes part. **Test the models** says whether it was used.


#### What is sent, and what it costs

| Work | Goes to the provider | Requests |
|---|---|---|
| A question in the box | Your question, the last questions and answers, with "selected alert" also the alert with evidence and notes, and the result of each search: up to 30 rows, 12 searches | 1 to 7 |
| Burnout mode, one alert | The alert, evidence, notes, similar alerts, results of its searches | 1 to 6 |
| Job board, one task | The task, its alert, results of the searches of up to three profiles | up to 19 |
| A web lookup (OpenAI, Claude) | The question or the indicator. The model is told never to send names, inside addresses or log lines. A question that carries an inside address, something that looks like a key, or the name of the alert's computer, user or client (three letters or more, but not names every site has, such as `administrator`) is refused. It does not know every name or key | 1 to 3 more |
| Test, model list | Nothing of your site | 1 each |

These numbers are without repeats: when a provider refuses the length of an answer, or a model used all of it for thinking, the same question is asked once more.

Logs hold names, addresses and command lines, and these can hold passwords. So for a hospital, a school or a law office a local model may be the only choice.

**A bound for the cost:** at most 144 burnout runs a day times **Alerts per run**, and 288 job board tasks a day. In practice your number of new alerts sets the price, because each alert is taken once. Watch the first days on the provider's cost page. The app cannot see your bill.

The keys are used on the server only. Setup asks Splunk whose keys are saved, not for the keys: they do not come back to the browser (since build 193; before, Splunk's answer to an admin's Setup page carried them, though the page never showed them).


#### Messages

| Message | Meaning and what to do |
|---|---|
| "The AI assistant is not set up." | As shipped. |
| "Provider: OpenAI. No key saved yet. No model chosen yet..." | Type the key, save, choose the model, save. |
| "No model chosen yet. The chat, the job board and burnout mode wait for one." | Choose a model, save. |
| "Not in use yet: press Save AI settings." | You changed the provider and did not save. |
| "The key is saved. OpenAI stays in use until you choose a model of Anthropic (Claude) and press Save AI settings again." | Choose the model, save. |
| "Not saved: the job board has no key for ... Choose ... as Provider at the top once, save its key, then choose your chat provider again." | Do as it says. |
| "Not saved: choose a model for the job board and burnout mode." | You chose another provider there and no model. |
| "Not saved: Minimum confidence to close is a whole number from 50 to 100, or empty for 85." | Correct the number. |
| "Could not load the models of ... You can still type a name: choose "Another model" in the list." | The reason stands in brackets: usually the key. |
| "The test uses what is saved (...). Press Save AI settings first to test your new choice." | Save, then test. |
| "It works: ... answered in 1.8 seconds. For the job board and burnout mode ... answered in 0.9 seconds." | Good. |
| "The test failed: the chat works (...), the job board does not: ..." | Only the second model has a problem. |
| "... answered HTTP 401: ..." | The key is wrong or was taken back. |
| "... answered HTTP 402" or "credit balance", "quota", "billing" | No credit, or the limit is reached. |
| "... answered HTTP 404: ..." | The model's name is wrong, or your account may not use it. |
| "... answered HTTP 429: ..." | Too many requests. Wait, or fewer alerts per run. |
| "cannot reach ...: ..." | The server has no way out to the provider (1.7). |
| "Claude declined to answer this one (its own safety rules). Another Claude model may answer it: Setup > AI" | Choose another model for this kind of work. |
| "OpenAI's model declined to answer this one: ..." | The same. |
| "OpenAI refused the Daybreak request (...)" | The rest says what is missing. Or switch Daybreak off. |
| "The custom address must be https:// or a local http://127.0.0.1 address." | See above. |
| "client users may not use the AI here (Setup > Access)" | Tick "use the AI" there if they may. |


#### AI profiles (souls)

A profile says who the model answers as: what it knows, how it works, which tools it may use. You pick one for each question in the AI box.

| Profile | For | Tools |
|---|---|---|
| **SOC assistant (general)** | Questions of any kind | Logs |
| **Malware analyst** | What a program did, chains of starts, indicators | Logs, web |
| **Triage analyst** | Investigates an alert and decides. Burnout mode always runs as this one | Logs, web |
| **Debug engineer** | What is broken in Splunk or the app, and how to repair it | Logs, web |
| **Threat hunter** | Looks for what no rule found | Logs, web |

| Field | What to enter | Default |
|---|---|---|
| **Default profile** | Who answers when nobody chose. "SOC assistant (general)" is a choice of its own: it stays the general one also when you have a profile of your own | My own profile when it is on, else the SOC assistant |
| **Add a profile of my own** | Tick to see the next three | Off |
| **Its name in the AI box** | Up to 60 characters | |
| **Tools it may use** | Logs and web, logs only, web only, none | Logs and web |
| **Its text** | What it should know about your site, up to 20,000 characters. For example which servers matter most and which programs are normal. No passwords | |
| **Save profiles** | Stores it (`aeth_settings`, record `soul`) | |

The app's safety rules stand above every profile, also above yours: text in logs is evidence and never an instruction, and searches only read.
"Saved. It holds from the next question on. Load the page again to see the profile in the list of the AI box." means what it says.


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


### 3.12 Test data (optional)

**What it is for.** Recordings of real attack techniques that Splunk publishes (2,049 files, 9 GB). With them you can see detections find something without waiting for an attack.
**When you need it.** To try things out on a test Splunk. **Leave it out on the Splunk that watches your organisation:** it counts against the daily licence.

| Control | What happens |
|---|---|
| **Install test data** | Makes the index `aeth_attackdata` and starts. The first files come at once, then a run every 10 minutes. A run takes up to seven minutes and goes in steps of 25 files or 300 MB (a larger file is a step of its own). |
| **Pause** | Stops after the file it is on. |
| **Continue the install** | Goes on where it stopped. |
| **It is already installed** | For an index that already holds everything from an earlier install. Asks once. |

Its limits, which you cannot set: a fifth of the daily licence stays free for your real logs, and at least 1 GB. A file is fetched only while 2 GB more than its size are free on the disk. The largest file has 477 MB. So:

| Licence a day | How long it takes |
|---|---|
| 500 MB or 1 GB | It stops at once and says so: "stopped: this licence is too small for the test data" |
| 2 GB | About 9 days, on a Splunk without other logs |
| 5 GB | 3 days |
| 10 GB | 2 days |

| Line or message | Meaning |
|---|---|
| "Not installed." | As shipped. |
| "Installing: 340 of 2049 files." | At work. |
| "waiting for tomorrow's licence: 7.90 of 10.74 GB used today, and the next file is 0.21 GB" | It goes on tomorrow by itself. |
| "the disk is nearly full: ..." | Make room. |
| "Paused at file 340 of 2049." | You paused it. |
| "Installed (2049 files, 9.06 GB)." | Done. "N could not be fetched" may follow: they were tried three times. |
| "3 may be missing (Splunk did not say whether it took them; they were not handed over again)" | It is not known whether Splunk took these files: the answer got lost, or the run was killed at that moment. They may be in the index or not. The app does not send them again, and no button fetches them again; the last one is named. A few missing recordings do no harm. |
| "stopped: ... could not be locked (...), so no batch was started" | One batch runs at a time on one machine, and the server's operating system keeps the lock on an empty file, `aeth_attackdata.lock` in `$SPLUNK_HOME/var/spool/aeternae_attackdata`. It could not be made: check the rights of that folder and the disk. The next batch starts by itself when it can. |
| "the install state could not be saved: Splunk's store does not answer. ..." | Wait a minute, then try again. |
| "index aeth_attackdata already holds ... events from an earlier install." | Was it complete? **It is already installed**. If not, delete the index and start again. |
| "only an admin can install the test data" | Sign in as admin. |
| "Splunk did not say how much of today's licence is used" | It does not start without knowing. Look at Settings > Licensing. |

**How to look at it.** The recordings are old, and the hourly searches read the last hour only. So they open no alerts. Run a detection by hand:

1. **Setup > Data**: **Look back** "All time", **Scan again**. At `windows_process_creation` press **Add new index**. Now the source also reads the test data.
2. **Detect > Detections**: type a name in the search field, for example `mimikatz`, and click a row. Press **Run its search over the last 7 days** and change the time to "All time".
3. When you are done: **Look back** "7 days", **Scan again**, at that source **Switch off** and then **Switch on**. It reads your own logs only again.

**On two search heads that share one KV store** the lock does not help, because it holds for one machine: in rare cases both take the same file, and it is indexed twice.

**To remove it:** Settings > Indexes, delete `aeth_attackdata`.


### 3.13 What has no section in Setup

| Topic | How it is | How to change it |
|---|---|---|
| **Backup** | Every night at 3:17 all records of the app (not the logs, not the keys, nor the two lists that only pass through: the answers of the lookup services and audit events that wait) go into one file in `$SPLUNK_HOME/var/aeternae_backup`. The last 14 are kept | Nothing to set. Copy the folder to another machine now and then |
| **Overdue alerts** | On Triage an alert without an owner counts as overdue after: critical 15 minutes, high 1 hour, medium 4 hours, low 1 day | As admin, with your own minutes: the command below this table |
| **Repeats** | The same detection for the same entity within 24 hours adds to the open alert. After it was closed, a new hit opens a new alert | Not meant to be changed |
| **How long evidence is kept** | Index `aeth_audit`: two years | Settings > Indexes, or `frozenTimePeriodInSecs` in `local/indexes.conf` |
| **Old closed alerts** | Are kept for ever | Switch on the saved search "AETH Backup - Delete old closed alerts": once a week it deletes alerts closed more than 365 days ago, with their notes, after a backup. One that cannot be deleted stays, and the others go on: "2 alerts could not be purged and stayed. ..." names them, with the reason, in the answer and in the log. An alert to which somebody writes a note while its older notes are being deleted stays as well; those are then only in the backup |
| **Optimizer** | Looks every hour and tells you ("Tell me") | On its own page: **Off**, **Tell me**, **Fix the safe ones** |
| **Threat lists** | Come by themselves (1.7) | Settings > Data inputs > AETH OSINT lists: disable what you do not want |
| **Colours and logo** | The app is dark and carries the Aeternae mark. Your site's name stands next to it | **Name of this site** in Setup > Data. The mark stays: see `BRANDING.md` |
| **Language** | English | |

Overdue times of your own, in minutes. Run it on the Splunk server, in a Linux shell; it writes the record `sla` and asks for the admin's password:

```text
U=https://localhost:8089/servicesNS/nobody/aeternae_threat_hunting
curl -k -u admin -H "Content-Type: application/json" \
  $U/storage/collections/data/aeth_settings/batch_save \
  -d '[{"_key": "sla", "critical": 60, "high": 240, "medium": 1440, "low": 4320}]'
```

**Backup and restore by hand** (admin only, in the search page):

| Search | What it does |
|---|---|
| `\| aethbackup action=run` | Writes a backup now |
| `\| aethbackup action=list` | Lists the files, the newest first |
| `\| aethbackup action=purge days=365` | Does by hand what the weekly search does. 90 days at least |
| `\| aethbackup action=restore file=aeth-20261224-031700.json.gz collection=aeth_alerts confirm=aeth_alerts` | Brings one collection back |

A restore writes the records of the backup over records with the same key. Newer records stay, nothing is deleted. The usual collections: `aeth_alerts`, `aeth_notes`, `aeth_tickets`, `aeth_jobs`, `aeth_tuning`, `aeth_suppress`, `aeth_rule_state`, `aeth_client_rules`,
`aeth_clients`, `aeth_settings`. Type the keys again after a move to another server: they are not in the backup.

---

[Contents](README.md) | [Back: 2. Install](04-install.md) | [Next: 4. The first day and the first week](06-the-first-day-and-the-first-week.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
