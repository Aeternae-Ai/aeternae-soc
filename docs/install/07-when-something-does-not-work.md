[Contents](README.md) | [Back: 4. The first day and the first week](06-the-first-day-and-the-first-week.md) | [Next: Packs, alerts and clients](08-packs-alerts-and-clients.md)

## 5. When something does not work


### 5.1 Four questions that solve most of it

1. **Does the log arrive?** `| tstats count where index=* by index sourcetype` over the last hour.
2. **Is the source switched on, in the right index?** Setup > Data, the list.
3. **Did the searches run?** Detect > Engine health, "Failed or skipped runs".
4. **Did the queue take the hits?** The search below. Each run of a detection that found something leaves one line there.

```text
index=_internal sourcetype=splunkd component=sendmodalert action="aeth_queue" earliest=-24h
```

A line reads: "3 alert(s) from 7 row(s) for ...: 1 created, 2 updated; not opened: 0 group(s) muted, 4 row(s) removed by tuning ...". It says what became an alert and what your own mutes and exclusions held back.
Three other lines are about runs that could not file: **HELD** (their rows wait in a file), **FILED FROM HOLD** (they are in the queue now) and **NOTHING FILED** (they are not, and are not tried again). See 5.3.


### 5.2 No alerts, or too few

| You see | Likely reason | How to check | What to do |
|---|---|---|---|
| No alerts at all, on the first day | The first hour is not over, or nothing happened | Engine health, **Runs**: is it growing? | Wait for two full hours. Then the fire drill (4.8). |
| No alerts at all, logs missing | The forwarder does not send | Question 1 above. On the machine: is the service "SplunkForwarder" running? | Start it. Check port 9997, the firewall, `outputs.conf`. |
| No alerts at all, Splunk Free | Splunk Free triggers no alerts | Settings > Licensing | Another licence (1.4). The searches can still be run by hand. |
| Setup > Data: "Found data for 0 sources" | Logs are older than the look back, or in a format the app does not know | Question 1 with a longer time | A longer **Look back**, or "Data no detection reads yet" (3.2). |
| Setup > Data: **on, no data seen** | No source type that the app knows for this source came in during the look back, in any index. (Known logs in another index show as **on** with the button **Add new index**.) | The table "Data no detection reads yet"; a longer look back | Get the log in (1.8 to 1.11), or map a source type of another name to the source. |
| Setup > Data: **found, off** | Nobody switched it on | | **Switch on**. |
| Windows logs arrive, Windows detections find nothing | Splunk's add-on for Windows or Sysmon gives the source types other names | Setup > Data, "Splunk's own add-ons" | **Switch "Work alongside" on**. |
| "29 of 54 seen" in the column Fields | These events are not recorded, or the fields have other names | Hold the mouse over it | **Map**, or switch on more auditing (1.9). |
| Programs are logged without their command line | The registry setting is missing | An event 4688 with an empty "Process Command Line" | 1.9, step 1, second line. A group policy may take it back. |
| Sysmon events are there, but no fields | Collected as text, not as XML | The event begins with a date and not with `<Event` | `renderXml = true` on that input, restart the forwarder. |
| Detections page: "ready: starts when its log source is switched on in Setup" | It waits. 1,660 do as shipped | Detect > Detections, "Why the others are not running" | Normal, if you do not have that log. Else Setup > Data. |
| "ready: starts when the CIM add-on is installed and Setup has switched it on" | 129 detections need Splunk's Common Information Model add-on | | Install it, then **Set everything up and check it**. |
| Detections page: "parked" with a reason | It did not pass its checks | The column **Why** | Nothing. 637 are parked as shipped. |
| One detection that should have fired did not | Muted, excluded, switched off, or the event is older than 65 minutes | Detect > Tuning. Detections, click it, **Run its search over the last 7 days** | Undo on Tuning. If the search finds it, the event came too late: check the clocks. |
| Everything is an hour or more behind | A machine's clock or time zone is wrong | `index=wineventlog \| eval late=_indextime-_time \| stats median(late) by host` | Set the clock. The number should be under 60 seconds. |
| "Engine: a noisy detection was silenced" | The noise governor switched it off | Detect > Tuning | **Restore**, then add an exclusion. Or a higher number (3.3). |
| Triage shows nothing, a colleague sees alerts | Your user has no SOC role | Setup > Users, column **Sees** | Put them in a SOC group (3.4). |


### 5.3 Splunk itself

| You see | Likely reason | How to check | What to do |
|---|---|---|---|
| "Could not read the ... settings (HTTP 503). ..." in several sections | Splunk was started a moment ago: its KV store needs about a minute. If it stays, the KV store is down | `splunk show kvstore-status`; the file `$SPLUNK_HOME/var/log/splunk/mongod.log` | Wait: the page looks again by itself for about three minutes. If it stays, restart Splunk. Then disk full? Certificate of Splunk ended? Port 8191 taken? |
| "Splunk refused it: sign in again, or ask for the admin role." | You were signed out, or your user may not read it | Your name, top right > Preferences | Sign in again, as admin. |
| Report: "Missing KV collections: ..." | No restart after the installation | | Restart once. If they stay missing: KV store. |
| Triage: "The queue could not be read yet: ... This page looks again by itself." | "Splunk's store is still starting": the first minute after a start. "GET 403": no right to read it | Open Setup > Access as admin: "The alert queue is locked to ..." | Wait a minute, or give the user a SOC role. If the first one stays: KV store. |
| Alert "SOC engine problem": "No detection pack finished in the last 70 minutes" | Splunk was off, the app was disabled, or the scheduler hangs | Engine health, **Runs** | After a restart it is over by itself: close it. Else restart Splunk. |
| The same alert: "... detection pack runs were skipped in the last 70 minutes: Splunk cannot keep up." | Too many searches for this machine | Engine health, "failing and slowest first" | See the next line. |
| **Failed or skipped runs** is red | Too little CPU, or one search takes very long | `index=_internal sourcetype=scheduler status=skipped app=aeternae_threat_hunting \| stats count by reason` | Optimizer first. Then switch off sources you do not need. Then more cores. |
| **Longest run** over 120 seconds | One log is very large | The table below it names the log | Thin out that log (Optimizer). |
| The same alert, of the kind "alerts waiting": "... held runs of searches have waited for more than 10 minutes to be filed in the queue. Nothing is lost yet: ..." | Splunk's store does not answer for longer than usual | `splunk show kvstore-status`; the folder `$SPLUNK_HOME/var/aeternae_held` | Get the KV store running. The rows are filed by themselves then ("Rows that wait", below). |
| The same alert, of the kind "alerts not filed": "... rows that a search had found were not filed in the queue and are not tried again: ..." | See the line NOTHING FILED below | The same | The same. |
| **Queue errors** is not 0 | The alert action failed | The search in 5.1 | HELD, NOTHING FILED or "failed: ..." names it. Usually the KV store at that moment. A run that held its rows counts here too, though nothing is lost. |
| **HELD:** in that log, a WARN line | The run could not read or write what it needs in Splunk's store: the clients, the switches per client, the mutes, the tunings, the governor's limit, the open alerts, or the new alerts themselves. It asked again for up to three minutes, then put its rows into a file | **Runs held / filed later** on Engine health | Nothing. The rows are filed by themselves when the store answers: "Rows that wait", below. |
| **NOTHING FILED:** in that log, an ERROR line | The rows are not in the queue and are not tried again. Splunk refused a read, the search belongs to a user whose rows are not held, there was no room, the rows were older than 7 days, or their file could not be used. The line says which | The search in 5.1, with `"NOTHING FILED"` at its end | Run that search again over the same time, with the `\| sendalert aeth_queue ...` from the line at its end, or with the macro `aeth_to_queue` (B.10). After "Splunk refused it" put the permissions right first. |
| Alert text: "... ALERT(S) NOT SAVED" in that log | The KV store refused | The same | As above. The detection will find it again only if it happens again. |
| Splunk shows a licence warning | More logs than the licence allows | Settings > Licensing | Optimizer: **What makes the noise**. Change something the same day. |
| Alert "Engine: the logs are on course to use up the licence" | Today is a loud day | Optimizer, "Where the logs come from" | Find the source the alert names. |
| Alert "Engine: a log source is flooding" | A source sent five times its usual hour | Optimizer, **Check now** | A new program, a loop, or an attack. Look before you filter. |
| Alert "Engine: a log was read twice" | Splunk lost its place in a log after a restart of its reader | | Nothing. Counts over those hours are too high. |
| Report: "are refused by this Splunk" | Your Splunk version reads a search in another way | The sentence names up to four searches | Report it with your version. The others run. |
| "Splunk 9.4.2. This build was tested on 9.0.0, 10.9.0.3 only" | Your version is newer | | Not an error. |
| Setup is not in the menu | You are not admin | Your name, top right > Preferences | Sign in as admin. |
| "You need the admin role", "HTTP 403" | The same | | The same. |
| Buttons do nothing, the page looks broken after an upgrade | The browser has old scripts | | Ctrl+F5 on each page. Then log out and in. |
| "unknown search command 'aethoptimize'" or another `aeth...` | Splunk was not restarted after the installation | | Restart once. |
| "Groups are not available yet", "The gate is not running" | The same | Setup > Access, **Check** | Restart once. |
| Threat lists: status "error", "URLError" or "HTTP 403" | No way out, or the maker refused | Engine health, **Threat lists** | Open the address (1.7). The last good copy stays in use. |


#### Rows that wait to be filed

The queue lies in Splunk's KV store. When a search finds something and the store does not answer, the alert action asks again for up to three minutes. If that does not help, it
keeps the rows in a file and files them later. You do nothing.

| Question | Answer |
|---|---|
| When are they filed? | After the next run of the system or an admin that can file its own rows, and by the search **AETH Queue - File held rows**, which looks every 5 minutes. The log line begins with `FILED FROM HOLD:`. |
| By which rules? | Those of the moment they are filed: a mute or an exclusion you add in the meantime counts. An open alert for the same thing gets the hits, otherwise a new one opens with the times of the rows. The audit event says in `held_s` how many seconds they waited. |
| Where do they lie? | `$SPLUNK_HOME/var/aeternae_held`, one file for each run (`aeth-<date>-<time>-....json.gz`). The files hold rows of your logs, also of your clients', and no key or password of the app. On Linux only Splunk's own account can read them; on Windows the rights of Splunk's folder `var` apply. |
| What are the limits? | 500 files, 200 MB, 7 days. Beyond them the rows are not filed, and a line with `NOTHING FILED:` says how to send them again. |
| Whose rows are kept? | Those of searches that belong to nobody, as all of the app's own do, your own alerts from Setup too, and those of users with the right `admin_all_objects`, so of admins. A search that belongs to somebody else, a `power` user too, says `NOTHING FILED:`. Give such a search to an admin or to nobody. |
| And when Splunk refuses the read? | Then nothing is kept: waiting would not help. The line says what to put right. |
| How do I see what waits? | Look into the folder, or at **Runs held / filed later** on Engine health. After 10 minutes the alert "SOC engine problem" says so as well. |

Know these limits:

* **An alert can be there twice, or have its hits twice.** It is rare, and the app cannot rule it out: a run that had to wait and one that starts just as the store is back can both open the same alert; and when an answer got
  lost, an alert that was there before is recognised only while nobody has changed it since.
* **Do not change a client's patterns while rows wait.** Rows whose client could not be found out before the run stopped, and which carry none of their own, are matched with the patterns of the later moment.
* **The folder `bad` in there** holds files that were damaged or failed five times for a reason of their own. They stay until you delete them or their room is needed. Rows of your logs are in them.
* **Evidence that could not be stored is not tried again.** The alert is there, and an ERROR line says how many events are missing.
* **In a search head cluster** every member keeps its own rows, and only a run on that member files them. After an outage look into the folder on each member. This was not tried on a cluster.


### 5.4 AI and the job board

| You see | Likely reason | How to check | What to do |
|---|---|---|---|
| "AI assist is not set up yet: choose a provider and save a key on the Setup page" | Nothing chosen | Setup > AI | 3.9, step by step. |
| "the AI settings could not be read: Splunk's store does not answer (...). ..." | Splunk was started a moment ago | `splunk show kvstore-status` | Wait a minute, ask again. |
| "no API key saved for ...: add it in Setup > AI assistant" | The key of this provider is missing. It may be the second provider, for the job board | Setup > AI, both groups | Save its key. |
| "no model chosen for ...: pick one in Setup > AI assistant" | The key is there, the model is not | The same | Choose, save, test. |
| The chat works, but tasks wait | The job board has a model of its own, and that one fails | The line above the board names it. **Test the models** | Correct it in Setup. The tasks go on by themselves. |
| "swarm waiting", "Next try about ..." | The provider failed a moment ago | The reason stands on the card | Cure the reason, then **Try now**. |
| "swarm stopped" | Ten failures, or the model declined the task | Click the card, read "Swarm conversation" | Another model, or **Give to the swarm** again. |
| "The run on this task stopped without finishing." | Splunk was restarted, or the run took over 30 minutes | | **Give to the swarm** again. |
| "answered HTTP 401" | Wrong key | The provider's page | New key, save, test. |
| "answered HTTP 429", "quota", "credit balance" | Limit or credit used up | The provider's cost page | Pay in, or fewer **Alerts per run**. |
| "declined to answer" | The model's own safety rules | | Another model for that work. OpenAI: Daybreak. |
| The AI box answers without having searched | The model cannot call tools (often a small local one) | No list "checked:" under the answer | Another model. |
| Burnout mode is on and nothing happens | All open alerts have an owner or were looked at before | Triage, column owner; the AI's verdict on the alert | Normal. It takes only new ones. |
| It works for the admin, not for the analyst: "you are not assigned to a client" or no key | The sealed copy of the keys is missing, or the user has no SOC role | Setup > Access, **Keys for analysts: Check** | Correct what the line says. |


### 5.5 Tickets and mail

| You see | Likely reason | How to check | What to do |
|---|---|---|---|
| "Jira is not set up: fill in the Jira URL and project key on the Setup page" | Fields are empty | Setup > Tickets | Fill in, save, check. |
| "Jira API token is missing: save it on the Setup page" | No token saved | The same | Type it, save. |
| "the ticket destination was changed and its token was not saved with it" | The address was changed, the token not | The same | Type the token, save. |
| "webhook answered HTTP 400" | The other side wants another shape | Its own log | See the shape in 3.7. |
| "failed: Splunk could not send the email (...)" | Splunk's mail settings | The test in 3.8 | Correct them there. |
| No mail comes and there is no error | It is in the spam folder, or the sender is refused later | The mail server's log | Allow the sender. |
| The link in the ticket does not open | **Splunk Web address** is `127.0.0.1` or a short name | Setup > Tickets | Type the address your colleagues use. |
| "client users may not open or update tickets here (Setup > Access)" | Not ticked for client logins | Setup > Access | Tick "open and update tickets". |


### 5.6 Packs, clients, test data

| You see | Likely reason | How to check | What to do |
|---|---|---|---|
| "This pack cannot be installed" | The file is not a pack, or something is missing in it | The list below that line | See "Making and installing packs". |
| Many detections of a pack are parked | "Too noisy here", "Too slow here", "Fails its own test", "Splunk does not accept the search" | Click "N parked" | Too noisy or too slow: **Try the parked ones again** on a quiet day, or tune the pack. |
| "Not installed: ... Nothing was changed. Try again in a minute." | Splunk was busy, starting or did not answer while the detections were tried | The rest of the message | Try again. An installed version goes on running. |
| "Not installed: could not schedule a search: ..." | Splunk refused one search | The rest of the message | Remove the half installed pack, try again. |
| A pack is live but never finds anything | Its log is not there | "Reads: ..." on its line | Collect that log. |
| A client user sees nothing | They hold neither the client's role nor a group | Setup > Users, column **Sees** | Put them into the client's group. |
| A client user sees their alerts, but no logs | Their role may not search the index | Settings > Roles, the client's role, Indexes | Setup > Access, **Create or update the role**. |
| "Splunk did not let this page see which clients are yours (HTTP 403). ...", or "This page could not find out which clients are yours: ..." for a client user | The gate is not running, or it does not answer | Setup > Access, **Check** | Do what the line there says. "The gate is not running": restart Splunk once. |
| A client user sees other clients' logs in Search | They also hold `user` or `power` | Setup > Users, the warning | **Leave only the group roles**. |
| All alerts carry the site's name, not the client's | The client's index is not on its line, or **Save clients** was not pressed | Setup > Clients | Correct, save. Old alerts keep their label. |
| Test data: "stopped: this licence is too small for the test data" | The licence is 1 GB a day or less | The line "Licence today" | Not possible with this licence (3.12). |


### 5.7 Asking for help

Before you write, collect this. It answers the first three questions you would get:

```text
  App version and build     Apps > Manage Apps, or the report of 2.5
  Splunk version, system    Help > About
  Licence kind              Settings > Licensing
  The report                Setup > Data, "Copy the report"
  The message, word by word
  What you did just before it
  What the page Engine health shows in its first two rows
```

Leave out names, addresses, host names and log lines that are yours. A question or a fault goes to the project's page as an issue. A security hole
never does: `SECURITY.md` says how to report it. Nobody has promised an answer by a certain day.

---

[Contents](README.md) | [Back: 4. The first day and the first week](06-the-first-day-and-the-first-week.md) | [Next: Packs, alerts and clients](08-packs-alerts-and-clients.md)

Aeternae SOC Community Edition, version 0.11.0 build 183. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
