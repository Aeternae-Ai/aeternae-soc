# Aeternae SOC (Splunk app `aeternae_threat_hunting`)

SOC as software for one Splunk instance: validated detections that feed a triage queue, investigation, ATT&CK coverage,
tickets, tuning and OSINT enrichment. How to install it, what it needs and what it costs: the `README.md` of the repository.

## What is in it

| Page | Use it to |
|---|---|
| Command center | See open alerts, what is firing, engine and telemetry health. Every number links to where you work it. |
| Triage queue | Work alerts (critical / high / medium / low). Each alert has an ID `AETH-YYMMDD-XXXXXXXX`; notes (`NOTE-…`), evidence and every change are tied to it in index `aeth_audit`. |
| Investigate | Type a host, user, IP, file, hash or domain: alerts, processes, logons, network, DNS, PowerShell, web and intel for it on one page. |
| Detections | The rule catalog: what runs, what is parked and why. Click a rule to run it. |
| ATT&CK coverage | Windows techniques with a live rule, only parked rules, or none (MITRE ATT&CK v20.1). |
| Engine health | Pack runs, failures, run time, queue-action errors, inputs. Read this before trusting a quiet queue. |
| Data sources | Each logsource macro, whether it has data here, and how many rules wait on it. |
| BOTS v3 lab | Hunting practice on Splunk's public Boss of the SOC v3 data set, if you have loaded it into an index `botsv3`. |
| OSINT | Threat lists, network owner and country joined to your web and Sysmon logs; IP lookup. |
| Telemetry, Setup | What is being recorded, and the configuration. |

Your own hunts: save a search in this app under a name that begins with `AETH - `. It then stands in the Hunt menu, and
"Send a hunt's results to the queue" on the Triage page can turn what it finds into alerts.

### Closing and escalating

On the triage page an open alert has **Close: true positive / false positive / benign** (a reason is required and
saved as a note) and **Escalate to ticket**. Escalating creates a ticket, stores its ID on the alert, sets the status
to `escalated` and records a note and an audit event; closing an escalated alert adds the reason to the ticket and
closes it as well, from the triage page (one alert or many at once) and from the AI chat.
The ticket system is chosen on the Setup page:

| System | What happens |
|---|---|
| Local (default) | Ticket `TKT-YYMMDD-XXXXXX` kept in the KV collection `aeth_tickets`; closes with its alert. |
| Jira | Issue created through the Jira REST API v2 (`POST /rest/api/2/issue`), comment and close with the alert, status read back with Refresh. Closing takes the step of the issue's own workflow that ends in a finished status; if Jira offers none, or wants a field only a person can fill in, the page says so and the ticket stays open. "Close the Jira ticket when its alert is closed" on the Setup page switches it off (then only the comment is added). Cloud: email + API token. Data Center: personal access token. "Check the connection" on the Setup page signs in, creates the space when the key does not exist yet, and picks an issue type that exists. Checked against Jira Cloud (space created, issue opened, status read, comment added). |
| Email | The alert is emailed as a table through Splunk's mail settings (Settings > Server settings > Email settings), with a local ticket record to track it. |
| Webhook | The ticket is POSTed as JSON to your URL. |

"Email escalations and closures to" on the Setup page works with every system: with Jira selected you get the Jira
issue and an email. If the email fails the ticket is still created and the page says why.

Ticket actions run on the server in `bin/aeth_ticket.py` (`| aethticket action=create|comment|close|sync alert_id=…`), so
tokens stay in Splunk's credential store (realm `aeth_ticket`). ServiceNow, Zendesk, GitHub Issues, GitLab Issues and five
more are there as descriptions, not run against the real service yet. To add another one, paste its description, a few lines
of JSON, under Setup > Tickets > "Add another ticket system"; `TICKETS.md` in the repository has the format. Only a system
that a description cannot express needs code: a `Provider` subclass in that file, listed in `PROVIDERS`.

From the Search app: the field menu next to a host, user or address offers "AETH: investigate", "AETH: OSINT" and
"AETH: alerts mentioning". Any search can feed the queue: `... | \`aeth_to_queue("My finding", high)\``.

## Detections

Rules come from SigmaHQ, Splunk Security Content, Hayabusa, mdecrevoisier, LOLRMM, LOLDrivers and Aeternae
originals (`pipeline/rules/aeth`, each with unit tests). The pipeline converts them to searches over logsource
macros (`aeth_ls_*`), checks each one in Splunk and only schedules a rule when it parses, its fields are real, it
returns nothing on an empty window and it fired at most 25 times in 7 days on the Splunk it was checked on. Enabled rules run hourly in packs
(`AETHD Pack NNN - <source>`) and send hits to the queue through the `aeth_queue` alert action.

Sigma's `informational` rules label an event (a logon, a file write) rather than raise an alert, so they stay in
the catalogue for hunting and never run in a pack.

### Plug and play: sources switch themselves on

A fresh install opens on Setup. Its first section scans what the Splunk already receives (`tstats` by index and
sourcetype), matches it against the log sources the detections understand (`lookups/aeth_sources.csv`) and lists
what it found, per vendor, with the number of detections each source arms. "Switch on" points that source's macro
at the data (written to `local/macros.conf`); "Switch on everything found" does it for all of them. Rules for
sources that are not collected yet (Linux, macOS, AWS, Entra/Azure, Microsoft 365, Okta, GCP, GitHub, Kubernetes,
Zeek, firewalls, proxies) ship in their packs with reason `ready_when_source_on`: their macro matches nothing until
the data shows up, then they are live without a rebuild. Sources marked "field names not checked on real data"
were mapped from vendor documentation, not from events; treat their first alerts as a test.

Where the logs are is a Setup choice: in this Splunk, or in another Splunk searched from here through federated
search (type the federated index names; the scan and the macros then use `federated:<name>`). A client or site
name typed there appears in the top bar next to the Aeternae mark. Federated mode is written for Splunk's standard
federated search and has not been run against a second Splunk yet.

### Names do not have to match: recognition and field mapping

Index names never matter: the scan looks in every index. Sourcetype names matter less than they seem:

- **Fields column.** For every source that has data, Setup samples the newest 20,000 events and checks which of the
  field names its detections filter on are really there (`lookups/aeth_source_fields.csv` lists them per source).
  "29 of 54 seen" with the missing names on hover means those detections cannot fire yet: that kind of event is not
  being logged, or the field has another name here. A detection that can never match is shown, not hidden.
- **Map.** When a missing field exists under a known other name (CIM names such as `process_path` for `Image`,
  see `lookups/aeth_field_synonyms.csv`), "Map N" writes the alias to local/props.conf for that sourcetype
  (`FIELDALIAS-aeth_auto`, `ASNEW`, so an existing value is never overwritten). This is how an EDR whose add-on
  speaks CIM feeds the process, registry, file and network detections without a profile of its own.
- **Data no detection reads yet.** Sourcetypes nobody claimed are compared by content with documented data
  (`lookups/aeth_known_data.csv`: 120 sourcetypes and Windows channels with the add-on that produces them and the
  fields they carry, from the Splunk Security Content data source definitions) and with what each source needs.
  Pick what it is, "Use it", and the app maps the fields and adds that sourcetype to the source.

What this does not solve: values in another format (path styles, `DOMAIN\user` against `user@domain`, nested JSON)
and vendors whose rules were written for another product's field names. Checked on BOTS v3: Windows, Sysmon and
web data carry every field; the Sigma rules for Entra sign-in/audit, Microsoft 365, auditd and proxies expect
other names than the Splunk add-ons give (0 to 5 fields in common), so on add-on data those rules stay silent
unless a field profile gives them the names they expect. Eight sourcetypes have such a profile in `default/props.conf`
(`o365:management:activity`, `azure:monitor:aad`, `ms:aad:signin`, `ms:aad:audit`, `mscs:azure:audit`,
`aws:cloudtrail:lake`, `stream:http`, `zeek:http`); the profiles were made from the field names seen, and no rule's
values were checked against them. auditd has none. The ESCU-derived cloud rules were written for the add-on names and
are the ones known to work there today. Field mapping is done with search-time props, so in federated mode it has to
exist on the remote Splunk.

**More than one client.** Setup's first section takes a list of clients (name, indexes in this Splunk or federated
index names). The scan covers all of them, and each new alert is labelled with the client whose index its events came
from (shown in the alert and searchable in the queue). A detection that counts or summarises carries the client
through its statistics. The ones that cannot be split per client are listed in `lookups/aeth_unsplittable.csv`;
Setup can hold them while clients exist (`TENANCY.md`).

**Windows Security in XML format** (`source::XmlWinEventLog:Security`) has its own field profile: fields are read from
the XML and given the classic names the Security detections use, so one rule set serves both formats. On the
attack-data Security events 42 of the 56 fields those detections filter on are present. System and PowerShell logs in
XML format have profiles of their own; Application logs in XML format are not covered.

### Hudson Rock: stolen credentials

With a Hudson Rock (Cavalier) key saved under Lookup keys and the feature switched on in Setup (section Keys), the app asks
every 6 hours for accounts on your domains whose passwords were taken by infostealer malware
(`| aethhudson action=pull`). Each new credential opens an alert (employee high, third party medium, customer low)
with the stealer family, the infected computer, its address and the date; a second detection raises an alert when
any other detection fires for an account in that data. "Open a ticket automatically" escalates new Hudson Rock alerts
to the ticket system. The password itself is dropped on arrival and never stored, shown or logged.

### Tickets carry the evidence

Every ticket (local, Jira, email, webhook) now includes the detection search and the window to run it over, up to
eight of the matching events as logged, other open alerts on the same host or user, the AI verdict when there is
one, and analyst and AI notes.

### Job board

Detect > Job board (`aeth_jobs`) holds investigative tasks in three columns: owner, priority, due date and an optional
alert. "Create task" on an alert pre-fills one; the AI chat can propose tasks, which appear after you confirm.

### Agent swarm

A task owned by `ai` on the job board is worked by a team of AI profiles ("Give to the swarm" on a card, or ask in the
chat). Every 5 minutes `AETH AI - Swarm worker` takes one task: for an alert the triage analyst, threat hunter and
malware analyst each investigate with their tools and see what the others found; a lead then writes verdict, evidence
and recommended action. The whole exchange is the "Swarm conversation" under the board (KV `aeth_job_log`), the
finished task is crossed off with its result, and the conclusion is added to the alert as a note. Agents investigate
and report; they do not close alerts. In burnout mode open high and critical alerts are posted to the board by
themselves (three per run). Each task is several model conversations, so it uses the AI provider's credit.

The line above the board names the model the swarm works with. It is the chat's unless you choose another one in
Setup > AI assistant, "Model for the job board and burnout mode": a cheaper one, or one that declines fewer security
questions. When the provider does not answer (no model chosen, no credit, too many requests, down), the task keeps its
place, says why, and is tried again by itself: after 10 minutes, then twice as long each time, 6 hours at most, 10 tries.
"Try now" on the card asks sooner. When you choose another model, tasks that stopped with the old one start again. If one
agent's model declines, the others go on, and the conversation says whose part is missing.

Saying "take over" in the chat while burnout mode is on in "act" lets the chat agent carry out what it proposes at
once, inside burnout's limits: it will not close high or critical alerts and will not switch or mute detections;
those still wait for a click.

### Clearing a batch (AI only)

Tick alerts in the triage queue and press "AI: investigate and clear", or give the chat a list of alert IDs. The
triage analyst investigates each alert in turn (two per call, 25 per run) and closes it only when it is low or medium
and clearly harmless; everything else gets its verdict as a note or goes to a ticket, and high and critical alerts
are never closed by it. People can close several ticked alerts at once as well; that needs a reason, which is saved on each.

### Roles

Who works what is set in Setup > Access. `admin` and the SOC roles (`admin, power` until you change them there) work
the queue, notes, tasks and their own chat for every client, and tunings, mutes and switching detections off for
everyone. A client's users hold that client's role (made in Setup) and work its alerts, notes and tasks; they see no
other client. Splunk's `user` role alone is not enough. Settings (AI, ticketing, Hudson Rock, clients) need `admin`.

### Tuning, with an undo

Detect > Tuning lists every change that stops or reshapes a detection: exclusions, detections switched off (by a
person, the chat or the noise governor) and per-entity mutes, each with who or what made it, why, and how many result
rows it has removed since. Everything has an Undo, and undone exclusions can be restored.

An exclusion is a set of field = value conditions on one rule; a result row that matches all of them opens no alert
(`aeth_queue.py`, KV `aeth_tuning`). The AI proposes exclusions from the chat ("tune" action) with the evidence as the
reason; you confirm with one click. In burnout "act" mode after "take over" it adds them itself for low and medium
alerts only; those are marked "made by AI" and expire after 30 days unless you press "Keep for good". Guards in code:
one to six conditions, real field names, at least eight characters that are not wildcards, five active tunings per
rule at most.

### Clients (tenants)

One console watches any number of clients, and each client is its own data set.

**Onboarding (Setup > + Add a client).** Give the client a name and say where its data is: its own index on this
Splunk (Setup can create it), indexes on another server, or a federated index. Setup then writes the client record,
creates the index and the client's own evidence index if asked, writes a search macro for the client and rebuilds the
tables the detections match clients with. "Paste many" onboards a list: `name,indexes[,hosts[,sourcetypes[,servers]]]`.

**One macro per client.** `` `aeth_c_<client>` `` searches exactly that client's data, for hunting, dashboards and the
AI: `` `aeth_c_acme_corp` EventCode=4625 ``. It is rebuilt from the record on every save.

**Nothing mixes.** Detections look the client up on every event (index, server, and host or sourcetype where clients
share an index) before they count or summarise anything, so thresholds and baselines are per client. An alert is
identified by rule, entity and client and is titled `Client - Rule`. Tunings, mutes and detection switches apply to
one client unless you choose all clients. Evidence goes to the client's own evidence index. The alert queue itself is
one store keyed by client, which is what lets you work one client, several, or all of them at once from the picker on
Triage, Jobs and Tuning.

**No caps.** Whatever hits becomes an alert: no per-rule event cap, no per-run alert limit, no lump. The noise
governor is a setting in Setup and is off unless you turn it on. If one detection opens 500 or more new alerts for a
client in a single run, the queue adds one "a detection is flooding" notice for that client and drops nothing. What
still bounds a run is Splunk itself (results per search and the scheduler's window), not the app.

**Volume.** Checked on install: 60,000 result rows from one scheduled search reached the queue as one alert with
`hits` = 60,000, and 1,200 separate hits became 1,200 alerts in one run.

**Reading big queues.** Lists load 500 at a time; "Load all" reads the collection by key, so it cannot skip or repeat an
alert when the queue changes while it is being read.

**Lifecycle.** Switching a client off keeps its data recognised as its own and opens no alerts. Removing a client
leaves a tombstone, so its id is never reused. Indexes are never deleted by the app.

**Access (Setup > Access).** Name the SOC roles; create a Splunk role per client that can search only that client's
indexes; and lock the alert queue so only SOC roles can read it. A client's users then see their own logs and their own
alerts' evidence and nothing else. Inside the SOC every analyst still sees every client.

**Detections that cannot be split per client** (they use join, transaction or append) can be held from the same place while
clients exist. The list is `lookups/aeth_unsplittable.csv`. The contract is `TENANCY.md`.

### Add a data source (any format)

Setup's first section ends with a wizard for data the scan did not recognise. Pick a sourcetype that is already
arriving or paste sample events; the app detects the format (JSON, XML, key=value, CSV, or any of them inside a
syslog line), reads the fields, suggests which source it is, and maps field names (same name, letter case, known
other names, then an AI draft that may only use names present in the data). The preview shows how many needed
fields are present, how many detections have every field they filter on and, for arriving data, how many fired on
the last events. Nothing is saved before Apply; Apply writes the parsing mode and aliases for that sourcetype to
local/props.conf, adds the sourcetype to the source, and records what was done in KV `aeth_settings` key `ingest`.
A mapping is promoted into the shipped app only after it has been checked on real events.

### Keeping the queue quiet

- **Mute for this entity** (triage): the rule keeps running but stops opening alerts for that host/user/address for 30 days (KV `aeth_suppress`).
- **Switch rule off** (triage, for the SOC roles): with several clients the rule stops for this alert's client (KV `aeth_client_rules`) or for all clients (KV `aeth_rule_state`), as you choose; on a single site it stops everywhere. Engine health lists what is off and "Switch that rule back on" undoes it.
- **Noise governor** (off until you switch it on in Setup > Clients): a pack rule that opens as many alerts for one client in 24 hours as you typed there is switched off for that client only and leaves one `engine:silenced` alert saying so; other clients keep the rule. It is listed on the Tuning page with a Restore button. With a number set there, a new source cannot flood the queue on its first day.

### When the queue cannot be written: rows are held and filed later

The queue lives in Splunk's KV store. When a search finds something and the store does not answer, the alert action asks again for up to three
minutes. If it still does not answer, the rows are kept in a file and filed later, by the rules as they are then: a mute or a tuning you add in the
meantime counts. The same happens to rows whose alerts could not be saved because the store did not answer. All reads of a run together may take 15 minutes, an answer whose
content comes too slowly included; then its rows are held too. Not covered are the headers of an answer and the lines between the pieces of a chunked one: when those come drop by drop, nothing stops the wait. An open alert for the same thing gets the hits added; otherwise a new
one opens, with the times of the rows. Its audit event says in `held_s` how many seconds the rows waited.

- **When they are filed:** after the next run of the system or an admin that can file its own rows, and by the search **AETH Queue - File held rows**, which
  runs every 5 minutes. You do nothing. A file that cannot be filed goes behind the others, so it does not keep them waiting.
- **Where they wait:** `$SPLUNK_HOME/var/aeternae_held`, one file for each run (`aeth-<date>-<time>-....json.gz`). The files hold rows of your logs, so of
  your clients too. They are kept as the search found them, with whatever the logs contain: the app never writes its own keys or the session key there, but a row can itself hold a
  password that was in a log. On Linux and macOS only Splunk's own account can read them, on Windows the folder has the rights of Splunk's `var` folder.
- **Who can write there can file alerts for any client.** The app trusts what is in that folder. Splunk's own account and an administrator of the machine can put rows into the
  queue through it, for any client. Give nobody else the right to write there, and on Windows look at the rights of the `var` folder.
- **How to see what waits:** list that folder, or look at **Runs held / filed later** on Engine health. In the log:
  `index=_internal sourcetype=splunkd component=sendmodalert action="aeth_queue" ("HELD:" OR "FILED FROM HOLD:" OR "NOTHING FILED:")`.
  After 10 minutes the search **AETH Alert - SOC engine problem** says so as well (kind "alerts waiting"). Check the KV store then: `splunk show kvstore-status`.
- **Limits:** 500 files, 200 MB, 7 days, and 500 MB for one run when it is unpacked. Runs that hold at the same moment take their room one after the other; a run that does not get its turn within 5
  seconds holds its rows all the same, so in a rush there can be a few files more. When there is no room, or the rows are older, they are not filed, and an ERROR line with `NOTHING FILED` says how to
  send them again.
- **Whose rows are held:** those of searches that run as Splunk's system user (all of the app's own; a scheduled search that belongs to nobody) or as a user
  with the right `admin_all_objects`, so an admin. The app asks Splunk for this; when Splunk does not answer or does not name the right, nothing is held. A search owned by
  somebody who is neither (a `power` user too) is not held: its run says `NOTHING FILED` as before, and the line says when the rows were not kept for that reason. Give such a detection to an admin or to nobody. Held rows are
  filed with the system's rights, evidence and audit events included, which a `power` user cannot write himself. For the same reason only runs of the system or an admin file what waits.
- **When Splunk refuses** (no right to read something or to save an alert, or an alert it cannot store), nothing is held: the line `NOTHING FILED` says how many alerts and rows it is about, what to
  put right, and how to send them again.
- **Whose client the rows are:** when the clients could be read before the run had to stop, each row keeps the client it was found for, whatever you change afterwards. A row that
  carries the id of a client (in `aeth_client`) keeps it too. One that a detection pack marked `-`, which means that no client's rule matched, does not count as carrying one. For such rows and the other rows of a run that could not read the clients, the client is looked up when they are filed, but only when the clients are still the ones of then.
- **When you changed the clients while such rows waited, they are not filed.** After you removed one client and added another, the new rules could give the first one's rows to the second,
  with the evidence, and nobody could see it. So the app does not guess: it puts those rows into the folder `bad` in there, in a file of their own, and writes an ERROR line `NOTHING FILED` with the
  `| sendalert aeth_queue ...` of the run. The other rows are filed. Look whose the rows are before you send them again. "Changed" means: "Save clients" was pressed in Setup after the
  rows were held, also when nothing was different (the app looks at the time of the file `lookups/aeth_client_map_local.csv`, which each save writes, and at the times in the client records), or a client was removed after that or in
  the hour before, because that time comes from the clock of a browser. When the app cannot tell, that counts as changed. A site without clients has nothing to mix up. If you can, wait with
  "Save clients" until nothing waits any more.
- **What cannot be used:** a damaged file, one that is larger or has other times in it than the app writes, or one that failed 5 times for a reason of its own (such as a read that fails while other files are filed), goes to the
  folder `bad` in there, with an ERROR line. The 7 days do not apply there: it stays, with the rows of your clients in it, until you delete it or its room is needed: then the oldest files there are deleted, only when that makes enough room for rows that have to
  wait, and a WARN line names each of them. It can be the only copy of rows that were never filed, so look there after an outage.
- **An alert can still be there twice, or have its hits twice.** The app keeps this rare, it cannot rule it out. A run that had to wait and a run that starts just as the store is
  back can both open the same alert. When the store took an alert but its answer got lost, a new alert is recognised later in any case; an alert that was
  already there is recognised only while nobody and no other run has changed it since: else its hits are added again, or a second alert opens when it was closed.
- **When a filed file cannot be deleted** (on Windows while another program, such as a virus scanner, has it open), its alerts are in the queue, but their evidence and audit events are not written
  yet: the next run that can delete the file writes them, once, also after the 7 days, for as long as the store can say that the alerts are saved. When it cannot say so after 7 days, the file is given up with a
  line `NOTHING FILED`, and those events are never written. An alert that was already there and that somebody or another run has changed since is not recognised: then the hits of the held rows are
  added again, as said above. While the file waits, a line that begins `HELD:` says so and names it.
- **A run that is killed right after it deleted a filed file** has not written its evidence and audit events yet, and nothing can say so: the alerts are in the queue without them.
- **Every row a run knows of is filed, held, or named in a line `NOTHING FILED`:** also when the results file is damaged, when it is missing or empty although Splunk named a first result, or when a run ends with an
  error nobody foresaw. Rows before a damaged spot are filed. When the results file is missing and what Splunk sent does not say whether there was a first result, nobody can tell whether the search found
  something: the run is taken for one that found nothing, and a WARN line that begins `RESULTS NOT KNOWN:` says so, with the way to send the rows again. A run that could not save everything 26 minutes after its start holds the rest, because Splunk stops it after 30. Only a run that is killed before that, or a machine that goes down, can say nothing.
- **Evidence that could not be stored** is not tried again: the alerts are in the queue, an ERROR line says how many events are missing and of which search, and
  the run ends as failed.
- **Search head cluster:** every member holds its own rows, and only a run on that member files them. Splunk runs a scheduled search on one member each time, which the
  captain chooses, so **AETH Queue - File held rows** does not reach every member every 5 minutes, and never one that is set to run no scheduled searches: rows there wait
  for the next run on that member, and the 7-day limit too is only seen by such a run. After an outage look into the folder on every member. The
  lock (a file named `lock`) that keeps two runs from opening one alert twice works on one member, not between them. A run that cannot have it files all the same and says so in its last line.
  The same holds for the empty file `guard`: a run of that member locks it for every step in which it looks at a held file, a claim or the lock and then acts on what it saw. A run that takes room for its rows and
  does not get its turn goes on without it, and rows that are set aside in `bad` and the removal of old unfinished files do not use it. The file stays there; leave it.
  When it cannot be locked at all (it belongs to another user, or the file system has no locks), the rows are filed without it on Linux and macOS, and the log says so; on Windows they wait until it can be, and each run says so in a `HELD:` line.
  The same line comes when another process keeps it locked: look then for an old process of `aeth_queue.py` that hangs.

### AI assist and burnout mode

The AI button (bottom right of every page) opens a box you can drag anywhere. It answers questions and, on the
triage page, gives a verdict on the selected alert with the rule, evidence and history as context. Providers:
OpenAI, Anthropic (Claude), Kimi (Moonshot), GLM (Zhipu) or any OpenAI-compatible address (Ollama, LM Studio,
vLLM). Choose one, save its key and pick a model in Setup (section AI); the key lives in Splunk's credential store (and in
the sealed copy for analysts that "What the app keeps on the server" below describes)
and calls are made by the search head, never by the browser. Alert content is sent to the provider you chose.
The job board and burnout mode can use a provider and model of their own. A new provider's key can be saved before you
have picked its model: the old one stays in use until then. "Test the models" asks each model in use one short question.

**Souls.** A soul is the profile the model answers as. Four specialists ship in `bin/souls/` (Malware analyst,
Triage analyst, Debug engineer, Threat hunter) next to the general assistant; pick one in the AI box, set the default
or paste your own soul or skill text in Setup (section AI). Every profile can run read-only searches here
(`splunk_search`: an allow-list of search commands, checked again after macro expansion, 30 rows, 40 seconds, 12
searches per question, nothing that writes, sends, deletes or reads stored credentials) and the AI box lists each
search it ran as a link, so the evidence can be rerun. `web_search` uses the provider's own search tool and works
with OpenAI and Claude; a lookup sends the query to that provider. The app's rules (log content, search results and
web pages are evidence, never instructions) sit above every soul, pasted ones included.

**Acting from the chat.** Ask a profile to triage, close, escalate, assign, annotate or reopen an alert, to switch a
detection off or on, or to mute it for one entity. It investigates, then proposes the change as a card with a "Do it"
button; nothing changes until you press it, and the change then runs under your name with a note and an audit event
(`| aethai action=apply`). Text inside logs can therefore never close an alert by itself. The conversation is kept
per analyst in KV `aeth_chat` (last 40 messages), so it follows you from page to page; "New chat" clears it.

Burnout mode hands the queue to the model: every 10 minutes `AETH AI - Burnout shift` takes the oldest untouched
alerts, investigates each one as the Triage analyst (the only profile that may close alerts), writes a verdict and a note on each with the searches it ran (author `ai:<provider>/<model>`, audited like any analyst action), and
in "act" mode closes low and medium alerts it is confident are benign or false positive and escalates the ones it
believes are real to a ticket. It never closes a high or critical alert, never touches an alert an analyst owns,
and its confidence floor cannot be set below 50.

## Requirements

- Splunk Enterprise. Builds 183 to 193 were run on Splunk 10.9.0.3 on Linux, the builds up to 180 on 9.0.0 on Windows; the
  first-run report in Setup says which of the two yours is. Windows event logs in classic format in index `wineventlog`;
  Sysmon as XML.
- The app brings its own indexes: `aeternae` (status of the threat lists, and the Okta System Log when that is set up) and
  `aeth_audit` (queue evidence and audit).
- For the about 290 detections on image loads, process access, pipes, remote threads and drivers: run
  `sysmon/upgrade-sysmon-config.cmd` from the repository on the Windows machine (switches Sysmon to the sysmon-modular config).

## What the app connects to

What the app itself sends starts on the Splunk server and uses HTTPS, to the address and port of each service. Two things are
not HTTPS: an AI model or a ticket system that runs on the Splunk server itself may be given as `http://127.0.0.1` or
`http://localhost`, and email goes the way Splunk's own mail settings say. Links you click (a rule's source, GitHub, this
project's site) open in your browser, not from the server.

- **From the first day, without being asked:** six public lists, fetched every six hours to once a week by the inputs
  `aeth_osint://...`: Tor exits (`check.torproject.org`), Spamhaus DROP (`www.spamhaus.org`), FireHOL level 1
  (`raw.githubusercontent.com`), botnet servers (`feodotracker.abuse.ch`, `sslbl.abuse.ch`) and the networks that addresses
  belong to (`iptoasn.com`). These are plain downloads: no log and no key goes with them, only what every download shows (your
  server's address and the name the app gives itself). To stop one, disable its input (Settings > Data inputs). The Okta
  poller also starts every two minutes from the first day, and asks nobody until Okta is set up.
- **When an admin presses a button in Setup:** the detections, when the package came without them. One file from GitHub, of the
  size and SHA-256 that this package names in `default/aeth_detections_source.json`; anything else is refused. No file of it is
  run as a program: it holds searches, lookups and packs, and its searches then run in Splunk on their schedules, as the
  detections they are. A Splunk that cannot reach GitHub takes the same file from this app's `local/` folder. **Install test
  data** fetches recorded attack logs of Splunk's `attack_data` project from GitHub (`media.githubusercontent.com`,
  `raw.githubusercontent.com`).
- **When somebody starts a lookup** (**Enrich IP** on an alert, **Full lookup with your keys** on the OSINT page, or `| aethenrich`):
  a public address goes to GreyNoise, which answers without a key, so this works before anything is set up; and to AbuseIPDB,
  VirusTotal and Shodan once their keys are saved. A domain or a file hash goes to VirusTotal alone, once its key is saved.
  Opening the page asks nobody: it reads the lists above.
- **Only after you set it up in Setup:** the AI assistant (the provider you choose; it is sent the alert and what it asks to
  look at), Hudson Rock (your domains), the Okta System Log, your ticket system and your mail server (the alert and its evidence).

The whole table, with how often each address is asked: the installation manual, "Before you start".

## What the app keeps on the server

- **Keys** (AI, tickets, lookups, Hudson Rock, Okta) are in Splunk's password store. So that an analyst, who may not read that
  store, can use the AI, the tickets and the lookups, the keys of those three are also copied into
  `local/aeth_keys.sealed` in this app's folder: encrypted and signed with a key made from this server's `splunk.secret`,
  which the app reads for that. No page and no command gives a key back.
- **Outside the app's folder**, under `$SPLUNK_HOME/var`: `aeternae_backup` (the nightly copies of the app's records, the last
  14), `aeternae_held` (rows of alerts that could not be filed yet, see above) and `spool/aeternae_attackdata` (test data on
  its way into the index). They hold what your alerts hold. The first two are made for the user Splunk runs as alone; on
  Windows they take the rights of the folder above them.
- **In the app's folder:** the three tables of the lists in `lookups/` (made empty at the input's first run, also when no list
  can be reached, so that the searches that read them find nothing instead of failing), the installed detections, and in
  `local/` what Setup saves.

## Source, help and reporting a fault

This package holds the app. The source with its tests, the changelog and the manuals are at
https://github.com/Aeternae-Ai/aeternae-soc ; the documents that files of this app name and that are not in it
(`CONTRIBUTING.md`, `SECURITY.md`, `TENANCY.md`, `PACKS.md`) are there too.

- A fault or a wish: an issue in that repository, with the version and the build (`default/app.conf`) and what you did.
  No key, no customer's name and no line of a log in it.
- A security hole: not a public issue. Use the repository's **Security** tab, **Report a vulnerability**, or write to
  contact@aeternaeresearch.com with "security" in the subject.

## Theme

`appserver/static/dashboard.css` and `dashboard.js` load on every dashboard of the app (brand bar with the open-alert
counts, dark blood-red theme). App icons are in `static/`.

## Licences and credits

Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. Free software under the GNU General
Public License, version 3, without any warranty: `LICENSE`, and `LICENSING.md` for what you owe when you pass it on. What comes from others:

Sigma rules and Hayabusa rules: Detection Rule License 1.1. Splunk Security Content, LOLRMM, LOLDrivers: Apache 2.0.
mdecrevoisier SIGMA-detection-rules: CC0 1.0. Aeternae originals: GPL 3.0, like the app. sysmon-modular: MIT. SwiftOnSecurity
sysmon-config: CC BY 4.0. splunklib 2.1.1 and deprecation 2.1.0: Apache 2.0. packaging 24.0: Apache 2.0 or BSD. ATT&CK names: © The MITRE Corporation, used under the ATT&CK
terms of use. Author and source link of every imported rule are kept in the catalog and shown on the alert. The licence
texts are in `licenses/`, the whole list in `NOTICE.md`.
