[Contents](README.md) | [Back: Features, in the order they were made](02-features-in-the-order-they-were-made.md) | [Next: Developer manual](04-developer-manual.md)

# Architecture

This chapter shows how the app is put together: who talks to whom, where the data lies and who may see it. Every diagram has a short
explanation under it. The exact commands, fields and limits are in the developer manual.

Shapes: a rectangle is a program or a page, a cylinder is stored data, a rounded box is a person or a service outside the app. An arrow
points from the one who starts the call to the one who is called, unless its label says otherwise. A double arrow means that data goes both
ways.


## 1. Context

```mermaid
flowchart TD
  analyst(["SOC analyst"])
  client(["Client user"])
  admin(["Splunk admin"])
  logs(["Forwarders and add-ons"])
  subgraph splunk["Splunk Enterprise"]
    web["Splunk Web"]
    sched["Scheduler"]
    app["Aeternae SOC app"]
    kv[("KV store")]
    idx[("Indexes with logs")]
  end
  subgraph out["Outside, all optional"]
    direction LR
    ai(["AI provider"])
    tick(["Ticket system"])
    intel(["Threat lists, lookup services"])
    okta(["Okta tenant"])
  end
  analyst --> web
  client --> web
  admin --> web
  web --> app
  sched --> app
  app --> kv
  app --> idx
  logs --> idx
  app --> out
```

The app lives inside one Splunk. It has no server, no database and no user list of its own: Splunk gives it the web server, the scheduler, the
store and the sign-in. Logs arrive through Splunk's own inputs and add-ons; the only log the app fetches itself is the Okta System Log, and
only when an admin has set it up. Everything on the outside is optional. Without a provider, a ticket system or a key the matching part of the
app stays silent and the detections go on.


## 2. Components


### 2.1 Server side

```mermaid
flowchart LR
  packs["Detection packs"]
  other["Engine searches"]
  read["aethq, aethmine"]
  gate["aeth_gate - REST"]
  queue["aeth_queue - alert action"]
  hudson["aethhudson"]
  aicmd["aethai"]
  opt["aethoptimize"]
  ticket["aethticket"]
  access["aeth_access"]
  kv[("KV store")]
  audit[("Index aeth_audit")]
  packs --> queue
  other --> hudson
  other --> aicmd
  other --> opt
  hudson -->|rows| queue
  hudson --> ticket
  aicmd --> ticket
  aicmd --> access
  opt --> access
  ticket --> access
  read --> access
  gate --> access
  queue --> kv
  queue --> audit
  access --> kv
  access --> audit
```

The packs and a few engine searches run on the scheduler. Two kinds of scripts turn events into records: the alert action `aeth_queue` makes the alerts, and
the commands change them afterwards. `bin/aeth_access.py` is the shared middle: it works out which clients the caller may work, reads the keys, and
writes the audit trail. The commands `aethq`, `aethmine`, `aethai`, `aethticket` and `aethoptimize` reach the queue's collections through it. The alert action
and the Hudson Rock pull open the stores themselves, because they run as the system. The smaller commands (`aethenrich`, `aethdata`, `aethbackup`,
`aethreplay`, `aethbrand`, `aethdetections`) stand alone and are left out here.


### 2.2 Browser side

```mermaid
flowchart LR
  dash["dashboard.js - bar and AI box"]
  tri["aeth_triage.js"]
  jobs["aeth_jobs.js"]
  tune["aeth_tuning.js"]
  optjs["aeth_optimize.js"]
  setup["setup_token.js and aeth_packs.js"]
  dashb["Report pages - Simple XML"]
  raw["Splunk Web - splunkd/__raw"]
  conf["Splunk settings and password store"]
  kvrest["KV store REST"]
  gate["aeth_gate"]
  search["Search jobs"]
  dash --> raw
  tri --> raw
  jobs --> raw
  tune --> raw
  optjs --> raw
  setup --> raw
  dashb ---> search
  raw --> conf
  raw --> kvrest
  raw --> gate
  raw --> search
```

A page script reads and writes through Splunk Web, with the session and the CSRF key of the signed-in user. There is no other server behind it.
Records go to the KV store directly, or through the gate when the user is a client user. Work that needs a key or more time than a
request allows runs as a search command. Only Setup writes Splunk settings: macros, saved searches, roles, indexes and secrets. Report pages
hold no script of their own; they run searches over the same data.


## 3. From log event to closed alert

```mermaid
%%{init: {"sequence": {"actorMargin": 12, "width": 118}}}%%
sequenceDiagram
  participant P as Detection pack
  participant Q as aeth_queue
  participant K as KV store
  participant A as aeth_audit
  participant U as Analyst
  participant T as Ticket system
  P->>P: every hour, run 20 rules
  P->>P: drop rules switched off
  P->>P: add title, severity, client
  P->>Q: rows found
  Q->>K: read clients and policy
  Q->>Q: group the rows
  Q->>K: look for open alerts
  Q->>K: create or update alerts
  Q->>A: evidence and audit events
  U->>K: claim the alert, add notes
  U->>T: escalate
  T-->>K: ticket number and status
  U->>K: close with a reason
  U->>T: finish the ticket
  U->>A: audit events
```

A pack looks at the hour that ended five minutes ago, so late events still count. The rows of all its rules arrive at the alert action together;
the action sorts them into groups and decides for each group whether it is a new alert or another hit on an open one. When the KV store does not answer, the action waits up to three minutes and then puts the rows into a file
under `$SPLUNK_HOME/var/aeternae_held`; a later run files them by the rules of that moment. Every row a run knows of is filed, held, or named in the log. A person, a client user or
the AI then works the alert. Every step leaves an audit event with the alert's id, so the whole history can be searched later.


## 4. Data stores


### 4.1 The queue

```mermaid
flowchart LR
  packs["Detection packs"]
  queue["aeth_queue"]
  pages["Console pages"]
  aicmd["aethai"]
  ticket["aethticket"]
  subgraph policy["Policy"]
    pol[("aeth_tuning, aeth_suppress")]
    sw[("aeth_rule_state, aeth_client_rules")]
  end
  subgraph work["Work"]
    jobs[("aeth_jobs, aeth_job_log")]
    alerts[("aeth_alerts")]
    notes[("aeth_notes")]
    tickets[("aeth_tickets")]
  end
  queue <--> policy
  queue <--> alerts
  pages <--> policy
  pages <--> work
  aicmd --> policy
  aicmd <--> work
  ticket <--> alerts
  ticket --> notes
  ticket <--> tickets
  packs --> sw
```

The queue is a set of small KV collections, tied together by `alert_id`, `rule_id` and `client_id`. *Work* is what people and the AI do; *policy* is what the
engine reads before it opens the next alert. The packs read only one policy record, the switch for everybody; all other policy is applied by the
alert action. The alert action also writes policy in two places: it counts what an exclusion removed, and the noise governor switches a rule off for one
client.


### 4.2 Everything else

```mermaid
flowchart LR
  setup["Setup"]
  okta["aeth_okta - input"]
  osint["aeth_osint - input"]
  opt["aethoptimize"]
  backup["aethbackup"]
  pw[("Password store")]
  packs[("aeth_packs, aeth_pack_rules")]
  clients[("aeth_clients, aeth_groups")]
  settings[("aeth_settings")]
  aetidx[("Index aeternae")]
  csv[("Lookup files")]
  optkv[("aeth_optimizer")]
  allkv[("All collections of the app")]
  disk[("Backup files")]
  setup --> pw
  setup --> packs
  setup --> clients
  setup --> settings
  okta -->|position| settings
  okta -->|events| aetidx
  osint -->|status| aetidx
  osint -->|threat lists| csv
  opt --> optkv
  backup -->|read| allkv
  backup -->|write| disk
```

Settings are one collection with one record per subject, readable by every role, so nothing secret is in it. Secrets are in Splunk's password store. The
detection catalogue, the threat lists and the client map are lookup files, because the packs join them with every result. The index
`aeth_audit` holds evidence and the audit trail for two years; `aeternae` holds the status of the threat lists and the Okta events. A backup copies the
KV collections to files on the server every night and keeps fourteen of them. Rows that wait to be filed lie in files too, because the store they belong to is the one that did not answer.


## 5. Access and client separation


### 5.1 Who reaches the queue, and how

```mermaid
flowchart TD
  user(["Signed-in user"])
  ask["Gate - who is asking"]
  roles["Splunk - roles and inherited roles"]
  reg[("Client registry and SOC roles")]
  q1{"Which group"}
  soc["Internal - every client"]
  ext["External - own clients"]
  none["None"]
  own["KV store with the user's own session"]
  rules["Gate rules - kind, tick, fixed fields"]
  sys["KV store with the system session"]
  no(["Refused"])
  user --> ask
  ask --> roles
  ask --> reg
  ask --> q1
  q1 --> soc
  q1 --> ext
  q1 --> none
  soc --> own
  ext --> rules
  rules --> sys
  rules --> no
  none --> no
```

Splunk can protect a collection but not a single record in it. So the queue collections are closed to everybody but the SOC roles (as shipped: `admin` and `power`, and `sc_admin`, the admin role of Splunk
Cloud, which is an administrator's name and never a client's role), and the gate is the one door for client users. The gate asks Splunk who the session belongs to, adds inherited roles, and compares them with the client
registry. A SOC user's request is passed on with that user's own session, so the gate lends nobody more rights than they have. A client user's request
is checked against a table of rules and then carried out by the system. Anything that cannot be found out is refused.


### 5.2 How an event gets its client

```mermaid
flowchart TD
  rec["Client record in Setup"]
  build["Rebuild map"]
  exact[("aeth_client_index")]
  pat[("aeth_client_map")]
  macro["Macro aeth_c_ID"]
  role["Role aeth_client_ID"]
  ev["Result row of a pack"]
  match["Which client claims it"]
  label["Row carries the client id"]
  alert[("Alert with client_id")]
  evid[("Client's evidence index")]
  rec --> build
  build --> exact
  build --> pat
  rec --> macro
  rec --> role
  ev --> match
  exact --> match
  pat --> match
  match --> label
  label --> alert
  label --> evid
```

A client record says which data is the client's: index patterns, and if needed host, source type and server patterns. One save writes the lookup tables, a search
macro for that client and, on request, a Splunk role that can search only the client's indexes. A client's own evidence index comes before every pattern; then the most specific pattern wins; a row that no client
claims belongs to the site itself. From then on the id travels with the row into the alert, the evidence, the tasks, the tuning and the ticket. One client's
exclusion or mute is never applied to another client's rows.


## 6. AI assistant and job swarm

```mermaid
flowchart TD
  box["AI box on every page"]
  burn["Burnout shift - every 10 minutes"]
  swarm["Swarm worker - every 5 minutes"]
  ai["aethai"]
  soul["Rules and soul"]
  model(["AI provider"])
  tools{"Tool call"}
  chk["Check - read-only commands only"]
  srch["Splunk search, 30 rows"]
  webs(["Provider's web search"])
  prop["Proposal - nothing changed yet"]
  btn(["Analyst presses the button"])
  dec["decide - limits in code"]
  kv[("Alerts, notes, tasks, policy")]
  box --> ai
  burn --> ai
  swarm --> ai
  soul --> ai
  ai <--> model
  model --> tools
  tools --> chk
  chk --> srch
  tools --> webs
  tools --> prop
  prop --> btn
  btn --> kv
  ai -->|verdict| dec
  dec --> kv
```

One command serves three users: the chat box, the burnout shift that triages new alerts, and the swarm that works tasks on the job board. The model
never touches Splunk. It asks for a tool, and the app checks the request, runs it and hands the answer back. A search is checked twice, as written and
after Splunk has expanded its macros. Changes are proposals until a person presses a button. When burnout mode may act by itself, `decide()` sets the limits in code: it
closes only low and medium alerts, and only from the confidence on that Setup names. It may also hand an alert of any severity to a person, with a ticket. It never makes a change for all clients. Log text travels in a marked block that the model is told to treat as
evidence, not as instructions.

```mermaid
flowchart TD
  post["Task with owner ai"]
  a1["Triage analyst"]
  a2["Threat hunter"]
  a3["Malware analyst"]
  lead["Team lead - conclusion"]
  done[("Task done, note on the alert")]
  log[("aeth_job_log")]
  post --> a1 --> a2 --> a3 --> lead --> done
  a1 --> log
  a2 --> log
  a3 --> log
  lead --> log
```

A task goes through up to three profiles in turn. Each one sees what the others found and writes its part to the task's log, which the job board shows as a
conversation. The conclusion is stored with the task and as a note on the alert. A task that belongs to a client is worked with that client's indexes only.


## 7. Tickets and enrichment


### 7.1 Tickets

```mermaid
flowchart LR
  page["Triage page"]
  aicmd["aethai"]
  auto["Hudson auto ticket"]
  cmd["aethticket"]
  cfg[("Ticket settings")]
  key[("Token - store or sealed copy")]
  ev["Evidence, search, notes"]
  alert[("Alert - ticket fields")]
  prov{"Provider"}
  loc[("Local ticket in KV")]
  mail(["Splunk's e-mail"])
  jira(["Jira"])
  hook(["Webhook"])
  gen(["Other system, from JSON"])
  page --> cmd
  aicmd --> cmd
  auto --> cmd
  cmd --> prov
  cmd --> alert
  cmd --> cfg
  cmd --> key
  cmd --> ev
  prov --> loc
  prov --> mail
  prov --> jira
  prov --> hook
  prov --> gen
```

A ticket is made on the server, so no token ever reaches the browser. The command collects the search that fired, sample events, open alerts of the same client and
the notes, and hands them to a provider class. Four providers are code; every other system is a short JSON description that one class carries out. An analyst
uses the admin's token through a sealed copy on the server and cannot read it. The ticket's number, page and status are written back to the alert, and closing
the alert closes the ticket where the system allows it.


### 7.2 Enrichment

```mermaid
flowchart LR
  input["aeth_osint - six inputs"]
  queue["aeth_queue - new alert"]
  hand["Analyst - Enrich IP"]
  hr["aethhudson - every 6 hours"]
  corr["Correlation search"]
  lists(["Public threat lists, IP to ASN"])
  files[("Lookup files")]
  osint["Field osint on the alert"]
  enr["aethenrich"]
  hrs(["Hudson Rock"])
  creds[("aeth_hudson")]
  cache[("Cache, 24 hours")]
  svc(["Four reputation services"])
  input --> lists
  input --> files
  queue --> files
  queue --> osint
  hand --> files
  hand --> enr
  enr --> cache
  enr --> svc
  hr --> hrs
  hr --> creds
  corr --> creds
  corr --> queue
```

There are two speeds. New alerts are enriched from files on this Splunk only: threat lists, network owner and country, never an outside call. The paid and
rate-limited services are asked only when a person starts it, with a limit per search and a cache of one day. Hudson Rock tells which accounts on the
watched domains were stolen by malware; each new one opens an alert, and an hourly search raises an alert when a detection names such an account.


## 8. Setup

```mermaid
flowchart LR
  data["Data"]
  cl["Clients"]
  us["Users and Access"]
  keys["Keys, Tickets, AI"]
  pk["Detection packs"]
  test["Test data"]
  mac[("Source macros - local")]
  prop[("Field aliases - local")]
  reg[("Client registry")]
  map["Client map and macros"]
  role["Splunk roles, collection permissions"]
  set[("aeth_settings")]
  pw[("Password store")]
  ss["Scheduled searches"]
  bed["aethdata"]
  data -->|switch a source on| mac
  data -->|map a field| prop
  cl --> reg
  reg --> map
  us --> role
  us --> set
  keys --> set
  keys --> pw
  pk --> ss
  test --> bed
```

Setup is one page for admins, shown one section at a time. *Data* scans what this Splunk already receives, compares it with the signature of every log
source and points that source's macro at the index: the waiting detections are live from the next run. What Setup saves (settings, keys, clients, packs you installed, alerts of your own) goes into the app's
`local` folder, the KV store or the password store, so an upgrade of the app replaces none of it. The detections are different: an update with the package that comes without them takes them out, and the same button brings back the ones of the new build. The button "Set everything up and check it" does the first run in one step:
it fetches the detections when the package came without them, switches on what has data, installs the two packs that are marked for it and compares the install with the manifest of the build.


## 9. Optimizer

```mermaid
flowchart TD
  page["Optimizer page"]
  night["Check - every night"]
  hour["Watch - every hour"]
  cmd["aethoptimize"]
  cnt["Counts, licence log, scheduler log"]
  smp["Sample of the Windows logs"]
  cat["Catalogue - who reads this log"]
  find["Findings"]
  store[("aeth_optimizer")]
  press{"Apply"}
  rec["Old values stored first"]
  inp["Inputs of this Splunk"]
  undo["Undo"]
  alert[("Low alert - engine noise")]
  page --> cmd
  night --> cmd
  hour --> cmd
  cmd --> cnt
  cmd --> smp
  cmd --> cat
  cnt --> find
  smp --> find
  cat --> find
  find --> store
  store --> press
  press --> rec
  rec --> inp
  undo --> inp
  hour -->|flood| alert
```

The Optimizer answers three questions: what floods this Splunk, who makes the noise, and what would be lost without it. Counts come from Splunk's own logs; who
started what is read from a sample of the Windows events. A fix is a filter on an input or an input switched off, and the very same filter is tried on
the sample first. The old values are stored before anything is written, and Undo leaves a setting alone that somebody else has changed since. By itself
the Optimizer only tells; an admin can let it apply the fixes that are marked safe.


## 10. The detection pipeline

```mermaid
flowchart TD
  up(["Public rule sets"])
  own["Own rules with test events"]
  lint["lint - offline tests"]
  conv["convert - writes catalog.json"]
  val["validate - in Splunk"]
  work["plan and work - language model"]
  gate{"Gate check"}
  over[("overrides.jsonl")]
  build["build - decides and adds the client"]
  out[("Catalogue, macros, packs")]
  pkg["package - the app package"]
  up -->|fetch| conv
  own --> lint
  lint --> conv
  conv --> val
  val --> work
  work --> gate
  gate --> over
  conv -->|rules| build
  val -->|results| build
  over --> build
  build --> out
  out --> pkg
```

The pipeline runs on a build machine, not in Splunk. It converts rules from several public sets and the app's own rules into searches over source macros, so no
rule names an index. Splunk then checks every rule: does it parse, is it silent without data, how often does it fire. A language model can repair or tune rules, but its answer
goes through the same checks. `build` decides for each rule whether it is live, waits for data or is parked with a reason, adds the client to every search that
groups rows, and writes the catalogue and the packs into the app folder.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> converted
  [*] --> parked: no source, not convertible
  converted --> live: all checks pass
  converted --> waiting: sound, but no data here
  converted --> parked: a check fails
  waiting --> live: Setup finds the log source
  parked --> live: only with a new build
```

A rule that is sound but has no data on the build machine still ships. Its macro matches nothing until Setup points it at an index, and then the rule is live
without a rebuild.


## 11. Packs


### 11.1 Two kinds of packs

```mermaid
flowchart LR
  p1["AETHD Pack - shipped, 20 rules"]
  p2["AETHP - installed, 15 rules"]
  cust["AETH Custom - one own alert"]
  c1[("aeth_detections - lookup file")]
  sw[("aeth_rule_state")]
  tail["Client label"]
  c2[("aeth_pack_rules - KV")]
  q["aeth_queue"]
  p1 --> c1
  p1 --> sw
  p1 --> tail
  p2 --> sw
  p2 --> tail
  p2 --> c2
  tail --> q
  cust --> q
```

Shipped packs are written by the pipeline into the app's defaults. Installed packs are written by Setup and survive an upgrade of the app. Both have the same shape:
run the rules, drop the ones that are switched off, look up title and severity, label the client, send the rows to the queue. Switches, mutes, exclusions, tickets and
the AI therefore work for both without a difference. A single search of your own takes the shortest way: it goes to the queue directly.


### 11.2 Installing a pack

```mermaid
flowchart TD
  file["Pack file"]
  form{"File check"}
  no(["Refused, with the reasons"])
  mac["Installed version out, own sources become macros"]
  t1["Parses"]
  t2["Silent without data"]
  t3["At most 10 results in 24 hours"]
  t4["Matches its own test events"]
  live["Live"]
  park["Parked, with the reason"]
  kv[("aeth_pack_rules, aeth_packs")]
  ss["Scheduled searches"]
  file --> form
  form --> no
  form --> t1
  t1 --> t2
  t2 --> t3
  t3 --> t4
  t4 --> live
  t1 --> park
  t2 --> park
  t3 --> park
  t4 --> park
  live --> mac
  park --> mac
  mac --> kv
  kv --> ss
```

A pack is one JSON file with detections, their sources and its licence. The file is checked as a whole first; a wrong header stops the install. Then every detection is
tried on this Splunk, one test after the other. What fails is parked and says why; the rest is grouped by log source into hourly searches. Nothing is changed before every detection was tried: a Splunk that does not
answer stops the install, and an installed version stays. A search that would delete,
write, send or run anything is refused before it is ever run. Removing the pack takes its searches, detections and macros away; the alerts it opened stay.

---

[Contents](README.md) | [Back: Features, in the order they were made](02-features-in-the-order-they-were-made.md) | [Next: Developer manual](04-developer-manual.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
