[Contents](README.md) | [Back: 1. Conventions](05-conventions.md) | [Next: 3. The command set](07-the-command-set.md)

## 2. Execution model

The detection engine has no process of its own. The Splunk scheduler is its clock. A tick starts a saved search (a *pack*), the
search ends in the alert action `aeth_queue`, and the action writes the alerts. Everything else (AI, tickets, tuning) works on the
records that the action left behind.


### 2.1 Clock: what the scheduler runs

| Schedule (cron) | Saved search | Runs |
|---|---|---|
| `<m> * * * *` | `AETHD Pack <nnn> - <source>` | one shipped detection pack; m = 7 times nnn, modulo 60 |
| `<m> * * * *` | `AETHP <pack> <nn> - <source>` | one search of an installed pack; m from the name, `minuteOf()` |
| (chosen in the form) | `AETH Custom - <name>` | an alert somebody added in Setup |
| `11,41 * * * *` | `AETH Alert - SOC engine problem` | the engine watches itself |
| `41 * * * *` | `AETH Alert - Detection on an account found in infostealer logs` | joins open alerts with `aeth_hudson` |
| `*/5 * * * *` | `AETH Audit - Move analysts' audit events` | `aethai action=drain` |
| `2-59/5 * * * *` | `AETH Queue - File held rows` | the alert action with `param.replay = 1`: files what earlier runs had to hold |
| `*/10 * * * *` | `AETH AI - Burnout shift` | `aethai action=triage` |
| `2-59/5 * * * *` | `AETH AI - Swarm worker` | `aethai action=work limit=1` |
| `17 */6 * * *` | `AETH Alert - Hudson Rock: credentials in infostealer logs` | `aethhudson action=pull` |
| `8-59/15 * * * *` | `AETH Hudson - Auto ticket` | `aethhudson action=tickets` |
| `6 * * * *` | `AETH Optimizer - Watch` | `aethoptimize action=watch` |
| `33 2 * * *` | `AETH Optimizer - Daily check` | `aethoptimize action=check` |
| `17 3 * * *` | `AETH Backup - Nightly copy of the queue` | `aethbackup action=run` |
| `43 4 * * 0` | `AETH Backup - Delete old closed alerts` | `aethbackup action=purge days=365`; ships switched off |
| `3-59/10 * * * *` | `AETH Data - Install test data` | `aethdata action=run` |
| (on demand) | `AETH Clients - Rebuild map` | Setup starts it after every save of the clients |

The hand-written `AETH Alert - ...` searches in `default/savedsearches.conf` (the two on listed networks, the SOC engine's own problems,
Hudson Rock credentials, detections on an account found in infostealer logs) use the same alert action as the packs.


### 2.2 Pipeline: from a scheduler tick to a closed alert

```text
  SEARCH HEAD (one pack search)                   ALERT ACTION (one Python process)
 +-------------------------------------------+   +-----------------------------------------+
 | F1 FETCH   | union or | multisearch       |   | Q1 LOAD    read rows, clients, switches |
 |            [rule 1] [rule 2] .. [rule 20] |   | Q2 CLIENT  aeth_client or index -> id   |
 |            window -65m@m .. -5m@m         |   | Q3 SWITCH  drop rules off for a client  |
 |      |                                    |   | Q4 GROUP   (rule, entity, client)       |
 |      v                                    |   |      |                                  |
 | F2 TAG     eval aeth_rule_id="<id>"       |   |      v                                  |
 |      |                                    |   | Q5 POLICY  mute, exclusion, severity    |
 |      v                                    |   | Q6 MATCH   dedupe key -> open alert?    |
 | F3 SWITCH  lookup aeth_rule_state         |   |      |                    |             |
 |            drop rows with state "off"     |   |      | yes: update        | no: create  |
 |      |                                    |   |      v                    v             |
 |      v                                    |   | Q7 ENRICH  (create) free lists, ASN     |
 | F4 DECODE  lookup aeth_detections         |   | Q8 COMMIT  batch_save to aeth_alerts    |
 |            title, severity, ATT&CK, SPL   |   | Q9 NOTICE  flood notice, tuning counts  |
 |      |                                    |   | Q10 TRACE  aeth:evidence, aeth:audit    |
 |      v                                    |   +-----------------------------------------+
 | F5 CLIENT  `aeth_client_tail`             |                       |
 |      |                                    |                       v
 |      v                                    |   +-----------------------------------------+
 | F6 ISSUE   results > 0: run aeth_queue ---+-->| status "new" in the queue               |
 +-------------------------------------------+   | a person, the AI or a client user works |
                                                 | closed_tp | closed_fp | closed_benign   |
                                                 +-----------------------------------------+
```

| Stage | Code | Notes |
|---|---|---|
| F1 | `pack_search()` in `pipeline/aeth_pipeline/build.py` | A pack of rules that only filter events uses `multisearch` (an *event pack*); any other pack uses `union maxtime=600 timeout=600 maxout=10000000` (a *summary pack*). An event pack of one rule is a plain search. At most 20 rules a pack; installed packs take 15 and always use `union`. |
| F2 | same | The id is the only thing a rule adds to its rows. |
| F3 | `PACK_TAIL` in `build.py` | The switch for everybody is applied here, inside the search. |
| F4 | `PACK_TAIL`; `TAIL` in `static/aeth_packs.js` | Installed packs read `aeth_pack_rules` instead of the catalogue. |
| F5 | macro `aeth_client_tail` in `default/macros.conf` | Rows that a rule labelled itself keep their label. A row that is still an event gets it from its own index, host, sourcetype and server alone: an `aeth_client` it brought along is thrown away, and of two values of `index`, `host` or `sourcetype` only Splunk's own counts. |
| F6 | `action.aeth_queue = 1` on the saved search | Trigger: number of events greater than 0. No throttling: `alert.suppress = 0`. |
| Q1 | `fair()`, `read_results()`, `believed()`, `none_found()`, `load_clients()`, `rules_off()` | The payload is checked before anything is concluded from it. `believed()` takes the columns that say something to the queue (`OWN`: client, title, severity and so on) out of a row that is an event and names them itself. A run without rows is decided by `none_found()` (section 3.12). A damaged results file is named in `NOTHING FILED`, and the rows before the damage are filed. What Q1, Q5 and Q6 read is waited for, 180 seconds in all; when it cannot be read the run files nothing and holds its rows for a later run (`need()`, `hold()`; section 3.12). |
| Q2 | `client_of()` | Same order as the lookup: a client's own evidence index, then server, host, sourcetype, exact index, longer pattern, lower id. |
| Q3 | `file_with()` | The switch for one client is applied here, before grouping. |
| Q4 | `entity_of()` | `auto` joins host, user and source address with ` / `; nothing found gives `(none)`. |
| Q5 | `is_muted()`, `tuned_out()` | Exclusions drop single rows; a group with no row left opens nothing. A severity set for the client wins over one set for all. |
| Q6 | `dedupe_key()`, `open_alerts()` | Only alerts of the same client with an open status, last seen inside the dedupe window, count as a match. A run that had to wait, or that finds held rows or a lock, takes `aeth_hold.Lock` before this and gives it back after Q9. |
| Q7 | `osint_local()` | Public source addresses only, at most 120 seconds for the whole run, no outside call. |
| Q8 | `save_alerts()` | 500 documents or 4 MB a request; what a batch did not save is tried one at a time. A fresh run saves until 1,560 seconds after its start. Rows of alerts that the store could not take right now are held; those of alerts Splunk refused are named in `NOTHING FILED`. |
| Q9 | `file_with()` | 500 or more new alerts of one rule for one client open one notice. Nothing is dropped. |
| Q10 | `send_events()` | Events go to the client's own evidence index when it has one, else to `aeth_audit`. Events of an alert that was not saved are not written. |

The noise governor sits between Q6 and Q8. It is off unless `aeth_settings/queue.governor` holds a number above 0. When a rule has
opened that many alerts for one client in 24 hours, `govern()` writes a switch to `aeth_client_rules` for that client, opens one notice
(`engine:silenced`) and the rule opens nothing more for that client. Other clients are not touched.


### 2.3 Alert states

```text
   aeth_queue creates
          |
          v
     +---------+   assign to me    +----------+  <-------------------------------+
     |   new   | ----------------> |  triage  |                                  |
     +---------+                   +----------+                                  |
          |  ^                        |    ^                                     |
          |  |   any open state can   |    |                                     |
          v  |   be picked by hand    v    |                                     |
     +-------------+             +-------------+                                 |
     | in_progress | <---------> |  escalated  | <--- aethticket action=create   |
     +-------------+             +-------------+                                 |
              \                     /                                            |
               \   close, with a   /                                             |
                v  reason         v                                              |
     +-----------+   +-----------+   +---------------+                           |
     | closed_tp |   | closed_fp |   | closed_benign | ---- reopen, with ---------+
     +-----------+   +-----------+   +---------------+      a reason
```

| From | To | Caused by | Also written |
|---|---|---|---|
| (none) | `new` | queue, engine notices | `created`, `first_seen`, `hits` |
| `new` | `triage` | Assign to me (page or AI proposal); AI triage that escalates | `owner`; the page also sets `ack_at` |
| any open | any open | the status list on the Triage page | note of kind `status` |
| any open | `escalated` | `aethticket action=create` | the ticket fields |
| any open | `closed_*` | Close on the page, one or many ticked; `aethai action=apply do=close_*`; AI triage in mode `act` | `closed_at`, a note, the ticket is closed too |
| `closed_*` | `triage` | Reopen | `closed_at = 0` |

A new hit on an open alert changes `hits`, `last_seen`, `updated`, `sid` and `title`, and raises the severity when the hit is worse. It
never changes the status and never lowers the severity. A closed alert is not matched: the next hit opens a new one.

The AI closes on its own only when `decide()` in `bin/aeth_ai.py` allows it: mode `act`, severity in `close_levels` (never more than low
and medium), and confidence at or above `min_confidence` (never below 50).


### 2.4 Ticket states

```text
                     claim: ticket_pending = now
   +---------------+ -------------------------> +---------+  provider.create()  +--------+
   | alert without |                            | pending | ------------------> |  open  |
   | ticket_id     | <------------------------- +---------+                     +--------+
   +---------------+  error, or 120 s passed                                     |  ^  |
                                                               action=sync reads |  |  |
                                                               the status of the +--+  |
                                                               system                  |
                                                                                       |
                                                 action=close, the alert is closed     |
                      +----------+                                                     |
                      | finished | <---------------------------------------------------+
                      +----------+  status text of the ticket system (local: "closed")
```

| System | Status text | What `close` does |
|---|---|---|
| `local`, `email` | `open`, `closed` | adds the comment, sets `closed` |
| `jira` | the name of the issue's status | adds the comment, then walks one workflow step to a status of the category *done* (unless `jira_close` is `no`) |
| `webhook` | always `open` | sends the comment |
| described system | what its `status` request answers, else `open` | sends the comment when the description has one |


### 2.5 Job states

```text
                 Start                      Done
   +--------+  --------->  +---------+  ---------->  +--------+  Archive  +----------+
   |  todo  |              |  doing  |               |  done  | --------> | archived |
   +--------+  <---------  +---------+               +--------+           +----------+
    ^   ^  ^    Back to      |     |                     |                (not shown on
    |   |  |    To do        |     |                     |                 the board)
    |   |  +-- owner "ai", --+     |                     |
    |   |      retry_at: the       |                     |
    |   |      provider failed     |                     |
    |   +----- owner "ai-failed" --+                     |
    |          an error, 10 failures of the provider,    |
    |          or no update for 1800 s                   |
    +---------------------- Reopen ----------------------+
```

| Owner | Meaning |
|---|---|
| a user name | a person works the task |
| empty | nobody has it; Start gives it to whoever presses the button |
| `ai` | the swarm takes it: `aethai action=work` picks tasks with owner `ai` and status `todo`, oldest first |
| `ai`, with `wait_reason` | the provider failed (no credit, too many requests, down). The task is tried again after `retry_at`: 10 minutes after the first failure, then twice as long each time, 6 hours at most. *Try now* sets `retry_at` to 0 |
| `ai-failed` | the swarm stopped on it: an error of the task itself, 10 failures of the provider, or a run that died. It goes on when somebody presses *Give to the swarm*, or by itself when another model is chosen than the one in `failed_with` |

While the task at the head of the queue waits for the model in use, no other task is tried: it would meet the same provider. With no model chosen at all nothing is
taken off the board.

A task that burnout mode posted is marked `done` by `_drop_settled()` when its alert has been closed in the meantime.


### 2.6 Rule states

A rule has two kinds of state. The *catalogue state* is decided when the app is built or a pack is installed. The *run state* is decided
on this Splunk and can change at any time.

```text
  CATALOGUE STATE (lookup aeth_detections: enabled, reason)

   +---------+     +----------------------+  Setup points the macro  +---------+
   |  live   |     | waiting for data     | -----------------------> |  live   |
   | enabled |     | ready_when_source_on |  at an index             +---------+
   | = 1, ok |     +----------------------+
   +---------+     +----------------------+  CIM add-on installed,   +---------+
                   | waiting for the CIM  | -----------------------> |  live   |
                   | ready_when_cim_on    |  first-run step pressed  +---------+
                   +----------------------+
                   +----------------------+
                   | parked               |  needs a new build
                   | every other reason   |
                   +----------------------+

  RUN STATE (KV store; all of them can be true at once)

   aeth_rule_state    state=off       off for everybody          applied in the pack (F3)
   aeth_client_rules  state=off       off for one client         applied in the queue (Q3)
   aeth_suppress      until > now     muted for one entity       applied in the queue (Q5)
   aeth_tuning        state=active    some rows are left out     applied in the queue (Q5)
                                      or the severity changes

   exclusion:   active ---- Undo ----> undone ---- Restore ----> active
                active, until set ---- Keep for good ----> until = 0
```

The reason codes of the catalogue, decided by `decide()` in `pipeline/aeth_pipeline/build.py`:

| Reason | Enabled | Meaning |
|---|---|---|
| `no_source`, `failed`, `needs_datamodel` | 0 | the conversion ended there; the status is kept as the reason |
| `informational` | 0 | labels an event, never an alert |
| `needs_datamodel` | 0 | uses a CIM data model and did not pass the checks on one |
| `lookup_missing` | 0 | calls a lookup the app does not ship |
| `ready_when_cim_on` | 0 | sound; its search ships switched off until the CIM add-on is there |
| `ready_when_source_on` | 0 | sound; its source macro matches nothing until Setup points it at data |
| `data_not_collected` | 0 | no data to test it on, and it did not pass the other checks |
| `not_validated` | 0 | no row for it in `state/validation.csv` |
| `parse_error` | 0 | Splunk could not read the search |
| `rows_without_data` | 0 | returns a row over an empty window |
| `fields_missing` | 0 | uses a field that is not known for its source |
| `tests_failed`, `not_tested` | 0 | an original rule whose unit test did not pass or did not run |
| `noisy_needs_tuning` | 0 | more than 25 hits in 7 days |
| `ok` | 1 | live |


### 2.7 Pack states

```text
                      file check ok,                 Switch off
   +---------------+  Install          +-----------+ ----------> +-----------+
   | file          | ----------------> |    on     |             |    off    |
   | (not          |                   | off = ""  | <---------- | off = "1" |
   |  installed)   | <---------------- +-----------+  Switch on  +-----------+
   +---------------+     Remove          |       ^                    |
                                         +-------+                    | Remove
                                    Update: same id, searches,        v
                                    rules and macros are written   (gone)
                                    again, switches are kept

   each detection of the pack:   live   (runs in an AETHP search)
                                 parked (stored with the reason, not run)
```


### 2.8 Optimizer change states

```text
  FINDING                              CHANGE (record change:<id>)

   +--------+  apply   +---------+      apply()
   |  open  | -------> |  fixed  |         |  the old values are stored first
   +--------+          +---------+         v
     |  ^  ^                |         +----------+  a write failed, all put back
     |  |  +---- undo ------+         | in force | ----------------------------+
     |  |                             +----------+                             |
     |  | unignore                      |      |                               v
     |  |                         undo  |      | review(): somebody took   +--------+
     v ignore                           v      v the setting out           | failed |
   +---------+                        +----------+                         +--------+
   | ignored |                        |  undone  |  dropped 90 days later
   +---------+                        +----------+
   not found by the next check: gone (kept once, not shown)
```

A change that could be put back only in part stays *in force*, so that Undo is still offered. `fix_safe()` never applies a fix again that was
tried before, as long as the record of that change exists.

---

[Contents](README.md) | [Back: 1. Conventions](05-conventions.md) | [Next: 3. The command set](07-the-command-set.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
