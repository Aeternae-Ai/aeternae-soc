# States of alerts, tickets, tasks, rules, packs

From the Aeternae SOC manual, version 0.11.0 build 175. Section numbers are the book's.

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
