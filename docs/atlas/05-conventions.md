[Contents](README.md) | [Back: Developer manual](04-developer-manual.md) | [Next: 2. Execution model](06-execution-model.md)

## 1. Conventions


### 1.1 How an entry reads

| Part | What it holds |
|---|---|
| Heading | the mnemonic (the name of the command) and its purpose in one line |
| Encoding | the argument line, drawn as fields in a box |
| Opcodes | for commands with an `action=` operand: one row per action |
| Operands | every operand, its type, default and limit |
| Privilege | who may run it, and where that is checked |
| Operation | what the code does, as short pseudocode |
| State changed | collections, indexes, files and network addresses that are written or called |
| Result | the fields of the result rows |
| Exceptions | the error texts and what causes them |
| Example | a line you can paste into the search bar |


### 1.2 How an encoding diagram reads

The box is the command line, left to right. Each cell is one operand. The first line of a cell is the operand as you type it.
The second line says whether it is required, or which default it takes. Below the line stand the allowed values and limits.
A command with many operands takes several rows; the order in which you type them does not matter.

```text
+----------+-------------------+-----------+-----------------------------------------------+
| mnemonic | operand=          | operand=  | operand=                                      |
| mnemonic | required          | default X | default ""                                    |
+----------+-------------------+-----------+-----------------------------------------------+
|          | value value value | low..high | <placeholder>                                 |
+----------+-------------------+-----------+-----------------------------------------------+
```

| Notation | Meaning |
|---|---|
| `a b c` in a value cell | one of these words |
| `low..high` | a whole number between these limits, both included |
| `<id>` | a value you supply |
| `yymmdd` | date in UTC, two digits each |
| `XXXXXX` | random hexadecimal digits, upper case |


### 1.3 How a record layout reads

A record layout is one KV store document. `ty` is the type, `writer` says which part of the app writes the field.

```text
+------------------------------------------------------------------------------------------+
| EXAMPLE    collection aeth_example                                                       |
| _key = how the key is made                                                               |
+-------+----+--------+--------------------------------------------------------------------+
| field | ty | writer | meaning                                                            |
+=======+====+========+====================================================================+
| field | s  | queue  | what the field holds                                               |
+-------+----+--------+--------------------------------------------------------------------+
```

| Type | Meaning | Example |
|---|---|---|
| `s` | text | `high` |
| `n` | number | `42` |
| `t` | time: whole seconds since 1970, UTC | `1766563200` |
| `b` | switch as text: `"1"` is on, `"0"` or an empty text is off | `"1"` |
| `j` | JSON as text inside the field | `[{"field":"User","value":"svc_*"}]` |
| `l` | comma separated list as text | `host, user` |

| Writer | Which code |
|---|---|
| `queue` | the alert action, `bin/aeth_queue.py` |
| `engine` | the notices of the app about itself: `govern()` and the flood notice in `bin/aeth_queue.py`, `flood_alert()` in `bin/aeth_optimize.py` |
| `page` | a page script in `static/` |
| `ticket` | `bin/aeth_ticket.py` |
| `ai` | `bin/aeth_ai.py` |
| `opt` | `bin/aeth_optimize.py` |
| `setup` | the Setup page: `static/setup_token.js`, `static/aeth_packs.js` |

Keys that begin with `_` (`_key`, `_user`) belong to the KV store. Every writer removes them from a document before it writes the
document back under its key.


### 1.4 Time formats

| Where | Format | Made by |
|---|---|---|
| KV fields and audit events | whole epoch seconds | `int(time.time())`, `Math.floor(Date.now() / 1000)` |
| Ids | `yymmdd` in UTC | `time.strftime("%y%m%d", time.gmtime())` |
| Ticket text | `YYYY-MM-DD HH:MM:SSZ` | `when()` in `bin/aeth_ticket.py` |
| Hudson Rock requests | `YYYY-MM-DDTHH:MM:SS.000Z` | `iso()` in `bin/aeth_hudson.py` |
| Backup file names | `aeth-YYYYMMDD-HHMMSS.json.gz`, UTC | `write_backup()` in `bin/aeth_backup.py` |
| Search windows | Splunk time modifiers (`-24h`, `-65m@m`, `now`) | saved searches, `aethai`, `aethreplay` |
| Task due date | `YYYY-MM-DD`, compared with the local day of the browser | `static/aeth_jobs.js` |


### 1.5 Identifiers

| Id | Form | Made in |
|---|---|---|
| Alert | `AETH-yymmdd-XXXXXXXX` (8 digits; older alerts have 6) | `new_id()` in `bin/aeth_queue.py` |
| Note | `NOTE-yymmdd-XXXXXX` | `new_id()` in `bin/aeth_ticket.py`, `bin/aeth_ai.py`; `newId()` in `static/aeth_triage.js` |
| Ticket (local) | `TKT-yymmdd-XXXXXX` | `new_id()` in `bin/aeth_ticket.py` |
| Task | `JOB-yymmdd-XXXXXX` from the AI; `JOB-<time in base 36>-<4 characters>` from the board | `_swarm_job()`, `_apply()`; `static/aeth_jobs.js` |
| Tuning | `TUNE-yymmdd-XXXXXX` from the AI; `TUNE-<time in base 36>` from the Tuning page | `_apply()`; `static/aeth_tuning.js` |
| Optimizer change | `chg-yymmdd-xxxxxx` (lower case) | `apply()` in `bin/aeth_optimize.py` |
| Client | `[a-z0-9_-]`, at most 40 characters, made from the name, never reused | `slug()`, `clientSlug()` |
| Rule (shipped) | `<source>:<upstream id>`; sources: `sigma escu aeth hayabusa mdecrevoisier lolrmm loldrivers model` | the pipeline |
| Rule (installed pack) | `pack:<pack id>:<detection id>` | `ruleId()` in `static/aeth_packs.js` |
| Rule (own alert) | `own:<name in small letters, other characters as _>`, for alerts made in Setup from build 173 on | `ownId()` in `static/setup_token.js` |
| Rule (no id on the row) | `title:<title in lower case, other characters as _>`, or the name of the search with `_` for spaces | `file_with()` in `bin/aeth_queue.py` |
| Rule (the app itself) | `engine:silenced`, `engine:flood`, `engine:noise`, `aeth:hudson:<kind>` | queue, Optimizer, Hudson Rock |

The page checks an alert id with `^AETH-[0-9A-Z-]{6,30}$` before it goes into a search. So do `aethai` and `aethhudson`: a stored id
is data, and only text of this form reaches SPL.


### 1.6 The default client

A client is a tenant: a record in `aeth_clients`. What no client claims belongs to the site itself, the *default client*.
It is written in two ways:

| Place | Default client is written as |
|---|---|
| field `client_id` of an alert, a task, a tuning, a mute | `""` (empty) |
| field `aeth_client` of a result row | `-` |
| inside a key (`<client>\|<rule_id>`, `engine:silenced\|<client>\|...`) | `-` |
| dedupe key of an alert | left out: `rule_id\|entity` |


### 1.7 Who may call what

The app keeps no user list of its own: users and roles are Splunk's. `scope()` in `bin/aeth_access.py` turns the
caller's roles into one of these classes. The gate (`bin/aeth_gate.py`), the pages (`clientScope()`) and the macro `aeth_mine` follow the
same rule.

```text
+--------+----------------------------------------------+-----------------+----------------+
| class  | who                                          | sees            | checked by     |
+========+==============================================+=================+================+
| ADMIN  | holds the role admin; for commands that      | every client    | command,       |
|        | write to the system: holds the capability    |                 | Splunk         |
|        | admin_all_objects                            |                 | permissions    |
| SOC    | holds one of the SOC roles (Setup > Access;  | every client    | scope(),       |
|        | default admin, power)                        |                 | collection     |
|        |                                              |                 | permissions    |
| CLIENT | holds a role that a client record names, or  | those clients   | the gate,      |
|        | the client's own role aeth_client_<id>       |                 | external_may() |
| SYSTEM | splunk-system-user: the scheduler            | every client    | caller_scope() |
| NOBODY | any other user, once a client was ever       | nothing         | scope()        |
|        | defined                                      |                 | returns no ids |
+--------+----------------------------------------------+-----------------+----------------+
```

Two rules complete the table:

* While the client registry has never held a record, `scope()` gives everybody every client: one site, one team. Splunk's own
  permissions on the collections still apply. A removed client still counts as a record.
* A role that two client ids spell alike (`a-b` and `a_b` both give `aeth_client_a_b`) gives neither client.

What a CLIENT user may do is a setting, `external_may`, with five words. No setting means all five.

| Word | Allows | Enforced by |
|---|---|---|
| `work` | change alerts: status, owner, severity | gate, on writes to `aeth_alerts` |
| `notes` | add notes | gate, on writes to `aeth_notes` |
| `tickets` | open, comment, close and refresh tickets | gate and `aethticket` |
| `tasks` | use the job board | gate, on writes to `aeth_jobs`, `aeth_job_log` |
| `ai` | use the AI | `aethai`, and the gate on writes to `aeth_chat` |

Permissions of the commands, from `metadata/default.meta`, and the check each command makes itself:

| Command | Splunk permission | Own check | Callable from other apps |
|---|---|---|---|
| `aethq`, `aethmine` | every role | rows are narrowed to the caller's clients | yes |
| `aethenrich` | every role | keys: only callers who work at least one client | yes |
| `aethticket` | every role | `tickets` for CLIENT; `setup` needs `admin_all_objects` | yes |
| `aethai` | every role | `ai` for CLIENT; `keys` needs the password store | yes |
| `aethhudson` | every role | reads the password store itself, so in practice admin and the scheduler | yes |
| `aethbrand` | every role | none | yes |
| `aethdata`, `aethbackup`, `aethreplay` | admin | `admin_all_objects` | no |
| `aethdetections` | admin | `admin_all_objects`, for `status` too; the scheduler does not run it | no |
| `aethoptimize` | every role | `status`: SOC; all other actions: `admin_all_objects` or the scheduler | no |
| `aeth_queue` | alert action, shared with all apps | none: runs with the rights of the search's owner | yes |


### 1.8 Errors common to all commands

All commands are Python 3 scripts over the bundled Splunk SDK (`bin/lib/splunklib`, version 2.1.1) and speak the chunked protocol. The
SDK checks the argument line before any code of the app runs.

| Message in the job | Cause |
|---|---|
| `Unrecognized option: <name>=<value>` | the command has no such operand |
| `Illegal value: <name>=<value>` | the value is not in the list, or not in the range |
| `A value for "<name>" is required` | a required operand is missing |
| `<Type> at "<file>", line <n> : <text>` | an exception that the command did not turn into a sentence |

Most commands do not fail the search when something goes wrong. They return one row with `ok = 0` and the reason in `error`. Test `ok`,
not the state of the job. Texts that come from a provider or from an exception pass `redact()` in `bin/aeth_access.py` first: known keys and
anything that looks like a credential are replaced by `[hidden]`.

---

[Contents](README.md) | [Back: Developer manual](04-developer-manual.md) | [Next: 2. Execution model](06-execution-model.md)

Aeternae SOC Community Edition, version 0.11.0 build 188. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
