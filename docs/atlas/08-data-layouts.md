[Contents](README.md) | [Back: 3. The command set](07-the-command-set.md) | [Next: 5. The gate](09-the-gate.md)

## 4. Data layouts

The app keeps its state in the KV store of the search head, app `aeternae_threat_hunting`, owner `nobody`. The address of a collection is
`/servicesNS/nobody/aeternae_threat_hunting/storage/collections/data/<collection>`. Splunk does not enforce the field types of
`default/collections.conf` here: a field that is not listed there can be stored too, and several are.

An update replaces the whole document. A writer therefore reads the record, changes it and writes every field back.


### 4.1 Map of the collections

| Collection | One record is | Read by | Written by |
|---|---|---|---|
| `aeth_alerts` | an alert | SOC, gate | queue, page, ticket, ai, opt |
| `aeth_notes` | a note or a change on an alert | SOC, gate | page, ticket, ai |
| `aeth_jobs` | a task of the job board | SOC, gate | page, ai |
| `aeth_job_log` | one line of a swarm conversation | SOC, gate | ai |
| `aeth_tickets` | a local ticket | SOC, gate | ticket |
| `aeth_tuning` | an exclusion or a severity change | SOC, gate | page, ai; queue counts |
| `aeth_suppress` | a mute for one entity | SOC, gate | page, ai |
| `aeth_rule_state` | a rule that is off for everybody | every role | page, ai, setup |
| `aeth_client_rules` | a rule that is off for one client | SOC, gate | queue, page, ai |
| `aeth_clients` | a client | SOC, gate (own record) | setup |
| `aeth_client_index` | one exact index name of a client; the key is `ix:<index>`, or `ev:<index>` for a client's own evidence index | SOC | AETH Clients - Rebuild map |
| `aeth_groups` | a group of users | SOC | setup |
| `aeth_settings` | one settings record | every role | setup, admin commands |
| `aeth_packs` | an installed pack | SOC | setup |
| `aeth_pack_rules` | a detection of an installed pack | SOC | setup |
| `aeth_optimizer` | a record of the Optimizer | SOC | opt |
| `aeth_chat` | the AI chat of one user | SOC, gate (own record) | page |
| `aeth_hudson` | one stolen credential | SOC | aethhudson |
| `aeth_enrich_cache` | one cached lookup answer | every role | aethenrich |
| `aeth_audit_outbox` | an audit event that waits | admin | ticket, ai, page, gate |
| `aeth_validation` | a check result of one detection | every role | browser_validate.js |

The table shows the permissions as shipped (`metadata/default.meta`); where it says `admin`, the shipped list also names `sc_admin`, the admin role of Splunk Cloud. Setup > Access rewrites the lists of the queue when the SOC roles or the lock change. "Gate"
means: client users reach it only through `/services/aeth/gate`, narrowed to their clients.


### 4.2 Alert

```text
+------------------------------------------------------------------------------------------+
| ALERT    collection aeth_alerts                                                          |
| _key = 24 hex digits, made by the queue so that a batch answer can be checked            |
+-----------------+----+----------------+--------------------------------------------------+
| field           | ty | writer         | meaning                                          |
+=================+====+================+==================================================+
| alert_id        | s  | queue engine   | AETH-yymmdd-XXXXXXXX                             |
| title           | s  | queue engine   | <client name> - <rule>; just the rule when the   |
|                 |    |                | site has no name                                 |
| rule            | s  | queue engine   | title of the detection, 200 characters           |
| rule_id         | s  | queue engine   | section 1.5; 120 characters                      |
| source          | s  | queue engine   | detection (a saved search), hunt (sendalert by   |
|                 |    |                | hand), engine                                    |
| severity        | s  | queue page ai  | critical high medium low (informational)         |
| severity_rank   | n  | queue page ai  | 4 3 2 1 (0); used for sorting                    |
| status          | s  | queue page ai  | new triage in_progress escalated closed_tp       |
|                 |    | ticket         | closed_fp closed_benign                          |
| owner           | s  | page ai        | user name, or empty                              |
| entity          | s  | queue engine   | what the alert is about, 300 characters          |
| host user src   | s  | queue          | first real value among the usual field names     |
|                 |    |                | (ENTITY_HINTS)                                   |
| mitre           | l  | queue          | technique ids, 200 characters                    |
| hits            | n  | queue          | result rows so far; the true count               |
| summary         | s  | queue engine   | excerpt of the first result, 600 characters      |
| drilldown       | s  | queue          | search that shows the events, 4000 characters    |
| osint           | s  | queue          | list hits, network owner and country of src, 300 |
|                 |    |                | characters                                       |
| sid             | s  | queue          | search job of the last hit                       |
| dedupe_key      | s  | queue engine   | rule_id|entity or rule_id|client_id|entity       |
| client          | s  | queue engine   | display name of the client when the alert was    |
|                 |    |                | made                                             |
| client_id       | s  | queue engine   | client id; empty: the default client             |
| created updated | t  | all            | updated is set by every write                    |
| first_seen      | t  | queue engine   | time of the earliest and latest result row       |
| last_seen       |    |                |                                                  |
| ack_at          | t  | page           | first owner or first status change on the page   |
| closed_at       | t  | page ai        | 0 after a reopen                                 |
| notes           | n  | page ticket ai | number of notes                                  |
| ticket_id       | s  | ticket ai      | number and page of the ticket                    |
| ticket_url      |    |                |                                                  |
| ticket_system   | s  | ticket ai      | local email jira webhook or the id of a          |
|                 |    |                | described system                                 |
| ticket_status   | s  | ticket ai      | status text of the ticket system                 |
| ticket_ref      | s  | ticket ai      | the id later requests need, when it is not       |
|                 |    |                | ticket_id                                        |
| ticket_project  | s  | ticket ai      | Jira project                                     |
| ticket_proof    | s  | ticket ai      | signature: this app opened this ticket for this  |
|                 |    |                | alert and client. The gate asks for it           |
| ticket_pending  | t  | ticket         | claim while a ticket is being made               |
| ai_verdict      | s  | ai             | true_positive false_positive benign needs_human  |
| ai_confidence   | n  | ai             | 0..100                                           |
| ai_at ai_by     | t  | ai             | when, and ai:<provider>/<model>                  |
|                 | s  |                |                                                  |
+-----------------+----+----------------+--------------------------------------------------+
```

In a dedupe key a `|` inside the rule id or the entity is written as a broken bar and a `1`, so the parts cannot run into each other
(`dedupe_key()`). Keys of the engine's notices: `engine:silenced|<client>|<rule_id>`, `engine:flood|<client>|<rule_id>`,
`engine:noise|<source type>|<host>|<yyyymmdd>`.


### 4.3 Note

```text
+------------------------------------------------------------------------------------------+
| NOTE    collection aeth_notes                                                            |
| _key = set by the KV store                                                               |
+----------+----+----------------+---------------------------------------------------------+
| field    | ty | writer         | meaning                                                 |
+==========+====+================+=========================================================+
| note_id  | s  | page ticket ai | NOTE-yymmdd-XXXXXX                                      |
| alert_id | s  | page ticket ai | the alert it belongs to                                 |
| created  | t  | page ticket ai | when it was written                                     |
| author   | s  | page ticket ai | user name; ai:<provider>/<model>; ai:swarm. The gate    |
|          |    |                | signs a client user's note itself                       |
| via      | s  | gate           | the client user who asked, on a note the AI wrote       |
| kind     | s  | page ticket ai | note status severity assign ticket ai                   |
| text     | s  | page ticket ai | a note typed on the page: 8000 characters               |
+----------+----+----------------+---------------------------------------------------------+
```


### 4.4 Rule switches

```text
+------------------------------------------------------------------------------------------+
| RULE STATE    collection aeth_rule_state                                                 |
| _key = rule_id                                                                           |
+---------+----+---------------+-----------------------------------------------------------+
| field   | ty | writer        | meaning                                                   |
+=========+====+===============+===========================================================+
| rule_id | s  | page ai setup | the detection                                             |
| state   | s  | page ai setup | off. Switching on deletes the record                      |
| reason  | s  | page ai setup | why                                                       |
| by      | s  | page ai setup | user name; setup:unsplit for detections Setup holds while |
|         |    |               | clients exist                                             |
| at      | t  | page ai setup | when                                                      |
+---------+----+---------------+-----------------------------------------------------------+
```

```text
+------------------------------------------------------------------------------------------+
| CLIENT RULE    collection aeth_client_rules                                              |
| _key = <client id, or -> | <rule_id>                                                     |
+------------------+----+---------------+--------------------------------------------------+
| field            | ty | writer        | meaning                                          |
+==================+====+===============+==================================================+
| client_id client | s  | queue page ai | whose switch this is                             |
| rule_id rule     | s  | queue page ai | the detection and its title                      |
| state            | s  | queue page ai | off                                              |
| by               | s  | queue page ai | user name, or governor                           |
| at               | t  | queue page ai | when                                             |
| reason           | s  | queue page ai | why                                              |
+------------------+----+---------------+--------------------------------------------------+
```


### 4.5 Mute (suppress)

```text
+------------------------------------------------------------------------------------------+
| MUTE    collection aeth_suppress                                                         |
| _key = set by the KV store                                                               |
+------------------+----+---------+--------------------------------------------------------+
| field            | ty | writer  | meaning                                                |
+==================+====+=========+========================================================+
| rule_id          | s  | page ai | the detection                                          |
| entity           | s  | page ai | exactly the entity of the alert; * covers every entity |
| until            | t  | page ai | end; page and AI set 30 days. Missing or 0: no end     |
| scope            | s  | page ai | all or client. Missing: all                            |
| client_id client | s  | page ai | for scope client                                       |
| reason by at     | s  | page ai | why, who, when                                         |
|                  | s  |         |                                                        |
|                  | t  |         |                                                        |
+------------------+----+---------+--------------------------------------------------------+
```


### 4.6 Tuning

```text
+------------------------------------------------------------------------------------------+
| TUNING    collection aeth_tuning                                                         |
| _key = set by the KV store                                                               |
+------------------+----+---------+--------------------------------------------------------+
| field            | ty | writer  | meaning                                                |
+==================+====+=========+========================================================+
| tune_id          | s  | page ai | TUNE-...                                               |
| rule_id          | s  | page ai | the detection                                          |
| kind             | s  | page ai | exclude: drop rows. severity: change the severity      |
|                  |    |         | (read by the queue; the pages write exclude only)      |
| conditions       | j  | page ai | [{field, value}, ...]: all must match; * is a          |
|                  |    |         | wildcard; letter case does not count                   |
| severity         | s  |         | for kind severity: the new severity                    |
| state            | s  | page ai | active or undone                                       |
| until            | t  | page ai | 0: no end. 30 days when the AI made it on its own      |
| scope            | s  | page ai | all or client. Missing: all. Another word: nobody      |
| client_id client | s  | page ai | for scope client                                       |
| suppressed       | n  | queue   | rows removed so far, and when last                     |
| last_hit         | t  |         |                                                        |
| reason by via at | s  | page ai | why, who, from where (Tuning page, chat, AI            |
|                  |    |         | take-over), when                                       |
| alert_id         | s  | ai      | the alert it was made from                             |
| undone_by        | s  | page    | who took it back, and when                             |
| undone_at        | t  |         |                                                        |
+------------------+----+---------+--------------------------------------------------------+
```

The queue reads scope with `scope_of()`. A damaged record never hides more than a good one: an exclusion with one unreadable condition
hides nothing, and a mute with an unreadable end is not applied.


### 4.7 Task and task log

```text
+------------------------------------------------------------------------------------------+
| TASK    collection aeth_jobs                                                             |
| _key = set by the KV store                                                               |
+------------------+----+---------+--------------------------------------------------------+
| field            | ty | writer  | meaning                                                |
+==================+====+=========+========================================================+
| job_id           | s  | page ai | JOB-...                                                |
| title detail     | s  | page ai | 200 and 4000 characters                                |
| owner            | s  | page ai | user name, ai, ai-failed or empty                      |
| status           | s  | page ai | todo doing done archived                               |
| priority         | s  | page ai | high medium low                                        |
| due              | s  | page    | YYYY-MM-DD or empty                                    |
| alert_id         | s  | page ai | optional: the alert it is about                        |
| agents           | l  | ai      | souls that shall work on it; empty: the default team   |
| model            | s  | ai      | provider/model that finished it                        |
| tries            | n  | ai page | failures of the provider so far; none: 0 or absent     |
| retry_at         | t  | ai page | not before this time; 0: at the next run               |
| waits_for        | s  | ai      | provider/model it waits for                            |
| wait_reason      | s  | ai page | what the provider answered, 300 characters             |
| failed_with      | s  | ai page | provider/model that stopped on it (owner ai-failed)    |
| client client_id | s  | page ai | the client of the alert, or the one chosen             |
| result           | s  | ai      | conclusion of the swarm, 4000 characters               |
| created updated  | t  | page ai | times                                                  |
| done_at          |    |         |                                                        |
| created_by       | s  | page ai | user name, burnout mode, or <user> via AI chat         |
+------------------+----+---------+--------------------------------------------------------+
```

```text
+------------------------------------------------------------------------------------------+
| TASK LOG    collection aeth_job_log                                                      |
| _key = set by the KV store                                                               |
+--------+----+--------+-------------------------------------------------------------------+
| field  | ty | writer | meaning                                                           |
+========+====+========+===================================================================+
| job_id | s  | ai     | the task                                                          |
| at     | t  | ai     | when                                                              |
| author | s  | ai     | name of the soul, Team lead, or board                             |
| kind   | s  | ai     | start finding declined wait done error                            |
| text   | s  | ai     | 7000 characters                                                   |
+--------+----+--------+-------------------------------------------------------------------+
```


### 4.8 Local ticket

```text
+------------------------------------------------------------------------------------------+
| TICKET    collection aeth_tickets                                                        |
| _key = ticket_id                                                                         |
+-------------+----+-----------+-----------------------------------------------------------+
| field       | ty | writer    | meaning                                                   |
+=============+====+===========+===========================================================+
| ticket_id   | s  | ticket ai | TKT-yymmdd-XXXXXX                                         |
| alert_id    | s  | ticket ai | the alert                                                 |
| created     | t  | ticket ai | when                                                      |
| status      | s  | ticket ai | open or closed; closed when the comment begins with Alert |
|             |    |           | closed                                                    |
| summary     | s  | ticket ai | [<client> - ][SEVERITY] <rule> on <entity> (<alert_id>)   |
| description | s  | ticket ai | the text of describe(): alert, search, evidence, notes    |
| comments    | j  | ticket ai | [{time, text}, ...]                                       |
+-------------+----+-----------+-----------------------------------------------------------+
```


### 4.9 Settings

`aeth_settings` holds one record per subject. The key is the subject. No secret is kept here: keys and tokens are in Splunk's password store.

| Key | Fields (type) | Read by |
|---|---|---|
| `deployment` | `mode` (local or federated), `federated_indexes`, `client` (name of the site), `lookback` | queue, pages, aethhudson |
| `access` | `soc_roles` (list), `lock` (b), `external_may` (list of work notes tickets tasks ai), `unsplit` | gate, commands, pages, aeth_mine |
| `queue` | `governor` (n): alerts per rule and client in 24 hours; 0 is off | queue |
| `sla` | `critical`, `high`, `medium`, `low` (n): minutes until an alert is overdue; defaults 15, 60, 240, 1440 | Triage page |
| `ai` | `provider`, `model_<provider>`, `base_custom`, `burnout` (on off), `burnout_mode` (recommend act), `close_levels`, `min_confidence`, `max_per_run`, `max_tokens`, `daybreak`, `work_provider`, `work_model` (job board and burnout mode; empty: the same as the chat) | aethai, AI box, job board |
| `soul` | `default`, `custom_on` (b), `custom_name`, `custom_text`, `custom_tools` | aethai |
| `ticketing` | `provider`, `jira_url`, `jira_project`, `jira_issue_type`, `jira_auth` (basic bearer), `jira_user`, `jira_labels`, `jira_priority`, `jira_close`, `webhook_url_set` (b), `splunk_web_url`, `email_to`, `token_dest`, `sys_<id>_<field>` | aethticket |
| `ticket_systems` | `list` (j): the site's own ticket system descriptions | aethticket, Setup |
| `hudson` | `enabled` (b), `domains`, `types` (employees users third_parties), `auto_ticket` (b), `marks` {domain: time}, `last_uploaded`, `last_run`, `last_new`, `last_error`, `next_batch` | aethhudson |
| `okta` | `url`, `on` (b) | aeth_okta.py |
| `okta_state` | `base`, `next`: where the collector goes on | aeth_okta.py |
| `okta_status` | `status`, `events`, `message`, `at` | Setup |
| `attackdata` | `on`, `done`, `next`, `files`, `bytes`, `failed`, `unsure`, `rounds`, `pending`, `day`, `limit`, `note`, `at`, `lease` | aethdata |
| `addons` | `alongside` (b): the Windows sources also select by log name; and at | Setup |
| `first_run` | `when`, `rows` (j), `manifest` (j): the last first-run report | Setup |
| `clients` | `list` (j), `migrated`: the client list from before the registry | queue, Setup |
| `client_map` | `format` (n), `at` (t): which form of the client map Setup wrote last, `MAP_FORMAT` in `setup_token.js`. Missing or lower: Setup asks for Save clients | Setup |

Secrets in Splunk's password store:

| Realm | User name | Used by |
|---|---|---|
| `aeth_ai` | `openai anthropic kimi glm custom` | `aethai` |
| `aeth_ticket` | `jira`, `webhook`, `webhook_url`, or the id of a described system | aethticket |
| `aeth_osint` | `abuseipdb greynoise virustotal shodan`, `hudsonrock` | `aethenrich`, `aethhudson` |
| `aeternae_threat_hunting` | `okta_token` | `bin/aeth_okta.py` |

Keys of the first three realms are copied to `local/aeth_keys.sealed` whenever a command that needs a key runs for a caller who can read the whole
password store (`sync_sealed()`). The file is encrypted and signed with keys derived from the server's `splunk.secret`. A command run by an analyst
takes the key from there: the analyst uses it and never sees it.

```text
 local/aeth_keys.sealed  (base64 of)
 +--------+---------+----------------------------------------------+----------------------+
 | "AEK1" | nonce   | ciphertext of the JSON text                  | tag                  |
 | 4 byte | 16 byte | {"keys": {"<realm>\n<user>": key}, "at": t}  | HMAC-SHA256, 32 byte |
 +--------+---------+----------------------------------------------+----------------------+
```


### 4.10 Client

```text
+------------------------------------------------------------------------------------------+
| CLIENT    collection aeth_clients                                                        |
| _key = client id                                                                         |
+-------------------+----+--------+--------------------------------------------------------+
| field             | ty | writer | meaning                                                |
+===================+====+========+========================================================+
| name              | s  | setup  | display name, 60 characters                            |
| mode              | s  | setup  | local or federated                                     |
| indexes           | l  | setup  | index patterns; * is a wildcard                        |
| hosts sourcetypes | l  | setup  | optional patterns; empty means any                     |
| servers           |    |        |                                                        |
| enabled           | b  | setup  | 0: its data stays its own, and the queue opens no      |
|                   |    |        | alerts for it                                          |
| removed           | s  | setup  | epoch time: a tombstone. The record is never deleted,  |
|                   |    |        | the id never reused                                    |
| roles             | l  | setup  | Splunk roles that work this client                     |
| evidence_index    | s  | setup  | index for this client's evidence and audit events;     |
|                   |    |        | empty: aeth_audit                                      |
| macro macro_def   | s  | setup  | the client's search macro aeth_c_<id> and what was     |
|                   |    |        | written into it                                        |
| jira_project      | s  | setup  | project key for its tickets; empty: the site's         |
| domains           | l  | setup  | domains watched for it at Hudson Rock                  |
| ai_max_per_run    | n  | setup  | most alerts the AI takes from it in one burnout run    |
| created updated   | t  | setup  | times                                                  |
+-------------------+----+--------+--------------------------------------------------------+
```

```text
+------------------------------------------------------------------------------------------+
| GROUP    collection aeth_groups                                                          |
| _key = group id                                                                          |
+---------+----+--------+------------------------------------------------------------------+
| field   | ty | writer | meaning                                                          |
+=========+====+========+==================================================================+
| name    | s  | setup  | shown in Setup > Users                                           |
| kind    | s  | setup  | soc: works every client. client: works the listed clients        |
| role    | s  | setup  | aeth_g_<id>: holding this Splunk role is being in the group      |
| clients | l  | setup  | client ids, for kind client                                      |
| may     | l  | setup  | work notes tickets tasks ai, for kind client                     |
+---------+----+--------+------------------------------------------------------------------+
```


### 4.11 Pack and pack rule

```text
+------------------------------------------------------------------------------------------+
| PACK    collection aeth_packs                                                            |
| _key = pack id                                                                           |
+---------------------+----+--------+------------------------------------------------------+
| field               | ty | writer | meaning                                              |
+=====================+====+========+======================================================+
| name version author | s  | setup  | from the pack file                                   |
| license homepage    |    |        |                                                      |
| description         | s  | setup  | 8000 characters                                      |
| installed_at        | s  | setup  | epoch time as text                                   |
| total live parked   | s  | setup  | numbers of detections, as text                       |
| sources             | j  | setup  | [{key, label, macro, find}, ...]                     |
| searches            | s  | setup  | number of AETHP searches                             |
| off                 | b  | setup  | 1: its searches are switched off                     |
+---------------------+----+--------+------------------------------------------------------+
```

```text
+------------------------------------------------------------------------------------------+
| PACK RULE    collection aeth_pack_rules                                                  |
| _key = pack:<pack id>:<detection id>                                                     |
+--------------------------+----+--------+-------------------------------------------------+
| field                    | ty | writer | meaning                                         |
+==========================+====+========+=================================================+
| rule_id pack pack_name   | s  | setup  | key once more, pack id, pack name               |
| title severity mitre     | s  | setup  | 200 characters; critical high medium low; list  |
| spl                      | s  | setup  | the search as it runs, source macro in front    |
| source                   | s  | setup  | key in the pack's sources                       |
| description              | s  | setup  | 8000 characters                                 |
| reference falsepositives | s  | setup  | 4000 characters each                            |
| author license           | s  | setup  | 200 characters each                             |
| state                    | s  | setup  | live or parked                                  |
| reason                   | s  | setup  | why it is parked                                |
+--------------------------+----+--------+-------------------------------------------------+
```


### 4.12 Optimizer

Every record has the fields `kind`, `at` and `doc`; `doc` is the content as JSON text.

```text
+-------------+----------+-----------------------------------------------------------------+
| _key        | kind     | doc                                                             |
+=============+==========+=================================================================+
| settings    | settings | {mode, ignored: {finding id: {by, at}}}                         |
| state       | state    | what the last check measured, and cover: what the fixes save    |
|             |          | together                                                        |
| findings    | findings | [finding, ...], section 3.7                                     |
| usual       | usual    | {hour, sources: {"[index, source type, host]": {hour:           |
|             |          | events}}}, 72 hours, 500 sources                                |
| lease       | lease    | {by, at}: who is checking right now                             |
| change:<id> | change   | {id, finding, title, at, by, auto, what, before, after,         |
|             |          | undone_at, undone_by, failed}                                   |
+-------------+----------+-----------------------------------------------------------------+
```

```text
 what[] of a change: one entry per setting that was written
 +---------------------+-------+---------+----------------------+--------+--------+-------+
 | endpoint            | app   | stanza  | key                  | kind   | before | after |
 | configs/conf-inputs | <app> | <input> | disabled, blacklist, | off or | old    | new   |
 |                     |       |         | blacklist1..9        | filter | value  | value |
 +---------------------+-------+---------+----------------------+--------+--------+-------+
```


### 4.13 Audit event and evidence event

Both are JSON objects, one per line, in the index `aeth_audit` or in the client's evidence index. The macro `aeth_audit_idx` covers all of
them. Time comes from the field `time`.

```text
+----------------------------+-------------------------------------------------------------+
| AUDIT   sourcetype         | meaning                                                     |
| aeth:audit                 |                                                             |
+============================+=============================================================+
| time                       | epoch seconds                                               |
| action                     | what happened, table below                                  |
| actor                      | aeth_queue, aeth_optimize, a user name,                     |
|                            | ai:<provider>/<model>, ai:swarm                             |
| alert_id                   | the alert, when there is one                                |
| rule severity entity hits  | queue events                                                |
| sid client client_id       |                                                             |
| held_s                     | queue events of held rows: seconds they waited to be filed  |
| change                     | page: the fields that changed. ticket: the ticket fields    |
| via                        | outbox: written later by the system for a caller who may    |
|                            | not write to an index                                       |
| others                     | depend on the action, for example ticket_id, verdict,       |
|                            | tune_id, job_id, title                                      |
+----------------------------+-------------------------------------------------------------+
```

| source | action |
|---|---|
| `aeth_queue` | `created`, `updated` |
| `aeth_triage` | `note`, `status`, `severity`, `assign`, `update` |
| `aeth_ticket` | `ticket_create`, `ticket_comment`, `ticket_close`, `ticket_sync`, `ticket_setup` |
| `aeth_ai` | `ai_ask`, `ai_triage`, `ai_chat_<do>`, `swarm_job_done` |
| `aeth` | `restore`, `purge`, `optimizer_apply`, `optimizer_undo`, `optimizer_mode`, `created` (notices of the Optimizer), `detections_installed` (`build`, `sha256`, `taken_from`) |

```text
+---------------------------+--------------------------------------------------------------+
| EVIDENCE   sourcetype     | meaning                                                      |
| aeth:evidence             |                                                              |
+===========================+==============================================================+
| time                      | _time of the result row, else the time of the run            |
| alert_id rule sid client  | whose evidence it is                                         |
| client_id                 |                                                              |
| result                    | the result row as an object: every field that does not begin |
|                           | with _ (but _raw), without aeth_spl                          |
+---------------------------+--------------------------------------------------------------+
```

At most 200 rows per alert and run are written as evidence; `hits` on the alert is the true count.

A caller who may not write to an index leaves the audit event in `aeth_audit_outbox` as `{t, ev, src}` (`audit()` in `bin/aeth_access.py`). `drain()` moves it
within five minutes. It trusts nothing in the record: index and source type are fixed, the source must be one of `OUTBOX_SOURCES`, and text that
is no JSON object is wrapped as `{"raw": ...}`. After 5 failed tries an event is dropped.


### 4.14 Detection pack file (.aethpack.json)

```text
 { "aeth_pack": 1,                       header
   "id", "name", "version", "license",   header, required
   "author", "homepage", "description",  header, optional
   "sources":    { "<key>": { "label", "uses" | "find" } },
   "detections": [ { "id", "title", "severity", "search",            required
                     "source", "mitre", "description", "reference",
                     "falsepositives", "author", "license",          optional
                     "tests": [ { "name", "expect", "event" } ] } ] }
```

| Field | Rule | Else |
|---|---|---|
| `aeth_pack` | the number 1 | file refused |
| `id` | `^[a-z][a-z0-9_]{2,30}$`; part of every rule id, never change it | file refused |
| `name` | letters, digits, space and `_ . , ( ) & + -`; 3..80 characters | file refused |
| `version` | `^[0-9A-Za-z][0-9A-Za-z._-]{0,30}$` | file refused |
| `license` | any text, not empty | file refused |
| `sources.<key>` | key `^[a-z][a-z0-9_]{1,40}$` | file refused |
| `sources.<key>.uses` | a source macro of the app: `aeth_ls_...` or `aeth_escu_src_...` | file refused |
| `sources.<key>.find` | 3..400 characters, no pipe, backtick or square bracket; becomes the macro `aeth_pk_<id>_<key>` = `index=* (<find>)` | file refused |
| `detections` | 1..2000 entries | file refused |
| `detections[].id` | `^[A-Za-z0-9][A-Za-z0-9_.-]{1,80}$`, once in the file | parked, not stored |
| `detections[].title` | 3..200 characters | parked |
| `detections[].severity` | critical high medium low | parked, not stored |
| `detections[].mitre` | list or text of T1234 or T1234.567 | parked |
| `detections[].source` | a key of sources; then the search is only what follows the source | parked |
| `detections[].search` | 3..20000 characters; brackets and quotes balance; only commands of the list below; without a source it starts with `index=`, a macro, a round bracket or a pipe | parked |
| `detections[].tests` | 1..12 of `{name, expect, event}`, expect is true or false, event an object; not with a search that starts with a pipe | parked |

Refused wherever they stand behind a pipe, inside quotes too (`WRITES` in `static/aeth_packs.js` and `pipeline/aeth_pipeline/packs.py`): `delete outputlookup outputcsv collect mcollect
meventcollect tscollect sendemail sendalert script run runshellscript dbxquery rest map loadjob`. Allowed at all (`READS`, the same list in `aeth_packs.js`, `packs.py` and
`pipeline/tools/browser_validate.js`):

```text
search where eval stats eventstats streamstats timechart chart table fields head tail sort dedup rename rex regex
spath top rare lookup inputlookup tstats mstats metadata fieldsummary bin bucket transaction mvexpand mvcombine makemv
fillnull filldown convert iplocation makeresults join append appendcols appendpipe union foreach addtotals
addcoltotals datamodel from eventcount replace reverse xmlkv xpath extract kv multikv strcat format return cluster
rangemap untable xyseries nomv fieldformat typer tags highlight uniq accum autoregress delta trendline predict
anomalies anomalousvalue anomalydetection outlier associate multisearch correlate contingency erex addinfo gauge
geostats timewrap selfjoin set diff fromjson tojson
```

`strange()` finds the words that stand where a command stands and are not in `READS`, read as Splunk reads: a pipe or bracket inside double quotes or behind a backslash is text, an
apostrophe holds nothing, a comment is nothing. Before a search is tried, `parsedProblem()` holds the answer of Splunk's parser against the same list: there every macro and every saved
search is written out. No list of commands in the answer: not tried.

The install then tries each detection on this Splunk (`checkOne()`, `testOne()`): it must parse, find nothing in one second of 1970, find at most 10
results in 24 hours, and match exactly the test events marked `true`. The search made from a test is read the same way first. What fails is parked with the reason. A file may be 8 MB at most.


### 4.15 Ticket system description

The shipped ones are in `static/aeth_ticket_systems.json`; a site's own are in `aeth_settings/ticket_systems`. Same id: the site's wins. `valid_system()` in
`bin/aeth_ticket.py` checks both. A bad description is left out.

```text
 { "id": "mydesk", "label": "My desk", "note": "shown in Setup", "secret": "API token",
   "fields":   [ { "k": "url", "label": "Address", "placeholder", "default", "required" } ],
   "auth":     { "type": "bearer" | "basic" | "header" | "none", "user", "password",
                 "name", "value" },
   "headers":  { "<name>": "<fixed value>" },
   "priority": { "critical", "high", "medium", "low" },
   "create":   { "method", "url", "body", "id", "ref", "link" | "link_from" },
   "comment":  { "method", "url", "body" },
   "status":   { "method", "url", "value" },
   "test":     { "method", "url" } }
```

| Part | Rule |
|---|---|
| `id` | `^[a-z][a-z0-9_]{1,30}$`; not local, jira, webhook, email |
| `fields[].k` | `^[a-z][a-z0-9_]{0,30}$`; one of them is `url`. Stored as `sys_<id>_<k>` |
| `auth basic` | user and password are templates; password is `{secret}` unless given |
| `auth header` | name of the header; value is `{secret}` unless given |
| `headers` | not Authorization, Host, Content-Type, Content-Length; 200 characters |
| `method` | GET POST PUT PATCH |
| `url of a request` | must begin with `{url}/`; 500 characters |
| `create.id` | dotted path to the ticket number in the answer, or `$text` |
| `create.ref` | dotted path to the id later requests need |
| `create.link` | page of the ticket, begins with `{url}/`; or `link_from`: path in the answer |
| `status.value` | dotted path to the status |

Placeholders: every field, `{secret}`, and per request `{summary}` (250 characters), `{description}`, `{severity}`, `{priority}`, `{alert_id}`, `{text}`, `{id}`, `{ref}`. In
a body, a string that is one placeholder keeps the value's type. In an address every value but `{url}` is percent-encoded (`fill()`), so a ticket
number that came from the other system cannot change where a request goes.

---

[Contents](README.md) | [Back: 3. The command set](07-the-command-set.md) | [Next: 5. The gate](09-the-gate.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
