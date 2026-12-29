[Contents](README.md) | [Back: 2. Execution model](06-execution-model.md) | [Next: 4. Data layouts](08-data-layouts.md)

## 3. The command set

Twelve search commands (`default/commands.conf`) and one alert action (`default/alert_actions.conf`). Ten are generating commands: put them first, after
a pipe. `aethenrich` and `aethmine` are streaming commands: they work on the rows that reach them.

| Mnemonic | Script | Kind | In one line |
|---|---|---|---|
| `aethq` | `aeth_q.py` | generating | read a queue collection as the caller may see it |
| `aethmine` | `aeth_mine.py` | streaming | keep the rows of alerts the caller may see |
| `aethenrich` | `aethenrich.py` | streaming | look up addresses, domains and hashes |
| `aethticket` | `aeth_ticket.py` | generating | open, comment, close and refresh tickets |
| `aethai` | `aeth_ai.py` | generating | ask, triage, work tasks, apply a confirmed change |
| `aethhudson` | `aeth_hudson.py` | generating | fetch stolen credentials from Hudson Rock |
| `aethoptimize` | `aeth_optimize.py` | generating | find and stop noise |
| `aethdata` | `aeth_data.py` | generating | install the test data |
| `aethbackup` | `aeth_backup.py` | generating | back up, restore and purge the queue |
| `aethreplay` | `aeth_replay.py` | generating | run detections before and after a change |
| `aethbrand` | `aeth_brand.py` | generating | check the licence, the notices and the brand files |
| `aeth_queue` | `aeth_queue.py` | alert action | turn result rows into alerts |
| `aethdetections` | `aeth_detections.py` | generating | say whether the detections are installed, fetch and install them |


### 3.1 aethq: read a queue collection as the caller may see it

**Encoding**

```text
+----------+-------------------------------------------------------------------------------+
| aethq    | collection=                                                                   |
| mnemonic | required                                                                      |
+----------+-------------------------------------------------------------------------------+
|          | aeth_alerts aeth_jobs aeth_client_rules aeth_suppress aeth_tuning             |
+----------+-------------------------------------------------------------------------------+
```

**Operands**

| Operand | Type | Default | Limit and meaning |
|---|---|---|---|
| `collection` | word | none | one of the five collections. The first three are narrowed by `client_id` (`BY_CLIENT`), the last two by policy scope (`BY_POLICY`) |

**Privilege.** Every role. SOC and SYSTEM get every row, CLIENT the rows of their clients, NOBODY no rows.

**Operation**

```text
who  = GET /services/aeth/gate?op=whoami            # None when there is no gate
sc   = who ? {all, ids} of the gate : caller_scope()
if sc works no client: return no rows
data = kv(service, who)[collection]                 # CLIENT with a gate: through the gate
for page in data, 5000 records, sorted by _key:
    keep a record if visible(collection, sc)(record)
emit each record with the fields_list of the lookup of the same name (transforms.conf)
```

**State changed.** None.

**Result.** One row per record. The columns are the `fields_list` of the lookup with the collection's name, so a dashboard sees what
`| inputlookup` would give. Lists and objects come as JSON text; a missing field comes as an empty text.

**Exceptions.** Those of section 1.8. While the KV store does not answer the command asks again for 50 seconds; then the search ends with the error
`Splunk's KV store cannot be read right now: it is still starting, or it does not answer. Wait a minute and try again.` A caller without a client gets an empty result, not an error.

**Example**

```spl
| aethq collection=aeth_alerts | search status IN (new, triage)
| stats count by client, severity
```

Dashboards use the macro form `` | `aeth_my_alerts` ``, which is `aethq collection=aeth_alerts`.


### 3.2 aethmine: keep the rows of alerts the caller may see

**Encoding**

```text
+----------+-------------------------------------------------------------------------------+
| aethmine | fields=                                                                       |
| mnemonic | default ""                                                                    |
+----------+-------------------------------------------------------------------------------+
|          | list of alert fields, separated by commas or spaces; each name                |
|          | ^[A-Za-z][A-Za-z0-9_]{0,60}$                                                  |
+----------+-------------------------------------------------------------------------------+
```

**Operands**

| Operand | Type | Default | Limit and meaning |
|---|---|---|---|
| `fields` | list | `""` | alert fields to copy onto each row. `client_id` and `client` are always copied. A name of another form, a repeat and `alert_id` are left out without a word |

**Privilege.** Every role; the rows are narrowed.

**Operation**

```text
first call: load {alert_id: alert} of every alert the caller may see     # as aethq does
for each row:
    a = alerts[row.alert_id]
    if a is missing:
        if caller works every client: fill the fields with "" and keep the row
        else: drop the row
    else: copy client_id, client and the wanted fields from a; keep the row
```

The command declares `alert_id` as a required field. Without the declaration Splunk would hand it only the fields that later commands
use, and a search that ends in `stats count` would arrive without the id.

**State changed.** None.

**Result.** The incoming rows, some dropped, with the extra columns.

**Exceptions.** Those of section 1.8, and the error of `aethq` when the KV store does not answer.

**Example**

```spl
`aeth_audit_idx` sourcetype=aeth:audit action=created | aethmine fields="mitre"
| stats count by client, severity
```

The severity counted here is the one at opening, from the event. With `severity` in `fields` it would be replaced by the one the alert has today.


### 3.3 aethenrich: look up addresses, domains and hashes

**Encoding**

```text
+------------+--------------+-------------------------+------------------------------------+
| aethenrich | field=       | type=                   | limit=                             |
| mnemonic   | required     | default auto            | default 25                         |
+------------+--------------+-------------------------+------------------------------------+
|            | <field name> | auto ip domain hash url | 1..200                             |
+------------+--------------+-------------------------+------------------------------------+
| providers=                                                                               |
| default: all four                                                                        |
+------------------------------------------------------------------------------------------+
| abuseipdb,greynoise,virustotal,shodan  (list; unknown names are ignored)                 |
+------------------------------------------------------------------------------------------+
```

**Operands**

| Operand | Type | Default | Limit and meaning |
|---|---|---|---|
| `field` | field name | none | the field whose value is looked up |
| `type` | word | `auto` | `auto` works the kind out from the value. Any other word is a demand: a value of another kind is not looked up |
| `providers` | list | all four | asked in the order given |
| `limit` | number | 25 | most different values that cause an outside call in one search. Values from the cache do not count |

**Privilege.** Every role. The keys come from `aeth_access.secrets()`: from Splunk's password store for a caller who may read it, else from
the sealed copy, and only for a caller who works at least one client. GreyNoise also answers without a key.

**Operation**

```text
kind = ip | private | hash | domain | ""       # kind_of(); private: any non-global address
if kind is "" or private: add osint_kind and go on  # nothing leaves this machine
for provider in providers:
    skip if the provider does not take this kind    # hash, domain: virustotal only
    skip if there is no key and the provider needs one
    c = cache["<provider>|<value>"] younger than 86400 s
    if no c: stop at limit; stop a provider that answered 429 for the rest of the search
             c = GET https://<provider>/... (timeout 20 s, no redirect); write the cache
    add the fields of c, each with the prefix osint_
```

| Provider | Kinds | Address | Fields added |
|---|---|---|---|
| `abuseipdb` | ip | `api.abuseipdb.com` | `osint_abuseipdb_score`, `_reports`, `_usage`, `_isp`, `_tor` |
| `greynoise` | ip | `api.greynoise.io` | `osint_greynoise_class`, `_name`, `_noise`, `_riot`, `_last_seen` |
| `virustotal` | ip, hash, domain | `www.virustotal.com` | `osint_vt_malicious`, `_suspicious`, `_reputation`, `_name`, `_tags`, `_note` |
| `shodan` | ip | `api.shodan.io` | `osint_shodan_ports`, `_org`, `_os`, `_vulns`, `_note` |

**State changed.** `aeth_enrich_cache` (one record per provider and value). Network: the four addresses above, https only.

**Result.** The incoming rows with the `osint_*` fields, `osint_kind` (`ip`, `private`, `hash`, `domain`, `url`, `unknown`) and, when
something failed, `osint_errors`.

**Exceptions** (texts in `osint_errors`, joined with `; `)

| Message | Cause |
|---|---|
| `<provider>: rate limit reached` | the provider answered HTTP 429 earlier in this search |
| `<provider>: limit reached` | more new values than `limit` |
| `<provider>: not looked up, Splunk's store cannot be read right now (wait a minute after a start)` | the cache could not be read, so no paid lookup is made |
| `<provider>: HTTPError HTTP <n>` | the provider refused the request, for example 401 for a wrong key |
| `<provider>: <Type>` | no connection, a timeout, an answer that is not JSON |

**Example**

```spl
`aeth_ls_webserver` status=404 | stats count by clientip | sort - count | head 10
| aethenrich field=clientip providers="abuseipdb,greynoise" limit=10
```


### 3.4 aethticket: open, comment, close and refresh tickets

**Encoding**

```text
+------------+---------------------+----------------------+--------------------------------+
| aethticket | action=             | alert_id=            | text=                          |
| mnemonic   | required            | default ""           | default ""                     |
+------------+---------------------+----------------------+--------------------------------+
|            | create comment      | AETH-yymmdd-XXXXXXXX | <text>; the first 6000         |
|            | close sync setup    |                      | characters are sent            |
+------------+---------------------+----------------------+--------------------------------+
```

**Opcodes**

| Opcode | Operands used | Does |
|---|---|---|
| `create` | `alert_id` | opens a ticket for the alert, with its evidence, and moves the alert to `escalated`. An alert that has a ticket already is answered with that ticket |
| `comment` | `alert_id`, `text` | adds a comment to the alert's ticket |
| `close` | `alert_id`, `text` | adds the comment and finishes the ticket. Only for an alert whose status begins with `closed` |
| `sync` | `alert_id` | reads the ticket's status back onto the alert |
| `setup` | `text` (name of a new Jira space) | admin: Jira: checks the sign-in and creates the space if it is missing. Described system: runs its `test` request |

**Operands**

| Operand | Type | Default | Limit and meaning |
|---|---|---|---|
| `action` | word | none | the opcode |
| `alert_id` | text | `""` | the alert. Every opcode but `setup` needs it |
| `text` | text | `""` | `comment`, `close`: the comment. `setup`: the name of a new space, at most 80 characters, else `Aeternae SOC` |

**Privilege.** CLIENT needs `tickets`. The alert must belong to a client of the caller; if not, it is reported as not found. `setup` needs the
capability `admin_all_objects`.

**Operation**

```text
create:
    alert = read by alert_id, then again by _key; check may_work()
    if alert.ticket_id: return that ticket, ok = 1
    if alert.ticket_pending is younger than 120 s: error
    alert.ticket_pending = now; write
    evidence = the detection's search, 8 evidence events, 8 open alerts of the same client
    cfg.jira_project = the client's own project, when its record names one (Jira only)
    t = provider.create(alert, summary, description)  # and e-mail when email_to is set
    read the alert again; write ticket_* and status = "escalated"; remove ticket_pending
    add a note of kind "ticket"; audit ticket_create
    on any error: take ticket_pending back, raise
comment | close:
    provider = the system that opened the ticket, not today's setting
    provider.comment() | provider.close(); write ticket_status if it changed; audit
sync:
    write provider.status() if it changed; audit ticket_sync
```

| Provider | Class | Requests |
|---|---|---|
| `local` | `LocalProvider` | none: a record in `aeth_tickets` |
| `email` | `EmailProvider` | a local record, and a mail through Splunk's `sendemail` |
| `jira` | `JiraProvider` | `/rest/api/2/issue`, `.../comment`, `.../transitions`; `setup`: `/rest/api/3/myself`, `/rest/api/3/project` |
| `webhook` | `WebhookProvider` | `POST` of `{event, ticket_id, ...}` to the saved address |
| any other id | `GenericProvider` | the requests of its description, section 4.15 |

**State changed.** `aeth_alerts`, `aeth_notes`, `aeth_tickets` (local and e-mail), `aeth_settings/ticketing` (only `setup`, when Jira names another
issue type), the audit trail (`ticket_create`, `ticket_comment`, `ticket_close`, `ticket_sync`, `ticket_setup`). Network: the ticket system.
Redirects are never followed, because the request carries the credential.

**Result.** One row.

| Field | Meaning |
|---|---|
| `ok`, `error` | `1`, or `0` with the reason |
| `ticket_id`, `ticket_url`, `ticket_system`, `ticket_status` | the ticket |
| `email` | empty, `sent to ...` or `failed: ...` |
| `project`, `project_from`, `ticket_project` | Jira: the project, and whether it is the `client`'s or the `site`'s |
| `space`, `created`, `account`, `issue_types`, `issue_type`, `space_url` | `setup` with Jira |
| `label`, `checked`, `note` | `setup` with a described system |

**Exceptions**

| Message | Cause |
|---|---|
| `alert <id> not found` | no such alert, or it belongs to a client the caller does not work |
| `client users may not open or update tickets here (Setup > Access)` | CLIENT without `tickets` |
| `you are not assigned to a client: ask your Splunk admin (Setup > Access)` | the ticket system needs a key and the caller works no client |
| `a ticket is being created for this alert right now; try again in a minute` | `ticket_pending` is younger than 120 seconds |
| `this alert has no ticket yet` | `comment`, `close` or `sync` before `create` |
| `nothing to send: the comment is empty` | `comment` or `close` without `text` |
| `this alert is not closed, so its ticket stays open` | `close` on an open alert |
| `the ticket destination was changed and its token was not saved with it: ...` | `token_dest` does not match the system and address (`paired()`) |
| `the address must start with https:// (got ...)` | the saved address is not https (http is allowed only to this machine) |
| `cannot reach <host>: <reason>` | no connection |
| `Jira refused to <step> (HTTP <n>): <detail>` | Jira's own error text, with credentials cut out |
| `the comment was added, but Jira offers no step from "<status>" to a finished status; close <id> in Jira` | the workflow has no such step for this account |
| `<system> is not set up: fill in <fields> on the Setup page` | a required field of a described system is empty |
| `<system> answered without a ticket number` | the answer has nothing at the path `create.id` |
| `no email address is set: ...`, `not an email address: ...` | the `email_to` setting |
| `this client's Jira project key is not a valid key; nothing was sent` | the client record. No ticket is made, so it cannot land in the site's project |
| `the ticket action completed but the alert could not be reread; check the ticket before retrying` | the alert was removed meanwhile |
| `only an admin can set up ticketing` | `setup` without the capability |
| `ticket action failed: <Type>` | anything else; the detail is in the log of the command |

**Example**

```spl
| aethticket action=create alert_id="AETH-261220-4BA61D07"
| aethticket action=close alert_id="AETH-261220-4BA61D07"
    text="Alert closed as benign: our own scanner"
```


### 3.5 aethai: ask, triage, work tasks, apply a confirmed change

**Encoding**

```text
+----------+-----------------------------------------------+-------------------------------+
| aethai   | action=                                       | prompt=                       |
| mnemonic | required                                      | default ""                    |
+----------+-----------------------------------------------+-------------------------------+
|          | ask models test triage souls apply work       | ask: 6000 characters are      |
|          | profile drain keys                            | used; apply: 2000             |
+----------+----------------------+------------------------+-------+---------+-------------+
| alert_id=                       | provider=                      | limit=  | mode=       |
| default ""                      | default: the saved one         | default | default ""  |
|                                 |                                | 0       |             |
+---------------------------------+--------------------------------+---------+-------------+
| one id; triage: list of 25 at   | openai anthropic kimi glm      | 0..50   | recommend   |
| most                            | custom                         |         | act         |
+------------------+------------+-+------------------+-------------+---------+-------------+
| soul=            | takeover=  | daybreak=          | do=                                 |
| default ""       | default "" | default ""         | default ""                          |
+------------------+------------+--------------------+-------------------------------------+
| <soul id> custom | 1          | on off (test only) | 14 sub-opcodes, below               |
+------------+-----+------------+----+------------+--+-------------------------------------+
| rule_id=   | entity=               | scope=     | conditions=                            |
| default "" | default ""            | default "" | default ""                             |
+------------+-----------------------+------------+----------------------------------------+
| <rule id>  | <entity of the alert> | client all | URL-encoded JSON list                  |
+------------+-----------------------+------------+----------------------------------------+
| part=      |
| default "" |
+------------+
| board      |
+------------+
```

**Opcodes**

| Opcode | Operands used | Does |
|---|---|---|
| `ask` | `prompt`, `alert_id`, `soul`, `takeover` | answers a question. The model may search Splunk, look up the web and propose changes. `takeover=1` carries out what the limits allow |
| `triage` | `alert_id`, `mode` | judges the named alerts. Without `alert_id` it is one burnout shift over untouched alerts |
| `work` | `limit` | the swarm: works tasks of the job board whose owner is `ai`; 1 task when `limit` is 0 |
| `apply` | `do` and its operands, `prompt` | carries out one change that a person confirmed. No model call |
| `souls` | none | lists the profiles that can answer |
| `models` | `provider` | lists the models the saved key can use |
| `test` | `provider`, `daybreak`, `part` | one small question: do key and model answer? `part=board` asks the model of the job board |
| `profile` | `prompt` (prefix of the job id), `limit` | answers field-mapping jobs from `lookups/aeth_profile_jobs.json`; 20 jobs when `limit` is 0 |
| `drain` | none | moves audit events from the outbox to the index |
| `keys` | none | for Setup: which saved keys analysts can use. Never a key |

**Sub-opcodes of `apply`** (`do=`)

| do | Needs | Writes |
|---|---|---|
| `note` | `alert_id`, `prompt` | a note |
| `assign_me` | `alert_id` | `owner`; `new` becomes `triage`; a note |
| `close_tp`, `close_fp`, `close_benign` | `alert_id`, `prompt` | `status`, `closed_at`, `owner` if empty; a note; closes the ticket |
| `reopen` | `alert_id` | `status = triage`; a note |
| `escalate` | `alert_id` | runs `aethticket action=create`; a note when `prompt` is given |
| `rule_off` | `rule_id`, `prompt`, `scope` | `aeth_client_rules` (one client) or `aeth_rule_state` (all) |
| `rule_on` | `rule_id`, `scope` | deletes that record; says so when the other switch still holds the rule off |
| `mute` | `rule_id`, `entity`, `prompt`, `scope` | `aeth_suppress`, for 30 days |
| `tune` | `rule_id`, `conditions`, `prompt`, `scope` | `aeth_tuning`; no end, or 30 days when the AI acted on its own |
| `job` | `prompt`; `alert_id` optional | `aeth_jobs`, owner = the caller |
| `swarm` | `prompt`; `alert_id` optional | `aeth_jobs`, owner = `ai` |
| `clear` |  | refused here: a list goes through `action=triage` |

**Operands**

| Operand | Type | Default | Limit and meaning |
|---|---|---|---|
| `action` | word | none | the opcode |
| `prompt` | text | `""` | the question, the reason, or the task (its first line is the title). A line break travels as ` \u23ce ` |
| `alert_id` | text or list | `""` | the alert the call is about. For `rule_off`, `rule_on`, `mute` and `tune` it also says which client the change is for |
| `provider` | word | saved provider | `openai`, `anthropic`, `kimi`, `glm`, `custom` |
| `limit` | number | 0 | 0 means the opcode's own default. `triage` without a list: `max_per_run` |
| `mode` | word | `""` | only with `alert_id`. Anything but `act` counts as `recommend` |
| `scope` | word | `""` | empty: `client` when the SOC has clients or the alert has one, else `all` |
| `conditions` | JSON, URL-encoded | `""` | 1 to 6 objects `{field, value}`; a value has 3 to 300 characters, at least 3 of them no wildcard; at least 8 literal characters in all (`check_conditions()`) |
| `part` | word | `""` | `test` only. `board`: provider and model as the job board and burnout mode use them (`board_settings()`) |
| `soul` | word | `""` | `analyst`, `triage_analyst`, `threat_hunter`, `malware_analyst`, `debug_engineer` or `custom`. An unknown name falls back to `analyst` |

**Privilege.** CLIENT needs `ai`; alerts of other clients are not found. `apply` with `rule_off`, `rule_on`, `mute` or `tune` needs a caller who works
every client. `keys` needs the capabilities `list_storage_passwords` and `admin_all_objects`. `drain` works only for a caller who may read
the outbox: admin and the scheduler.

**Operation: `ask`**

```text
kv, cfg, client = _setup()                      # settings record "ai", key from secrets()
                                                # work, burnout, test part=board: board_settings(cfg)
system = BASE_RULES + soul text                 # BASE_RULES cannot be replaced by a soul
user   = prompt + <data> alert, rule, 6 evidence rows, notes, history </data>
loop, 6 turns at most, 12 tool calls in all:
    splunk_search   -> check_spl(), let Splunk expand the macros, check the expanded text,
                       run it: 30 rows, 40 s, default -24h..now
    web_search      -> the provider's own search (openai, anthropic)
    propose_action  -> check, keep as a proposal; nothing is changed
answer = final text; proposals go back to the page, which shows a button for each
if takeover = 1 and burnout is on and its mode is act:
    apply proposals; held back: rules, mutes, high or critical closings, changes for all
audit ai_ask
```

**Operation: `triage`**

```text
todo = the listed open alerts (25 at most)
     | burnout: fair_pick(alerts new or triage, no owner, not judged yet; limit max_per_run)
for alert in todo:
    verdict = model as triage_analyst, 5 turns; the answer must be one JSON object
    read the alert again                        # it may have changed meanwhile
    action = decide(alert, verdict, cfg)        # note | close_fp | close_benign | escalate
    status, owner or severity changed since: action = note
    write ai_verdict, ai_confidence, ai_at, ai_by, status; add a note of kind "ai"
    escalate and no ticket yet: run_action("create") of aeth_ticket.py; add a note
    audit ai_triage
    a provider error ends the run
```

| `decide()` returns | When |
|---|---|
| `note` | mode is not `act`; or nothing below applies |
| `close_fp`, `close_benign` | verdict false positive or benign, confidence at or above `min_confidence` (50 to 100, default 85), alert severity in `close_levels` (only `low`, `medium` count), suggested severity not above medium |
| `escalate` | verdict true positive, or the alert or the suggested severity is high or critical |

**Operation: `work`**

```text
burnout on: post up to 3 tasks for open high and critical alerts that have none
tasks "doing" with no update for 1800 s: back to todo, owner ai-failed
tasks of burnout mode whose alert was closed: done
no model chosen: stop here with an error        # no task is touched
tasks with owner ai-failed whose failed_with is another model: owner = ai
first waiting task has waits_for = this model and retry_at still ahead: stop, status "waiting"
for task in the oldest tasks with owner ai and status todo, limit or 1:
    status = doing
    a client's task may search that client's indexes only (task_search())
    team = the agents the task names, 3 at most, else:
           with an alert: triage_analyst, threat_hunter, malware_analyst
           without:       threat_hunter, debug_engineer
    each member: 5 turns, sees what the others found, writes a line to aeth_job_log
                 its model declines: a line of kind "declined", the next member goes on
    all declined: an error of the task
    summary by the team lead; status = done, result = summary, model = provider/model
                 its model declines: result says so, the findings stay in the conversation
    note on the alert
    the provider failed (AiUnavailable): _wait_for(): status = todo, owner = ai, tries + 1,
                 retry_at, waits_for, wait_reason; one line of kind "wait" for each reason;
                 at the 10th try owner = ai-failed; the run ends
    any other error: status = todo, owner = ai-failed, failed_with = provider/model
```

**What a model-written search may hold.** `check_commands()` takes a search only if every command, subsearches included, is on the list
`ALLOWED_COMMANDS`. Comments are refused, and so is any text that names stored passwords or tokens. The check runs twice: on the text
of the model and on the text after Splunk has expanded the macros (`expanded_search()`). That second text is put together from the field `commands` of Splunk's answer to
`search/parser`, which holds every command of the pipeline under its own name, subsearches included. The field `normalizedSearch` of the same answer is not used: it
names Splunk's inner commands (`litsearch`, `prehead`, `presort`, `prededup`, `pretransaction`, `mlitsearch`) and leaves out later commands such as `collect`. A caller who works some clients only, and a task of one client, may not name the
queue collections or the shared audit index.

**State changed.** `aeth_alerts`, `aeth_notes`, `aeth_jobs`, `aeth_job_log`, `aeth_tuning`, `aeth_suppress`, `aeth_client_rules`, `aeth_rule_state`,
`aeth_tickets` (through the ticket code), the audit trail (`ai_ask`, `ai_triage`, `ai_chat_<do>`, `swarm_job_done`). `drain` empties
`aeth_audit_outbox`. Network: the provider's address, https only (http only to this machine).

| Provider | Address | Endpoints |
|---|---|---|
| `openai` | `https://api.openai.com/v1` | `/chat/completions`; `/responses` with tools or Daybreak; `/models` |
| `anthropic` | `https://api.anthropic.com/v1` | `/messages`, `/models` |
| `kimi` | `https://api.moonshot.ai/v1` | `/chat/completions`, `/models` |
| `glm` | `https://api.z.ai/api/paas/v4` | `/chat/completions`, `/models` |
| `custom` | `base_custom` in the settings | `/chat/completions`, `/models`; works without a key |

**Result**

| Opcode | Rows | Fields besides `ok`, `error` |
|---|---|---|
| `ask` | 1 | `provider`, `model`, `soul`, `soul_name`, `answer`, `searches` (JSON), `actions` (JSON) |
| `triage` | 1 per alert | `alert_id`, `rule`, `verdict`, `confidence`, `did`, `ticket`, `summary` |
| `work` | 1 per task | `job_id`, `status` (`done`, `waiting`, `failed`), `team` |
| `apply`, `drain` | 1 | `did`: a sentence |
| `souls` | 1 per soul | `soul`, `soul_name`, `tools`, `is_default`, `web` |
| `models` | 1 | `provider`, `models` (multivalue), `model` |
| `test` | 1 | `provider`, `model`, `answer`, `seconds`, `daybreak`, `daybreak_applied` |
| `profile` | 1 per job | `job_id`, `answer` |
| `keys` | 1 per key | `realm`, `key_for`, `in_store`, `for_analysts` |

**Exceptions**

| Message | Cause |
|---|---|
| `AI assist is not set up yet: choose a provider and save a key on the Setup page` | no provider in the settings |
| `the AI settings could not be read: Splunk's store does not answer (<Type>). ...` | the KV store did not answer, which is not "not set up" |
| `AI assist: you are not assigned to a client: ...` | the caller works no client, so no key is handed out |
| `client users may not use the AI here (Setup > Access)` | CLIENT without `ai` |
| `no API key saved for <provider>: add it in Setup > AI assistant` | no key, and the provider is not `custom` |
| `no model chosen for <provider>: pick one in Setup > AI assistant. The tasks wait` | the model field is empty; `work` stops before it takes a task |
| `waiting for <provider>/<model>: <reason>` (`status = waiting`) | `work`: the provider failed a short while ago |
| `<provider> answered HTTP <n>: <detail>` | the provider's error, with credentials cut out |
| `OpenAI refused the Daybreak request (<code>): ...` | the access program is not open to this key or model |
| `type a question first` | `ask` without `prompt` |
| `refused: only read-only search commands are allowed here, not: ...` | inside a tool call; the model sees it and can correct itself |
| `no alert with that id` | unknown, or another client's |
| `that alert is already closed`, `that alert is not closed` | `close_*`, `reopen` |
| `needs your click: on its own the AI closes low and medium alerts only` | take-over tried to close a high alert |
| `exclusions, mutes and rule switches are changed by the SOC roles: ...` | CLIENT with a policy change |
| `that detection already has five active tunings for <who>; ...` | 5 for each client and 5 for all clients |
| `that exclusion is too broad: add another condition or a more exact value` | fewer than 8 literal characters |
| `burnout mode is off`, `nothing to triage` (in `did`, `ok = 1`) | not an error |
| `AI action failed: <Type>` | anything else; the detail is in the log of the command |

**Example**

```spl
| aethai action=ask soul="threat_hunter" prompt="Which hosts ran encoded PowerShell today?"
| aethai action=triage mode=recommend alert_id="AETH-261220-4BA61D07"
| aethai action=apply do=rule_off rule_id="sigma:<uuid>" scope=client
    alert_id="AETH-261220-4BA61D07" prompt="Our backup job, every night"
```


### 3.6 aethhudson: fetch stolen credentials from Hudson Rock

**Encoding**

```text
+------------+-----------------------------------------------------------------------------+
| aethhudson | action=                                                                     |
| mnemonic   | required                                                                    |
+------------+-----------------------------------------------------------------------------+
|            | pull test tickets                                                           |
+------------+-----------------------------------------------------------------------------+
```

**Opcodes**

| Opcode | Operands used | Does |
|---|---|---|
| `pull` | none | asks for new records of the watched domains, stores them, returns the new ones as rows. Does nothing until Hudson Rock is switched on |
| `test` | none | one request for the first 50 domains; stores nothing |
| `tickets` | none | opens tickets for up to 10 new Hudson Rock alerts, when *open a ticket automatically* is on. Scheduler only |

**Privilege.** The command reads the key straight from Splunk's password store, so `pull` and `test` need a caller who may read it: admin or the
scheduler. `tickets` returns nothing for anybody but `splunk-system-user`.

**Operation: `pull`**

```text
domains = the site's list + the domains of every client that is switched on   # watch_list()
batches = 50 domains each; every batch starts at the oldest mark of its domains
POST api.hudsonrock.com/json/v3/search-by-domain, oldest upload first,
     following nextCursor, 25 pages a batch at most
for each credential:
    drop the password; keep who, where, when          # flatten()
    skip it when its key is in aeth_hudson already
    client = by credential domain | e-mail domain | host in the address | default client
    store it; emit an alert row (aeth_rule, aeth_rule_id, aeth_severity, aeth_client, ...)
move the marks; save last_run, last_new, last_error, next_batch
```

**State changed.** `aeth_hudson` (key: 32 hex digits of a SHA-256 over record id, user and address), `aeth_settings/hudson`. Network:
`api.hudsonrock.com`. A password in the data is never stored, shown or logged: only `has_password` is kept.

**Result.** `pull`: one row per new credential, shaped for `aeth_queue`; the severity is high for an employee, medium for a third party, low for
a customer. `test`: `ok`, `records`, `credentials`, `more`, `domains`, `domain_count`, `client_count`, `requests_per_run`, `skipped`, `since`.
`tickets`: `alert_id`, `ticket_id`, `error`.

**Exceptions** (`test`: in `error`; `pull`: a warning on the job and in `last_error`)

| Message | Cause |
|---|---|
| `no Hudson Rock key saved: add it in Setup, section Keys, under Lookup keys` | no key `hudsonrock` in the realm `aeth_osint` |
| `no domains set: ...` | neither the site nor a client lists a domain |
| `Hudson Rock refused the key (HTTP <n>): ...` | 401 or 403. The run stops, the marks stay |
| `Hudson Rock rate limit reached; the next run will continue` | 429 |
| `Hudson Rock answered HTTP <n>` | any other error answer |
| `Hudson Rock settings could not be read` | `aeth_settings` did not answer |
| `Splunk's store did not give <what> (<Type>). ...` | the clients, the site's name or a stored credential could not be read. The run ends; the next one carries on where the last one stopped |

**Example**

```spl
| aethhudson action=test
```


### 3.7 aethoptimize: find and stop noise

**Encoding**

```text
+--------------+----------------------------+--------------------------+---------+---------+
| aethoptimize | action=                    | id=                      | value=  | span=   |
| mnemonic     | required                   | default ""               | default | default |
|              |                            |                          | ""      | 24      |
+--------------+----------------------------+--------------------------+---------+---------+
|              | status check apply undo    | ^[A-Za-z0-9_.:-]{1,120}$ | off     | 1..168  |
|              | ignore unignore mode watch |                          | tell    | hours   |
|              |                            |                          | fix     |         |
+--------------+----------------------------+--------------------------+---------+---------+
```

**Opcodes**

| Opcode | Operands used | Does |
|---|---|---|
| `status` | none | returns what the last check found. Measures nothing |
| `check` | `span` | measures the last `span` hours and stores the findings. In mode `fix` it then applies the safe fixes |
| `apply` | `id` (finding) | carries out the fix of one finding |
| `undo` | `id` (change or finding) | writes the old values back |
| `ignore`, `unignore` | `id` (finding) | leaves a finding alone, or brings it back |
| `mode` | `value` | `off`: no hourly look; `tell`: notices only (default); `fix`: applies the safe fixes by itself |
| `watch` | none | the hourly look: compares the last whole hour with the usual one |

**Operands**

| Operand | Type | Default | Limit and meaning |
|---|---|---|---|
| `action` | word | none | the opcode |
| `id` | text | `""` | needed by `apply`, `undo`, `ignore`, `unignore` |
| `value` | word | `""` | only `mode` reads it |
| `span` | number | 24 | hours, 1 to 168. Only `check` reads it |

**Privilege.** `status`: SOC. Every other opcode: a caller with `admin_all_objects`, or the scheduler.

**Operation**

```text
check:
    take the record "lease" (one check at a time; a lease older than 600 s is dead)
    measure(): counts from tstats, bytes from the licence log, search time from the
               scheduler's log, and a sample of the Windows logs (12 windows, 4 logs)
    find_all(): one function per kind of finding
    review(): changes in force against what the inputs say now
    save findings, state; drop changes undone more than 90 days ago; release the lease
    mode fix: fix_safe()
apply:
    read each input that the fix writes; pick a free filter place (blacklist1..9, blacklist)
    store the change with the old values, then write, reload the inputs, read them back
    a wrong value or an error: put everything back, raise
undo:
    a setting that still holds our value gets its old value back; any other is left alone
watch:
    counts of the last whole hour by index, source type and host
    flood:  >= 3000 events and >= 5 times the usual hour
    twice:  >= 2 past hours came in again at >= 80 percent
    licence on course for more than 80 percent: one notice
    3 notices a day at most, one per source and day; mode fix: fix_safe()
```

| Kind of finding | Function | Can carry a fix |
|---|---|---|
| `self_noise` | `self_noise()` | yes, marked safe: a filter on the Windows event log input |
| `busy_input` | `busy_input()` | for the apps in `KNOWN_APPS` that nobody uses: switches the input off |
| `repeat_program` | `repeat_program()` | a filter for exactly that program, parent and command line |
| `repeat_event` | `repeat_event()` | a filter for exactly that file and program |
| `idle_log` | `idle_log()` | no: told only |
| `search_load`, `alert_flood`, `licence`, `space` | functions of the same names | no: a link to the page that helps |

A filter is one value in a free `blacklist` place of a `WinEventLog://` input. `matches()` runs the very same expression over the sample to
count what it would remove. For logs that come from a forwarder the finding holds the lines to paste there (`manual`).

**State changed.** `aeth_optimizer`; for `apply` and `undo` the inputs of this Splunk (`configs/conf-inputs`, then a reload of the inputs);
for `watch` low alerts `engine:noise` in `aeth_alerts`; the audit trail (`optimizer_apply`, `optimizer_undo`, `optimizer_mode`, `created`).
No outside address.

**Result.** One row: `ok`, `error` and `result`, a JSON text that every opcode returns in the same shape.

```text
result = {
  "state":    { checked_at, checked_by, span_h, took_s, gb_day, quota_gb, events_day,
                starts_hour, search_at_once, search_slots, search_skipped_day, alerts_day,
                mode, sources[], problems[], can_change, checking: {by, at} | null,
                saved_mb_day, noise_mb_day },
  "findings": [ { id, kind, title, who, what, why, lose, keep, events_day, mb_day, share,
                  starts_hour, search_s_day, detections, sampled, fix, fix_why, link,
                  manual, status, change, found_at } ],
  "changes":  [ { id, finding, title, at, by, auto, what[], before, after,
                  undone_at, undone_by } ],
  "message":  "one sentence" }
```

**Exceptions**

| Message | Cause |
|---|---|
| `The Optimizer is for the SOC roles. Ask your Splunk admin (Setup > Access).` | caller is CLIENT or NOBODY |
| `Only a Splunk admin can do this. You can read what was found.` | any opcode but `status` without the capability |
| `Say which one: id= is missing or not an id.` | `id` is empty or has another form |
| `This finding is not there any more. Check again.` | `apply`, `ignore` |
| `This is done already.` | a change for this finding is in force |
| `All ten filter places of <input> are taken by now. Nothing was changed.` | `apply` |
| `Not done. <why> Everything is as it was before.` | a write failed and was put back |
| `There is no such change to take back.` | `undo` |
| `<who> has changed <setting> since, so that was left as it is.` | `undo` met a value that is neither the old nor ours |
| `The mode is off, tell or fix.` | `mode` with another `value` |
| `<Who> has been checking since <time>. The result shows here when it is done.` | another check holds the lease |
| `The Optimizer's store is not there yet. Restart Splunk once, then try again.` | the collection is missing after an upgrade |
| `The Optimizer failed: <Type>.` | anything else |

**Example**

```spl
| aethoptimize action=check span=24
| aethoptimize action=apply id="self.splunkd"
| aethoptimize action=undo id="self.splunkd"
```


### 3.8 aethdata: install the test data

**Encoding**

```text
+----------+-----------------------------+------------------------+---------+--------------+
| aethdata | action=                     | index=                 | limit=  | max_seconds= |
| mnemonic | required                    | default                | default | default 420  |
|          |                             | aeth_attackdata        | 0       |              |
+----------+-----------------------------+------------------------+---------+--------------+
|          | status start pause run      | ^aeth_[a-z0-9_]{1,60}$ | 0..5000 | 30..840      |
|          | mark_installed              |                        | files   |              |
+----------+-----------------------------+------------------------+---------+--------------+
```

**Opcodes**

| Opcode | Operands used | Does |
|---|---|---|
| `status` | `index` | the state of the install; changes nothing |
| `start` | `index`, `limit` | switches the install on. The scheduled search does the work |
| `pause` | `index` | switches it off; a running batch stops before its next file |
| `run` | `index`, `limit`, `max_seconds` | one batch of files |
| `mark_installed` | `index` | records that the data is there already |

**Operands**

| Operand | Type | Default | Limit and meaning |
|---|---|---|---|
| `action` | word | none | the opcode |
| `index` | text | `aeth_attackdata` | where the data goes. Each index has its own state record |
| `limit` | number | 0 | stop after this many files; 0 is all. For test runs |
| `max_seconds` | number | 420 | how long one batch may take |

**Privilege.** The Splunk permission of the command is admin. The command also checks for `admin_all_objects` or the scheduler.

**Operation: `run`**

```text
state = aeth_settings/attackdata (or attackdata:<index>); leave if it is off
leave if another batch holds the lease (900 s)              # for a batch on another search head
lock <folder of the index>.lock, by the operating system     # one batch at a time on this machine
    another batch has it: leave. It cannot be made: say so in the state, leave
read the state again; leave if one of the first two holds now
repeat until time, licence, disk, limit or the end of the list:
    delete raw files that Splunk has finished reading
    batch = next files of lookups/aeth_attack_manifest.csv: 25 files, 300 MB at most
            and inside the licence room: quota - max(quota / 5, 1 GB) - used today
    for file in batch:
        stop if somebody pressed Pause, or less than file + 2 GB is free
        download to $SPLUNK_HOME/var/spool/aeternae_attackdata/<index>/, compare the size
        write the note "unsure" beside it, hand it to Splunk as a oneshot input, once
        Splunk took it: the note says "taken". Refused, or no connection: failed, tried again later
        no answer from Splunk, and not in its list: marked unsure, never handed over again
        a file with a note from an earlier run is not handed over again; only "taken" counts as taken
        save the state (a Pause pressed meanwhile stays) before the next file
    files that failed are tried again, in 2 more rounds
```

The files are Splunk's `attack_data`. They come from two fixed hosts and only by a path of the shipped manifest; there is no operand for an
address.

**State changed.** The index (made if it is missing), the state record in `aeth_settings`, the spool folder. Network:
`media.githubusercontent.com`, `raw.githubusercontent.com`.

**Result.** One row: `ok`, `error`, `on`, `done`, `note`, `next`, `files`, `gb`, `total_files`, `total_gb`, `failed`, `unsure` (files of which Splunk did not
say whether it took them), `pending`, `last_error`, `index`,
`events`, `licence_used_gb`, `licence_gb`, `licence_room_gb`, `disk_free_gb`, `at`.

**Exceptions**

| Message | Cause |
|---|---|
| `only an admin can install the test data` | the caller lacks the capability |
| `the index must be one of this app's (aeth_...)` | `index` has another form |
| `index <name> already holds <n> events from an earlier install. ...` | `start` would index the data twice |
| `Splunk did not say whether index <name> already holds data, so nothing was started. Try again.` | the index could not be read |
| `the install state could not be read (<Type>)` | an unreadable state, or an answer that is not that record, is never taken for an empty one |
| `the install state could not be saved: Splunk's store does not answer. ...`, `the install state could not be saved (<Type>)` | a write is sent once and not repeated |
| `stopped: Splunk did not say how much of today's licence is used` (in `note`) | the licence pages did not answer |
| `<path>.lock could not be locked (<Type>), so no batch was started` (with `stopped: ` before it in `note`) | the lock file could not be made or locked |
| `another batch is running` (in `note` of the row that `run` returns) | the lock or the lease is held |
| `the test data command failed: <Type>` | anything else |

**Example**

```spl
| aethdata action=start limit=20
| aethdata action=status
```


### 3.9 aethbackup: back up, restore and purge the queue

**Encoding**

```text
+------------+------------------------+----------------------------+-----------------------+
| aethbackup | action=                | file=                      | collection=           |
| mnemonic   | required               | default ""                 | default ""            |
+------------+------------------------+----------------------------+-----------------------+
|            | run list restore purge | aeth-<date>-<time>.json.gz | aeth_<name>           |
+------------+------------------+-----+----------------------------+-----------------------+
| confirm=                      | days=                                                    |
| default ""                    | default 0                                                |
+-------------------------------+----------------------------------------------------------+
| the collection name once more | 0..100000; purge refuses less than 90                    |
+-------------------------------+----------------------------------------------------------+
```

**Opcodes**

| Opcode | Operands used | Does |
|---|---|---|
| `run` | none | writes every collection to one compressed file; the last 14 files are kept |
| `list` | none | one row per backup, newest first |
| `restore` | `file`, `collection`, `confirm` | writes the records of one collection back under their keys. Newer records stay; nothing is deleted |
| `purge` | `days` | writes a backup, then deletes alerts closed more than `days` ago, and their notes. One that cannot be deleted stays, and the others go on |

**Operands**

| Operand | Type | Default | Limit and meaning |
|---|---|---|---|
| `action` | word | none | the opcode |
| `file` | text | `""` | a name from `list`; must match `^aeth-\d{8}-\d{6}\.json\.gz$` |
| `collection` | text | `""` | must match `^aeth_[a-z0-9_]{1,60}$`, and not be one of the two that are skipped |
| `confirm` | text | `""` | must equal `collection` |
| `days` | number | 0 | 90 at least |

**Privilege.** Admin (Splunk permission and `admin_all_objects`), or the scheduler.

**Operation.** `run` reads each collection by key in pages of 2,000, drops `_user`, writes to a temporary file and swaps it in. `restore` writes 500
records at a time with `batch_save`. `purge` looks at `closed_at`; an alert without a readable time stays. It deletes the notes of an alert
page by page and the alert last. When it has deleted notes, it looks for new ones once more before that: a new one keeps its alert, while the older notes are gone. Only a note written after that look is left behind without its alert. An answer that is not a list of records ends a backup: a file without a collection would push out an older one that has it.

**State changed.** `$SPLUNK_HOME/var/aeternae_backup/` (folder 0700, files 0600 where the system knows that). `restore`: the collection. `purge`:
`aeth_alerts`, `aeth_notes`. Audit: `restore`, `purge`. `aeth_audit_outbox` and `aeth_enrich_cache` are left out of a backup. Keys are not in the KV
store, so they are not in a backup either.

**Result.** `ok`, `error`, `did`; `run`: `name`, `collections`, `records`; `list`: `name`, `mb`, `made`; `restore`: `name`, `collection`, `records`; `purge`: `name`,
`records` (alerts deleted), `kept` (alerts that stayed; then `ok` is 0 and `error` says why).

**Exceptions**

| Message | Cause |
|---|---|
| `only an admin can back up, restore or purge` | the caller lacks the capability |
| `to restore, give the collection twice: collection=<name> confirm=<name>` | `confirm` is missing or different |
| `that is not the name of a backup`, `there is no backup called <name>` | `file` |
| `<name> is not a backup of this app`, `<name> holds no collection <c>` | the content of the file |
| `that is not a collection of this app` | `collection` has another form or is skipped |
| `closed alerts are kept for 90 days at least` | `purge` with less than 90 |
| `<n> alerts could not be purged and stayed. <reason>: <ids>` | `purge`: notes that could not be read or deleted, a note that somebody wrote meanwhile, or an alert that could not be deleted |
| `Splunk's store answered with something that is not a list of records, ...`, `Splunk named no collection of this app, ...` | nothing was written or deleted |
| `the backup command failed: <Type>` | anything else, for example a full disk |

**Example**

```spl
| aethbackup action=list
| aethbackup action=restore file="aeth-20261220-031700.json.gz"
    collection=aeth_tuning confirm=aeth_tuning
```


### 3.10 aethreplay: run detections before and after a change

**Encoding**

```text
+------------+-------------+------------+------------------------+-------------------------+
| aethreplay | limit=      | offset=    | prefix=                | max_time=               |
| mnemonic   | default 10  | default 0  | default ""             | default 60              |
+------------+-------------+------------+------------------------+-------------------------+
|            | 1..200 jobs | 0..1000000 | <start of the rule id> | 5..600 s                |
+------------+----+--------+--------+---+------------------------+-------------------------+
| earliest=       | latest=         | rows=                                                |
| default 0       | default now     | default 10000                                        |
+-----------------+-----------------+------------------------------------------------------+
| <time modifier> | <time modifier> | 1..50000 rows compared                               |
+-----------------+-----------------+------------------------------------------------------+
```

**Operands**

| Operand | Type | Default | Limit and meaning |
|---|---|---|---|
| `limit`, `offset` | number | 10, 0 | which part of the job list to run |
| `prefix` | text | `""` | only jobs whose id begins with it, for example `escu:` |
| `earliest`, `latest` | time | `0`, `now` | the window both searches run over |
| `max_time` | number | 60 | seconds one search may run |
| `rows` | number | 10000 | most result rows that are read and compared |

**Privilege.** Admin (Splunk permission and `admin_all_objects`).

**Operation**

```text
jobs = lookups/aeth_replay_jobs.json                # written by: aeth_pipeline replay-plan
for job in jobs that begin with prefix, [offset : offset + limit]:
    refuse a search that writes, sends, or calls a command of this app (WRITES)
    run before; run after (once only, when both are the same: a baseline)
    digest = SHA-1 over the sorted rows, without the fields that differ from run to run
    verdict(before, after)
```

| `verdict` | Meaning |
|---|---|
| `same` | both searches returned the same rows |
| `both empty` | neither found anything on this data: nothing is proved |
| `count differs` | a different number of rows |
| `rows differ` | the same number, other rows |
| `measured` | a baseline job: just the count |
| `error` | one of the two did not run |
| `timed out` | one of the two was stopped at `max_time`; nothing is concluded |

**State changed.** None. Keep the result with `| outputlookup`.

**Result.** One row per job: `id`, `title`, `where`, `why`, `verdict`, `before_count`, `after_count`, `before_digest`, `after_digest`, `before_error`, `after_error`,
`before_seconds`, `after_seconds`, `capped`, `of`.

**Exceptions** (in `before_error`)

| Message | Cause |
|---|---|
| `only an admin can replay detections` | the caller lacks the capability |
| `no jobs: lookups/aeth_replay_jobs.json is not in the app (...)` | no plan was made |
| `lookups/aeth_replay_jobs.json is not JSON`, `... is not a list of {id, before, after}` | the file is damaged |
| `refused: the search uses <command>` | the search would write or send |
| `no answer within <n> seconds` | the job did not end 30 seconds after `max_time` |

**Example**

```spl
| aethreplay prefix="sigma:" limit=50 earliest=-7d | stats count by verdict
```


### 3.11 aethbrand: check the licence, the notices and the brand files

**Encoding**

```text
+-----------+------------------------------------------------------------------------------+
| aethbrand | (no operands)                                                                |
| mnemonic  |                                                                              |
+-----------+------------------------------------------------------------------------------+
```

**Privilege.** Every role.

**Operation.** `check()` reads `default/aeth_brand.json`. `licence()` compares the SHA-256 of `LICENSE` with the published one and looks into every source file listed
under `notices` for the licence notice at its top. Then the SHA-256 of every brand file is compared. A last row says whether the brand bar is still in
`appserver/static/dashboard.js`. That script asks once per browser session and writes what is wrong below the top bar of every page.

**State changed.** None.

**Result.** One row per file: `file`, `expected`, `actual`, `ok`, and the mark's data (`mark`, `owners`, `uspto_serial`, `uspto_status`).

**Exceptions.** None of its own: a missing file gives `actual = missing`, a damaged list gives one row with `ok = 0`.

**Example**

```spl
| aethbrand | where ok!="1"
```


### 3.12 aeth_queue: turn result rows into alerts (alert action)

**Encoding** (`action.aeth_queue.param.*` in a saved search, `param.*` after `sendalert`)

```text
+------------+-----------------------------------+----------------------+------------------+
| aeth_queue | param.severity=                   | param.entity_fields= | param.rule=      |
| mnemonic   | default medium                    | default host         | default: search  |
|            |                                   |                      | name             |
+------------+-----------------------------------+----------------------+------------------+
|            | critical high medium low          | auto | list of       | 200 characters   |
|            | informational                     | fields               |                  |
+------------+----------+----------------+-------+--------------+-------+------------------+
| param.mitre=          | param.summary= | param.dedupe_window= | param.max_alerts=        |
| default empty         | default: first | default 86400        | default 0                |
|                       | 6 fields       |                      |                          |
+-----------------------+----------------+----------------------+--------------------------+
| list of technique     | 600 characters | seconds, 0 or more   | 0 = no limit, 1..500;    |
| ids, 200 characters   |                |                      | more counts as 500       |
+-----------------------+----------------+----------------------+--------------------------+
| param.replay=         |
| default 0             |
+-----------------------+
| 0 1                   |
+-----------------------+
```

**Operands**

| Operand | Type | Default | Limit and meaning |
|---|---|---|---|
| `severity` | word | `medium` | for rows without `aeth_rule`, or with it and no valid `aeth_severity`. Any other word counts as `medium` |
| `entity_fields` | list | `host` | the fields that say what an alert is about, joined with ` / `. `auto` takes the first host, user and source address it finds (`ENTITY_HINTS`) |
| `rule` | text | name of the search | title for rows without `aeth_rule` |
| `mitre` | list | empty | for rows without `aeth_rule` |
| `summary` | text | empty | the same text for every alert. Tokens such as `$result.host$` are not expanded |
| `dedupe_window` | number | 86400 | a hit on an open alert that was last seen inside this time updates it. Not a number: 86400 |
| `max_alerts` | number | 0 | per client and run. Above it the smallest groups are put into one alert |
| `replay` | 0 or 1 | 0 | 1: the rows are ignored, and what earlier runs had to hold is filed. For the search `AETH Queue - File held rows` |

A result row can carry its own metadata. These fields win over the parameters:

```text
+-----------------------+-----------------------------------------------+------------------+
| row field             | meaning                                       | limit            |
+=======================+===============================================+==================+
| aeth_rule_id          | the detection; without it the title is the id | 120 characters   |
| aeth_rule             | the title                                     | 200 characters   |
| aeth_severity         | read only next to aeth_rule                   | another word:    |
|                       |                                               | the parameter    |
| aeth_mitre            | technique ids; read only next to aeth_rule    | 200 characters   |
| aeth_client           | client id; - is the default client            | 40 characters    |
| aeth_spl              | the detection's search, for Rerun detection   | 4000 characters  |
| index host sourcetype | used to work out the client when aeth_client  |                  |
| splunk_server         | is missing                                    |                  |
| aeth_events           | how many events the row stands for; added to  | whole number     |
|                       | hits. Without it a row counts as one          | from 1           |
| _time                 | first_seen, last_seen; rows without it count  | epoch seconds    |
|                       | as now                                        |                  |
+-----------------------+-----------------------------------------------+------------------+
```

**Privilege.** The action runs with the session of the search's owner. That owner must be able to write the queue collections and to post events
(`/services/receivers/simple`). The shipped searches run as the system.

**Operation.** The stages Q1 to Q10 of section 2.2.

**Held rows** (`bin/aeth_hold.py`). Nothing is filed by guesswork: a run that cannot read the clients, the mutes, the tunings or the open alerts, or, for rows with a rule id, the switches per client or the
governor's limit, puts its rows away and ends with exit code 2. Every row a run knows of is filed, held, or named in a line `NOTHING FILED:`; `Fate` keeps count of that for `main()`, and `give_up()` decides when a run ends with an error nobody foresaw.

**A run without rows.** `none_found()` decides by the results file and by `result`, the first result in the payload:

| Results file | `result` | What happens |
|---|---|---|
| there or not | an object with a value in it | rows are lost: `NOTHING FILED:`, exit code 2. The first result is not filed in place of the rows |
| there, read to its end | anything else | the search found nothing: no line, exit code 0 |
| not there | `null` | the same |
| not there | absent, or anything else | nobody can tell: `RESULTS NOT KNOWN:`, exit code 0 |

A file that is there and may not be looked at is not "not there": the run says `NOTHING FILED:` when it cannot be opened. A name that ends with `.zst`, in capital or small letters, counts as not there before anything is looked at; such a file is never read as CSV. A `results_file` that is neither text nor `null` makes the payload one that could not be read. What Splunk gives the action was
taken down on 10.9.0.3 only; nothing is known from a running 9.0.0.

```text
 the store does not answer (5xx, no answer, an odd answer)          Splunk refuses (401, 403)
        | asked again for 180 s; all reads of a run: 900 s                  |
        v                                                                   v
 may_file(): system user, or admin_all_objects?  -- no ------------> NOTHING FILED: (ERROR)
        | yes                                                               ^
        v                                                                   | 7 days over, no room, or
 $SPLUNK_HOME/var/aeternae_held/aeth-<date>-<time>-<8 hex>.json.gz ---------+ 5 failures of its own (-> bad/)
        | HELD: (WARN)
        |  replay(): after every run that filed all of its alerts, and every 5 minutes; 30 s a run
        |  Held.unknown(): the clients were changed since, and a row has no known client
        |      -> bad/, in a file of its own, and NOTHING FILED: ; the other rows go on
        v
 claimed by a rename (.claim-<time>-<pid>-<hex>), filed by the rules of now --> FILED FROM HOLD:
```

| File in the folder | What it is |
|---|---|
| `aeth-....json.gz` | one held run: `version`, `held_at`, `user`, `rows`, `clients` (the client of each row, when they could be read), `configuration`, `search_name`, `sid`, `app`, `owner`, `server_host`, `why`, `tries`, `failed`, `tried`. No session key and no server address |
| `....claim-...` | the same file while a run files it. Older than 15 minutes: left over, and given back |
| `lock` | one run at a time between "which alerts are open" and "saved". A run waits up to 20 seconds for it and then goes on without it; a held file waits for the next run |
| `guard` | empty, and stays. The operating system locks it for one run at a time while a run looks at a held file, a claim or the lock and then acts on it (`Guard`, `guarded()`). A run waits 5 seconds for it at most; the system lets go of it when the process ends. Another run has it: nothing is changed, but room for a new file is taken all the same. Not under it: setting rows aside in `bad/`, and deleting old temporary files. It cannot be had at all: Linux and macOS go on without it, Windows leaves the held rows where they are |
| `new-<time>-<bytes>-<hex>` | the room a run has taken for the file it is writing. Counts for 15 minutes |
| `tmp-...` | an unfinished file; deleted after 15 minutes, as an old `new-...` is |
| `bad/` | files that are damaged or failed five times for a reason of their own, and rows whose client is not known any more. They stay until a person deletes them, or until the oldest have to go because that makes the room for rows that wait; each is named in a WARN line |

`tried` holds `{alert key: [updated, hits, numbers of the rows]}`. It is written before the alerts are saved: after a lost answer a later run finds out by it which alerts are in the store already. An alert that was
there before is recognised only while nobody has changed it since. When the filed file cannot be deleted, the events are left to the run that can, so that they are written once (`Held.owed`).

`clients_changed()` decides whether the clients are still those of the time the rows were held: by the time of `lookups/aeth_client_map_local.csv`, which every save in Setup writes last, and by `removed` and `updated` in the client records. What cannot be known counts as
changed. Rows with a client id of their own or without an index are not concerned (`owner_known()`). The lock, the guard and the claims hold on one server only: in a search head cluster every member files its own rows.

**State changed.** `aeth_alerts`, `aeth_client_rules` (governor), `aeth_tuning` (`suppressed`, `last_hit`), the indexes `aeth_audit` or the client's evidence
index. No outside address.

**Result.** None on the job. One line in Splunk's log of alert actions says what happened: alerts created and updated, and everything that was
not opened with the reason (muted, tuned, switched off, governor, client off).

| Exit code | Meaning |
|---|---|
| 0 | all alerts and events stored, or no rows, also after `RESULTS NOT KNOWN:` |
| 2 | an alert or an event could not be stored, the run held its rows or filed nothing, held rows were given up, or the action failed. Splunk shows the action as failed |

**Exceptions** (log lines, prefix `INFO aeth_queue:`, `WARN aeth_queue:` or `ERROR aeth_queue:`)

| Message | Cause |
|---|---|
| `HELD: <what> could not be read (<text>), so the <n> row(s) of "<title>" (search <sid>) are not in the queue yet. ...` | WARN. The store did not answer within `STORE_WAIT`; the line names the file. Also for `<n> alert(s) could not be saved`, `the run ended with an error`, when held rows go on waiting, when the guard was not to be had, and when alerts of a held file are saved but the file could not be deleted |
| `FILED FROM HOLD: <n> alert(s) from the <n> row(s) of "<title>" ..., held since <time> UTC (<n> minute(s)), file <name>` | INFO. Held rows were filed |
| `NOTHING FILED: ...` | ERROR. The rows are not in the queue and are not tried again: Splunk refused a read or a save, the run's user is not one whose rows are held, there was no room, they waited more than 7 days, the clients were changed meanwhile, the results file was damaged or was missing although there was a first result, the payload was not one of an alert action, or their held file could not be used. The line gives the `\| sendalert aeth_queue ...` that sends the rows again, unless the held file could not be read at all, or the run was there for held rows only |
| `RESULTS NOT KNOWN: the results file Splunk named for <search> is not there or not of a kind this action can read, ...` | WARN. See "A run without rows" above |
| `the file "guard" in <folder> ..., so this run went on without it: ...` | WARN, once a run |
| `the file <name> (<n> bytes) was in <folder> and is deleted for good, ...` | WARN. A file of `bad` made room |
| `alert <id> has no number in <field> (...): it counts as <n>` | WARN. A stored alert is damaged there; the run goes on |
| `the governor's count could not be read (<text>): it does nothing for "<title>" ...` | WARN. The detection stays on, and its alerts are filed as without a governor |
| `failed: <text>` | an error that ended the run; it also follows `NOTHING FILED` |
| `client registry not understood, using the default client: <text>` | a client record was read and makes no sense; the run goes on without client names |
| `skipping tuning with unreadable expiry`, `skipping malformed tuning record` | a damaged exclusion hides nothing |
| `alert <id> not saved: <text>` | one document was refused; the others go on |
| `index <name> did not take this client's events (...): they go to aeth_audit instead` | the client's evidence index is missing or closed |
| `<n> ALERT(S) NOT SAVED`, `<n> EVIDENCE OR AUDIT EVENT(S) NOT STORED` | in the summary line; exit code 2. `(the rows of <n> wait to be filed later)` when they are held |
| `filed without the lock (...), so an alert may be there twice` | in the summary line |

**Example**

```spl
index=main sourcetype=vpn action=failure | stats count by user, src | where count > 50
| sendalert aeth_queue param.rule="Many failed VPN logons" param.severity=high
    param.entity_fields="user,src" param.mitre="T1110"

... | `aeth_to_queue("My finding", high)`
```


### 3.13 aethdetections: install the detections of a package that came without them

**Encoding**

```text
+----------------+--------------------------------------------+----------------------------+
| aethdetections | action=                                    | force=                     |
| mnemonic       | required                                   | default 0                  |
+----------------+--------------------------------------------+----------------------------+
|                | status install                             | 0 1                        |
+----------------+--------------------------------------------+----------------------------+
```

**Opcodes**

| Opcode | Operands used | Does |
|---|---|---|
| `status` | none | says what is in place; changes nothing |
| `install` | `force` | installs the one file of detections that belongs to this build. With `force=0` nothing is done when it is in place already |

There is no operand for an address, a path or a skipped check, and none may be added.

**Privilege.** Admin (Splunk permission and `admin_all_objects`). Nobody else is told what is on the server.

**Operation: `install`**

```text
source = default/aeth_detections_source.json        # file, bytes, sha256, build, version, url; written by `package`
take the lock local/aeth_detections.lock            # one install at a time; a lock older than 10 minutes is put aside
sweep temporary files of a killed install
data = local/<file> if it is there, else a download # https, GitHub's hosts only, 5 redirects, 120 s, one byte over the size at most
size and SHA-256 must be those of source
unpack in memory: names, kinds and sizes checked    # members(); nothing is written yet
licences and the app's own searches must be the installed ones; version and build must match    # check()
write every file beside its place, then swap all in, searches and manifest last                # put()
    a step fails: what was replaced is put back
reload the saved searches; note in local/aeth_detections_installed.json; audit event
```

**State changed.** `default/savedsearches.conf` (between its two marks), `lookups/aeth_detections.csv`, `lookups/escu_*.csv`, `appserver/static/aeth_manifest.json`, `appserver/static/packs/`, two files in `local/`. Audit: `detections_installed`.
Network: `github.com` and GitHub's hosts for files, through the proxy of Splunk's environment (`HTTPS_PROXY`).

**Result.** One row, every field a text: `ok`, `code`, `error`, `did` (`installed`, `already installed`), `message`, `installed`, `detections`, `pack_searches`, `shelf`, `writable`, `build`, `version`, `file`, `url`, `bytes`, `sha256`,
`source` (`file`, `download`), `offline_dir`, `offline_file`, `seconds`.

**Exceptions** (field `code`, with a sentence in `error`)

| Code | Cause |
|---|---|
| `not_admin` | the caller lacks the capability |
| `no_pin` | the package does not name its file of detections, or the file that does is damaged |
| `no_route` | GitHub could not be reached, answered with an error, sent the request elsewhere, or took longer than two minutes |
| `not_there` | GitHub answered 404: the file of this build is not published there yet |
| `bad_hash` | size or checksum differ |
| `bad_package` | the content is not what a file of detections may hold |
| `not_writable` | Splunk may not write into the app's folder |
| `busy` | another install is running |
| `failed` | anything else |

**Example**

```spl
| aethdetections action=status
```

---

[Contents](README.md) | [Back: 2. Execution model](06-execution-model.md) | [Next: 4. Data layouts](08-data-layouts.md)

Aeternae SOC Community Edition, version 0.11.0 build 187. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
