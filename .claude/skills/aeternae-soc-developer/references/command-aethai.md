# Command aethai

From the Aeternae SOC manual, version 0.11.0 build 188. Section numbers are the book's.

### 3.5 `aethai`: ask, triage, work tasks, apply a confirmed change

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
