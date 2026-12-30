[Contents](README.md) | [Back: 4. Data layouts](08-data-layouts.md) | [Next: 6. Page scripts](10-page-scripts.md)

## 5. The gate

Splunk's KV store has permissions per collection, not per record. The gate adds the missing half for people who work some clients and not
all of them. It is a persistent REST handler, `bin/aeth_gate.py`, registered in `default/restmap.conf` and shown to the browser by
`default/web.conf`. Splunk reads both files when it starts: after the install that brings them, Splunk needs one restart.


### 5.1 Addresses

| From | Address |
|---|---|
| splunkd | `/services/aeth/gate` |
| a page | `/<locale>/splunkd/__raw/services/aeth/gate` |
| methods | GET, POST, DELETE |


### 5.2 Request

```text
+--------------------------------+---------------------------------------------------------+
| parameter                      | meaning                                                 |
+================================+=========================================================+
| op=whoami                      | who is asking and what they may do                      |
| op=audit                       | admin: client roles that are more than client roles     |
| c=<collection>                 | the collection. Or in the path:                         |
|                                | /services/aeth/gate/data/<collection>/<key>             |
| k=<key>                        | one record; with POST also batch_save                   |
| query sort limit skip fields   | as at the KV store's own data endpoint                  |
| as_roles=<role>,<role>         | admin: read as a holder of these roles would. Read only |
| body                           | POST: the record as JSON, or a list for batch_save;     |
|                                | 4,000,000 characters at most                            |
+--------------------------------+---------------------------------------------------------+
```


### 5.3 How a request is checked

```text
  request
     |
     v
  [1] identity()  ask Splunk with the caller's OWN session: name and roles     401 if silent
     |            add every role those roles inherit, to any depth
     v
  [2] scope_of()  roles + SOC roles + client registry -> all | ids             503 if unread
     |
     +--> op=whoami, op=audit: answer
     v
  [3] RULES       is the collection served?                                    404 if not
     |
     +-- all ----> [4a] forward with the caller's own session: Splunk's permissions decide
     |
     +-- ids ----> [4b] external(): narrow the read, check the write
     |                  then forward with the SYSTEM session
     |
     +-- none ---> 403
```

Role table, SOC roles, registry, groups and the identity of a session are kept for 15 seconds (`TTL`). A role that was taken away stops working within
that time. Whatever cannot be found out refuses the request. An unexpected error answers 500 and changes nothing.


### 5.4 What a client user may call

`RULES` in `bin/aeth_gate.py` is the whole table. A collection that is not named is not served.

| Collection | Kind | Read | Write | Needs | Fields that never change |
|---|---|---|---|---|---|
| `aeth_alerts` | client | own clients | change the fields in `WORK` and `LIGHT` | work | `client_id client alert_id dedupe_key rule_id created`, and all that is in neither list |
| `aeth_jobs` | client | own clients | add (a `job_id` once), change | tasks | `client_id job_id created` |
| `aeth_client_rules` | client | own clients | no |  |  |
| `aeth_notes` | child | of one alert | add | notes | author is set by the gate |
| `aeth_tickets` | child | of one alert | add, change, delete | tickets | `alert_id ticket_id created` |
| `aeth_job_log` | child | of one task | add | tasks | author is set by the gate |
| `aeth_tuning` | policy | all or own | no |  |  |
| `aeth_suppress` | policy | all or own | no |  |  |
| `aeth_rule_state` | open | yes | no |  |  |
| `aeth_chat` | own | own record | own record | ai |  |
| `aeth_clients` | registry | own, not removed | no |  |  |
| `aeth_settings` | keys | 8 keys | no |  |  |
| `aeth_audit_outbox` | drop | no | add one; `actor` and `by` are written by the gate |  |  |
| `aeth_hudson` | soc | no | no |  |  |
| `aeth_optimizer` | soc | no | no |  |  |

The readable settings are `access deployment queue sla ai soul ticketing ticket_systems`; none holds a secret. A write that only touches the fields in
`LIGHT` (note count, ticket and AI fields) of an alert does not need `work`: adding a note must be possible without it. The ticket fields need `tickets` and the AI fields `ai`, whoever changes them.
`WORK` is `status owner severity severity_rank closed_at ack_at`. A change of a field in `aeth_access.TICKET_LINK` (which ticket the alert has) needs a valid `ticket_proof`: a signature with the
server's own secret over alert, client and ticket, which `aethticket` writes when it opens the ticket. A changed value has to be one that an alert can have (`_odd()`): a known status, a severity
with its rank, a name, a time. What reads the same as before is written as it stood. A read of a *child*
collection must name one alert or task in its query. A query for more than 100 clients is filtered by the gate itself instead of by the KV
store.


### 5.5 Responses

```text
 whoami:  { "gate": 1, "user", "roles": [...], "known": true, "all": false, "ids": ["<id>"],
            "group": "internal" | "external" | "none", "preview": false,
            "may": ["ai","notes","tasks","tickets","work"], "collections": [...] }
 audit:   { "gate": 1, "external_roles": [...],
            "problems": [ { "role", "capabilities": [...], "inherits_internal": [...] } ] }
 data:    what the KV store answers: a list, one record, or {"_key": "..."}
 refusal: { "messages": [ { "type": "ERROR", "text": "<sentence>" } ] }
```

| Status | Text | Cause |
|---|---|---|
| 400 | `query is not JSON`, `the body is one record`, `name one alert_id in the query`, `batch_save takes a list of at most 1,000 records` | a malformed request |
| 401 | `no session`, `Splunk did not say who is asking` | no or a dead session |
| 403 | `you are not assigned to a client; ask an admin (Setup > Clients)` | NOBODY |
| 403 | `client users may not do this here (Setup > Access, "<word>")` | the tick is missing |
| 403 | `these fields cannot be changed: ...` | a fixed field differs |
| 403 | `this is for the SOC roles`, `changing this is for the SOC roles`, `this setting is the admin's` | kind of the collection |
| 403 | `a ticket is linked to an alert by the app when it opens one, not by hand` | no valid `ticket_proof` |
| 400 | `status: not a value that an alert can have` (or `owner`, `severity` and so on) | `_odd()` |
| 409 | `that job_id is taken`, `one job_id stands there twice` | the id of a new task belongs to another one |
| 404 | `not found among your clients` | another client's record, or none |
| 404 | `the gate does not serve '<name>'` | not in `RULES` |
| 413 | `the request is too large`, `too many records to filter in one read; narrow the query` | `BODY_MAX`, `SCAN_MAX` |
| 500 | `the gate failed; nothing was read or changed by it` | unexpected error |
| 503 | `Splunk did not say who is asking (HTTP <n>)` when that `<n>` is 500 or more; `the gate could not read <what>`, with `(HTTP <n>)` or `(no answer)` when there is a reason; for a collection followed by `Splunk's KV store cannot be read right now: it is still starting, or it does not answer. Wait a minute and try again.` | Splunk did not answer, or the answer was not the record or list that was asked for. Only a 404 counts as "none saved" |


### 5.6 Who uses it

Pages ask `op=whoami` once per page view and send a client user's reads and writes through the gate (`gated()`). Commands get their KV store from
`aeth_access.kv()`, which does the same. Never use `service.kvstore` in a new command for a collection of the queue.

---

[Contents](README.md) | [Back: 4. Data layouts](08-data-layouts.md) | [Next: 6. Page scripts](10-page-scripts.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
