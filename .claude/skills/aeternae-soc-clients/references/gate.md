# The gate: how a request of a client user is checked

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

**Contents.** 1.6 The default client; 1.7 Who may call what; 5. The gate; 5.1 Addresses; 5.2 Request; 5.3 How a request is checked; 5.4 What a client user may call; 5.5 Responses; 5.6 Who uses it; 5. Access and client separation; 5.1 Who reaches the queue, and how; 5.2 How an event gets its client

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
