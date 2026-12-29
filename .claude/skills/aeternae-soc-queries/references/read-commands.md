# Commands for reading: aethq, aethmine, aethenrich

From the Aeternae SOC manual, version 0.11.0 build 189. Section numbers are the book's.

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


### 3.1 `aethq`: read a queue collection as the caller may see it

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


### 3.2 `aethmine`: keep the rows of alerts the caller may see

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


### 3.3 `aethenrich`: look up addresses, domains and hashes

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
