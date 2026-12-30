# Commands: aethhudson, aethoptimize

From the Aeternae SOC manual, version 0.11.0 build 192. Section numbers are the book's.

### 3.6 `aethhudson`: fetch stolen credentials from Hudson Rock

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


### 3.7 `aethoptimize`: find and stop noise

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
