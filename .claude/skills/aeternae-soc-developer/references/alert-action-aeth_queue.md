# Alert action aeth_queue

From the Aeternae SOC manual, version 0.11.0 build 192. Section numbers are the book's.

### 3.12 `aeth_queue`: turn result rows into alerts (alert action)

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
