# Commands: aethdata, aethbackup, aethreplay, aethbrand, aethdetections

From the Aeternae SOC manual, version 0.11.0 build 184. Section numbers are the book's.

**Contents.** 3.8 `aethdata`: install the test data; 3.9 `aethbackup`: back up, restore and purge the queue; 3.10 `aethreplay`: run detections before and after a change; 3.11 `aethbrand`: check the licence, the notices and the brand files; 3.13 `aethdetections`: install the detections of a package that came without them

### 3.8 `aethdata`: install the test data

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


### 3.9 `aethbackup`: back up, restore and purge the queue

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


### 3.10 `aethreplay`: run detections before and after a change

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


### 3.11 `aethbrand`: check the licence, the notices and the brand files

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


### 3.13 `aethdetections`: install the detections of a package that came without them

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
