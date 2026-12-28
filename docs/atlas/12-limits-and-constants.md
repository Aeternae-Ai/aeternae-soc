[Contents](README.md) | [Back: 7. Extending](11-extending.md) | [Next: Splunk searches](13-splunk-searches.md)

## 8. Limits and constants


### 8.1 Queue and gate

| Name | Value | File | Meaning |
|---|---|---|---|
| `MAX_EVIDENCE` | 200 | `bin/aeth_queue.py` | evidence rows per alert and run |
| `dedupe_window` | 86400 s | `default/alert_actions.conf` | a repeat hit updates the open alert |
| `SAVE_BATCH`, `SAVE_BYTES` | 500, 4,000,000 | `bin/aeth_queue.py` | alerts and bytes per write request |
| `SAVE_GIVE_UP` | 10 | `bin/aeth_queue.py` | failed single saves in a row that end one client's part |
| `EVENT_BATCH` | 500 | `bin/aeth_queue.py` | evidence or audit events per request |
| `LOOKUP_KEYS`, `LOOKUP_CHARS`, `LOOKUP_ROWS` | 200, 6000, 5000 | `bin/aeth_queue.py` | one lookup of open alerts |
| `FLOOD_NOTICE` | 500 | `bin/aeth_queue.py` | new alerts of one rule for one client that open a notice |
| `OSINT_SECONDS` | 120 | `bin/aeth_queue.py` | enrichment time of one run |
| `STORE_WAIT`, `STORE_PAUSE`, `STORE_SPREAD` | 180, 5, 5 s | `bin/aeth_queue.py` | longest wait of a run for the KV store; pause between two tries, and up to so much more by chance |
| `READ_LIMIT` | 900 s | `bin/aeth_queue.py` | all reads of one run together, also in the middle of an answer; then it holds its rows |
| `SAVE_LIMIT` | 1560 s | `bin/aeth_queue.py` | time after its start in which a fresh run saves; then it holds the rest |
| `CLIENT_SLACK`, `MAP_SLACK` | 3600, 5 s | `bin/aeth_queue.py` | how long before the rows were held a change of a client record, or of the map file, still counts as later |
| `USER_WAIT` | 30 s | `bin/aeth_queue.py` | the question whether the user is one whose rows are held |
| `FIELD_LIMIT` | 1,000,000,000 | `bin/aeth_queue.py` | characters in one field of a result |
| `REPLAY_WAIT`, `REPLAY_SECONDS`, `REPLAY_TRIES` | 20 s, 30 s, 5 | `bin/aeth_queue.py` | a replay: wait for the store, time in which it begins with another file, failures of its own before a file goes to `bad` |
| `HOLD_FILES`, `HOLD_BYTES`, `HOLD_DAYS` | 500; 200,000,000; 7 | `bin/aeth_hold.py` | held runs, bytes in the folder (`bad` included), age |
| `HOLD_OPEN` | 500,000,000 | `bin/aeth_hold.py` | bytes of one held run when it is unpacked |
| `GUARD_WAIT`, `TOUCH_PAUSE` | 5, 30 s | `bin/aeth_hold.py` | wait for the guard; pause before the lock is renewed again after the guard was not to be had |
| `LOCK_WAIT`, `LOCK_STALE`, `CLAIM_STALE` | 20, 120, 900 s | `bin/aeth_hold.py` | wait for the lock; when a lock or a claim is taken for left over |
| `GOVERNOR_ALERTS` | 15 | `bin/aeth_queue.py` | an example only; the governor is off until a site sets a number |
| `maxtime` | 30 min | `default/alert_actions.conf` | longest run of the action |
| `dispatch.max_count` | 10,000,000 | `build.py` | result rows of a pack |
| `TTL` | 15 s | `bin/aeth_gate.py` | cache of roles, registry and settings |
| `BODY_MAX`, `SCAN_MAX`, `OR_MAX`, `PAGE` | 4,000,000; 200,000; 100; 1000 | `bin/aeth_gate.py` | request size, records walked, clients per query, page |
| claim on a ticket | 120 s | `bin/aeth_ticket.py` | `ticket_pending` |
| `recipients()` | 20 | `bin/aeth_ticket.py` | e-mail addresses |
| `OUTBOX_MAX`, `OUTBOX_TRIES` | 20,000; 5 | `bin/aeth_access.py` | characters of an audit event, tries to write it |


### 8.2 AI

All in `bin/aeth_ai.py`.

| Name | Value | Meaning |
|---|---|---|
| search tool | 4000 characters, 30 rows, 40 s, 7000 characters back | one `splunk_search` call |
| search budget | 12 | searches and look-ups per question; also 12 tool calls in all |
| `max_turns` | 6 (ask), 5 (triage, work) | rounds with tools |
| `token_limit()` | 200..32,000, default 1500 | `max_tokens` setting; OpenAI and Claude get four times that, for their thinking |
| `max_per_run` | 1..50, default 10 | alerts of one burnout shift |
| `wait_seconds()` | 600 s, doubled each time, 21,600 at most | how long a task waits after the provider failed |
| `WAIT_TRIES` | 10 | failures of the provider before a person has to look |
| all thinking, no answer | 1 more try | a Claude model that used up its answer for thinking is asked once more with more room |
| `min_confidence` | 50..100, default 85 | needed to close by itself |
| list for `triage` | 25 | alert ids in one call |
| `OPEN_QUERIES` | 25 | queue queries of one run |
| custom soul | 20,000 characters | `custom_text` |
| proposals | 10 | per answer |
| active tunings | 5 | per rule and client, and 5 for all clients |


### 8.3 Collectors, Optimizer, test data, backup

| Name | Value | File | Meaning |
|---|---|---|---|
| `TTL` | 86400 s | `bin/aethenrich.py` | cache of a lookup answer |
| `BATCH`, `MAX_PAGES` | 50, 25 | `bin/aeth_hudson.py` | domains per request, pages per batch |
| `LAG` | 86400 s | `bin/aeth_hudson.py` | a finished batch counts as read up to a day before the run |
| `MAX_PAGES`, `FIRST_LOOK_BACK` | 10, 24 h | `bin/aeth_okta.py` | pages of 1,000 events a run; first run |
| `fetch()` limit | 64 MB | `bin/aeth_osint.py` | one public list |
| `LEASE`, `CHECK_SECONDS`, `SEARCH_SECONDS` | 600, 150, 50 s | `bin/aeth_optimize.py` | dead check, end of measuring, one search |
| `WINDOWS`, `WINDOW_S`, `WINDOW_CAP`, `CHANNELS_MAX` | 12, 120 s, 600, 4 | `bin/aeth_optimize.py` | the sample |
| `WATCH_FACTOR`, `WATCH_EVENTS`, `WATCH_HISTORY_H`, `WATCH_ALERTS` | 5, 3000, 72 h, 3 | `bin/aeth_optimize.py` | what counts as a flood; notices a day |
| `BATCH_FILES`, `BATCH_BYTES`, `DISK_SPARE`, `LEASE` | 25, 300 MB, 2 GB, 900 s | `bin/aeth_data.py` | one batch of test data |
| `KEEP`, `PAGE` | 14, 2000 | `bin/aeth_backup.py` | backups kept, records per page |
| least `days` | 90 | `bin/aeth_backup.py` | of `purge` |
| `DOWNLOAD_S`, `CONNECT_S`, `REDIRECTS` | 120, 20 s, 5 | `bin/aeth_detections.py` | the download of the detections; one request; redirects |
| `MAX_FILE`, `MAX_UNPACKED`, `MAX_MEMBERS`, `LOCK_S` | 96 MB, 96 MB, 400, 600 s | `bin/aeth_detections.py` | the file, unpacked, members in it, age of a lock that counts |


### 8.4 Pages, packs, pipeline

| Name | Value | File | Meaning |
|---|---|---|---|
| `PAGE`, `AUTO_MAX`, `DRAW` | 500, 2000, 500 | `static/aeth_triage.js` | alerts per read, refreshed by itself, drawn at once |
| `CLIENT_PAGE`, `CLIENT_SHOWN`, `CLIENT_OR_MAX` | 1000, 200, 50 | shared block | registry page, clients listed, clients in one query |
| chat | 40 messages, 6000 characters each | `static/dashboard.js` | kept in `aeth_chat` |
| `LINK_MAX` | 6000 | `static/aeth_detections.js` | longest search put into a link |
| `tried()` | 3 tries, 5 s apart; 25 s | `static/aeth_packs.js` | one try of a detection while Splunk gives no verdict; a try that failed after so long parks the detection as too slow. More than 2, and more than a twentieth of the pack, stop the install |
| looks after a failed read | every 5 s, 36 times | `static/aeth_packs.js` | about three minutes, then Read again |
| `aethReadAgain()` | 3, 5, 10, 15, 20, then 4 times 30 s | `static/setup_token.js` | the same for the forms of Setup |
| `PER_SEARCH`, `NOISE` | 15, 10 | `static/aeth_packs.js` | detections per search; results in 24 h |
| pack file | 8 MB, 2000 detections, 12 tests | `static/aeth_packs.js` | one file |
| `PACK_SIZE`, `NOISE_LIMIT` | 20, 25 | `build.py` | rules per shipped pack; hits in 7 days |
| `DESCRIPTION`, `FALSEPOSITIVES`, `TITLE`, `AUTHOR` | 3000, 1500, 200, 300 | `texts.py` | characters of catalogue texts |
| job attempts | 3 | `worker.py` | tries of a model job |

---

[Contents](README.md) | [Back: 7. Extending](11-extending.md) | [Next: Splunk searches](13-splunk-searches.md)

Aeternae SOC Community Edition, version 0.11.0 build 183. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
