# Setup: test data, and what has no section

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

### 3.12 Test data (optional)

**What it is for.** Recordings of real attack techniques that Splunk publishes (2,049 files, 9 GB). With them you can see detections find something without waiting for an attack.
**When you need it.** To try things out on a test Splunk. **Leave it out on the Splunk that watches your organisation:** it counts against the daily licence.

| Control | What happens |
|---|---|
| **Install test data** | Makes the index `aeth_attackdata` and starts. The first files come at once, then a run every 10 minutes. A run takes up to seven minutes and goes in steps of 25 files or 300 MB (a larger file is a step of its own). |
| **Pause** | Stops after the file it is on. |
| **Continue the install** | Goes on where it stopped. |
| **It is already installed** | For an index that already holds everything from an earlier install. Asks once. |

Its limits, which you cannot set: a fifth of the daily licence stays free for your real logs, and at least 1 GB. A file is fetched only while 2 GB more than its size are free on the disk. The largest file has 477 MB. So:

| Licence a day | How long it takes |
|---|---|
| 500 MB or 1 GB | It stops at once and says so: "stopped: this licence is too small for the test data" |
| 2 GB | About 9 days, on a Splunk without other logs |
| 5 GB | 3 days |
| 10 GB | 2 days |

| Line or message | Meaning |
|---|---|
| "Not installed." | As shipped. |
| "Installing: 340 of 2049 files." | At work. |
| "waiting for tomorrow's licence: 7.90 of 10.74 GB used today, and the next file is 0.21 GB" | It goes on tomorrow by itself. |
| "the disk is nearly full: ..." | Make room. |
| "Paused at file 340 of 2049." | You paused it. |
| "Installed (2049 files, 9.06 GB)." | Done. "N could not be fetched" may follow: they were tried three times. |
| "3 may be missing (Splunk did not say whether it took them; they were not handed over again)" | It is not known whether Splunk took these files: the answer got lost, or the run was killed at that moment. They may be in the index or not. The app does not send them again, and no button fetches them again; the last one is named. A few missing recordings do no harm. |
| "stopped: ... could not be locked (...), so no batch was started" | One batch runs at a time on one machine, and the server's operating system keeps the lock on an empty file, `aeth_attackdata.lock` in `$SPLUNK_HOME/var/spool/aeternae_attackdata`. It could not be made: check the rights of that folder and the disk. The next batch starts by itself when it can. |
| "the install state could not be saved: Splunk's store does not answer. ..." | Wait a minute, then try again. |
| "index aeth_attackdata already holds ... events from an earlier install." | Was it complete? **It is already installed**. If not, delete the index and start again. |
| "only an admin can install the test data" | Sign in as admin. |
| "Splunk did not say how much of today's licence is used" | It does not start without knowing. Look at Settings > Licensing. |

**How to look at it.** The recordings are old, and the hourly searches read the last hour only. So they open no alerts. Run a detection by hand:

1. **Setup > Data**: **Look back** "All time", **Scan again**. At `windows_process_creation` press **Add new index**. Now the source also reads the test data.
2. **Detect > Detections**: type a name in the search field, for example `mimikatz`, and click a row. Press **Run its search over the last 7 days** and change the time to "All time".
3. When you are done: **Look back** "7 days", **Scan again**, at that source **Switch off** and then **Switch on**. It reads your own logs only again.

**On two search heads that share one KV store** the lock does not help, because it holds for one machine: in rare cases both take the same file, and it is indexed twice.

**To remove it:** Settings > Indexes, delete `aeth_attackdata`.


### 3.13 What has no section in Setup

| Topic | How it is | How to change it |
|---|---|---|
| **Backup** | Every night at 3:17 all records of the app (not the logs, not the keys, nor the two lists that only pass through: the answers of the lookup services and audit events that wait) go into one file in `$SPLUNK_HOME/var/aeternae_backup`. The last 14 are kept | Nothing to set. Copy the folder to another machine now and then |
| **Overdue alerts** | On Triage an alert without an owner counts as overdue after: critical 15 minutes, high 1 hour, medium 4 hours, low 1 day | As admin, with your own minutes: the command below this table |
| **Repeats** | The same detection for the same entity within 24 hours adds to the open alert. After it was closed, a new hit opens a new alert | Not meant to be changed |
| **How long evidence is kept** | Index `aeth_audit`: two years | Settings > Indexes, or `frozenTimePeriodInSecs` in `local/indexes.conf` |
| **Old closed alerts** | Are kept for ever | Switch on the saved search "AETH Backup - Delete old closed alerts": once a week it deletes alerts closed more than 365 days ago, with their notes, after a backup. One that cannot be deleted stays, and the others go on: "2 alerts could not be purged and stayed. ..." names them, with the reason, in the answer and in the log. An alert to which somebody writes a note while its older notes are being deleted stays as well; those are then only in the backup |
| **Optimizer** | Looks every hour and tells you ("Tell me") | On its own page: **Off**, **Tell me**, **Fix the safe ones** |
| **Threat lists** | Come by themselves (1.7) | Settings > Data inputs > AETH OSINT lists: disable what you do not want |
| **Colours and logo** | The app is dark and carries the Aeternae mark. Your site's name stands next to it | **Name of this site** in Setup > Data. The mark stays: see `BRANDING.md` |
| **Language** | English | |

Overdue times of your own, in minutes. Run it on the Splunk server, in a Linux shell; it writes the record `sla` and asks for the admin's password:

```text
U=https://localhost:8089/servicesNS/nobody/aeternae_threat_hunting
curl -k -u admin -H "Content-Type: application/json" \
  $U/storage/collections/data/aeth_settings/batch_save \
  -d '[{"_key": "sla", "critical": 60, "high": 240, "medium": 1440, "low": 4320}]'
```

**Backup and restore by hand** (admin only, in the search page):

| Search | What it does |
|---|---|
| `\| aethbackup action=run` | Writes a backup now |
| `\| aethbackup action=list` | Lists the files, the newest first |
| `\| aethbackup action=purge days=365` | Does by hand what the weekly search does. 90 days at least |
| `\| aethbackup action=restore file=aeth-20261224-031700.json.gz collection=aeth_alerts confirm=aeth_alerts` | Brings one collection back |

A restore writes the records of the backup over records with the same key. Newer records stay, nothing is deleted. The usual collections: `aeth_alerts`, `aeth_notes`, `aeth_tickets`, `aeth_jobs`, `aeth_tuning`, `aeth_suppress`, `aeth_rule_state`, `aeth_client_rules`,
`aeth_clients`, `aeth_settings`. Type the keys again after a move to another server: they are not in the backup.
