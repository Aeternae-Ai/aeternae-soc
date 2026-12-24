# What a pack is, and your first pack

From the Aeternae SOC manual, version 0.11.0 build 176. Section numbers are the book's.

**Contents.** A.1 What a pack is, and when to make one; Pack, own alert, or a rule for the pipeline?; The way from a rule to an alert; A.2 Your first pack in ten minutes; Step 1: the file; Step 2: check it without Splunk (optional); Step 3: install it; Step 4: see it work; The file, line by line; Backslashes and quotes; Step 5: change it

### A.1 What a pack is, and when to make one

The app comes with several thousand detections of its own. A pack is how you add more without touching the app: one text file whose name ends in
`.aethpack.json`. You choose it in **Setup > Detection packs**, read what is in it, and press **Install this pack**.

* Nothing restarts, and the app is not rebuilt.
* Every detection is tried on your Splunk before it runs. One that does not work, or that would flood your queue, is *parked*: it stays in the list
  with the reason and does not run.
* The rest runs once an hour and opens alerts in the same triage queue as the detections that come with the app. Muting, exclusions, switching a rule
  off, tickets and clients work for them in the same way.
* An upgrade of the app leaves the packs you installed alone.

#### Pack, own alert, or a rule for the pipeline?

```text
 I want to detect something
            |
            v
 +-------------------------------+  yes
 | One search, for this Splunk   | -----> an alert of your own             (part B)
 | only, and I need it today?    |        one form, two minutes
 +-------------------------------+
            | no
            v
 +-------------------------------+  yes
 | More than a handful, or with  | -----> a pack                           (this part)
 | versions, tests, or to be     |        one file, installed in Setup
 | given to somebody else?       |
 +-------------------------------+
            | no
            v
 +-------------------------------+  yes
 | Should it become part of the  | -----> a rule for the pipeline          (A.6)
 | app itself, for everybody?    |        a Sigma file, checked and built in
 +-------------------------------+
```

| | Alert of your own | Pack | Rule for the pipeline |
|---|---|---|---|
| You write | a search in a form | a JSON file | a Sigma file (YAML) |
| How many | one at a time | 1 to 2,000 in a file | one per file, any number |
| Runs | every 5 or 15 minutes, every hour, every 4 hours, or once a day | every hour | every hour |
| Tested by | the button **Try it** | your test events and your real logs, at every install | `lint` offline, then `validate` on a Splunk |
| Needs | nothing | a text editor | the source, Python, a new package of the app |
| **Mute**, **Switch rule off**, exclusions | yes | yes | yes |
| Kept apart per client | when you write it that way | when you write it that way (A.4) | the build does it |
| Listed on the Detections page | no | yes, in a table of its own | yes |
| Counted in ATT&CK coverage | no | no | yes |

#### The way from a rule to an alert

```text
  YOUR FILE               SETUP > DETECTION PACKS                     EVERY HOUR
 +--------------+        +---------------------------+
 | my_rules     | choose | 1. The file as a whole    | wrong
 | .aethpack    |------->|    id, name, version,     |-----> "This pack cannot be installed"
 | .json        |        |    licence, sources       |
 +--------------+        +-------------+-------------+
                                       | fine: you see what it brings
                                       | and press "Install this pack"
                         +-------------v-------------+
                         | 2. Each detection, here   | fails
                         |    Splunk accepts it      |-----> parked, with the reason
                         |    silent without data    |
                         |    at most 10 in 24 hours |
                         |    its own tests          |
                         +-------------+-------------+
                                       | passes: live
                         +-------------v-------------+     +---------------------------+
                         | 3. Grouped by source,     |     | AETHP my_rules 001 - ...  |
                         |    15 to a search, and    |---->| runs at a fixed minute    |
                         |    put on a schedule      |     | over one hour of logs     |
                         +---------------------------+     +-------------+-------------+
                                                                         | each row found
                                                           +-------------v-------------+
                                                           | rule switched off? stop   |
                                                           | title, severity, client   |
                                                           +-------------+-------------+
                                                                         | alert action
                                                           +-------------v-------------+
                                                           | muted? excluded? stop     |
                                                           | same thing still open?    |
                                                           |   yes: add to that alert  |
                                                           |   no:  open a new alert   |
                                                           +-------------+-------------+
                                                                         v
                                                                   TRIAGE QUEUE
```


### A.2 Your first pack in ten minutes

You will install a pack with three small detections, see one of them fire, and change it.

**Before you start.** You are signed in to Splunk as an admin, and **Setup > Data** has found some logs. It does not matter which: a detection whose
logs are missing simply finds nothing.

| Minute | What you do |
|---|---|
| 0 to 2 | Save the file below as `example_first_pack.aethpack.json`. The finished file is `example.aethpack.json`. |
| 2 to 3 | Optional: check it on the command line (step 2). |
| 3 to 6 | Install it in Setup (step 3). |
| 6 to 10 | Set off one of the detections on a test machine and read what will happen next (step 4). |

#### Step 1: the file

```json
{
 "aeth_pack": 1,
 "id": "example_first_pack",
 "name": "Example first pack",
 "version": "1.0.0",
 "author": "Example",
 "license": "CC0-1.0",
 "homepage": "https://example.org/first-pack",
 "description": "Three small detections that show how a pack is built.",
 "sources": {
  "process":  { "label": "Windows process creation", "uses": "aeth_ls_windows_process_creation" },
  "security": { "label": "Windows Security log", "uses": "aeth_ls_windows_security" },
  "ssh":      { "label": "Linux SSH logons", "find": "sourcetype=\"linux_secure\" OR sourcetype=\"syslog\"" }
 },
 "detections": [
  {
   "id": "program_from_public_folder",
   "title": "Program started from the Public folder",
   "severity": "medium",
   "mitre": ["T1204.002"],
   "source": "process",
   "search": "Image=\"*\\\\Users\\\\Public\\\\*\" NOT Image=\"*\\\\Users\\\\Public\\\\Tools\\\\*\"",
   "description": "Every user may write to C:\\Users\\Public, so malware is often put there and started.",
   "falsepositives": "Portable tools that an administrator keeps in the Public folder.",
   "reference": "https://attack.mitre.org/techniques/T1204/002/",
   "tests": [
    { "name": "unknown program", "expect": true,
      "event": { "EventCode": 1, "Image": "C:\\Users\\Public\\update.exe", "User": "EXAMPLE\\alice" } },
    { "name": "our own tools", "expect": false,
      "event": { "EventCode": 1, "Image": "C:\\Users\\Public\\Tools\\inventory.exe" } },
    { "name": "installed program", "expect": false,
      "event": { "EventCode": 4688, "Image": "C:\\Program Files\\Example\\app.exe" } }
   ]
  },
  {
   "id": "failed_logon_burst",
   "title": "Many failed Windows logons from one source",
   "severity": "medium",
   "mitre": ["T1110"],
   "source": "security",
   "search": "EventCode=4625 | `aeth_client` | stats count as failures by aeth_client dest src | where failures >= 30",
   "description": "Thirty or more failed logons on one computer from one source within an hour.",
   "falsepositives": "A service that still uses an old password. A vulnerability scanner.",
   "reference": "https://attack.mitre.org/techniques/T1110/",
   "tests": [
    { "name": "a failed logon is counted", "expect": true,
      "event": { "EventCode": 4625, "dest": "srv01.example.test", "src": "203.0.113.7" } },
    { "name": "a good logon is not counted", "expect": false,
      "event": { "EventCode": 4624, "dest": "srv01.example.test", "src": "192.0.2.20" } }
   ]
  },
  {
   "id": "ssh_root_password_logon",
   "title": "Password logon as root over SSH",
   "severity": "high",
   "mitre": ["T1021.004", "T1078.003"],
   "source": "ssh",
   "search": "\"Accepted password for root from\" | rex \"for root from (?<src>\\S+) port\" | eval user=\"root\"",
   "description": "Somebody signed in to a Linux machine as root with a password, not with a key.",
   "falsepositives": "Machines where root logons with a password are allowed on purpose.",
   "reference": "https://attack.mitre.org/techniques/T1021/004/",
   "tests": [
    { "name": "root with a password", "expect": true,
      "event": { "message": "Accepted password for root from 203.0.113.7 port 50222 ssh2" } },
    { "name": "root with a key", "expect": false,
      "event": { "message": "Accepted publickey for root from 192.0.2.20 port 50310 ssh2" } },
    { "name": "a wrong password", "expect": false,
      "event": { "message": "Failed password for root from 203.0.113.7 port 50230 ssh2" } }
   ]
  }
 ]
}
```

#### Step 2: check it without Splunk (optional)

In the folder `pipeline/` of the app's source, once `pip install -r requirements.txt` has run:

```text
$ python3 -m aeth_pipeline pack check example_first_pack.aethpack.json
example_first_pack.aethpack.json: fine, 0 detections would be parked by the file check
```

This looks at the form of the file only. Whether a search finds something is decided by your Splunk, in the next step.

#### Step 3: install it

1. Open **Setup** and press **Detection packs**.
2. Go to **Install a pack from a file** and choose the file. Nothing is installed yet. A box shows what the pack brings:

```text
 +------------------------------------------------------------------------------------+
 | Example first pack 1.0.0                                                           |
 | Three small detections that show how a pack is built.                              |
 |                                                                                    |
 | Made by       Example                                                              |
 | Licence       CC0-1.0                                                              |
 | Detections    3                                                                    |
 | Reads         * Windows process creation                                           |
 |               * Windows Security log                                               |
 |               * Linux SSH logons  looks for sourcetype="linux_secure" OR ...       |
 | Test events   Every detection brings its own. One that does not match exactly      |
 |               the events it should is parked.                                      |
 |                                                                                    |
 | [ Install this pack ]  [ Cancel ]                                                  |
 | Each detection is tried on this Splunk first. What fails is parked, not run.       |
 +------------------------------------------------------------------------------------+
```

3. Press **Install this pack** and leave the page open: your browser does the work. The line under the button counts along: "Checking 0 of 3
   detections on this Splunk…", "Writing 3 detections…", "Scheduling 3 searches…".
4. At the top of the list stands the answer: "Installed: Example first pack 1.0.0. 3 detections live in 3 hourly searches."

If it says "2 detections live in 2 hourly searches, 1 parked (click the number to see why)", click **1 parked** in the list. A.7 explains each reason.

#### Step 4: see it work

On a Windows test machine whose logs you collect, run these two lines in a command prompt. They copy a harmless Windows program into the Public folder
and start it there. Delete the copy afterwards.

```text
copy C:\Windows\System32\whoami.exe C:\Users\Public\whoami.exe
C:\Users\Public\whoami.exe
```

First look whether the detection finds it. Paste this into the search page, over the last 15 minutes:

```spl
`aeth_ls_windows_process_creation` Image="*\\Users\\Public\\*" NOT Image="*\\Users\\Public\\Tools\\*"
```

One event? Then wait for the hourly search. (Detections that come with the app may notice the copied program as well.) It always reads the hour that
ended five minutes before it runs, so an alert comes between 5 and 75 minutes after the event:

```text
 event 10:12                      the search of this pack runs at minute 30
    |
 ---+-----------+-----------------+------------------------------+---------------->
    |           |                 |                              |
  10:12       10:25             10:30                          11:30
                ^                 |                              |
                |                 +- reads 09:25 to 10:25        +- reads 10:25 to 11:25
                |                    finds the event of 10:12       would find one of 10:26
                +- end of the first window
```

The alert in the queue then looks like this:

| In the alert | Value | Where it comes from |
|---|---|---|
| Title | `Example first pack: Program started from the Public folder` | name of the pack, then `title` |
| Severity | medium | `severity` |
| Entity | `ws01.example.test / EXAMPLE\alice` | computer and user of the event |
| ATT&CK | T1204.002 | `mitre` |
| Under "Detection" | explanation, known false positives, "From the pack Example first pack, by Example (CC0-1.0)" and a link | `description`, `falsepositives`, `author`, `license`, `reference` |

#### The file, line by line

**The head.** It says what the pack is.

| Line | What it means |
|---|---|
| `"aeth_pack": 1` | "This is a pack for this app, format 1". The number 1, without quotes. |
| `"id": "example_first_pack"` | The pack's name for the machine. It goes into the id of every alert. Never change it later. |
| `"name": "Example first pack"` | The pack's name for people. It stands in front of every alert title. |
| `"version": "1.0.0"` | Change it with every change you hand out, so that everybody sees which one is installed. |
| `"author"`, `"license"` | Who wrote it, and under which licence others may use it. Without a licence the pack is refused. |
| `"homepage"`, `"description"` | Where it comes from, and what it is for. |

**The sources.** They say which logs the detections read. Each has a short name that you make up.

| Line | What it means |
|---|---|
| `"process": { ... "uses": "aeth_ls_windows_process_creation" }` | Use one of the app's own sources: every started Windows program, from Sysmon or from the Security log. Where these logs are is decided in **Setup > Data**, not here. |
| `"security": { ... "uses": "aeth_ls_windows_security" }` | The same for the Windows Security log. |
| `"ssh": { ... "find": "sourcetype=\"linux_secure\" OR ..." }` | A source of the pack's own: it says itself what selects its events. |
| `"label"` | What the page shows to people. |

**The first detection** looks at one event at a time.

| Line | What it means |
|---|---|
| `"id"` | The detection's name inside the pack. The full rule id is `pack:example_first_pack:program_from_public_folder`. |
| `"title"`, `"severity"`, `"mitre"` | What the alert is called, how urgent it is, and which ATT&CK technique it shows. |
| `"source": "process"` | Read this source. The app puts it in front of the search. |
| `"search"` | What to look for in these logs. Here: a program that was started from the Public folder, but not from its folder `Tools`. |
| `"description"`, `"falsepositives"`, `"reference"` | What the analyst reads next to the alert. |
| `"tests"` | Three made-up events, and whether the search must find each of them. |

**The second detection** counts.

| Part of its search | What it does |
|---|---|
| `EventCode=4625` | Keeps the failed logons. |
| `` `aeth_client` `` | Writes on every event whose client it belongs to. It has to stand before the counting (A.4). |
| `stats count as failures by aeth_client dest src` | Counts per client, computer and source address. |
| `where failures >= 30` | Keeps what is worth an alert. |

**The third detection** looks for a sentence in the log line. The field `src` does not exist in that log, so `rex` cuts the address out of the text,
and `eval` writes down the user. Both names, `src` and `user`, are ones the queue understands (A.3).

#### Backslashes and quotes

This is where most first packs go wrong. A backslash is doubled once in a search, and doubled again in a JSON file.

| Where you write it | What you write |
|---|---|
| in the log | `C:\Users\Public\update.exe` |
| in a search | `Image="*\\Users\\Public\\*"` |
| the same search in the pack file | `"search": "Image=\"*\\\\Users\\\\Public\\\\*\""` |
| in a test event in the pack file | `"Image": "C:\\Users\\Public\\update.exe"` |
| a regular expression in a search | `rex "from (?<src>\S+) port"` |
| the same in the pack file | `rex \"from (?<src>\\S+) port\"` |

Make it easy for yourself: build the search in Splunk's search page until it does what you want. Then let a program write the JSON. On a machine with
Python this prints a search ready to be pasted, quotes included:

```text
$ python3 -c "import json,sys; print(json.dumps(sys.stdin.read().strip()))" < my_search.txt
"Image=\"*\\\\Users\\\\Public\\\\*\""
```

#### Step 5: change it

1. In the second detection replace the search. This one also says how many accounts were tried and which, and when it last happened:

```text
EventCode=4625 | `aeth_client`
 | stats count as failures dc(user) as accounts values(user) as account_list
         max(_time) as _time by aeth_client dest src
 | where failures >= 30
```

   In the file it has to be one line.
2. Set `"version": "1.1.0"`.
3. Choose the file again. The button now reads **Update from 1.0.0 to 1.1.0**, and the line under it "Version 1.0.0 is installed. Switches and tunings
   of its detections are kept."

To clean up, press **Remove** in the list, and once more when it asks "Click again to remove".
