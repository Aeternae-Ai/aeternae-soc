[Contents](README.md) | [Back: Packs, alerts and clients](08-packs-alerts-and-clients.md) | [Next: B. An alert of your own](10-an-alert-of-your-own.md)

## A. Making and installing packs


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


### A.3 The file format


#### Rules for the whole file

| Rule | Value |
|---|---|
| Form | JSON: double quotes around every name and text, a comma between two entries, none after the last one, no comments |
| Encoding | UTF-8 |
| Name | any; `<id>.aethpack.json` is the custom |
| Size | at most 8 MB |
| Detections | 1 to 2,000 |
| Keys the app does not know | ignored. You may keep notes in a key of your own, for example `"note"` |

One wrong thing in the head or in a source stops the whole pack. One wrong thing in a detection parks that detection only.


#### Keys of the pack

| Key | Type | Required | Rule | What it does |
|---|---|---|---|---|
| `aeth_pack` | number | yes | exactly `1` | Marks the file as a pack. |
| `id` | text | yes | 3 to 31 characters: `a-z`, `0-9`, `_`, first a letter | Name for the machine: part of every rule id, of the search names and of the pack's own macros. The same id again means "this is a newer version of that pack". |
| `name` | text | yes | 3 to 80 characters: letters, digits, spaces and `_ . , ( ) & + -`, first a letter or a digit | Shown in the list. Stands in front of every alert title. |
| `version` | text | yes | 1 to 31 characters: letters, digits, `.`, `_`, `-`, first a letter or a digit | Shown in the list. For a file the page only asks whether two versions are the same text. For the packs that come with the app it compares the numbers, part by part, so that an older one does not replace a newer one by itself. |
| `license` | text | yes | not empty; 200 characters are kept | Shown in the list, and with every alert for detections that name no licence of their own. |
| `author` | text | no | 200 characters are kept | "Made by". Used for detections that name no author. |
| `homepage` | text | no | 300 characters are kept | Kept with the pack. No page shows it today. |
| `description` | text | no | 8,000 characters are kept | Shown before the installation and in the list. A line break starts a new paragraph. In the list a long text is folded behind "More about this pack". |
| `sources` | object | no | see below | The logs the detections read. |
| `detections` | list | yes | 1 to 2,000 | The detections. |


#### Keys of a source

`sources` is an object. Each key in it is a short name you make up: 2 to 41 characters, `a-z`, `0-9` and `_`, first a letter.

| Key | Required | Rule | What it does |
|---|---|---|---|
| `label` | no | 200 characters are kept | What people see under "Reads". Without it the short name is shown. |
| `uses` | one of the two | begins with `aeth_ls_` or `aeth_escu_src_`, then `a-z`, `0-9`, `_` | The app's own source macro. |
| `find` | one of the two | 3 to 400 characters, without `\|`, backquote, `[` and `]` | What selects the events. |

When a source has both, `uses` counts and `find` is ignored.


#### Keys of a detection

| Key | Type | Required | Rule | What it does |
|---|---|---|---|---|
| `id` | text | yes | 2 to 81 characters: letters, digits, `_`, `.`, `-`, first a letter or a digit; once per pack | The rule id is `pack:<pack id>:<id>`. Switches, mutes and exclusions hang on it: never change it, and never give an old id to another detection. |
| `title` | text | yes | 3 to 200 characters | The alert's title, after the name of the pack. |
| `severity` | text | yes | `critical`, `high`, `medium` or `low`, in small letters | Severity of the alert. |
| `search` | text | yes | 3 to 20,000 characters; see below | What to look for. |
| `source` | text | no | a short name from `sources` | Which logs to read. Without it the search has to say so itself. |
| `mitre` | list, or text with commas | no | `T1059` or `T1059.001` each | ATT&CK techniques: chips on the alert that lead to the coverage page. |
| `description` | text | no | 8,000 characters are kept | Shown on the alert under "Detection" and on the Detections page. |
| `falsepositives` | text | no | 4,000 characters are kept | Shown as "Known false positives". |
| `reference` | text | no | 4,000 characters are kept | Shown as the link "source" when it begins with `https://`. |
| `author` | text | no | 200 characters are kept; without it the pack's author | Shown on the alert: "by ...". |
| `license` | text | no | 200 characters are kept; without it the pack's licence | Shown on the alert, in brackets. |
| `tests` | list | no | 1 to 12 tests | See A.5. |

A few of these texts deserve care, because an analyst reads them at three in the morning:

* **title**: what happened, not how it is found. "Password logon as root over SSH", not "sshd regex 4".
* **description**: what it means, why it matters, and the first thing to check.
* **falsepositives**: what else looks like this. "Unknown" helps nobody.
* **severity**: `critical` only for something you would get out of bed for.


#### What a search may and must do

| Rule | Why |
|---|---|
| With a `source`, the search is only what comes after the source: `EventCode=4625 user="admin*"`. It must not begin with `\|`. | The app writes the source in front of it. |
| Without a `source`, it is complete and begins with `index=`, a macro in backquotes, `(` or `\|`. | Otherwise Splunk would search nobody knows where. |
| It may use the commands that read, listed below, and no others. What a macro or a saved search in it holds counts as well: Splunk writes them out before the search is tried. | A pack is somebody else's file. It may look, and nothing else. |
| Quotes and square brackets have to pair up. | The search stands between square brackets next to others. |
| It should not set its own time, such as `earliest=-7d`. | The app gives every detection one hour. A time inside the search wins over that, also in the checks of the installation. |
| Every row it returns is a finding. | There is no threshold after it. If one event is not enough, count and add a `where`. |

The commands a search of a pack may use (since build 193; before, it was a list of the forbidden ones):

```text
search where eval stats eventstats streamstats timechart chart table fields head tail sort dedup rename rex regex
spath top rare lookup inputlookup tstats mstats metadata fieldsummary bin bucket transaction mvexpand mvcombine makemv
fillnull filldown convert iplocation makeresults join append appendcols appendpipe union foreach addtotals
addcoltotals datamodel from eventcount replace reverse xmlkv xpath extract kv multikv strcat format return cluster
rangemap untable xyseries nomv fieldformat typer tags highlight uniq accum autoregress delta trendline predict
anomalies anomalousvalue anomalydetection outlier associate multisearch correlate contingency erex addinfo gauge
geostats timewrap selfjoin set diff fromjson tojson
```

A few words are also looked for behind a `|` inside quotes: `delete`, `outputlookup`, `outputcsv`, `collect`, `sendemail`, `sendalert`, `script`, `run`, `dbxquery`, `rest`, `map`,
`loadjob` and their relatives. So `match(Image,"cmd|script")` is refused. Put that word first, `"(script|cmd)"`, and it passes. The lookup `dnslookup` is refused, because it asks the network.


#### Which columns of a result the queue understands

A detection hands over rows. The queue looks for these names in each row. The first one that has a value counts.

| For | Names, in this order |
|---|---|
| the computer | `dest`, `Computer`, `ComputerName`, `host`, `dvc` |
| the user | `user`, `User`, `TargetUserName`, `SubjectUserName`, `Account_Name`, `userIdentity.userName`, `userPrincipalName` |
| the source address | `src`, `src_ip`, `clientip`, `SourceIp`, `IpAddress`, `Source_Network_Address`, `sourceIPAddress`, `ipAddress` |
| the time | `_time`. A row without it counts as "now". |
| the client | `aeth_client`, or else `index`, `host`, `sourcetype` and `splunk_server` |

For packs the entity is always made in the same way: computer, user and source address, those that are there, with ` / ` between them. Rows with the
same rule, entity and client become one alert, and the number of rows is its **Hits**.

* Values such as `-`, `N/A`, `unknown`, `null`, `none`, `NOT_TRANSLATED`, `0.0.0.0` and `::` count as empty.
* When a value has several lines, the first one counts.
* A row with none of these names gets the entity `(none)`. All such rows then land in one alert. So keep at least one of the names after a `stats` or
  `table`: write `by dest user`, or rename: `| rename hostname as dest`.

The alert's summary shows the first six filled columns of the first row. Put what matters most first.


#### What the app makes out of the file

| Out of | The app makes | Where you can see it |
|---|---|---|
| the pack | a record in the KV collection `aeth_packs` | **Setup > Detection packs** |
| each detection | a record in the KV collection `aeth_pack_rules`, live or parked | the Detections page, last table |
| each source with `find` | a macro `aeth_pk_<pack id>_<short name>` | `Settings > Advanced search > Search macros` |
| the live detections | searches `AETHP <pack id> <number> - <source>` | `Settings > Searches, reports, and alerts` |


### A.4 Sources, field names and clients


#### How a detection finds the logs of any Splunk

A detection must not say `index=wineventlog`: in the next Splunk the same logs lie in `win_prod`. So it names a source, and each Splunk knows where
that source is.

```text
  THE PACK SAYS                   THIS SPLUNK SAYS                      THE LOGS
 +----------------------+        +--------------------------+         +------------------+
 | "source": "security" |        | macro                    |         | index=win_prod   |
 | "uses":              |------->| aeth_ls_windows_security |-------->| WinEventLog:     |
 | "aeth_ls_windows_    |        | written by Setup > Data  |         | Security         |
 |  security"           |        | when it finds the logs   |         +------------------+
 +----------------------+        +--------------------------+
                                       |
                                       | logs not found yet: the macro points to an
                                       | index that does not exist. The detection is
                                       v live, finds nothing, and starts by itself later
```

So **live** in a pack means "sound and scheduled". It does not mean that its logs are there. The Data sources page (menu **Detect**) shows for each
source whether it is **Switched on**, what it **Reads**, and the name of its **Macro**: the name to write after `uses`.

> **After you switch a source on**, install the packs that read it once more (A.7, "Trying the parked ones again"). The check "at most 10 results in
> 24 hours" was made while there was no data, so it could not find a noisy one.


#### The app's own sources that packs use most

The second column says what is in it. The third names fields its detections filter on, so you may rely on them where the logs are complete.

| Macro for `uses` | Events | Fields to rely on |
|---|---|---|
| `aeth_ls_windows_process_creation` | started programs: Sysmon event 1 and Security event 4688 | from both: `Image`, `ParentImage`, `CommandLine`, `User`, `IntegrityLevel`. From Sysmon only: `OriginalFileName`, `ParentCommandLine`, `Hashes`, `CurrentDirectory`, `Company`, `Product` |
| `aeth_ls_windows_security` | the whole Security log | `EventCode`, `user`, `src`, `dest`, `SubjectUserName`, `TargetUserName`, `Logon_Type`, `Object_Name`, `Share_Name`, `Service_Name`, `Task_Name`. `src` is there on logons (4624, 4625) only |
| `aeth_ls_windows_system` | the System log | `EventCode`, `SourceName`, `Service_Name`, `Service_File_Name` |
| `aeth_ls_windows_ps_script` | PowerShell script text, event 4104 | `ScriptBlockText` |
| `aeth_ls_windows_network_connection` | Sysmon 3 | `Image`, `DestinationIp`, `DestinationPort`, `DestinationHostname`, `Initiated`, `User` |
| `aeth_ls_windows_dns_query` | Sysmon 22 | `QueryName`, `Image` |
| `aeth_ls_windows_file_event` | files created, Sysmon 11 | `TargetFilename`, `Image` |
| `aeth_ls_windows_registry_event` | Sysmon 12 to 14 | `TargetObject`, `Details`, `EventType`, `Image` |
| `aeth_ls_windows_windefend` | Microsoft Defender | `EventCode`, `Name`, `Path`, `Process_Name` |
| `aeth_escu_src_sysmon` | everything from Sysmon | the names Sysmon uses |
| `aeth_ls_webserver` | access logs | `clientip`, `method`, `uri_path`, `uri_query`, `status`, `useragent`, `referer` |
| `aeth_ls_proxy` | web proxy | `uri_path`, `site`, `http_method`, `http_user_agent`, `status` |
| `aeth_ls_dns` | DNS on the network | `query`, `query_type`, `answer` |
| `aeth_ls_linux_auditd` | Linux audit log | `type`, `exe`, `comm`, `a0`, `a1`, `name` |
| `aeth_escu_src_linux_secure` | logons and sudo on Linux | the text of the line |
| `aeth_ls_okta` | Okta System Log | `eventType`, `outcome.result`, `actor.alternateId`, `target{}.displayName` |
| `aeth_ls_aws_cloudtrail` | AWS CloudTrail | `eventName`, `eventSource`, `errorCode`, `userIdentity.arn`, `sourceIPAddress` |
| `aeth_ls_azure_signinlogs`, `aeth_ls_azure_auditlogs` | Entra ID sign-ins and changes | depends on the add-on: look at your events first |
| `aeth_ls_m365_audit` | Microsoft 365 audit | `Operation`, `Workload`, `ResultStatus`, `ObjectId` |

The app has 126 sources with names that begin with `aeth_ls_` and 99 with `aeth_escu_src_`. The Data sources page lists all of them.

**Look before you rely on a field.** This shows which fields a source really has here, and how often:

```spl
`aeth_ls_windows_security` EventCode=4625 | head 1000 | fieldsummary | where count>0
| table field count distinct_count values
```

Two traps with names:

* Splunk tells capital letters from small ones in the names of fields: `eventType` is not `eventtype`.
* A name with a dot or with braces, such as `outcome.result`, works as it is after `search`, but needs single quotes in `where` and `eval`:
  `where 'outcome.result'="FAILURE"`.


#### A source of your own

When the app has no source for your logs, let the pack bring one:

```json
"vpn": { "label": "VPN gateway", "find": "index=network sourcetype=\"vpn:gateway\"" }
```

The installation makes a macro out of it:

```text
 name         aeth_pk_<pack id>_vpn
 definition   index=* (index=network sourcetype="vpn:gateway")
```

| Good to know | |
|---|---|
| Select by source type | It is the same in every Splunk. The index is not. |
| Name the index when the pack is only for you | `index=*` in front of it makes Splunk look into every index; an index in `find` narrows that again and saves time. |
| Narrowing the macro by hand | You can change it under `Settings > Advanced search > Search macros`. An update of the pack writes the macro anew, so your change is gone. Write it into `find` instead. |
| Logs in another Splunk | `index=*` covers the indexes of this Splunk. For a federated index change the macro by hand, after each update. |
| Is there an app source already? | Then prefer `uses`. It follows what Setup finds, and needs no upkeep. |


#### Clients: the macro aeth_client

Skip this if you watch one organisation. If you have clients (part C), every alert has to know whose it is.

A row that still is an event carries `index`, `host` and `sourcetype`. The end of the pack search works out the client from these: you have nothing to
do. A row made by `stats`, `table`, `fields` or `timechart` often has lost them:

```text
 WITHOUT aeth_client                            WITH aeth_client

 event  index=acme_corp  host=DC01              event  index=acme_corp  host=DC01
 event  index=beta_ltd   host=DC01              event  index=beta_ltd   host=DC01
          |                                              |
          |                                     | `aeth_client`      writes the client on
          |                                              |            each event
 | stats count by dest                          | stats count by aeth_client dest
          |                                              |
 DC01  count=2                                  acme-corp  DC01  count=1
                                                beta-ltd   DC01  count=1
 One row, two companies mixed,                  Two rows, each with its owner,
 and it belongs to nobody.                      and each counted on its own.
```

| Your search | Write |
|---|---|
| returns events as they are | nothing |
| counts or reshapes | `` ... \| `aeth_client` \| stats count by aeth_client dest `` |
| uses `table` or `fields` after it | name `aeth_client` there as well |
| removes doubles | `` ... \| `aeth_client` \| dedup aeth_client dest ``: otherwise two clients' DC01 count as one |
| begins with `tstats` | `` \| tstats count where index=* by index host \| `aeth_client_tstats` \| ... `` : `index` has to be in the `by` |

Without clients the macro writes `-` on every row, which means "this site". So it does no harm: put it into every detection that counts. Then your
pack also works for somebody who has clients.

The built-in detections of the app do not need this care: the build writes the macro into them. For packs, those on the app's shelf included, and for
alerts of your own nobody does it for you.


### A.5 Tests inside a pack

A test is a made-up event and the answer you expect. The tests run at every installation, on the Splunk the pack is installed on. They protect you
from three things: a typing mistake in the search, a change that breaks an old case, and a Splunk that reads the search differently.

```json
"tests": [
  { "name": "root with a password", "expect": true,
    "event": { "message": "Accepted password for root from 203.0.113.7 port 50222 ssh2" } },
  { "name": "root with a key", "expect": false,
    "event": { "message": "Accepted publickey for root from 192.0.2.20 port 50310 ssh2" } }
]
```

| Key | Required | Rule |
|---|---|---|
| `event` | yes | the event as a JSON object with at least one field |
| `expect` | yes | `true`: the search must find it. `false`: it must not. Without quotes. |
| `name` | no | shown when the test fails. Without it: "test 1", "test 2", and so on. |

A detection has 1 to 12 tests. A search that begins with `|` cannot have any.


#### How they run

The app makes events out of the test texts, lets Splunk read the fields out of the JSON, and runs the first part of the search over them:

```text
 | makeresults count=2          two empty rows
 | eval _raw=...                each gets one test event as its text
 | spath                        JSON fields become Splunk fields
 | search <first part of your search>
 | stats values(aeth_n) as hit  which of them came through?
```

"First part" means everything up to the first command that counts, groups, sorts or cuts. These commands end it: `stats`, `eventstats`, `streamstats`,
`timechart`, `chart`, `top`, `rare`, `dedup`, `transaction`, `bucket`, `bin`, `sort`, `head`, `tail`, `table`, `fields`, `tstats`, `join`, `append`.

```text
 EventCode=4625 | `aeth_client` | stats count as failures by ... | where failures >= 30
 \____________________________/   \_________________________________________________/
        this part is tested                     this part is not
```

So a test says whether *one event* is taken into the count. Whether 30 is the right number is a question for your real logs.

Three things a test does **not** see:

* **Your source.** The macro in front of the search is left out. A wrong source type stays unnoticed.
* **How Splunk reads your logs.** The test event is JSON, so its fields are called what you call them. If the real log says `Client_Address` and your
  test says `src`, the test passes and the detection never fires. Compare the names with real events (A.4).
* **Long events.** Splunk reads fields only out of about the first 5,000 characters. Keep test events shorter.


#### When one fails

Every test has to come out as marked. If one does not, the detection is parked, and the reason names up to two of them:

`Fails its own test: "root with a key" should not match and does.`

The rest of the pack is installed. Correct the search or the test, raise the version, and install the file again.


#### How to write good ones

1. **Start from a real event.** Search for one, copy the fields the detection looks at, and replace names and addresses with made-up ones.
2. **Write at least two that must match**, one of them an evasive variant: another order of the options, capital letters, a renamed program.
3. **Write at least two that must not match**, and make them hard: the harmless thing that looks most like the attack. An event that has nothing to do
   with it proves nothing.
4. **One test per exception.** Every `NOT ...` in the search deserves an event that shows what it lets through.
5. **Only the fields that matter**, with the names real events have.
6. **When a false alarm teaches you something**, add that event as a new test with `"expect": false` before you change the search.


### A.6 Sigma rules into a pack, and rules for the pipeline


#### What Sigma is

Sigma is a public format for detections. A Sigma rule says in YAML what to look for, without saying in which product. Thousands of such rules are free
to use. The app comes with those of SigmaHQ, Hayabusa and others. When you find a collection that is not in the app, or your team writes its own, one
command turns the folder into a pack.

You need the app's source, Python 3, and once `pip install -r requirements.txt` in the folder `pipeline/`. You do not need a Splunk for it.


#### Step 1: convert

```text
cd pipeline
python3 -m aeth_pipeline pack sigma our-rules \
    --id our_sigma --name "Our Sigma rules" --license "DRL-1.1" \
    --author "Example Security Team" --version 1.0.0 \
    --homepage https://example.org/our-rules \
    --repo-url https://example.org/our-rules/blob/main/ \
    --out our_sigma.aethpack.json
```

| Option | Needed | What it is |
|---|---|---|
| the folder | yes | Every file in it and in its subfolders whose name ends in `.yml`. Files that end in `.yaml` are not read: rename them. |
| `--id`, `--name`, `--license` | yes | As in the head of a pack (A.3). |
| `--out` | yes | The file to write. |
| `--version` | no | Without it: today's date, for example `2026.12.24`. |
| `--author`, `--homepage`, `--description` | no | As in the head of a pack. |
| `--repo-url` | no | Address of the folder on the web. The file's path is put behind it, and the result becomes `reference`, the link on every alert. |
| `--catalog` | no | The list of rules the app already has. Default: `state/catalog.json`. |


#### Step 2: read the report

The command answers in two lines. This is a real run over eight files:

```text
sigma our-rules: 0 already shipped, 1 no log source, 1 not converted, 1 informational
our_sigma: 3 detections, 0 left out (none) -> our_sigma.aethpack.json
```

| Word | What happened to these rules | What you can do |
|---|---|---|
| `already shipped` | The app has a rule with the same id. It is left out, or you would get every alert twice. | Nothing. |
| `no log source` | The rule's `logsource` names a product that the app has no source for. | Write this detection by hand, with a source of your own (A.4). |
| `not converted` | The converter does not understand the rule, for example a mistake in `condition`, or broken YAML. | Ask for the reason, see below. |
| `informational` | Its level is `informational`: it labels an event and is no reason for an alert. | Raise the level in the rule if you want it. |
| `left out` | The converted rule breaks a rule of the pack format. The first three are named with the reason. | See A.9. |

Two kinds are left out without being counted: files without a `detection` part, such as Sigma *correlation* rules, and the second file with the same
id. That is why the numbers can add up to less than the number of files.

`already shipped` needs the list `state/catalog.json`. A fresh copy of the source does not have it: run `python3 -m aeth_pipeline fetch` and then
`python3 -m aeth_pipeline convert` once. Without the list nothing is left out for this reason.

To see why one rule was not converted:

```text
$ python3 -c "from aeth_pipeline import sigma_convert as s; \
  print(s.convert_file('our-rules/x.yml', 'our-rules', 'x')['error'])"
SigmaConditionError: Detection 'selectionn' not defined in detections
```


#### What becomes of a rule

| In the Sigma rule | In the pack | |
|---|---|---|
| `id` | `id` | Without an id one is made from the file's path. Then a renamed file is a new detection. |
| `title` | `title` | at most 200 characters |
| `level` | `severity` | `critical`, `high`, `medium`, `low`; without a level: `medium` |
| `tags`: `attack.t1059.005` | `mitre`: `T1059.005` | tags for tactics are dropped |
| `logsource` | `source` with `uses` | the app's source that fits best |
| `detection` | `search` | field names become the ones Splunk has: `EventID` becomes `EventCode`, `cs-uri-stem` becomes `uri_path` |
| `description`, `falsepositives` | the same | shortened only when very long, and then at the end of a sentence |
| `author` | `author` | kept, because the licences ask for it |
| the file's path | `reference` | with `--repo-url` |

An example. This rule:

```yaml
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        ParentImage|endswith: ['\chrome.exe', '\msedge.exe']
        Image|endswith: ['\wscript.exe', '\cscript.exe']
    condition: selection
```

becomes the source `aeth_ls_windows_process_creation` and this search:

```spl
(ParentImage IN ("*\\chrome.exe", "*\\msedge.exe")) (Image IN ("*\\wscript.exe", "*\\cscript.exe"))
```


#### Step 3: look at it, add tests, check, install

1. Read a few converted searches in the file. Conversion is mechanical: it does not know whether a rule is noisy at your place.
2. Converted detections bring no tests. Add some to those you depend on (A.5).
3. Some authors leave a gap to be filled in, such as `<insert your ...>` or `your_index`. Look for `<insert` and `your_` in the file. Such a detection
   finds nothing, or everything, until you fill the gap.
4. Check the form: `python3 -m aeth_pipeline pack check our_sigma.aethpack.json`. It accepts several files at once and ends with exit code 1 when one
   cannot be installed.
5. Install it (A.7).

Two more collections have a converter of their own: `pack okta FOLDER --out FILE` for Okta's *customer-detections*, and `pack car FOLDER --out FILE`
for the MITRE *Cyber Analytics Repository*. Both results already come with the app.


#### Licences: what you must keep

A detection is somebody's work. The app refuses a pack without a licence, but it does not read the licence for you. The usual ones, in short:

| Licence | When you pass the pack on | In the pack file |
|---|---|---|
| DRL 1.1 (Sigma, Hayabusa) | Keep the author, a link to the rule or the rule set, and the name of the licence with its text or a link. This counts for changed rules too. | `author`, `reference`, `license` of each detection |
| | When you *use* the rules, messages about matches have to name the author. The app does: author, licence and link stand on every alert. | `author` |
| Apache 2.0 | Give a copy of the licence, keep the notices, and say that you changed something. | `license`, `author`; "changed by ..." in `description` |
| MIT | Keep the copyright notice and the licence text. | `license`, `author`; put the text next to the pack |
| CC0 1.0 | Nothing is asked for. Naming the author is polite. | `license` |
| GPL 3.0 | Whoever gets the pack must get it under the GPL as well. Keep such rules in a pack of their own; do not mix them with others. | `license` |
| None stated | Then nobody gave you permission to pass it on. Ask the author. | do not share it |

When a pack mixes rules from several places, give each detection its own `license` and `author`. The texts of the common licences lie in the folder
`licenses/` of the source. This is a summary by people who are not lawyers.


#### Rules for the pipeline

A rule in the pipeline becomes part of the app. Choose this way when you change the app itself, or want to send a detection to its authors.

```text
 rules/aeth/<area>/<name>.yml
        |
        |  lint        offline: form, field names, conversion, your test events
        v
        |  convert     every rule set becomes one list      (needs: fetch, once)
        v
        |  validate    each new search is tried on a Splunk (needs: a token)
        v
        |  build       live rules are packed, 20 to a search, and split per client
        v
 aeternae_threat_hunting.tgz  ---- install like any upgrade of the app
```

The full rules are in `pipeline/RULE_WRITING.md`. The most important ones:

1. **One Sigma file per rule**, in `pipeline/rules/aeth/<area>/`, named `<category>_<short_name>.yml`. The file in `rules/aeth/_example/` is the
   pattern to copy.
2. **Required keys**: `title` (at most 100 characters, used once), `id` (a new UUID), `status`, `description`, `author`, `date`, `tags` (at least one
   ATT&CK technique), `logsource`, `detection`, `falsepositives`, `level` (`low`, `medium`, `high`, `critical`), and `aeth_tests`.
3. **Only sources and fields from the table** in `RULE_WRITING.md`: the Windows logs, Sysmon and the web server's access log. For anything else write
   a pack.
4. **Allowed modifiers**: `contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `windash`, `exists`. No words without a field, no counting, no
   time windows.
5. **Tests are not optional**: at least one event under `aeth_tests: match` and one under `aeth_tests: no_match`. They use Sigma's field names.

Check your rules. This needs no Splunk:

```text
$ python3 -m aeth_pipeline lint rules/aeth/my_area
FAIL proc_creation_my_rule.yml
     - tags need at least one attack.tNNNN technique
     - fields not in the windows_process_creation schema: ['CommandLineX']
     - aeth_tests.match[0] did not match but should
1 rule(s), 1 failing
```

Then build the app with them. The commands run in the folder `pipeline/` and need Python 3.11 or newer, a filled in `config.toml` (copy
`config.example.toml`) and a Splunk token in the environment variable `AETH_SPLUNK_TOKEN`:

| Command | What it does |
|---|---|
| `fetch` | Downloads the public rule sets. Once. |
| `convert` | Turns them and your rules into one list, `state/catalog.json`. |
| `validate` | Tries every search that has no result yet on your Splunk: does it parse, is it silent without data, how often did it fire in the last 7 days, do its tests pass? The first time this takes about an hour. A new rule of your own is not tested yet at this point: see below. |
| `build` | Writes the detections into the app and packs it: `state/aeternae_threat_hunting.tgz`. |
| `deploy` | Installs the package in the Splunk named in `config.toml`. |

A rule of yours is live after the build only if it passed `validate`: its tests have to pass, and it may have fired at most 25 times in 7 days. The
Detections page says why the others are not. Run `validate` before `build`: without its results every detection would be parked as "not validated", so `build` stops with an error when `state/validation.csv` is missing or empty.

The tests of a new or changed rule reach Splunk through a lookup that `build` writes. So for rules of your own go round twice: `convert`, `validate`, `build`, then
`validate --all` and `build` again. After the first round such a rule is parked as `not_tested`.

> The next release of the app does not contain your rules. After an upgrade you have to build again. That is the main reason to prefer a pack.


### A.7 Installing, updating, switching off, removing

Everything here happens in **Setup > Detection packs**. The section has three parts:

```text
 +------------------------------------------------------------------------------------+
 | Detection packs                                                                    |
 |  Built-in pack | Detections | Live | Waiting | Parked | Licence      1. what came  |
 |  ...                                                                    with it    |
 |------------------------------------------------------------------------------------|
 | Packs you installed                                                  2. this part  |
 |  Pack | Version | Licence | Detections      | State |                              |
 |  ...  | 1.0.0   | CC0-1.0 | 3 live 0 parked | on    | [Switch off] [Remove]        |
 |                                                                                    |
 |  Packs that come with the app                                                      |
 |  Pack | Version | Licence | Detections | [Look at it]      [Install all packs]     |
 |                                                                                    |
 |  Install a pack from a file   [ choose file ]                                      |
 |------------------------------------------------------------------------------------|
 | Your own alerts                                                      3. see part B |
 +------------------------------------------------------------------------------------+
```

The table **Built-in pack** counts the detections that came with the app, by the rule set they are from. **Live** runs now. **Waiting** is ready and
starts when Setup finds its logs, or when Splunk's Common Information Model add-on is installed. **Parked** does not run; the Detections page says
why. Above it stands the box **Detections**: when the app came without them, its button fetches them, and the shelf of packs with them (Setup, 3.10).


#### Installing a pack step by step

1. **Get the file.** From a colleague, from your own work, or from the shelf **Packs that come with the app**: there press **Look at it**.
2. **Read the preview** (table below). Nothing is installed yet.
3. **Press Install this pack.** Your browser now works through the list, four detections at a time. Leave the page open until it says "Installed". A
   pack with some hundred detections takes minutes, because each one is run over 24 hours of your logs.
4. **Read the answer.** It stands above the list: how many detections are live, in how many hourly searches, and how many are parked.
5. **Look at the parked ones**: click the number.

| Line in the preview | What to look for |
|---|---|
| Name and version, description | Is it what you expected? |
| **Made by**, **Licence** | Do you trust the author? May you use it? |
| **Detections** | How many. |
| **Reads** | Do you have these logs? For a source of the pack's own it says what it looks for. |
| **Test events** | How many detections bring tests. This line is missing when none does. |
| **Will be parked** | Detections with a mistake in the file. Click to see which and why. |

While the line says "Checking ...", nothing is changed yet. If you close the page later than that, open it again and look into the list. Is the pack
there? Press **Remove** and install it again. Is it not there? See
"could not schedule a search" in A.9.


#### What is checked

```text
 for each detection the file is right about:

 [1] Does Splunk accept the search? ........ no --> "Splunk does not accept the search: ..."
      | yes
 [2] Run over one second of the year 1970,
     where there are no logs. Any row? ..... yes --> "It finds something even where
      | no                                            there is no data ..."
 [3] Run over the last 24 hours.
     More than 10 rows? .................... yes --> "Too noisy here: more than 10
      | no                                            results in the last 24 hours ..."
 [4] Its own tests, if it has any.
     Every one as marked? ................... no --> "Fails its own test: ..."
      | yes
      v
    LIVE
```

Splunk stops check 2 after 30 seconds, check 3 after 45 and check 4 after 30, and judges the search by what it had found until then. When a try
fails after 25 seconds or more without a verdict from Splunk, this one detection is parked as "Too slow here: ...". When more than a few of a
pack come out that way (more than 2, and more than one in twenty), that says more about this Splunk than about them, and the pack stops: "Not
installed: Splunk answered too slowly for ... of ... detections: it is busy or failing right now. Nothing was changed. Try again in a minute."

A Splunk that is busy, starting or silent gives no verdict, and nothing is parked for it. The page asks three times. Then the pack stops: "Not installed:
Splunk could not check "...": ... Nothing was changed. Try again in a minute."

Check 3 has one weak side. A detection that counts, such as "30 failed logons", is run over a whole day here, but later over one hour at a time. In a
day it reaches 30 much more easily. So such a detection can be called noisy although it would be quiet. If that happens, count per hour in the search:

```spl
EventCode=4625 | `aeth_client` | bin _time span=1h
| stats count as failures by _time aeth_client dest src | where failures >= 30
```


#### Why a detection is parked, and what to do

| Reason on the page | What it means | What to do |
|---|---|---|
| one of the messages about the file | The file is wrong about this detection. | Correct the file. All messages are in A.9. |
| has a placeholder that has to be filled in first (...) | Its author left a blank for you, such as `__your_index__` or `<insert your ...>`. The search would run and never find anything. Three in MITRE CAR and one in the Okta pack are like that. | Make a pack of your own with a copy of the detection, and fill in the blank. |
| Splunk does not accept the search: ... | A typing mistake, an unknown command, or a macro or lookup that this Splunk does not have. | Paste the search into the search page; Splunk marks the place. If it is a lookup of an add-on, install the add-on. |
| It fails when run: ... | The search is well-formed, but breaks when it runs. | As above. |
| It finds something even where there is no data, so it would alert every hour. | Mostly a `stats count` without `by`: it returns a row with 0. Or a `makeresults`, a lookup as the start of the search, or a search that sets its own time. | Count `by aeth_client dest` (or whatever the alert is about), or leave `stats` out. `\| where count>0` alone passes the check, but the alert then names no computer. Take the time out of the search. |
| It fails on real data: ... | It breaks only when there are events. | Run it over the last 24 hours in the search page. |
| Too noisy here: more than 10 results in the last 24 hours. ... | On your logs it would bury the queue. | Run it, look at what it finds, and add exceptions for what is normal here (A.8). Or try again on a quieter day. |
| Fails its own test: ... | The search does not find what its author says it finds. | Is the test wrong, or the search? Correct one of them. In somebody else's pack: tell the author. |
| Its own test could not be run: ... | Splunk returned an error for the test. | Shorter test events; check the first part of the search. |
| Too slow here: after ... seconds its try had given no result (...). ... | The try failed after 25 seconds or more, without a verdict from Splunk. | Try the parked ones again when Splunk has less to do, or narrow its search in the pack file, then update the pack. |


#### Trying the parked ones again

Reasons pass: a noisy day is over, a lookup is installed, a source has been found.

* A pack that came with the app: press **Try the parked ones again** on the shelf, then **Install ... again and try every detection**.
* A pack from a file: choose the same file again and press the same button.

This tries *every* detection anew, not only the parked ones. One that was live can be parked now, if it has become noisy.


#### Schedule and load

The live detections are grouped by their source, up to 15 in one search. The searches are called `AETHP <pack id> 001 - <source>`, `002`, and so on;
those of detections without a source end in `(own searches)`.

| | |
|---|---|
| When | Every hour, at a minute that is worked out from the search's name, so that the packs do not all start together. Splunk may start it up to 10 minutes later when it is busy. |
| Which logs | From 65 to 5 minutes before the run. The five minutes give late events time to arrive. An event that arrives later than that is not seen. |
| As whom | As Splunk itself. No user has to be signed in. |

| Pack | Detections | Hourly searches when all are live |
|---|---|---|
| Okta customer detections | 48 | 4 |
| MITRE Cyber Analytics Repository | 42 | 3 |
| Panther analysis rules | 162 | 12 |
| Microsoft Sentinel rules | 36 | 4 |

How long they really take on your machine shows this search, after a day:

```spl
index=_internal sourcetype=scheduler savedsearch_name="AETHP*" earliest=-24h
| stats count as runs count(eval(status!="success")) as not_ok
        avg(run_time) as average max(run_time) as longest by savedsearch_name
| eval average=round(average,1), longest=round(longest,1) | sort - longest
```


#### Updating

A file with the same `id` updates the pack. The button says **Update from 1.0.0 to 1.1.0**; with the same version,
**Install 1.0.0 again and try every detection**. For a file the page does not ask which version is newer: with an old file you go back to the old version.

Every detection of the new file is tried first. Then the installed version is taken out, and then the new one is written. When Splunk stops answering
during the tries, the installed version stays as it is.

```text
 kept                                      made anew
 -----------------------------------       -----------------------------------------------
 the ids of the detections                 the searches
 rules you switched off                    the list of detections, live and parked
 mutes and exclusions                      the pack's own source macros (aeth_pk_...)
 alerts in the queue                       the state: a pack that was off is ON afterwards
```

* A detection that is not in the new file is gone. Its open alerts stay.
* When one of the app's own packs has a new version after an upgrade, the shelf shows **Look at the update**. When the installed one is newer, it shows **Look at this older version**.


#### Your own version of a pack that came with the app

You may want to change a threshold in one of them. Do not keep the pack's `id` for that: the button "Set everything up and check it" in
**Setup > Data** installs the app's own version of some packs, and would replace yours as soon as its version is the higher one. Instead:

1. Copy the file. The packs of the app lie in `appserver/static/packs/` inside the app's folder.
2. Give the copy a new `id` and `name`, change what you want, and write your change into `description`.
3. Install your copy, and press **Switch off** for the original. Do not remove it: the same button would install it again. When an upgrade of the app
   brought a new version of the original, that button also updates it, and an updated pack is on: switch it off once more.


#### Switching off and removing

| | **Switch off** | **Remove** |
|---|---|---|
| Hourly searches | stay, but do not run | are deleted |
| List of detections, own macros | stay | are deleted |
| Switches, mutes, exclusions for its rules | stay | stay; they count again if you install the pack again |
| Alerts in the queue | stay | stay |
| Undo | **Switch on** | install the file again |

**Remove** asks for a second click within six seconds. Both buttons read the list of installed packs first. When it cannot be read, or the pack is not in it any more, nothing is changed and the page says so.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Preview: choose a file
    Preview --> On: Install this pack
    On --> Off: Switch off
    Off --> On: Switch on, or update
    On --> [*]: Remove
    Off --> [*]: Remove
```


#### Packs that come with the app

They lie on the shelf and do nothing until they are installed. "Set everything up and check it" installs the two marked with a star.
**Install all packs** installs every one that is missing or installed in an older version, one after another, and fetches the detections first when the app came without them. A newer installed one stays: "Left as they are,
because the installed version is newer: ...". At the end it says "Installed 4 packs: ... detections live, ... parked." and names each pack that could not be installed, with the reason; press it again for those.

| Pack | What it finds | Needs | Good to know |
|---|---|---|---|
| Okta customer detections * (Apache 2.0, 48) | Abuse of Okta: admin console, weakened MFA, API tokens, stolen sessions, new identity providers | Okta System Log as `OktaIM2:log` or `okta:im2:log`. The app can fetch it itself: **Setup > Data**, "Okta System Log". | By Okta. 12 of them are meant for hunting and have severity low. "Device Enrolled with Non-Standard Hostname" holds a gap for the pattern of your own computer names: fill it in, in a copy, or switch the rule off. |
| Panther analysis rules * (Apache 2.0, 162) | AWS (115), Okta (25) and GitHub (22): changed rights, new keys, logging switched off, things made public | AWS CloudTrail, Okta System Log or the GitHub audit log. One of them is enough. | Turned into Splunk searches by machine. Each detection carries Panther's own test events and is installed only when it matches exactly the right ones. |
| MITRE Cyber Analytics Repository (Apache 2.0, 42) | Attacker behaviour on Windows | Sysmon | For hunting. All have severity low. Expect that several are parked as too noisy. |
| Microsoft Sentinel rules for Entra ID, Microsoft 365 and Azure (MIT, 36) | Changes in Entra ID: conditional access, roles, guests, access between tenants | Entra ID audit log (30 of them), sign-in log (1), Azure activity log (5) | **Drafts**, turned into Splunk searches by machine. Splunk accepts them; nothing more is known. Compare their field names with your events before you trust one. |


### A.8 After installing


#### Where the detections show up

| Place | What you see there |
|---|---|
| **Setup > Detection packs** | Each pack: version, how many live and parked, on or off. |
| **Detect > Detections**, last table: "Detections from packs you installed" | Every detection of every pack: what it looks for, severity, ATT&CK, live or parked, why, and its search. The numbers at the top of that page count only the app's own detections. |
| **Triage queue** | The alerts. The title begins with the name of the pack. |
| **Detect > Tuning** | Switches, mutes and exclusions, also those for pack detections. |
| `Settings > Searches, reports, and alerts` | The hourly searches, `AETHP ...`. Look, but do not edit them: the next update writes them anew. |

**Engine health** counts the searches of your installed packs with the app's own (how many are switched on, their runs, failures and run times). **ATT&CK coverage** counts the detections that came with the app, not those of your packs. For your packs alone use the searches below.


#### The first days: measure

How many alerts did each detection of a pack open, and how did they end?

```spl
| inputlookup aeth_alerts | search rule_id="pack:example_first_pack:*"
| stats count as alerts sum(hits) as hits
        count(eval(status="closed_fp")) as false_positive
        count(eval(status="closed_tp")) as true_positive by rule_id
| sort - alerts
```

Did its searches run, and did Splunk skip any?

```spl
index=_internal sourcetype=scheduler savedsearch_name="AETHP example_first_pack*" earliest=-24h
| stats count latest(_time) as last by savedsearch_name status
| eval last=strftime(last,"%Y-%m-%d %H:%M")
```

What would one detection have found in the last seven days? Copy its search from the Detections page and run it, then look at what the findings have
in common:

```spl
`aeth_ls_windows_process_creation` Image="*\\Users\\Public\\*" earliest=-7d
| stats count dc(host) as computers latest(_time) as last by Image ParentImage
| sort - count
```


#### Making it quiet without making it blind

Take the smallest step that helps. From small to large:

```text
 one computer or user is known    --> on the alert: "Mute for this entity"      30 days
 to do this
 one harmless program, path or    --> Tuning: "Add an exclusion"                until undone
 account, wherever it runs
 the rule is wrong for one        --> on the alert: "Switch rule off",          until undone
 client, or for this site             "Applies to"
 the rule itself is too broad     --> change the search in the pack,            for good
                                      add a test, new version
 the whole pack is not for you    --> "Switch off" in Setup                     until undone
```

| Step | Good to know |
|---|---|
| **Mute for this entity** | Holds for exactly this entity, as it stands on the alert, for 30 days. |
| **Add an exclusion** (on the Tuning page) | Needs the rule id, for example `pack:example_first_pack:failed_logon_burst`, one or two fields with their values, and a reason. A `*` stands for anything. A value needs at least 3 characters, and all values together at least 8 that are not `*`. The fields are those of the *result row*: after `stats ... by dest src` there is no field `Image` any more. |
| **Switch rule off** | Asks for a reason. With clients it also asks "Only ACME Corp" or "All clients". |
| Changing the pack | Is the only step that others profit from when you share the pack. |

Exclusions by hand on the Tuning page are for people with a SOC role. The page counts how many rows each exclusion has removed. One that removed
nothing in months can go.


#### Sharing a pack

1. Take out what belongs to your house: real computer names, user names, addresses, index names, customer names. Look into the `tests`, the `NOT ...`
   parts and the descriptions. A list of exceptions tells a stranger what you do not watch.
2. Check the licences (A.6): every detection that is not yours keeps its author, link and licence.
3. Set a licence for your own work. Without one nobody may use it. `CC0-1.0` gives everything away; `DRL-1.1` asks for the author's name; `Apache-2.0`
   is common for code.
4. Raise the version, run `pack check`, install it once on a Splunk that is not yours, and look at what is parked there.
5. Give away the file. That is all there is to it: no signature, no registration.

> **Installing somebody else's pack.** The app refuses searches that change, send or start something. But a pack can still flood you, or stay silent
> where it should not. Read the searches before you install a pack of unknown origin, as you would read a script.


### A.9 All messages of the pack loader


#### About the file: "This pack cannot be installed"

Nothing was changed. Correct the file and choose it again. One file can bring several of these messages.

| Message | Reason | Cure |
|---|---|---|
| The file is larger than 8 MB: not a pack this page installs. | | Split the pack: two files with two ids. |
| The file could not be read. | The browser could not open it. | Copy it to a folder of your own and try again. |
| The file is not JSON: ... | A comma too many or too few, a quote that is not closed, a single `\`, a comment. The browser names the place. | `python3 -m json.tool my.aethpack.json` names the line. Backslashes: see A.2. |
| The pack could not be read: ... | A pack of the app's own shelf could not be loaded. | Reload the page. If it stays, the app was not installed whole. |
| This is not a pack file: it has to be a JSON object. | The file begins with `[`, or holds only a text. | It has to begin with `{`. |
| "aeth_pack": 1 is missing: this does not look like an Aeternae SOC pack. | The key is missing, or it is `"1"` in quotes. | `"aeth_pack": 1` |
| id: lower-case letters, digits and _ only, 3 to 31 characters, starting with a letter. | Capital letters, a hyphen or a space in the pack's `id`. | `"my_rules"` |
| name: letters, digits, spaces and _ . , ( ) & + - only, 3 to 80 characters. | A colon, a quote, a slash or an accented letter in the pack's `name`. | Leave them out. |
| version: for example 1.0.0 or 2026.12.22. | Missing, longer than 31 characters, or with a space. | `"1.0.0"` |
| license is missing: a pack must say under which licence its detections may be used. | | Write one. For your own rules at home: `"CC0-1.0"`. |
| sources must be an object. | A list `[ ]` instead of `{ }`. | `"sources": { "name": { ... } }` |
| source "...": its short name is 2 to 41 lower-case letters, digits and _, starting with a letter. | | Rename it, also in the detections. |
| source "...": uses must name one of the app's own source macros (aeth_ls_... or aeth_escu_src_...). | Another macro, or backquotes around the name. | Only the name. To use a macro of your own, leave `source` out and begin the search with it. |
| source "...": find says what selects its events (for example sourcetype="OktaIM2:log"), without \| \` [ ]. | `find` is missing, too short, too long, or holds a pipe, a macro or a subsearch. | Only search terms. Everything else goes into the search. |
| detections is empty. | The key is missing, misspelt or `[]`. | |
| More than 2,000 detections in one pack: split it. | | Two files with two ids. |


#### About one detection in the file: "Will be parked"

The pack can be installed; this detection will not run.

| Message | Reason | Cure |
|---|---|---|
| is not an object | A text or a number stands where `{ }` should. | |
| id: letters, digits and _ . - only, 2 to 81 characters | Missing, a single character, or a space in it. | |
| id is used twice in this pack | Two detections with one id. | Give the second one an id of its own. If you install it as it is, the one that is live keeps the id, and the parked one is listed with `~2` behind it. |
| title: 3 to 200 characters | | |
| severity must be critical, high, medium or low | Missing, `High` with a capital letter, or `informational`. | |
| mitre: technique ids like T1059 or T1059.001 | The name of a technique or tactic instead of its number. | |
| search: 3 to 20,000 characters | | |
| the search must only look: it may not delete, write, send or run anything (found "...") | One of the forbidden commands (A.3), or the same word after a `\|` inside quotes. | Take the command out. In a regular expression put that word first. |
| the search must only look: ... is not one of the commands that a pack may use | A command that is not on the list in A.3, or `dnslookup`. | Take it out. A command of an add-on cannot be used in a pack: make an alert of your own from the search (B). |
| the search has an unpaired [ ] or " | A bracket or a quote is missing. In JSON a quote inside the search is `\"`. | |
| source "..." is not in this pack's sources | Misspelt, or the source is missing in the head. | |
| a search that starts with \| cannot have a source | | Take `source` out, and let the search name its logs. |
| without a source the search must start with index=, a macro or \| | | Give it a `source`, or begin with `index=...`. |
| tests: 1 to 12 of them | An empty list, or more than 12. | Leave `tests` out if there are none. |
| tests: each needs "event" (the log event as a JSON object) and "expect" (true or false) | `"true"` in quotes, or the event as a text. | |
| a search that starts with \| cannot have tests | | Leave them out. |


#### From this Splunk: parked during the installation

These are explained in A.7: "Splunk does not accept the search: ...", "The search must only look: written out by Splunk it uses ...", "It fails when run: ...", "It finds something even where there is no data, so it
would alert every hour.", "It fails on real data: ...", "Too noisy here: more than 10 results in the last 24 hours. Tune its search in the pack file,
then update the pack.", "Its own test could not be run: ...", "Fails its own test: ...", "Too slow here: ...".


#### The installation stopped

The message begins with "Not installed:". Its end says how things stand:

| End of the message | Meaning |
|---|---|
| Nothing was changed. Try again in a minute. | It stopped during the tries. An installed version goes on running. |
| Version ... was being replaced and may no longer be whole: ... Press the button again. | It stopped while the new version was written. The list shows the old one as "(incomplete)" until the pack is installed again. |
| If the pack shows up half done in the list above, remove it, then try again. | It stopped while a pack that was not there before was written. |

The reasons:

| Message | Reason | Cure |
|---|---|---|
| Splunk could not check "...": ... | Splunk was busy, starting or did not answer, or refused the question. | Wait a minute, try again. After a refusal sign in again as admin. |
| the installed packs could not be read: ... | The KV store is starting, or you were signed out. | The same. |
| could not write a source macro: ... | You are not an admin, or Splunk refused the macro. | Sign in as admin. |
| could not write the detections: ... | The KV store is not running, or you were signed out. | Sign in again. If it stays, restart Splunk once and look at its messages about the KV store. |
| could not schedule a search: ... already exists | A search of that name belongs to somebody else in this app. Searches that an earlier, broken installation left behind are cleared away first. | Under `Settings > Searches, reports, and alerts` choose the app and the owner "All", find `AETHP <pack id>`, look whose they are, delete them, and install again. |
| could not schedule a search: ... | Splunk refused it for another reason, which it names. | Read the reason. |


#### In the list of packs

| Message | Reason | Cure |
|---|---|---|
| Could not read the installed packs: ... | The KV store is starting, or Splunk refused it. | "This page looks again by itself.": wait, it does so for about three minutes. Then, and after a refusal, press **Read again**; after a refusal sign in as admin first. |
| Could not read them: ... | The same, for the parked ones. | Click the number again. |
| No record says which. Install the pack again to try every detection. | The parked ones have mistakes that did not allow a record, for example a wrong id or severity. | Choose the file again: the preview names them under **Will be parked**. |
| Not changed: ... Nothing was changed. | The list of installed packs or of the pack's searches could not be read, or the pack is not in the list any more. | Press the button again. |
| Not switched off completely: ..., or on | A search or the pack's record could not be written, or the answer was lost. Some of its searches may be switched already. | The page has read the list again: press the same button again, it goes over all of the pack's searches. If the list could not be read, press **Read again** first and look at the row. |
| Switched off: ... Only the last answer of Splunk was lost (...)., or on | It is done. | Nothing. |
| Not removed: ... Nothing was changed. | It stopped before anything was deleted. | Wait a minute, press **Remove** again. |
| Not removed completely: ... | A search, the detections or a source could not be deleted. The pack stays in the list, so that you can remove it again. | Press **Remove** again. |


#### On the command line

| Output of `pack check` or `pack sigma` | Meaning |
|---|---|
| `fine, 0 detections would be parked by the file check` | The form is right. |
| `fine, 3 detections would be parked by the file check` | The pack can be installed; the lines under it name up to 20 detections and why. |
| `cannot be installed: ...` | The reasons, as in the first table. Exit code 1. |
| `pack ... is not valid: ...` | `pack sigma` stops before it writes a file: mostly a missing `--id`, `--name` or `--license`. |
| `TypeError: expected str, bytes or os.PathLike object, not NoneType` | `--out` is missing. |

---

[Contents](README.md) | [Back: Packs, alerts and clients](08-packs-alerts-and-clients.md) | [Next: B. An alert of your own](10-an-alert-of-your-own.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
