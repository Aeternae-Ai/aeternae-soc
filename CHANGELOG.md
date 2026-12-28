# Changelog

Newest first. "Do once" lines are steps an admin has to take after installing that version.

## 0.11.0 build 183: what a Splunk 10 showed, and "cannot be read" is no longer "empty" (27 December 2026)

Install it over the version you have. **Do once, on Splunk 10 only, if you installed a pack there with build 182:** Setup > Detection packs, remove
the pack and install it again. Its detections were all parked.

**Know before you install: a run that cannot read its rules now files no alert.** See "Alerts" below.

* The app ran on a Splunk 10 for the first time: Splunk Enterprise 10.9.0.3 on Linux, Python 3.13, a test copy without data. Installed from the
  package for Splunkbase, the detections and the test events unpacked over it; all 11 search commands; Setup's first run; all 15 pages in a browser;
  75 requests of every kind the pages send. Up to build 180 it had only run on 9.0.0, and builds 181 to 183 have not been run on 9.0.0.
* **Packs on Splunk 10.** Setup asked Splunk's search parser with a GET when it installed a pack. Splunk 10 refuses that (405), so every detection
  of the pack was parked: "Splunk does not accept the search: The method is not allowed." It is a POST now, which 9.0.0 and 10.9 both take; only a
  Splunk that refuses the POST as a method is asked the old way. On the test copy: Okta customer detections 47 live and 1 parked (the one with a
  placeholder to fill in), Panther analysis rules 162 live.
* `default/savedsearches.conf` no longer has `is_scheduled`, `alert_type`, `alert_comparator`, `alert_threshold` and an empty `actions`. Those are
  the REST API's names; the file's are `enableSched`, `counttype`, `relation`, `quantity`. Splunk read them, and printed "Invalid key in stanza" for
  each one at every start: 551 lines. Splunk 10 sees all 532 searches exactly as before (schedule, next run and alert settings, compared field by
  field). `tools/check_app.py` refuses those names from now on.
* Detections: the box with the chosen detection starts where the page starts. On Splunk 10 it lay over the lower part of the new navigation panel
  at the left of the page.
* The Optimizer never offers a filter for an interpreter under a name with its version either (`python3.13`, `python3.9`: what Splunk 10 runs the
  app's scripts with).
* Okta System Log input: when the place it stopped at cannot be read (the KV store answers 503 for about a minute after a start), the run fetches
  nothing. Before, it took that for "never ran", started a day back and indexed that day again. That minute no longer writes an error line to
  splunkd.log at every start.
* Setup > Clients: one request carried `output_mode` twice, which every Splunk answers with 400, so the audit-trail macro was written again at every
  save.
* The first-run report knows 10.9.0.3 as a version the app was run on.
* **Setup fetches the detections.** The package for Splunkbase comes without them (build 182), and until now you had to unpack a second file over the
  app by hand and restart Splunk. Now Setup > Detection packs has a button for it, and "Set everything up and check it" does it by itself. No command
  line, no restart. A Splunk that cannot reach GitHub takes the file from the app's folder `local/`: fetch it on another computer, put it there under
  its own name, press the button. Unpacking it by hand works as before.
* The new search command `aethdetections` does the work (`action=status` and `action=install`, admins only). The app names the size and SHA-256 of the one
  file that belongs to it (`default/aeth_detections_source.json`), and no other is installed. Downloads come over HTTPS from GitHub's own hosts only.
  Every name in the file is checked before anything is written; the licences and the app's own searches have to be the ones that are installed. When a
  write fails, the files already replaced are put back. An install leaves an event in the audit trail.
* **All packs from Setup:** one button installs every pack on the shelf, and fetches the detections first when they are missing.
* Pipeline: `python3 -m aeth_pipeline package` writes `default/aeth_detections_source.json`, and running it twice gives the same package. The new
  `python3 -m aeth_pipeline release` makes the five files of a release under their names, with `SHA256SUMS.txt`. `tools/check_app.py` refuses an app
  whose file of that name is missing, damaged or of another build.

### What cannot be read is no longer taken for empty

For about a minute after a start Splunk's KV store answers 503 (on our test copy it was ready about a minute after the start command). Until now pages and commands took that
answer, and a refusal, a timeout or an answer that was not what it should be, for "there is nothing": an admin saw an empty queue, saved settings
looked empty and could be written over with a form's defaults, a muted detection opened alerts. Reviews by two different models, which read every request the app sends, found
this in every part of the app. This build repairs the places listed here; what they named and is still
open is under "Known and not changed". The rule of the repairs: four answers are told apart, there, not there (404: the only one that may mean
"empty"), refused (401, 403), and not readable right now; from the last two nothing is concluded and nothing is written; a read may be asked
again, a write is not sent a second time on a guess (the test-data loader alone sends its own state record again after a 503).

* **Alerts.** The alert action reads the clients, the mutes, the tunings and the open alerts before it files anything, and for rows of a detection
  (rows with a rule id) also the detections switched off per client and the governor's limit. When one of them cannot be read it asks again for up
  to three minutes (reads that are slow by themselves can add to that); on the test copy an alert sent in the first minute after a start was filed
  about 45 seconds later. When it still cannot be read, or Splunk refuses the read, **the run files nothing**. Before, it filed
  the rows without the rules it could not read: muted detections opened alerts, and a client's alert could be filed as the site's own. The price:
  such a run also loses an alert that no rule would have touched. A run that files nothing writes an ERROR line with the words NOTHING FILED to
  splunkd.log (what could not be read, the search, the number of rows, and a `| sendalert aeth_queue ...` with the options of that run), ends with
  exit code 2 and counts on Engine health; the search "AETH Alert - SOC engine problem" opens an alert of the kind "alerts not filed" when it next
  runs and can file (it looks back 70 minutes). The rows are not kept: run the search again over the same time with that `sendalert` at its end.
  The governor: when its count of a rule's alerts cannot be read, it does nothing for that rule in that run, the alerts are filed, and a WARN line
  says so; an answer that is not a list of alerts no longer switches a detection off. One tuning record that makes no sense no longer hides the
  tunings after it.
* **Who may see what.** The gate answers 503 with a sentence when it cannot read the access settings, the groups or the clients; it does not fall
  back to the site's default, which may be more than the caller has. In the gate, in the access rules of the commands, in the pages' own
  working out of your scope and in Setup > Access, only the store's 404 says that no access settings were saved: an answer that is not that
  record with its key (an empty list, nothing, an empty object, Splunk's error message) says nothing, and nobody gets the defaults from it. A
  gate that could not be asked no longer counts as "no gate" for what client users may do (work, notes, tickets, tasks, AI): that is refused
  until it answers. When the gate gives no scope (it is not there, it refuses, it does not answer), commands and pages still work the scope out
  themselves, from your own roles and the access settings. `| aethq` and `| aethmine` ask again ten times, five seconds apart, and then end with an error that says
  so, not with an empty table. Tickets, the AI's "apply" and the Optimizer say "Splunk's KV store cannot be read right now" when the caller's scope
  could not be read, where they said "client users may not ..." or "not for you".
* **Triage, job board, Tuning.** A first look at who you are that failed because Splunk did not answer is not kept as "you work no client": the
  page says that the queue could not be read yet, looks again by itself and loads its lists without a reload. Counters show "–", not 0, while
  nothing was read. The AI box saves the conversation only after it asked for the stored one and got it, or was told that there is none; the
  burnout switch does not save from settings it could not read. Tuning's "Restore" is offered to the SOC roles only (the gate refused it for
  everybody else already). A hunt sent to the queue says how its search ended.
* **Setup.** Every form that shows what is saved reads it first, and its Save is off until Splunk answered with the record or said that there
  is none; when the read fails, the fields are shut as well (the OSINT keys form shows no saved key and writes only the keys you type). While
  Splunk is starting the page looks again by itself for about three minutes; after a refusal it says what to do. "Saved", "No key saved" and
  "Restart Splunk" are no longer said after a read that failed. "Scan again" and "Finish setup" read the Data settings first and write nothing when
  that read fails or is refused. A role, a field stanza, a macro or a group is created only after Splunk said that it is not there (404). Save ticketing needs
  the settings and the list of saved tokens.
* **Detection packs.** A detection is parked when Splunk refuses its search, when it fails one of the tries, or when a try fails after 25 seconds
  or more ("Too slow here"). A Splunk that says at once that it is busy or starting, or does not answer, gives no verdict: the question is
  asked three times, then the pack stops with "Nothing was changed". When more than a few detections of a pack come out as too slow (more than
  2, and more than a twentieth of the pack, rounded up), that says more about this Splunk than about them, and the pack stops in the same way. **The order changed:** every detection is tried
  first, then the installed version is taken out, then the new one is written; before, the old version went first. "Install all packs" and the
  first run no longer put an older version from the shelf over a newer installed one, also when the newer one arrived while they were checking.
  The list of installed packs is read again before every install, and nothing is installed when it cannot be read. The Okta form reads what is
  saved before it lets you save.
* **Scripts.** The test-data loader no longer notes a file as handed over when the call that hands it to Splunk got no answer. When the read of its settings
  fails or is refused, the AI says that they could not be read, or that your role may not read them, where it said "not set up yet", and it picks no alert when it cannot read the
  clients, whose own limits it would overrun. A search that answers with an error and no rows is a failed search, not "no rows" (the AI, the Optimizer,
  Setup, Detections). The Hudson Rock pull ends when the read of the clients fails; before, it went on with the site's own domains.
  Enrichment makes no paid lookup while its cache does not answer. The backup's purge deletes the notes of an alert page by page and the alert
  last. The Okta input writes UTF-8 on every platform and talks to splunkd without a proxy; a token whose read fails, or does not come as JSON, is not "no token saved".
* **The installer of the detections.** A second independent review ran it, as first built, on Windows against 55 files: the real one, and 54
  damaged or hostile ones, which were all refused; a third ran the released file again. Changed after them: detections of another build count as
  not installed, by the build in their own manifest; a file that is not on GitHub yet says so, and no longer "this Splunk cannot reach GitHub"
  (code `not_there`); no request for the download is begun after its two minutes, the ones that only send on included (a read that is under way
  can run over by up to 20 seconds); only the capability `admin_all_objects` makes an admin; an audit event that could not be written is said;
  the event's field is `taken_from`.
* Tests: `tests/test_setup_failures.js`, `tests/test_packs_failures.js` and `tests/test_pages_failures.js` run the real page scripts against a
  Splunk that answers 503, 401, 403, 404, nothing, or something else than asked. Each repair was taken out once to see its test fail.

Known and not changed in this build:

* The rule above is not kept everywhere yet. Known places where an answer that is no answer still passes: the test-data loader (a file that
  Splunk refused can still count as taken when the look that follows fails too; a Pause pressed during a batch can be overwritten), enrichment
  when its cache is refused and not just silent (it then looks up without a cache), the AI box when the stored conversation is there and cannot
  be parsed (the next message replaces it), the Optimizer, the Hudson Rock pull, the Okta input, a few reads in the commands and a few reads of Setup (the lists of
  saved keys and tokens, for one) when Splunk answers 200 with something that has the shape of another answer; the AI's and the ticket
  command's own settings, the test-data loader's state and the backup when Splunk answers 200 with its own error message in place of a record
  (they take it for the settings, or for nothing saved; we have not seen a Splunk answer so); and a pack's Remove, which does not read the list
  again first.
* A store that stays unreadable for more than about three minutes: most Setup forms stay shut until the page is loaded again (Data and Tickets
  read again when you press their buttons).
* The rows of an alert run that filed nothing are not kept for a later run. Two runs of one search that waited for the store together can file
  the same alert twice. The three minutes are the time in which the action asks again, not a limit on the whole run.
* The backup's purge stops at the first alert whose notes cannot be deleted.
* An install of the detections that is killed in the middle of writing (the process, not an error) leaves temporary files behind; the next install
  puts the detections right, the temporary files stay. Two installs started within the same moment are kept apart by a lock file, not by the
  operating system.
* Not run on Splunk 9.0.0 since build 180, and never on Windows by us: the installer's own tests ran on Windows with Python 3.12.

## 0.11.0 build 182: the app can come without its detections (27 December 2026)

Install it over the version you have. There is nothing to do afterwards. The complete app is the same as build 181 but for one
line in Setup.

* Virus scanners read the text of a package, and a detection is text that says what an attack looks like. ClamAV and others take
  `default/savedsearches.conf` and the catalogue for malware, also without the test events, so taking those out was not enough.
  For Splunkbase there is now a package **without the detections**: no pack searches, the catalogue and the lookups of the
  imported rules with their column names only, no packs on the shelf. The detections are a download of their own that is
  unpacked over the installed app: [aeternae-soc-without-tests](https://github.com/Aeternae-Ai/aeternae-soc-without-tests). After that the app is the complete one, byte for byte
  (but for the test events, which stay in [aeternae-soc-test-events](https://github.com/Aeternae-Ai/aeternae-soc-test-events)).
* **Setup:** the first-run report of such a package says that the detections are missing and where they are. Nothing in it
  "differs": its manifest counts what the package holds.
* Pipeline: `python3 -m aeth_pipeline split [package]` now writes four files: `-without-tests`, `-tests`, `-without-detections`
  and `-detections`.

This build has not been installed on a Splunk yet, with or without its detections.

## 0.11.0 build 181: what Splunk's AppInspect refused (27 December 2026)

Install it over the version you have. There is nothing to do afterwards.

Splunk's checker for apps (AppInspect 4.4.1) gave nine failures on build 180. On this build it gives none; 13 warnings stay,
none of them new. What was changed for it:

* **Python version.** Every part of the app that runs Python now says `python.required = 3.9, 3.13`: the 11 search commands, the
  threat-list inputs, the Okta input, the alert action and the gate. Splunk 10.2 and later choose the Python by this setting; older
  ones go on reading `python.version`, which stays. Splunk 9.0 does not know the setting and may name it as an invalid key when
  it checks its files at start. That is harmless.
* **Splunk SDK for Python 2.1.1** in place of 1.7.4, unchanged, with the two small libraries it needs (deprecation 2.1.0 and three
  files of packaging 24.0, both Apache 2.0). The releases from 3.0 on need Python 3.13 and would not run on Splunk 9.
* **`props.conf`:** five sourcetypes stood twice (three Azure AD ones, Office 365 and Okta). Each stands once now. The settings
  Splunk works out from the file are the same: 59 stanzas and 418 settings were compared.
* **One pack search** spells `rm -rf` as `rm -*rf`: Sigma's "Commands to Clear or Remove the Syslog - Builtin". It finds what it
  found and a little more (`rm -vrf`, for one); measured on Splunk 9.0.0. The catalogue keeps the rule as its author wrote it.
* **The lists of commands a pack or a replay may not use** spell one word another way and refuse the same commands as before.
* `tools/check_app.py` now refuses what AppInspect refused: a stanza or a setting that stands twice in a .conf file, and a part
  that runs Python without `python.required`.

Checked without a Splunk on Python 3.9 and 3.11 to 3.14, and for the syntax of Python 3.7. This build has not been installed on a
Splunk yet. The new SDK changes how every search command answers Splunk's first question, so try `| aethbrand` first.

## 0.11.0 build 180 in two more files: without the test events, and the test events alone (27 December 2026)

Nothing to install: the app has not changed, and build 180 stays the current version.

* Splunkbase's upload check turned 0.11.0 away with "Malware detected in the uploaded package". The test events of our own detections are command lines of real
  attacks, written out as text, and virus scanners take such text for the attack. The package for Splunkbase leaves them out:
  [aeternae-soc-without-tests](https://github.com/Aeternae-Ai/aeternae-soc-without-tests). They are a download of their own: [aeternae-soc-test-events](https://github.com/Aeternae-Ai/aeternae-soc-test-events).
  Only the lookup `aeth_tests` differs between the two apps, and nothing in the installed app reads it. `README.md`, "The package without the test events".
* Pipeline: `python3 -m aeth_pipeline split [package]` makes both files out of a package, the same bytes every time. The licence goes along with both.

## 0.11.0 build 180: faults found while the code was read line by line (25 December 2026)

Install it over the version you have. There is nothing to do afterwards.

* **Tuning:** an exclusion did not match when the field had several values. Every value is compared now.
* **Packs:** a pack that used one detection id twice listed the parked detection in place of the live one. The live one keeps the id now.
* **Engine health** counts the searches of installed packs too, not only the shipped detections.
* **Setup > AI:** "It may close alerts of severity" showed "Low only" while "Low and medium" was in force, so saving anything there narrowed it. "SOC assistant (general)" as default profile used your own profile when that was
  switched on: these are two choices now.
* **Setup > Tickets:** a ticket system of your own that the ticket command would leave out is refused when you save it, with the reason. One without a label no longer stops the list.
* **Clients:** a note or job entry the AI signed on behalf of a client's user carries that user's name ("asked by").
* AI answers that ran out of room are asked again only when there is more room to give.
* The queue counts a row that sums up several events by its field `aeth_events`; any detection can use it.
* Pipeline: `inventory` writes the field table that `plan` and `build` read.

## 0.11.0: first community release (24 December 2026)

The first version for everyone. What is in it is in `README.md`; what is worth knowing before you rely on it:

* Free software under the GNU General Public License, version 3: `LICENSE`, and `LICENSING.md` in plain words. Every source file carries the notice.
* Developed and tested on one Splunk Enterprise 9.0.0 on Windows. No other Splunk version, no Linux server, no search head cluster
  and no Splunk Free has been tried yet. Reports are the most useful thing you can send.
* Documentation in `docs/`: an installation and setup manual, and an atlas of the code. Six skills for AI assistants in `.claude/skills/`; one is the index of the others.
* 7,770 detections in the catalogue. About 5,300 read Windows event logs and Sysmon, the others wait for Linux, cloud, identity,
  network and web logs and switch themselves on when those arrive. Nobody has measured on your Splunk how noisy they are:
  "Hits here" on the Detections page is empty for that reason. Expect to tune during the first week.
* The Optimizer (Detect > Optimizer) finds what floods a Splunk and stops it with one press, with Undo. Its filters were run on
  one Windows server with English event texts; on others they may match nothing, and then nothing is lost.
* Packs: Okta's own detections, Panther's rules for AWS, Okta and GitHub (each installed only when it matches Panther's test
  events), MITRE CAR, and drafts converted from Microsoft Sentinel.
* Ticket systems run against the real thing: Jira Cloud, e-mail, webhook, and tickets inside Splunk. ServiceNow, Zendesk,
  PagerDuty, GitHub, GitLab and others follow their published interfaces and have been tested against stand-ins only.
* Client logins were tried with one client user. Read "Before you give a client's staff a login" in `README.md` first.
* The search commands start on Python 3.9 to 3.14, so also under Splunk 10.9, which runs apps on Python 3.13.
