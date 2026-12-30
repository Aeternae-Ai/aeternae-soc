# Changelog

Newest first. "Do once" lines are steps an admin has to take after installing that version.

## 0.11.0 build 193: security repairs (30 December 2026)

**Install this one over any older build.** Restart Splunk afterwards, open Setup and press **Set everything up and check it**, as after every update with
the package that comes without its detections (the same 7,770). Before this release a second AI model was asked to break the app, on its source code and
without a Splunk, and then to get around the repairs. Each finding was checked against the code, and those that turn on what Splunk does were tried on Splunk 10.9.0.3.
Each repair has a test that fails without it. Nobody is known to have used any of the holes.

**What somebody outside could do**

* **A log line can no longer say whose alert it is, or how bad.** Splunk makes a field of every `name=value` and every JSON key in a line, so a line could bring
  fields with the names this app uses for the client, the title, the severity and the number of hits, and in some searches the alert took them. An event now always gets its client from
  where it is stored, and the queue drops such columns when the event brought them along. A JSON event with a key called `index` was even counted for a second client;
  only Splunk's own value counts now. One endless number in a line stopped a whole run of alerts from being filed; it is now counted as the highest number the queue knows.
* **A detection pack is read before it is tried.** Setup runs every search of a pack once before it installs it, with the rights of the admin who pressed the button. A search could
  hide a command that writes behind a macro, a saved search or a command of this app. Setup now asks Splunk what the search really runs and tries it
  only when every command is on the list of those that read (PACKS.md). The four packs that come with the app are not affected.
* **The same for whoever builds the app.** The validator held a search against a list of forbidden words only, and sampled a noisy rule before it was read at all. It now goes by the same list as Setup,
  what a `map` runs included, and the build reads every search of the catalogue once more with its macros written out, whatever an older validation said. A rule id with other characters than letters, digits
  and `_ . : -` is refused. The shipped detections were read this way: none that runs does more than read, but for five that look something up again and one that keeps a baseline of its own, as Splunk's library has them.
* **A link cannot make an admin's Splunk run this app's changing commands unseen.** The eight commands that change something or run other searches are marked as risky, so Splunk Web asks before it
  runs one that came in with a link. The buttons of the pages are not asked about; a link of a page that opens a search is, when such a command stands in it.

**What a client's own login could do**

* It could write an alert of its own making into the queue, also one that caught the hits of another client. Client logins no longer create alerts, and the queue joins hits only to an
  open alert of the same client, the notices of the engine included.
* It could give a job an id that somebody else's already had, and lock that one. An id is now taken once, within one request too.
* It could change more of an alert than its status, owner and severity, among them the search behind **Rerun detection** and the ticket it points to. Only the first three can be changed now, and only
  to values that an alert can have; a ticket is linked to an alert by the app alone.
* It could sign an audit record with another name. The name is now the one Splunk knows, also when the record is so long that it is cut.
* The ticks under "Client logins may" stand each for itself. A login that may only read could write a few fields for tickets and the AI, and one that may work alerts could do so too, or have the AI open a ticket
  without the tick for tickets. And the other way round: a change, a ticket or a verdict that is allowed no longer fails because the login may not add notes.

**The AI assistant**

* Its search tool read an apostrophe as a quotation mark, which Splunk does not, so a command that writes could be hidden behind one. It now reads a search as Splunk does and checks Splunk's own list of
  commands as well.
* A task of one client is worked with the rights of the scheduler. It now reads that client's own events and the few lookups that everybody may read, and nothing else. A client whose search macro Setup has not
  written yet is not searched at all: press **Save clients** once.
* A question to the web is refused when it carries an internal address, something that looks like a key, or the name of the computer, the user or the client of the alert (three letters or more; names every site has, such as
  `administrator`, are let through). That is a net with holes, not a wall: it does not know every key or every name. In a search the AI can no longer use `aethenrich`,
  which asks outside services, nor Splunk's lookup that asks the DNS. **Enrich IP** and `| aethenrich` work as before for people.
* Tools set to **None** in a profile are none. Before, that gave the profile both.

**Keys**

* Setup asked Splunk for the names of the stored keys and got the keys with them, in the admin's own browser. It now asks for the names only.
* An error of a ticket system that repeats the request could show the key it was sent with. The key is cut out.

**Corrections**

* Setup, Add a source: pressing **Apply** twice with the same field names no longer writes the rule twice; the message of a pasted sample says what was saved.
* Setup, Detections: "Splunk does not have to be restarted" is now "as a rule".
* The validator asked Splunk's parser in a way that Splunk 10.9 refuses (`validate`, the worker and `browser_validate.js`). It asks as Setup does now.
* The app's own README, the manual, TENANCY.md, PACKS.md and the pipeline's documents were read once more against the code, and some 30 sentences corrected.
  A domain or a hash that you look up goes to VirusTotal, not to GreyNoise. Build 188, not 189, was the one installed through Splunk's own page.

**Do once**

* If clients have logins: look at Triage for alerts that no detection of yours made, and at the audit list for names that do not fit. A ticket that was opened with an older build stays linked to its alert.
* A pack from somewhere else that you installed with an older build was tried the old way. Remove it and install it again, and Setup will say if it holds something it should not.

## 0.11.0 build 192: Setup waits for what it has begun (30 December 2026)

Install it over the version you have, then open Setup and press **Set everything up and check it**, as after every update with the
package that comes without its detections (the same 7,770).

Build 191 was read once more against its own changelog, and four of its sentences did not hold: the work was started in the right
order, but the page still did not wait for all of it. The repairs below have tests in which both of Setup's scripts run in one page;
every new check fails on build 191.

* **Setup: the guided run switches sources on only after a look that went well.** "Set everything up and check it" pressed the
  buttons of the page and read the line under them. When saving the settings took a few seconds, or the scan failed, it went on with
  what an older scan had found. It now asks for the scan itself, waits for its answer, and switches nothing on when that answer is an
  error or does not come within four minutes. The report says so.
* **Setup: the newest scan counts.** When two scans ran at the same time, the one that ended last filled the list, also when it was the
  older one. An older one now writes nothing into the list any more. "Switch on everything found" goes by the newest list until it is
  through, and leaves alone what was switched off by hand meanwhile.
* **Setup: "Saved" is said last.** Save clients showed "Saved" while the access lists, the clients' macros and the held detections were
  still being written, so a page closed at that word cut them off. The line now says that the access lists are being brought up to date,
  and "Saved" when they are.
* **Setup: Finish setup no longer passes over what failed.** When the access lists could not be brought up to date, or detections could not
  be held or released, that stood under Access and Finish left the page. It now says once what is undone and stays; pressing it again
  goes on without it. It also waits for a **Save access** or an **Apply** that is still at work, and says so; while it is leaving the
  page these two and Save clients start nothing. A question about the roles, the access lists or the access settings that gets no answer
  at all is an error after a minute, so that nothing waits for it for good. A change has no such limit: it could still be made after
  its time, over a newer one, so the next one waits for it.
* **Setup: Save access, Apply and what follows a save of the clients run one after the other.** Pressed together they could write over
  each other: a queue that was just locked could be opened again by the older of the two.
* **Setup: detections held for nobody, the rest of it.** Build 191 notices on opening that detections are held with no client left. It
  did not when the list of clients could only be read later. And its advice, choose Run and press Apply, stored "Run" for good, so the
  next first client did not hold the detections that would mix clients. With no client left the choice is now forgotten, also when
  nothing was held, and a "Run" that an earlier build stored without a client is cleared before the first one is written. The first
  client therefore waits until the access settings are read, and is not saved without them. Holding that was cut off half way, by a
  failure or a closed page, is noticed when Setup is opened: the line says how many are held, and Finish asks for it.
* **Setup: what a switch says that stopped half way.** "Press the switch again" was wrong when only the last answer was lost: the row had
  changed, and its button did the opposite. Setup now reads the state again after a failure and says which it was: done, and only the
  answer lost; not finished, and which button does the rest; or not known, when it cannot be read either. A pack whose searches could
  not even be listed says "Nothing was changed" again, as it should.
* **Setup: a late answer of the old client list** (from before the registry) no longer writes over the list that was read meanwhile.
* **Six more tiles were blank instead of 0**: the five of the Detections page, which is what a package without its detections shows until
  they are fetched, and "Median time to close" in the Command center. A test now looks at every tile of every page.
* The report of the guided run says "1 Windows source was rewritten". The readme says where **Finish setup** is: Setup > Data, beside
  **Scan again**, not at the foot of Setup.

## 0.11.0 build 191: a half-done change says so (29 December 2026)

Install it over the version you have, then open Setup and press **Set everything up and check it**, as after every update with the
package that comes without its detections (the same 7,770).

Build 190 closed the four buttons that could start on top of the guided run. Reading Setup again, from the write side this time,
turned up three places where the page says one thing and Splunk holds another, and one tile that showed nothing instead of nought.
Then every page, every Setup control, every command and the AI were pressed on Splunk 10.9.0.3, which found two more. Each of them
was read against the code; the blank tiles and "1 source" had no test of their own until build 192. Where a sentence below did not
hold, it says so.

* **Setup: saving the clients was called finished before the lock and the clients' macros were written.** The client save
  started that follow-up work and then said it was done, without waiting for it. **Finish setup** waits on the client save, so it
  could leave the page in the middle of those writes. The save now waits for the follow-up, and only then reports itself finished.
  Measured on build 190: 19 writes went on after the clients were called saved; on this build, none. (The page itself still showed
  "Saved" before them, and Finish went on when they failed: build 192.)
* **Setup: "Not changed" after a change that had already begun.** Switching a pack off writes its searches and then the pack's
  own record; "Work alongside" rewrites the Windows sources and then the mode. When the first of those two steps had begun and
  something then failed, both said "Not changed", while some searches or sources had in fact been written. They now say what was
  left half done and that pressing again writes every one of them. A failure *before* any write still
  says plainly that nothing was changed. (Not in every case, and pressing again could do the opposite: build 192.) The add-ons table is
  drawn again after such a failure, so it shows the mode as Splunk holds it.
* **Setup: the guided run switched sources on from an older scan.** "Set everything up and check it" waited for whatever scan the
  page itself had run and then pressed "switch on all". A source whose data arrived after that scan was not seen. The step now
  presses **Scan** itself before switching anything on. (It did not wait for the answer in every case: build 192.)
* **Setup: detections stayed held after the last client was removed, if the page was closed too soon.** The detections that cannot
  be split per client are held while clients exist, and removing the last client lets them run again, but only while the page stays
  open: that takes a few seconds after "Saved: 0 clients". A page closed at once left them switched off for everyone, and nothing
  brought them back (measured: 99 of 123 still held). Setup now notices on opening: with held detections and no client left, Run is
  chosen and the line says why; one press of Apply switches them back on. Nothing is written until Apply is pressed. (Apply also kept the
  next first client from holding them: build 192.)
* **Investigate: a host name found nothing in the web server's logs.** An access log does not hold the name of the server it comes
  from; Splunk keeps that in the host field. Website requests and Activity over time looked only at the words of the events, so the
  host of an alert showed no requests at all. They now also match host=<the name>.
* "Work alongside" said "1 sources rewritten"; it says "1 source" now.
* **Sources page: two tiles were blank instead of 0.** With no source in the list, "Live detections" and "Waiting for data" ran a
  `stats sum(...)`, which returns no row at all on empty input, so the tiles showed nothing. They now keep their row and show 0.
  Measured on Splunk 10.9.0.3.

## 0.11.0 build 190: nothing starts on top of Setup (29 December 2026)

Install it over the version you have, then open Setup and press **Set everything up and check it**, as after every update with the
package that comes without its detections (the same 7,770).

Build 189 taught Setup's **Finish setup** button to refuse while Setup is working. Reading the whole page again showed that the
refusal was only on one side: the guided run and Finish were guarded, the buttons beside them were not. Each finding was read
against the code and given a test that fails on build 189. This build is those repairs; nothing else in the app changed.

* **Setup: a switch, a removal, "Work alongside" or an install could start on top of the guided run or of Finish.** The pack
  section and the add-ons share one lock with the guided run and with Finish (the settings forms above them do not: they keep
  their own buttons switched off while they save). Three of its buttons looked only at part of that lock: **Switch on**/**Switch off** and
  **Remove** on an installed pack, and **Work alongside** under the add-ons, looked at `busy`, which the guided run deliberately
  leaves off while its own chain runs; **Install this pack** looked at `busy` and at Finish but not at the chain. So a click during
  "Set everything up and check it", or after Finish was pressed and while it was saving and waiting for Splunk Web to serve the
  Command center (up to 45 seconds), began a second piece of work: a pack could be switched or removed while the report was being
  made, the Windows sources could be rewritten under it, and Finish could leave the page in the middle of a removal, which is a
  row of requests. Now all four look at the whole lock, as "Install all packs" and the detections installer already did.
* **Setup: Okta Save stood outside that lock in both directions.** The Okta box saved its settings and its token without asking
  whether anything else was running, and without marking the page busy, so Finish could not see it either. A Save could start after
  Finish was pressed, and Finish could leave while the settings were written and the token still was not. Now Save refuses while
  something else runs, says so in its own line, and holds the shared lock until both writes have settled, so Finish stays off until
  then.
* **Two lists read backwards.** In Splunk's `sort`, a minus carries onto the fields written after the one it was meant for, so
  `sort 0 - enabled - sev_rank title` sorted the titles Z to A, and `sort 0 - on - live - waiting source` did the same to the
  source names. The detections catalogue and the data sources list now say `+ title` and `+ source`. Measured on Splunk Enterprise
  10.9.0.3. A test now reads every `sort` of the app's own pages and fails on a name field that is left to a minus.

Looked for and not found: anything else in Setup that changes something without taking the lock; a missing feature behind the 26
definitions that nothing in the app calls (21 are page-local copies of shared helpers, one is a convenience wrapper for the tests,
four are interface stubs; none is a gap); a fault in the panels of the eleven pages, of which 80 checks were measured here on a
Splunk Enterprise 10.9.0.3 test copy with made-up events, page by page, and every one of them held.

An alert about an event older than two years is stamped with the time it was filed, and that stays as it is. The app writes
its audit and evidence events with the time of the event they are about. Splunk refuses a time more than 2,000 days old unless
the source type says otherwise: it writes the moment of filing in its place and says so in `splunkd.log`, which **Engine health**
shows under "Errors from the app". Letting the true time through was tried and measured on the test copy: the rows are then
written with their own date and the index freezes them away within minutes, because the audit index keeps two years. A wrong
date on the rows keeps them readable and findable by alert, a frozen row is gone altogether, so the source types keep the behaviour, with the reason written
beside them, and the alert's own first and last seen are the true ones either way (measured: 20 August 2018 on the alert, the
filing time on its rows). Only a lab set or a replay older than the audit index's retention is affected; a backfill of days or
weeks is not.

Not changed, and why: the page-local copies of the shared helpers stay (tests reach them directly, and removing them is not a
repair); the two time limits of the test-data job stay as they are (they are not meant to be equal); the two `sort` clauses of the
converted Splunk Security Content searches that read the same way stay as their authors wrote them.

Tests: `tests/test_first_install.js` gains seven interleavings (Finish with switch, removal and "Work alongside"; the guided run
with switch, removal, install and "Work alongside"), each of which starts a request on build 189 and none on build 190;
`tests/test_packs_failures.js` gains the Okta lock, its release after a failure, its refusal of a second click and its clearing of
the token; `tests/test_views.py` gains the `sort` reading. The whole suite passes; `tools/check_app.py` says 0 errors, 0 notes.

What was run: the whole suite; AppInspect 4.4.1 on the package for Splunkbase and on the app with its detections; 80 panel checks
measured live on a Splunk Enterprise 10.9.0.3 test copy; and the detections themselves on real attack data for the first time: the Boss of the SOC v3 set (2,030,269 events of 20
August 2018, 107 source types) was loaded into a Splunk Enterprise 10.9.0.3 test copy, the log-source macros were pointed at it,
64 of the detection searches were run over it, and two that fired were dispatched with their alert action: seven alerts reached
the queue with their evidence, audit trail, drilldowns and ATT&CK techniques, and the Command center, Triage and Engine health
pages showed them. The 14 panels of the BOTS page were run on the same data and found the real intrusion (the encoded PowerShell
on three machines, the shared OneDrive link, the refused AWS calls, the web probes). What was not run: an install through Splunk Web of this build (188 was installed that way and recorded; until 30 December this line said 189),
Splunk Cloud, Windows, Splunk 9.

## 0.11.0 build 189: the first minutes of a first install (29 December 2026)

Install it over the version you have, then open Setup and press **Set everything up and check it**, as after every update with the
package that comes without its detections (the same 7,770).

Build 188 was installed on an emptied Splunk Enterprise 10.9.0.3 test copy the way a new user does it, through Splunk Web, and
recorded (the picture on the front page). That install showed one fault. Then the package, the source and Splunk's log of the
install went to a second AI reviewer that had not made them, with the order to find what else goes wrong in the first minutes. It
found four more faults in Setup and wrote a test for each that fails on build 188. Each finding was read against the code, and
the first was measured on the test copy, before anything was changed. This build is those five repairs; nothing else in the app
changed.

* **The status of every threat list was lost at a first install.** Splunk starts an app's inputs as soon as the app is there and
  makes the app's indexes later, after the KV store's collections: 14 seconds later in the recorded install, 43 and 34 seconds in
  two installs made just after Splunk had started, under a second where the KV store was up. Each list's input writes one status
  line into the index `aeternae`. What was written before the index was open Splunk dropped, and said so once in `splunkd.log`
  ("Received event for unconfigured/disabled/deleted index=aeternae"); in the install that was measured, all six were dropped. The
  lists themselves were in place and worked. But the pages **OSINT** and **Engine health** and the Command center had no line for
  a list until its next run (6 hours, a day, or a week for the ASN table) or until Splunk was restarted, as the install steps ask,
  and Engine health showed the warning under "Errors from the app" for a day.
  Now the input writes its list first and then asks Splunk, on Splunk's own port on the same machine, whether the index of the
  status is open. Splunk lists an index of a new app at once, as disabled, until it has made it; the input waits for that to
  change, for two minutes at most, then gives the index two more seconds and writes the status once. With no answer, a refusal or
  no index after two minutes the status goes out all the same, and a line in `splunkd.log` says that it may have been dropped.
  This is a look, not a receipt: Splunk tells a script nothing about whether an event arrived. It needs no new right: the session
  is the one Splunk hands every run of the input, it goes only to Splunk's own address on the same machine (`https://127.0.0.1`
  and the port Splunk names), never through a proxy and never where an answer sends it on, and a refusal is not asked twice.
* **Setup: a pack whose replacement was cut off was skipped from then on.** When a pack is installed again in the version that is
  there ("Try the parked ones again", "Install ... again and try every detection") and the page is closed after its searches
  and detections are taken out and before the new ones are written, the record went on saying the old version, whole.
  **Set everything up and check it** and **Install all packs** then left the pack alone, with its detections gone. Now the
  record says "(incomplete)" before the first thing is taken out, and the next run builds the pack again. When that mark
  cannot be written, nothing is taken out.
* **Setup: "Data: as built" for a log source that could not be switched on.** The report went by the first words of the line
  under **Scan again**, and "could not write ... (HTTP 503); you need the admin role" were not among them. It now goes by the
  line being marked as an error, whatever it says, and a line that says nothing is "Not looked at" and no longer "as built".
* **Setup: "Finish setup and open the Command center" could be pressed while Setup was at work.** The steps of **Set everything
  up and check it** and of every install run in the page; leaving it ended them in the middle. The button is now off while
  they run, a click that reaches it all the same does nothing, and while Finish is at work no install starts.
* **Setup: what could not be done with the CIM add-on was not in the report.** Where the add-on is not installed, the searches
  on its data models are switched off; a refusal of that was dropped, and the report said they "stay switched off" while they
  went on failing every hour. Where it is installed, an index setting of the add-on that could not be read or saved was taken
  for one that is not there. Both are now said in the line "Data-model detections", which then reads "differs".
* **Looked for and not found.** "Unexpected token '<'" on the Setup page while the KV store starts (seen once on build 186):
  both Setup scripts keep Splunk's status code for an answer that is not JSON and ask again, and a test now holds that; which
  request it was is still not known. The red "Search is waiting for input" in the Command center just after Finish (seen for
  a moment in the recording): no cause was found in the pages.
* **Known and not changed.** The same kind of loss is possible wherever the app writes events into `aeternae` or `aeth_audit`
  while the index is not open: the evidence and audit lines of the alert queue, the audit lines of the commands and of the
  triage page, the Okta System Log. In the minutes of a first install none of them writes: there is no alert yet and Okta is
  not set up. Splunk gives no receipt for an event it took, so a line that is accepted and dropped afterwards is not noticed
  anywhere in the app.
* Tests: `tests/test_first_install.js` is new (the four faults in Setup and the answer that is not JSON; the whole of both
  Setup scripts runs in the stand-ins of the older tests), and `tests/test_osint.py` tries the wait with a stand-in for Splunk
  that answers in the order that was measured. Two older checks pinned what is now repaired and were changed: an empty line
  under **Scan again** counted as "as built", and the record of a pack was written once when a pack was replaced (now twice,
  the mark first).
* The moving picture on the front page (`docs/pictures/demo.gif`) is the same recording of build 188 with the five steps of
  "Install" written under it, 46 seconds.
* AppInspect 4.4.1, the same nine runs, on the package for Splunkbase: 0 errors and 0 failures in every one, check for check the
  results of build 188 (12 warnings without a tag, 10 with the Splunk Cloud tag; 13 on the app with its detections).
* What was run: the test suite on Linux. On the Splunk Enterprise 10.9.0.3 test copy, emptied each time, with Splunk's own
  install over its REST port:
  * Build 188 once more, with a look at the index five times a second. The index was listed as disabled from the moment of the
    install and opened 43 seconds later. All six lists were written in between; Splunk gave its one warning, and no status was
    in the index (the six came with the next start of Splunk).
  * This build just after Splunk had started: the index opened 34 seconds after the install, there was no warning, and the six
    statuses were in the index 2 seconds after it opened. With the KV store up: the index opened in under a second, no warning,
    and the statuses came as the lists arrived.
  * Setup, with the detections from the file in `local/`: **Finish setup** was off while the button was at work and on
    afterwards, and a click forced on it wrote nothing and left the page where it was. The first press ran into the test copy's
    nearly full disk (Splunk refuses searches below 300 MB free): four lines of the report said so, and one pack was not
    installed. After room was made the second press installed it: 11 lines, 10 good and the one about the CIM add-on.
    **Finish setup** then opened the Command center with its 16 panels. No script of either page failed.
  * Then, with the files as GitHub serves them, a first install of the package for Splunkbase: the button fetched the
    detections from this build's address (the record says `download`, and the checksum is the one the package names), and the
    report had the same 11 lines.

  Not run: an install of this build through the page of Splunk Web (the recorded one was build 188); the other 13 pages, of
  which nothing changed; on a Splunk, a write for the CIM add-on that is refused, a log source that cannot be switched on and a
  page closed in the middle of a pack (the tests try them with a stand-in for Splunk); an upload to Splunkbase (the owner's
  step); Windows; Splunk 9.0.0; Splunk Cloud.

## 0.11.0 build 188: what an independent reading of the package found (28 December 2026)

Install it over the version you have, then open Setup and press **Set everything up and check it**, as after every update with the
package that comes without its detections (the same 7,770).

Build 186 was handed to a second AI reviewer that had not made it, with the package, the source and Splunk's rules, and the order
to find what was wrong or unseen. Its answer was "upload after the listed repairs". Each finding was read against the code
before anything was changed. This build is those repairs.

* **Three lookup files were not there until a list had arrived.** `transforms.conf` names `aeth_osint_ip.csv`, `aeth_asn.csv` and
  `aeth_asn_name.csv`; the threat-list input writes them, and the package does not bring them, because an update would put empty
  files over the full ones. But the input made each file only after it had fetched a list. On a server that cannot reach the
  lists the files never came, and the two alerts on listed networks failed every hour with "Could not construct lookup" (seen on
  the test copy with the files taken away). Now every run of the input first makes the files that are missing, with their column
  names and no rows, and never touches one that is there. On a server without a way out the alerts run and find nothing.
* **The app's README said too little in four places**, all in the section build 186 added:
  * A lookup that somebody starts (**Full lookup with your keys**, or `| aethenrich`) reaches GreyNoise without a key, so also
    before anything is set up in Setup. It said all lookups wait for Setup.
  * Plain HTTP is allowed to an AI model **and to a ticket system** on the Splunk server itself; it said the AI model only. A
    service of your own may be given with any port, and email goes the way Splunk's mail settings say.
  * Of the downloaded detections it said "nothing that was downloaded is run". No file of it is run as a program; its searches
    do run, in Splunk, as the detections they are.
  * It did not say that **Install test data** fetches from GitHub, nor what the app keeps on the server. A new section, "What
    the app keeps on the server", names the sealed copy of three keys in `local/aeth_keys.sealed` (for analysts, who may not
    read Splunk's password store), the three folders under `$SPLUNK_HOME/var`, and the three list tables.
  * "About 290" detections need the fuller Sysmon configuration, not "~400": 223 read image loads, process access, pipes,
    remote threads and drivers through the app's own source macros, and 70 more of the imported Splunk rules read the same
    events by their numbers.
* **The entry of build 186 below was corrected** where it was wrong or said too little: three searches run every 5 minutes, not
  two; 523 of the 530 searches with a schedule are switched on; one AppInspect warning names four addresses (it said four
  warnings); and the list of places where the package departs from Splunk's rules for Cloud apps has three more lines (the
  sealed copy of the keys and the reading of `splunk.secret`, the folders under `var`, the ticket system over local HTTP and
  ports other than 443).
* Two comments in the code said the same wrong things and were corrected (`bin/aethenrich.py`, `bin/aeth_detections.py`).
* `tools/check_app.py`: a schedule that does not have five fields, or whose minutes cannot be read (a step of 0, a minute above
  59, a range the wrong way round), is refused instead of counted; `index IN (*)` is found like `index=*`. It reads text, not
  SPL: the same words in a comment or a quoted string are found too. `pipeline/aeth_pipeline/package.py`: `split` refuses a
  lookup of tests that holds its column names and blank lines only. `tests/test_osint.py` is new.
* **Not taken from the review:** a nicer sentence in the first-run report for a manifest that names no tested version (the
  pipeline always writes one); refusing a lookup with bare carriage returns in the packager (none exists); a screenshot of a
  page of the app in place of the logo in `static/screenshot.png` and "Author:" and "Description:" labels in the README (the
  owners' choice). What it could not check from files alone, it said so: the runs on Splunk, the upload, Splunk Cloud.
* AppInspect 4.4.1, the same nine runs, on the package for Splunkbase: 0 errors and 0 failures in every one, check for check the
  results of build 187 (12 warnings without a tag, 10 with the Splunk Cloud tag; 13 on the app with its detections).
* What was run: the test suite on Linux. On the Splunk Enterprise 10.9.0.3 test copy the package was installed over build 187 with
  Splunk's own install. Then the list tables were taken away and Splunk was started without a way out to the network: all six
  lists reported their error, the three tables were there with their column names (42, 9 and 23 bytes), and the two alerts and a
  lookup in each table ran without an error. With the network back the tables filled, and the detections came back with the button
  from the file in `local/` (11 lines, 10 good and the one about the CIM add-on). Then, with the files as GitHub serves them, a first
  install of the package for Splunkbase on an emptied test copy: the button fetched the detections from this build's address (the
  record says `download`, and the checksum is the one the package names), and the report had the same 11 lines. The 15 pages were
  opened on build 186 and not again: nothing of a page changed since. Not run: an upload to Splunkbase (the owner's step);
  Windows; Splunk 9.0.0; Splunk Cloud.
* After the release (29 December 2026 UTC; the app and the five release files are as they were): the moving picture on the front
  page, `docs/pictures/demo.gif`, was recorded again, on the Community Edition. The one before came from the owners' edition and showed
  pages this edition does not have. The new one is a first install of this build on the Splunk Enterprise 10.9.0.3 test copy, through
  Splunk's own page (Apps > Manage > Install App From File) with the package for Splunkbase. Setup's button fetched the detections from
  GitHub (the record says `download`); on that machine it took 75 seconds from the press to "This install matches the build; 1 thing
  needs you", and the check had its 11 lines, 10 as built. Then made-up events were put into Splunk, ordinary work and one intrusion on
  four invented machines (names under `harborview.example`, addresses from the ranges kept for documentation). The 230 detection
  searches that read those logs were started by hand, each with its own times and its alert action, in place of waiting for the
  scheduler: 135 alerts were in the queue, and one was taken, noted and closed on film. The picture was put together from several
  recordings of that one install, and waiting is cut out of it.
* Seen in that install and not repaired: Splunk started the threat-list input about 13 seconds before it had made the app's index
  `aeternae`, and dropped the input's first status line (one event; Engine health shows Splunk's message under "Errors from the app"
  for a day). The lists themselves arrived, and the next status line was kept.

## 0.11.0 build 187: the author line names the Splunkbase account (28 December 2026)

Install it over the version you have, then open Setup and press **Set everything up and check it**, as after every update with the
package that comes without its detections (the same 7,770).

* **`[launcher] author` in `app.conf`** is now `Aeternae AI Research LLC (director@aeternaeresearch.com)`. `app.conf.spec` asks an
  app that goes to Splunkbase to list the splunk.com user name it is published under; the company's name stays in front of it.
  Splunk shows the line where it lists the apps. No page, no search and no script changed, and the licence and brand check does
  not read this line.
* `tools/check_app.py` asks that the line is one plain line of 100 characters at most; `tests/test_check_app.py` tries it empty,
  too long and with markup.
* AppInspect 4.4.1, the same nine runs as for build 186, on the package for Splunkbase: 0 errors and 0 failures in every one, check
  for check the results of build 186 (12 warnings without a group, 10 with the Splunk Cloud checks; 13 on the app with its
  detections).
* What was run: the test suite on Linux. On the Splunk Enterprise 10.9.0.3 test copy the package was installed over build 186 with
  Splunk's own install: Splunk reads build 187 and the new author line, `btool check` has nothing to say, and the detections came
  back with the button from the file in `local/` (11 lines, 10 good and the one about the CIM add-on). Then, with
  the files as GitHub serves them, a first install of the package for Splunkbase on an emptied test copy: the button fetched the
  detections from this build's address (the record says `download`, and the checksum is the one the package names). The test
  copy's disk was down to less than 300 MB by then and Splunk refused to run searches, so three lines of that first report said
  "Could not be checked", which is what they are meant to say; with space made the button gave the 11 lines, 10 good. Not run: an
  upload to Splunkbase (the owner's step); Windows; Splunk 9.0.0; Splunk Cloud.

## 0.11.0 build 186: the package read against Splunk's written rules for apps (28 December 2026)

Install it over the version you have, then open Setup and press **Set everything up and check it**, as after every update with the
package that comes without its detections (the same 7,770).

* **Read against Splunk's own rules, not only run through its checker.** The package for Splunkbase was read against Splunk's
  page of requirements for apps (dev.splunk.com, "Splunk Cloud Platform app requirements": packaging, folders, `app.conf`,
  permissions, every .conf file, scripts, network, what an app may write) and against `app.conf.spec`. Three things were not as
  written, and are now:
  * **Two lookups were files of 0 bytes** in the package without detections (`escu_baseline_blocked_outbound_connections.csv`
    and `escu_dynamic_dns_providers_local.csv`), and a lookup has to be a CSV. Both are one line of column names without a line
    end, and the packager's `first_line()` cut such a file down to nothing. They are their line of names now, as in the complete
    app. No search and no page of that package reads them; the detections that do bring the two files with them.
  * `[ui] is_visible = 1` in `app.conf`, where it said `true`: the page asks for 0 or 1. Splunk reads both as yes.
  * The report **AETH - Audit coverage** names both ends of its time itself (`-7d@h` to `now`, which it took from the `[default]`
    stanza before). Every search of the app now does.
* **The first-run report said "the version this build was tested on" on Splunk 9.0.0.** That was so up to build 180. On 9.0.0 the
  line now says that the builds up to 180 were tested on it and this one on 10.9.0.3, and it is marked for you to read. The
  manifest says it with `tested` and `tested_before`.
* **The alert "Listed network reached a sign-in or admin page"** describes itself as its search is: an answer below HTTP 400 to a
  POST on any path, or to a request for a sign-in, owner or admin page. That alone is no logon.
* **The app's own README** now says what the app connects to, where the source and the documents are that the app's files
  name, and how to report a fault or a security hole. Its line of requirements still said "Splunk Enterprise 9.x". (As written
  in this build the new section said too little in four places; build 188 corrected it, and this entry with it.)
* `tools/check_app.py` keeps these rules from now on: `is_visible` is 0 or 1; no lookup is an empty file; every search names both
  ends of its time, none is real-time, none uses `index=*` (no macro either) or `tscollect`, and none is scheduled more than 12
  times an hour. `tests/test_check_app.py` and `tests/test_licence.py` try each of them.
* **Read and found as the rules ask:** one folder in a `.tar.gz`; no `local` folder, no `local.meta`, no hidden, compiled or
  linked file, no name with a blank; every file readable and writable by its owner (644, scripts and folders 755: the page writes
  600 and 700, and AppInspect, which enforces it, asks that the owner's rights are there). `[id]`, `[package]` and `[launcher]`
  agree, the version has three parts, the description 174 characters, the label 30. No .conf file of our own, so no `[triggers]`.
  `default.meta`: everything writable by `admin` and `sc_admin`, `export = none` as the rule and for the saved searches, and
  `system` for the kinds the page names for it (lookups, macros, props, transforms, eventtypes, tags, the alert action, seven of
  the twelve commands, the gate in `restmap`) and for two it does not name: the gate's two lines in `web.conf`, without which
  Splunk Web cannot reach it, and the three workflow actions, which are meant to show in every app. 530 searches with a schedule
  in the complete app, 523 of them switched on (the seven of the CIM packs wait for the CIM add-on), and 14 in the package
  without detections; none real-time, the three most frequent every 5 minutes. `indexes.conf` with the allowed settings and `$SPLUNK_DB` paths only. One modular input and one
  scripted input, both scripts in `bin/` and described in `README/inputs.conf.spec`. Workflow actions that lead into the app
  only. All 15 pages are Simple XML 1.1, none has an iframe. Icons of 36 and 72 pixels, logos of 160x40 and 320x80, a screenshot
  of 623x350. 70 lookups, each a valid CSV. Keys are in Splunk's password store (and three of them in a sealed copy, below).
* **Where the package does not follow that page, and stays so.** The page is written for Splunk Cloud. These are the reasons the
  app is offered for Splunk Enterprise and not for Splunk Cloud:
  * The app installs its detections itself, into its own `default/`, `lookups/` and `appserver/static/` folders. On Splunk Cloud
    an app may write to its `local/` and `lookups/` folders only.
  * `default/` holds two files that are no .conf files: `aeth_brand.json` (the licence and brand check reads it) and
    `aeth_detections_source.json` (which detections belong to the build). The page allows .conf files there. AppInspect has no
    check for it.
  * `props.conf` has a stanza for `access_combined`, a sourcetype of Splunk's own: seven `EVAL-` lines that give web server logs
    the field names of the Common Information Model, shared with all apps. The page allows an app to change only host, source
    and sourcetype for such a sourcetype, and AppInspect warns about it twice. None of Splunk's own settings for that sourcetype
    is overwritten: its stanza has no `EVAL-` line (read in `system/default/props.conf` of Splunk 10.9.0.3). Another add-on's
    fields of the same names are a different matter: the two would meet.
  * An AI model or a ticket system on the Splunk server itself may be reached over plain HTTP (`http://127.0.0.1`,
    `http://localhost`), a service of your own may be given with another port than 443, and email goes the way Splunk's mail
    settings say. Everything else is HTTPS on port 443.
  * The keys for the AI, the tickets and the lookups are copied from Splunk's password store into `local/aeth_keys.sealed`, so
    that analysts, who may not read that store, can use them: encrypted and signed with a key made from this server's
    `splunk.secret`, which the app reads for it. The page allows secrets in the password store only.
  * Three folders under `$SPLUNK_HOME/var`, outside the app: `aeternae_backup` (the nightly copies of the app's records),
    `aeternae_held` (alert rows that could not be filed yet) and `spool/aeternae_attackdata` (test data on its way in).
  * The Splunk SDK for Python is 2.1.1, and AppInspect asks for 3.0.0 or later (a warning). 3.x needs Python 3.13, which Splunk 9
    does not have.
* AppInspect 4.4.1 was run nine times on the package for Splunkbase, once without a tag and once with each of eight of its nine
  tags (all but the deprecated `private_app`): 0 errors and 0 failures every time; 12 warnings without a tag, 10 with the Splunk
  Cloud tag; check for check the results of build 185. On the app with its detections: 0 errors, 0 failures, 13 warnings. One
  warning of the package names four addresses, and none is a machine's: the version number 10.9.0.3, twice, and two addresses of
  a reserved range that a search leaves out.
* What was run: the test suite on Linux. On the Splunk Enterprise 10.9.0.3 test copy the package was installed over build 185 with
  Splunk's own install (REST `apps/local` with `update`): Splunk reads build 186, visible, looking for updates, and `btool check`
  has nothing to say; the detections came back with the button from the file in `local/` (11 lines, 10 good and the one about the
  CIM add-on, the Splunk line among the good ones); all 15 pages opened without a script error and with the legal line. Then, with
  the files as GitHub serves them, a first install of the package for Splunkbase on an emptied test copy: the button fetched the
  detections from this build's address (the record says `download`, and the checksum is the one the package names) and the report
  had the same 11 lines. Not run: an upload to Splunkbase (the owner's step); Windows; Splunk 9.0.0; Splunk Cloud.

## 0.11.0 build 185: the package Splunkbase takes (28 December 2026)

Install it over the version you have, then open Setup and press **Set everything up and check it**: as after every update with the package
that comes without its detections, the update takes the detections out and that button fetches the ones of this build (the same 7,770).

* **The look for updates is on.** `app.conf` said `check_for_updates = false` in `[package]`, and Splunkbase's upload page refused the
  package of build 184 for it: "The "check_for_updates" field found in app.conf must not be disabled". It says `true` now. No page, no
  search and no script changed in this build.
  * What it does on your Splunk: Splunk looks on Splunkbase for a newer version of the app and offers the update where it lists the apps.
    What comes from there is the package without its detections, so press **Set everything up and check it** after such an update. A
    Splunk that cannot reach Splunkbase finds no update, as before.
  * Splunk's AppInspect could not tell us: it has no check against the setting being off. Its one rule about it is the other way round,
    for apps that are not on Splunkbase, and so it now warns that the setting is on. Build 184 had passed it with 0 errors and 0
    failures, and Splunkbase's own security check too.
* **The app's own README said things that were no longer so**, found when every document was read against the code:
  * an alert's ID has eight letters and digits after the date (`AETH-YYMMDD-XXXXXXXX`), not six; a ticket's has six, as it said;
  * eight sourcetypes have a field profile in `default/props.conf` (it said the cloud rules stay silent "until a profile for that
    vendor is written"); the profiles were made from field names, and no rule's values were checked against them;
  * a detection that counts or summarises keeps the client (it said such alerts get the site's own name); the ones that cannot be
    split are in `lookups/aeth_unsplittable.csv`;
  * System and PowerShell logs in XML format have profiles (it said System was not covered); Application logs in XML format have none;
  * who works the queue: the SOC roles and a client's own users, and not Splunk's `user` role alone (it said `user` or `power`);
  * Switch rule off stops a rule for one client or for all, as the SOC analyst chooses (it said for everyone);
  * the noise governor keeps a new source from flooding the queue only when a number is set; it is off until then.
* **The AI profile "Debug engineer"** was told to run `| rest` searches. The assistant's search tool refuses that command, so the profile
  now says to write such a search out for the analyst to run.
* `tools/check_app.py` refuses an `app.conf` whose `[package]` switches `check_for_updates` off; `tests/test_check_app.py` tries six
  spellings of "off", and the line left out, which is allowed.
* AppInspect 4.4.1 on the package for Splunkbase: 0 errors, 0 failures, 12 warnings: the 11 of build 184 and the one about
  `check_for_updates` being on; with the Splunk Cloud checks 10, as before.
* What was run: the test suite on Linux. On the Splunk Enterprise 10.9.0.3 test copy an install over build 184: Splunk reads the setting
  as on and starts without a word about it, the detections came back with the button from the file in `local/` (11 lines, 10 good and the
  one about the CIM add-on), and all 15 pages opened. That was before the README and the AI profile were corrected: no page reads the
  README, and the profile is read by the assistant alone. Not run: an upload to Splunkbase (the owner's step); Windows; Splunk 9.0.0; Splunk Cloud.

## 0.11.0 build 184: the permissions name Splunk Cloud's admin role beside admin (28 December 2026)

Install it over the version you have, then open Setup and press **Set everything up and check it**: as after every update with the package
that comes without its detections, the update takes the detections out and that button fetches the ones of this build (the same 7,770).

* **Permissions.** Every list of roles in `metadata/default.meta` that names `admin` now names `sc_admin` too, the role Splunk Cloud gives a
  customer's administrators in place of `admin`. Splunk's AppInspect warned about each such list (`check_kos_are_accessible`, 25 messages);
  it no longer does. No page, no search and no script changed. Besides that file, the build number (`app.conf`, the manifest) and the
  file that names this build's detections are new.
  * On Splunk Enterprise there is no role `sc_admin` unless somebody makes one. A role of that name is then in every shipped list that
    names `admin`: as far as its own capabilities go it can read and write the app's collections whole (the alerts of every client, the
    settings, the list of clients), open Setup and reach the admin commands. That does not make it `admin` or a SOC role, and it gives it
    no capability. Treat the name as an administrator's: never give it to a client's users, and never name it as a client's role.
  * Setup > Access shows the read lists of the queue as Splunk gives them, in Splunk's order. Where they still come from the app, its
    line now names all three roles; on the 10.9.0.3 test copy it read "The alert queue is locked to: admin, power, sc_admin." Lists that
    Setup wrote before this update stay as they were written. Where that leaves the read lists different from one another, the line
    says "The access lists differ. Press Save access to make them match."; look at the SOC roles and the lock, then do that.
  * **Save access** writes the lists of the queue, as before: the writers from your SOC roles (`admin` alone for the stolen-credential
    records and the list of clients), and the readers from them too while the lock is on. **Save clients** writes the same lists when
    it finds them different from that.
    On a new install of this build, where Save access was not pressed first, the first Save clients therefore writes them even when
    no role changed (14 collections), because the shipped lists now differ from the SOC roles. `sc_admin` is in the lists written this
    way only if it is among the SOC roles.
  * These keep `sc_admin` whatever Setup saves: the app's own list and that of all collections, the settings, the groups, the packs
    and their rules, the Optimizer's findings, the validation results, the five admin commands, the Setup page, and the read list of
    the audit outbox, which Setup writes back as it finds it. Taking the name out of the queue's lists does not take these away.
  * **This does not make the app run on Splunk Cloud, where it has never been tried.** The lists Setup writes, who works every client
    (`admin` and the SOC roles), the gate's audit and "view as" (`admin`) and the checks of the admin commands (the capability
    `admin_all_objects`) are as they were.
* AppInspect 4.4.1 on the package for Splunkbase: 0 errors, 0 failures, 11 warnings (12 before); with the Splunk Cloud checks 10 (11 before).
  The warnings that stay, and why:
  * the Splunk SDK for Python in the app is 2.1.1: version 3 needs Python 3.13, and Splunk 9 brings 3.7 or 3.9;
  * the stanza `[access_combined]` in `props.conf` (two warnings): it gives web access logs the CIM field names the web detections search
    for; Splunk Cloud does not let an app configure a source type that Splunk ships;
  * source type names with a slash, such as `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`: they are the names those logs have;
  * "private IP 10.9.0.3" and "public IP 192.0.0.9, 192.0.0.10": the first is a version of Splunk in the list of versions the build was run
    on, the others are the two public addresses inside a reserved range that the OSINT page leaves out of that range;
  * the rest say that the app has Python scripts, a scripted and a modular input, a KV store and pages made with SplunkJS, and ask for nothing.
* `tools/check_app.py` refuses a list of roles in `metadata/default.meta` that names `admin` or `sc_admin` and not both. It reads the
  lists that stand on the line of their key `access` (also with blanks before the key), as all 31 of the file do; a value carried on
  to a next line it would not see. `tests/test_check_app.py` takes `sc_admin` out of each of the 56 lists in turn and wants the line
  named. The checker reads the shipped file only: the lists Setup saves on a server are not its business.
* What was run: the test suite on Linux, and on Windows without a Splunk (of its 43 entries 40 passed, none failed, and three could not
  run for want of pySigma on that computer: the pipeline's licence command, `test_pipeline.py` and `test_texts.py`). On the Splunk
  Enterprise 10.9.0.3 test copy, with the first state of this build: an install over build 183 (Splunk started without a word about the
  role, the lists show it, the administrator can still write), the detections installed again with the button from the file in
  `local/`, all 15 pages, and Save access. There, with the files as released: a new install, the detections installed the same way,
  one client added and saved twice (the first save wrote the lists of 14 collections, the second none), and all 15 pages. Not run:
  Splunk Cloud; Splunk 9.0.0; an install on Windows.

## 0.11.0 build 183: what a Splunk 10 showed, "cannot be read" is no longer "empty", and alert runs that cannot file wait (28 December 2026)

Install it over the version you have. **Do once, on Splunk 10 only, if you installed a pack there with build 182:** Setup > Detection packs, remove
the pack and install it again. Its detections were all parked. **Do once, if you have clients:** Setup > Clients, press Save clients (Setup reminds
you). The client map is written again, in the order described under "Whose a row is" below.

**Know before you install: an alert run that cannot read its rules no longer files by guesswork. It keeps its rows in a file and files them when
Splunk's store answers again.** See "Alerts" below: who is held, where, for how long.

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
* **Finish setup on Splunk 10.** "Finish setup and open the Command center" landed on Splunk's own page 'The app has not been fully configured':
  splunkd has the app marked as configured at once, but Splunk Web 10 goes on for about ten seconds showing that page in place of every page of
  the app, and it does not refresh by itself. Setup now says "Setup is finished. Opening the Command center…" and looks at the Command center's
  address until the answer is a successful one (HTTP 2xx) that was not sent on to another address, does not say "has not been fully configured" and has
  no title that begins with "Manager"; then it opens it, and after 45 seconds it opens it in any case. These looks do not prove that the page
  is the Command center: a sign-in or error page that comes as a good answer without these marks is taken for it. Measured and tried on the
  test copy.
* **Setup fetches the detections.** The package for Splunkbase comes without them (build 182), and until now you had to unpack a second file over the
  app by hand and restart Splunk. Now Setup > Detection packs has a button for it, and "Set everything up and check it" does it by itself. No command
  line and, as a rule, no restart: when Splunk does not read the new searches by itself, the button says to restart Splunk once. A Splunk that cannot reach GitHub takes the file from the app's folder `local/`: fetch it on another computer, put it there under
  its own name, press the button. Unpacking it by hand works as before.
* The new search command `aethdetections` does the work (`action=status` and `action=install`, admins only). The app names the size and SHA-256 of the one
  file that belongs to it (`default/aeth_detections_source.json`), and no other is installed. Downloads come over HTTPS from GitHub's own hosts only.
  Every name in the file is checked before anything is written; the licences and the app's own searches have to be the ones that are installed. When a
  write fails, the files already replaced are put back; if one of them cannot be put back either, the error names it and says to install the app again
  from its package. An install leaves an event in the audit trail, and says so when that event could not be written.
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
again, a write is not sent a second time on a guess.

* **Alerts.** The alert action reads the clients, the mutes, the tunings and the open alerts before it files anything, and for rows of a detection
  (rows with a rule id) also the detections switched off per client and the governor's limit. When one of them cannot be read it asks again for up
  to three minutes; on the test copy an alert sent in the first minute after a start was filed about 45 seconds later. Before, it filed the rows
  without the rules it could not read: muted detections opened alerts, and a client's alert could be filed as the site's own. Now it files nothing
  by guesswork, and **every row a run knows of is filed, held, or named in a line `NOTHING FILED` with the way to send it again.** A run that
  is killed, or a machine that goes down, can say nothing. One case nobody can decide: when the results file Splunk named is not there and
  what Splunk gave the action does not say whether there was a first result, the run is taken for one that found nothing, and a WARN line
  that begins `RESULTS NOT KNOWN:` says so. (A search that found nothing looks different: on the Splunk 10 test copy Splunk then names a
  file that is not there and says outright that there is no first result, for `| sendalert` and for a scheduled alert alike. For a
  scheduled one that file is Splunk's own `results.srs.zst`: a file of that kind is known by its name and never read as if it were a CSV.)
  * **Held.** When the store still does not answer, or the reads of a run have taken 15 minutes together (an answer whose body comes drop by
    drop is given up then too, at most 30 seconds later; not one whose header lines or chunk-size lines come drop by drop), the run puts its rows into a file in `$SPLUNK_HOME/var/aeternae_held`, writes a WARN line that
    begins `HELD:` and ends with exit code 2. So do the rows of alerts that could not be saved because the store went away between the reading and
    the writing, the rows a run has not saved 26 minutes after its start (Splunk stops the action after 30, and a store that hangs while it saves
    would use them up), and the rows of a run that ends with an error nobody foresaw. At most 500 files, 200 MB and 7 days; a few files more
    when a run gets no turn at the folder within 5 seconds, and copies while rows are being filed. The files hold rows of your logs, and of your
    clients' logs, as the search found them: no key or password of the app is written there, but a row can hold a password that was in a log.
  * **Filed later.** The new search "AETH Queue - File held rows" (every 5 minutes) and every run of the system or an admin that has filed its own
    rows file what waits (`FILED FROM HOLD:`): by the mutes, tunings, switches and governor as they are then, and for the client each row was found
    for, when the clients could be read before the run had to stop. A row that carries a client's id (every detection pack puts it on a
    client's rows) keeps it; a row a pack marked as the site's own ("-") counts as one without a known client.
    For the other rows of a run that could not read the clients, the client is looked up at filing, but only while the clients are still the ones
    of then: **when the clients were changed while such rows waited, they are not filed.** Whose they are is not known any more, and the rules of
    now could give one client's rows to another. They go to the folder `bad` in there, in a file of their own, with a `NOTHING FILED` line; the
    other rows of the run are filed. "Changed" means that Save clients was pressed in Setup after the rows were held, also when nothing was
    different, or that a client was removed since. An open alert for the same thing gets the hits; the audit event says how long the rows waited
    (`held_s`).
  * **Who is held.** Runs of Splunk's system user (every search that belongs to nobody: all that ship with the app) and of holders of the right
    `admin_all_objects`. A search owned by somebody else, a `power` user too, is not held: the system would store evidence for him that he may not
    store himself. Give such a detection to an admin or to nobody.
  * **`NOTHING FILED:`** (ERROR, with the search, the number of rows and a `| sendalert aeth_queue ...` that sends them again) is what a run says
    when Splunk refuses a read (401, 403) or refuses to save an alert (400, 401, 403, 404), when its owner is not held, when the holding place is
    full, when rows have waited more than 7 days, when the clients were changed while rows without a known client waited, when the results file
    of the search is damaged (the rows before a damaged spot are filed) or is missing or empty although Splunk named a first result, when
    what Splunk gave the action is not what it should be, when a run of somebody who is not held ends with an error,
    and when a held file failed five times for a reason of its own (it is then in the folder `bad` in there, kept for a person to look at).
    When a run tried to keep its rows for later and could not, its line also says why: no room, more than one held file may have, a search
    of a user whose rows are not held (or Splunk did not say whose it is), or a file that could not be written. (Nothing is tried, and no
    such sentence comes, where keeping would not help: after a refusal, and for rows that could not be read at all.)
    `bad` has no age limit: its oldest files are deleted only when that makes the room rows need that have to wait, and a WARN line names each.
  * **One at a time in the folder.** Every step in which a run looks at a held file, a claim or the lock and then acts on it is made under a
    lock of the operating system (on the empty file `guard`, which stays there): two runs cannot take one held file, and none can remove
    another's lock. Taking room for a new file goes on without its turn after 5 seconds; setting rows aside and clearing away stale
    temporary files are outside it. A second model's run of the tests on Windows
    had shown both: there, two renames of one file at the same moment can both be told that it worked. When another process keeps that lock, the
    log says so in a `HELD:` line with the number of runs that wait.
  * **Events once.** When a filed file cannot be deleted (on Windows while another program, such as a virus scanner, has it open), its alerts
    are in the queue, and their evidence and audit events are written once, by the run that can delete it; until then a `HELD:` line says so.
    That holds for as long as the store can say that the alerts are saved: a file older than 7 days whose alerts the store cannot confirm
    is given up, with a `NOTHING FILED` line that says events may be missing.
  * One very long field in a result (over 131,072 characters) or a NUL byte no longer stops a whole run without a word, and one damaged number in
    a stored alert no longer stops every client's alerts of that run.
  * The search "AETH Alert - SOC engine problem" keeps its kind "alerts not filed" for the `NOTHING FILED` lines and has the new kind "alerts
    waiting" for rows held more than 10 minutes; Engine health shows "Runs held / filed later". The app's own README says the rest: clusters, the
    two locks, the limits, what is in `bad`.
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
  page says that the queue could not be read yet, looks again by itself and loads its lists without a reload. The triage queue's counters show "–", not 0, while
  nothing was read; the job board says "Not read yet." in each column, and its column heads still count 0. The AI box saves the conversation only after it asked for the stored one and got it, or was told that there is none; the
  burnout switch does not save from settings it could not read. Tuning's "Restore" is offered to the SOC roles only (the gate refused it for
  everybody else already). A hunt sent to the queue says how its search ended. A stored conversation of the AI box that is damaged, in whole or
  in one message, is left as it is: the box says so and keeps new messages on that page only, until "New chat" replaces it. Where the site's name, the site's own age targets or
  the swarm's model could not be read, the pages say so.
* **Whose a row is.** A client's own evidence index comes before every other rule now: another client's pattern that names a host, a sourcetype or
  a server no longer takes it in. That holds in what detection packs label rows with (the client map and the table of exact index names, where
  an evidence index is now marked as one), in the macros Setup writes and in the alert action alike. The shared `aeth_audit`, and a name no
  index can have, give no rule. The same pattern of two clients, and two patterns of the same
  rank, go to the lower client id in the map too: the search that writes the map sorted the ids the wrong way round, so packs labelled such rows
  with the higher id while Setup's macros and the alert action gave them to the lower one. The wrong order was seen on the Splunk 10 test copy,
  and the corrected search was run there with the real macro: an evidence index, the same index of two clients, two patterns of the same rank and
  the same host rule of two clients each came out as described here. The map of a site is written again when you press Save clients; until then
  it is the one the earlier build wrote.
* **Setup.** Every form that shows what is saved reads it first. Its fields and its Save are shut from the moment the page asks until Splunk
  answered with the record or said that there is none, so a late answer no longer replaces what you typed (the OSINT keys form shows no saved key
  and writes only the keys you type). On the Data form that goes for Scan again and Finish too; once the page has stopped looking by itself
  they can be pressed again, and they read the settings first and write only when that worked. When Splunk does not answer the read of the Data
  settings within 30 seconds, that counts as a failed read: the page looks again, and when it stops looking, Read again, Scan again and Finish
  are there (after up to about eight minutes when no look is answered at all); an answer that comes after its time changes nothing in the form.
  When the page has stopped looking by itself, Splunk refused, or the answer could not be put into the form,
  the button **Read again** comes under the form's line: it reads once more and then goes on as when the page is opened. After a read that
  failed, no form needs a reload any more; a read that never gets any answer is under "Known and not changed". A list of saved keys, tokens, roles or users that comes back empty beside an error message of Splunk's is a failed read, not "none
  saved", and so is a list with an entry that has no name, no content or, for a key, no user name: the forms that rest on it stay shut. While
  Splunk is starting the page looks again by itself: the pauses between its looks add up to about three minutes, and the time each look
  waits for its answer comes on top (for the Data settings at most 30 seconds a look, so about eight minutes in all). After a refusal it
  says what to do. "Saved", "No key saved" and
  "Restart Splunk" are no longer said after a read that failed. "Scan again" and "Finish setup" read the Data settings first and write nothing when
  that read fails or is refused. A role, a field stanza, a macro or a group is created only after Splunk said that it is not there (404). Save ticketing needs
  the settings and a readable list of saved tokens; with either missing the form stays shut. A saved list of your own ticket systems that is
  damaged is no longer taken for "none": Setup says what is wrong, shows the text in the box so that you can correct it, and does not save the
  ticketing form until then, so the settings of those systems stay. A settings field that holds an object or a list is no
  longer shown as "[object Object]" and saved as that in the Data, ticketing, AI, AI profile, Hudson Rock, queue and access forms: the form
  stays shut, nothing is written, and Read again comes. **After the update Setup tells a site with clients that its client map was written by an earlier version: press
  Save clients once** (Scan again and Finish do it too). If Save clients names a problem first, such as a pattern that covers another client's
  evidence index, put that right first; until then Scan again and Finish stop on it as well.
* **Detection packs.** A detection is parked when Splunk refuses its search, when it fails one of the tries, or when a try fails after 25 seconds
  or more ("Too slow here"). A Splunk that says at once that it is busy or starting, or does not answer, gives no verdict: the question is
  asked three times, then the pack stops with "Nothing was changed". When more than a few detections of a pack come out as too slow (more than
  2, and more than a twentieth of the pack, rounded up), that says more about this Splunk than about them, and the pack stops in the same way. **The order changed:** every detection is tried
  first, then the installed version is taken out, then the new one is written; before, the old version went first. "Install all packs" and the
  first run no longer put an older version from the shelf over a newer installed one, also when the newer one arrived while they were checking.
  The list of installed packs is read again before every install, and nothing is installed when it cannot be read. The Okta form reads what is
  saved before it lets you save. Remove and the on/off switch of a pack read the list of installed packs first, and do nothing when it cannot be
  read or the pack is not in it any more. A check that ends in a count has to bring a number: an answer without one is asked again, and the
  pack stops unchanged. The Okta form, the add-ons and the last report take an answer for what is saved only when it is that record.
* **Scripts.** A script takes an answer for a record only when it carries the key that was asked for, and for a search result only when it has
  a list of results; anything else is a failed read, not "nothing saved" or "no rows": the AI's settings and profile, the ticket command's
  settings, its described ticket systems and a client's own project, the test-data loader's state, the backup, Hudson Rock, the Okta input, the
  Optimizer, `aethq`, `aethmine`, `aethreplay`. So no ticket goes to the site's project, or out through a shipped description of a ticket system,
  because the site's own could not be read; the AI does not answer with the shipped profile in place of the site's; the Optimizer offers no
  "Switch it off" for an app whose use it could not read. When the read of its settings fails or is refused, the AI says that they could not be
  read, or that your role may not read them, where it said "not set up yet", and it picks no alert when it cannot read the clients, whose own
  limits it would overrun. A search that answers with an error and no rows is a failed search, not "no rows" (the AI, the Optimizer, Setup,
  Detections). The Hudson Rock pull ends when the read of the clients fails; before, it went on with the site's own domains.
  The test-data loader does not send a write of its state a second time on a guess, and keeps a Pause that it finds when it reads the state
  again before its last write. On one machine only one batch runs at a time: the operating system holds the lock and lets go of it when the
  batch ends or dies. There, and with the state as it was saved, a file is handed to Splunk a second time only when Splunk refused it or
  could not be reached. A file of which it is not known whether Splunk took it, also after a run that was killed, is counted as
  "may be missing" and named, not as installed. When the install cannot make its lock file, the page goes on saying why. Enrichment makes no paid lookup while
  its cache does not answer or is refused. The backup writes nothing when a collection does not come as a list of records; its purge deletes
  the notes of an alert page by page and the alert last, looks for new notes once more after it has deleted notes and keeps the alert when it
  finds one, goes on past an alert it cannot purge, and says how many stayed and why. The Okta input
  writes UTF-8 on every platform and talks to splunkd without a proxy; a token whose read fails, or does not come as JSON, is not "no token saved".
* **The installer of the detections.** A second independent review ran it, as first built, on Windows against 55 files: the real one, and 54
  damaged or hostile ones, which were all refused; a third ran the released file again. Changed after them: detections of another build count as
  not installed, by the build in their own manifest; a file that is not on GitHub yet says so, and no longer "this Splunk cannot reach GitHub"
  (code `not_there`); no request for the download is begun after its two minutes, the ones that only send on included (a read that is under way
  can run over by up to 20 seconds); only the capability `admin_all_objects` makes an admin; an audit event that could not be written is said;
  the event's field is `taken_from`; the next install, and a press that finds everything in place, removes the temporary files that an install
  which was killed left behind.
* **Smaller things the lines above do not name.**
  * On Windows the sealed copy of the keys could not be swapped in while a reader had the old one open: that is tried again for a second and a
    half, and its temporary file does not stay (`save_sealed` in `bin/aeth_access.py`).
  * Setup, saving a key: when Splunk answers 400 to a new entry, Setup first asks whether the entry is there and updates it only then; a 409
    goes straight to the update (`aethPut`). The wizard for a data source says what of its steps was saved already when a later one fails.
  * The Optimizer page goes on watching a check when one look fails, and gives up after five in a row. The job board takes an answer
    without a body (HTTP 204) for what it is.
  * `| aethdetections action=install force=1` installs again where the detections are in place. The alert action has the parameter `replay`
    (0; only the search "AETH Queue - File held rows" sets 1), and the new module `bin/aeth_hold.py` keeps the held rows.
  * Setup marks who wrote the client map (`aeth_settings` key `client_map`: `format`, `at`); that mark is what the reminder to save the clients
    once goes by.
  * A pack whose replacement was cut off is marked "(incomplete)" and can be installed again from the shelf whatever its version says.
  * `python3 -m aeth_pipeline release --out DIR` writes the five files there (`state/release` without it).
* Tests: `tests/test_queue_hold.py` runs the alert action against a store that is away, comes back, loses an answer or dies half way.
  `tests/test_setup_failures.js`, `tests/test_packs_failures.js` and `tests/test_pages_failures.js` run the real page scripts against a
  Splunk that answers 503, 401, 403, 404, nothing, or something else than asked. Each repair was taken out once to see its test fail.
* What was run, and where. On the Splunk Enterprise 10.9.0.3 test copy (Linux): a first install from the two release files with the first run
  and every page (with the files as they were before the last four repairs, which touch the alert action and Setup's Data form; the final
  files were then installed over them); with the final files: alerts by `| sendalert` and by scheduled searches, with rows and without,
  Setup with its forms, Finish, a saved Data record with a list in one field, and a read of the Data settings that never got an answer (a
  browser whose request was held back; before the repair the buttons stayed shut, after it they came back). Earlier in this build, on the
  same copy: the packs, a hold with the store switched off and the filing afterwards, and the client rules. On Windows 10 (Python 3.12.5,
  Node 24, no Splunk): a second model ran the test suite six times as the build went on. The last run, on the final source: 40 of its 43
  entries passed, none failed, and 3 could not run because pySigma is not installed there; the hold test passed six times. One run before,
  the hold test had stopped at a line of its own that copied a file onto its own name in other letters, which is the same file on Windows;
  the test was corrected, not the app. An earlier run made 500 two-process tries at one held file on the real Windows lock: no double
  claim. Not run: an install on Windows; any Splunk 9.0.0 with builds 181 to 183; the tests' symbolic-link cases on Windows (that account
  may not make links); what Splunk 9.0.0 gives an alert action.
Known and not changed in this build:

* **Held rows.** An alert can in rare cases be there twice, or have its hits twice: a run that had to wait and a run that starts just as the store
  is back can both open the same alert, and after a lost answer an alert that was already there is recognised only while nobody and no other run
  has changed it since (so too while a filed file cannot be deleted: each change to such an alert can add the held hits again). Pressing Save
  clients sets waiting rows without a known client aside also when nothing was different, and so does anything else that writes the map file;
  this includes rows a pack marked as the site's own ("-") that have an index. So wait with Save clients until nothing waits. A change to the
  clients made outside Setup, a record deleted and not marked removed, or a save whose map could not be written while the browser's clock is
  over an hour slow, is not noticed. An old client list that was never moved to the registry has no map file: its rows without a known client go
  to `bad`. A run that is killed between deleting a filed file and writing its events loses those events, and nothing says so. With a clock that
  was set back and a kill at the wrong moment a row can be both in `bad` and filed. A run that dies while it takes room keeps that room for 15
  minutes. In a search head cluster every member holds its own rows, only a run on that member files them, and both locks work on one member.
  What is in the folder `bad` stays until a person deletes it or its room is needed. Whoever can write to the held folder can file alerts for
  any client: it is for Splunk's own account. A custom role with `admin_all_objects` but without the right to write to an index is held all
  the same. A site that set the action's `maxtime` lower than the app's 30 minutes can have a run killed before it holds. Answers whose headers
  or chunk-size lines come drop by drop are not stopped by the time limits.
* **A run without rows of which nobody can tell whether it had some.** When the results file Splunk named is not there, and what Splunk gave
  the action neither says that there is no first result nor carries one, the run is taken for one that found nothing; the WARN line
  `RESULTS NOT KNOWN:` says so, with the way to send the rows again. The search "AETH Alert - SOC engine problem" does not count that line. A
  results file that is there and empty, without a first result, is a search that found nothing, without a line. What Splunk gives the action
  was taken down on 10.9.0.3 only, in five kinds of runs, and none was of this kind; 9.0.0 was not tried. Every search that ships with the app,
  and every one that Setup or the pack page makes, triggers on "more than 0 results": Splunk does not run the action for them when they found
  nothing.
* **A read in Setup that never gets an answer.** Only the Data settings have a time limit for their read. When Splunk never answers the read of
  another form in Setup (no error, no answer at all), what that form saves stays shut without Read again until the page is loaded again:
  ticketing, ticket systems, AI, clients, queue, access, Hold or Run, users and groups, AI profile and Hudson Rock. New clients can still be
  typed or pasted in, but not saved. Without the ticket systems, Save ticketing saves nothing; without the clients, Save access saves nothing
  and the scan at opening does not start, while Scan again and Finish work as long as no newly added client waits to be saved. The OSINT
  keys form stays usable. Nothing that is saved is changed by this. A Splunk that always needs more than 30 seconds for the Data record is
  taken for one that does not answer.
* **Client records that Setup did not write.** A record written by something else can be spelled in a way that the search, Setup and the alert
  action read differently: a list such as `*,pc1`, a mode in capitals or with spaces around it, a name with a no-break space, a list that is
  only a line break. Setup's Save does not write a record again for its spelling alone. Records that Setup wrote are not affected.
* **Windows and file systems without locks.** When the file `guard` cannot be locked at all on Windows, held rows wait without an age limit and
  every run says so in a `HELD:` line; a leftover `lock` file then makes every fresh run wait 20 seconds. On Linux and macOS without file locks
  the rows are filed without the guard, with a WARN line, and rare doubles are possible.
* **The rule above is not kept everywhere yet.** Known places: the password store when it is read through Splunk's own library (the Hudson Rock
  key, the keys for analysts): a wrong answer arrives there as an empty list. Evidence and rule text for the AI and for tickets are best effort.
  The search parser's answer is accepted whatever its body (an install runs every detection after it; the first-run row "Searches Splunk
  accepts" does not). A pack's own test that returns no row means "matched nothing". The site's name and the swarm's model are read once per
  page. Setup's and the AI box's reads by key ask for a key, not for the very key that was asked for. The Optimizer's hourly look takes an empty
  body for a failed search; on 9.0.0 and 10.9.0.3 a search without rows answers with an empty list, as it should.
* **The test-data loader.** A file of which it is not known whether Splunk took it may be missing from the index: it is counted and named, its
  raw file is deleted, and no button fetches it again. The lock and the notes hold for one machine. On two search heads that share the KV store
  a file can be indexed twice when two batches start at the same moment, when one file takes more than 15 minutes to download, or when one
  machine goes on after a batch died on the other. A Pause or Start pressed in the instant between a read of the state and its write can be lost
  or can put back an older state; after an older state a file can be handed over again. A power cut can lose the note of the file that was on
  its way.
* **The purge of old alerts.** A note written in the instant between the purge's last look and the deletion of its alert stays without the
  alert. A purged alert that got a new note meanwhile is kept, but its older notes are gone (they are in the backup made before).
* **Clients.** Until Save clients is pressed once, the client map and the clients' macros are the ones the earlier build wrote: packs go on
  labelling rows by that map, while the alert action, which reads the clients itself, already uses the corrected order. An evidence index that was typed as `aeth_audit` counted as that
  client's own index in the map of earlier builds; it is the shared index for everybody now.
* An install of the detections: two installs started within the same moment are kept apart by a lock file, not by the operating system; the
  lock file of a run that died stays.

## 0.11.0 build 182: the app can come without its detections (27 December 2026)

With the complete package: install it over the version you have, and there is nothing to do afterwards. The complete app is the
same as build 181 but for one line in Setup. With the package without the detections there is something to do: unpack the
detections of this build over the installed app, restart Splunk, then press **Set everything up and check it** in Setup. (From
build 183 on the button fetches them itself.)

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
  * With no package named it takes `state/aeternae_threat_hunting.tgz`. `--out` names the folder for the files and makes it when
    it is not there; without it they go beside the package. Their names are the package's name without `.tar.gz`, `.tgz` or
    `.spl`, then one of the four endings and `.tar.gz`. It prints the SHA-256 of the package and of each file it made; it writes
    no file of checksums (`release` does, from build 183 on).
  * It refuses, before it writes a file: a package that is not there; an archive with a file outside the app's folder; a package
    without the original `LICENSE` or without `LICENSING.md`; one whose `lookups/aeth_tests.csv` is missing or holds its column
    names only, so a package that was cut once cannot be cut again; and, for the two files of the detections, one without the
    catalogue, the pack searches and their two marks, the manifest, the shelf's index, `NOTICE.md` or anything in `licenses/`.
  * The file of the tests and the file of the detections hold files only, no folders, so unpacking one over the app touches
    those files and nothing else. Both carry `LICENSE` and `LICENSING.md`; the detections also carry `NOTICE.md` and `licenses/`,
    for the rules of others keep their licences and their authors.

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
  "Unchanged" was checked again on 28 December 2026: every file of `bin/lib/splunklib` is the same, byte for byte, as in the
  source of splunk-sdk 2.1.1 on PyPI. What is different in the SDK itself, for whoever writes a command or an input against the
  copy in the app (of the parts named here the app's own scripts use two: its search commands get their metadata this way, and
  where they read the password store the app is named, never `-`):
  * Python 2 is gone from it. `splunklib.six` is still in the folder, but `from splunklib.six.moves ...` does not import on
    Python 3.12 and later. The 1.7.4 of build 180 carried three methods from six 1.17.0 for exactly that; 2.1.1 imports from the
    standard library and has no need of them. That is a fault of the SDK only for code that still imports `six.moves`.
  * `service.storage_passwords` refuses an owner or an app of `-` at once, for reading too; 1.7.4 refused it on create and
    delete only. `User.role_entities` asks Splunk for the list of roles first and leaves out a role the list does not show,
    where 1.7.4 raised an error.
  * The plain socket of `Context.connect()` (the SDK uses it to stream events into an index) is opened with a TLS context that
    takes neither TLS 1.0 nor 1.1. A new argument, `self_signed_certificate`, true unless it is set, says whether the
    certificate and the host name are checked on that socket: with true they are not, as before. The HTTP handler and its
    `verify` are as they were.
  * Search commands: what Splunk sends with each chunk now updates the command's metadata (the top level only). A reporting
    command without a `map` of its own takes its own settings in the map phase instead of failing, and the SDK's empty `map`
    then writes nothing. Without metadata, or with an address of splunkd that is missing, empty or one blank,
    `service` is `None` and a warning is logged, where 1.7.4 raised an error. `configuration.items()` returns a list, no longer
    an iterator.
  * `ResultsReader` and `JSONResultsReader` have no `.next()` any more: iterate over them, or use `next(reader)`. The warning
    that `ResultsReader` is deprecated comes from the `deprecation` library now and no longer changes the caller's warning
    filter.
  * New: `Service.macros` with `Macro` and `Macros`; `EventWriter.log_exception()`, with which a modular input's error is
    logged with its traceback; `splunklib.utils` (`ensure_binary`, `ensure_str`, `assertRegex`). `from ... import *` gives a
    few more names: `record` from `data`, `AuthenticationError` from `client`, and `UrlEncoded`, `namespace`, `_encode`,
    `_make_cookie_header` and `_NoAuthenticationToken` from `binding`. Two messages for wrong use read differently: the
    `Configuration` decorator on something it cannot decorate, and `validators.List` with something that is no validator.
  * **A fault of the SDK, in a part the app does not use:** on Windows, the function that `ExternalSearchCommand` registers for
    Ctrl+C, Ctrl+Break and the end signal takes one argument, and Python hands such a function two. So it would raise a
    TypeError instead of ending the command. Found by reading and by calling the function alone; no process was started.
* **`props.conf`:** five sourcetypes stood twice (three Azure AD ones, Office 365 and Okta). Each stands once now. The settings
  Splunk works out from the file are the same: 59 stanzas and 418 settings were compared. So that it stays that way, the
  pipeline's `profiles run` and `profiles import` now write the alias of a sourcetype that has a stanza of its own into that
  stanza, right under its name, take out the aliases they wrote there before, and keep a block of their own only for the other
  sourcetypes (`pipeline/aeth_pipeline/profiles.py`, `write_props`; `tests/test_pipeline.py` runs it on the old layout and
  twice over).
* **One pack search** spells `rm -rf` as `rm -*rf`: Sigma's "Commands to Clear or Remove the Syslog - Builtin". It finds what it
  found and a little more (`rm -vrf`, for one); measured on Splunk 9.0.0. The catalogue keeps the rule as its author wrote it.
  The build does this, not a hand: `respell()` in `pipeline/aeth_pipeline/build.py` writes the words of its list `SPELLINGS`
  the other way in every search that goes into a pack, only in quoted text of the search command, where `*` can only add
  matches. What is excluded (after `NOT` or `!=`), the text of other commands, macro calls and comments stay as they are. A test
  (`tests/test_pipeline.py`) fails when a file that AppInspect reads still holds such a word, and then somebody has to decide.
* **The lists of commands a pack or a replay may not use** spell one word another way and refuse the same commands as before.
* `tools/check_app.py` now refuses what AppInspect refused: a stanza or a setting that stands twice in a .conf file, and a part
  that runs Python without `python.required`. Two more rules came with it. A blank after the `\` at the end of a line is an
  error, because Splunk then does not read on in the next line. And `python.required` has to name versions from 3.9, 3.13 and
  3.14 only, with 3.13 or 3.14 among them: 3.9 alone, 3.7 or `python3` are refused. `tests/test_check_app.py` is new and holds
  these rules.
* **Tests:** `tests/test_python_versions.py` now also starts the parts that are no search commands (the threat-list input, the
  Okta input, the alert action and the gate) the way Splunk starts them, against a small stand-in for splunkd, on every Python
  it finds, and checks every script in `bin/` for the syntax of Python 3.7. It does not run every search command, and it is no
  Splunk.

Checked without a Splunk on Python 3.9 and 3.11 to 3.14, and for the syntax of Python 3.7. This build has not been installed on a
Splunk yet. The new SDK changes how every search command answers Splunk's first question, so try `| aethbrand` first.

## 0.11.0 build 180 in two more files: without the test events, and the test events alone (27 December 2026)

Nothing to install: the app has not changed, and build 180 stays the current version.

* Splunkbase's upload check turned 0.11.0 away with "Malware detected in the uploaded package". The test events of our own detections are command lines of real
  attacks, written out as text, and virus scanners take such text for the attack. The package for Splunkbase leaves them out:
  [aeternae-soc-without-tests](https://github.com/Aeternae-Ai/aeternae-soc-without-tests). They are a download of their own: [aeternae-soc-test-events](https://github.com/Aeternae-Ai/aeternae-soc-test-events).
  Only the lookup `aeth_tests` differs between the two apps, and nothing in the installed app reads it. `README.md`, "The packages for Splunkbase: without the detections, and without the test events" (until build 182 the heading was "The package without the test events").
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
