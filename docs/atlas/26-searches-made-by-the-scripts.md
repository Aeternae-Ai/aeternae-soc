[Contents](README.md) | [Back: Saved searches and schedules](25-saved-searches-and-schedules.md) | [Next: Function encyclopedia](27-function-encyclopedia.md)

## Searches made by the scripts

The commands and page scripts put these together while they run. Shown as a pattern; `<...>` is filled in.


### Searches of dashboard.js

`aeternae_threat_hunting/appserver/static/dashboard.js`

**`loadSouls`**, line 256. *The AI box is opened for the first time on a page.* Asks which AI profiles there are, which tools each has and which is the default. The code fills the list Who answers with them.

```spl
| aethai action=souls
```

**`search`**, line 234. *Ask is pressed in the AI box, or Ctrl+Enter.* Sends the question to the AI provider chosen in Setup. The page shows the answer, the searches the model ran and the changes it proposes; takeover is only sent when burnout mode may act and the question begins with take over.

```spl
| aethai action=ask prompt="<up to three earlier questions and answers, then the question>" [alert_id="<selected alert>"] [soul="<profile>"] [takeover="1"]
```

**`search`**, line 234. *The button Triage selected alert in the AI box.* Has the model judge one alert. The verdict comes back to the box and is written as a note on the alert; nothing is closed.

```spl
| aethai action=triage mode=recommend alert_id="<selected alert>"
```

**`showActions`**, line 323. *Do it is pressed on a proposal to clear a list of alerts; the search is repeated for every two alerts.* Has the triage profile look at each alert and close it only when it is low or medium and clearly harmless. The page shows verdict and action per alert.

```spl
| aethai action=triage mode=act alert_id="<one or two alert IDs>"
```

**`showActions`**, line 323. *Do it is pressed on any other proposal of the AI.* Carries out one confirmed change (note, close, escalate, mute, tune, switch a rule) under the name of the analyst. The card says Done, or what went wrong.

```spl
| aethai action=apply do="<action>" [alert_id="<alert>"] [rule_id="<rule>"] [entity="<entity>"] [conditions="<encoded conditions>"] [scope="client" or "all"] prompt="<reason>"
```

**`showWork`**, line 268. *A click on a search listed under an answer. It opens Splunk's search page in a new tab.* Lets the analyst check the model's evidence: the same search over the same time range.

```spl
<a search the model ran>
```


### Searches of aeth_detections.js

`aeternae_threat_hunting/appserver/static/aeth_detections.js`

**`ruleQuery`**, line 44. *A click on a row of All detections.* Reads the whole record of one detection. The panel beside the table shows what it looks for, known false positives, origin and search.

```spl
| inputlookup aeth_detections where rule_id="<rule id>" | head 1 | `aeth_source_text` | fields title from description falsepositives author license reference spl
```

**`open`**, line 62. *The link Run its search over the last 7 days in that panel. It opens Splunk's search page.* Shows what the detection would have found here in a week. The link is left out when the search is too long for an address.

```spl
<the search of the detection>
```


### Searches of aeth_triage.js

`aeternae_threat_hunting/appserver/static/aeth_triage.js`

**`runBulk`**, line 876. *AI: investigate and clear, for up to 25 ticked alerts; one search for every two of them.* Has the AI investigate each alert and close the harmless low and medium ones. The page counts how many were finished and closed, and stops at the first failure.

```spl
| aethai action=triage mode=act alert_id="<one or two alert IDs>"
```

**`ticket`**, line 1106. *Escalate to ticket, closing an alert that has a ticket, or Refresh beside the ticket.* Lets the server talk to the ticket system, so its token never reaches the browser. The page reloads the alert and shows ticket and status.

```spl
| aethticket action=<create, close or sync> alert_id="<alert>" [text="<text>"]
```

**`ruleInfoSearch`**, line 640. *An alert is picked in the queue and its rule comes from the catalogue or a pack (function loadRuleInfo sends it).* Reads what the detection is about. The page shows description, triage guide, known false positives and the author under the alert.

```spl
| inputlookup <aeth_detections or aeth_pack_rules> where rule_id="<rule id>" | head 1 | fields description falsepositives <triage or pack_name> reference author license source
```

**`drawDetail`**, line 1272. *The link Evidence on an alert. It opens the search page over all time.* Shows the stored result rows that opened the alert, with every field whole.

```spl
`aeth_audit_idx` sourcetype=aeth:evidence alert_id="<alert>" | table _time rule result.*
```

**`drawDetail`**, line 1272. *The link Audit trail on an alert. It opens the search page over all time.* Shows who or what did something with the alert, and when.

```spl
`aeth_audit_idx` alert_id="<alert>" | table _time sourcetype action actor change
```

**`drawDetail`**, line 1272. *The link Rerun detection on an alert. It opens the search page for the last 24 hours.* Runs the detection again by hand, to see whether the activity goes on.

```spl
<the search stored with the alert in the field drilldown>
```

**`clientSearch`**, line 626. *The link Search this client's data on an alert whose client has a macro. It opens the search page for the last 24 hours.* Gives the analyst the logs of this one client, already narrowed to the host. A host name with special characters is left out.

```spl
`<search macro of the client>` [host="<host of the alert>"]
```

**`drawDetail`**, line 1272. *The link Enrich IP on an alert with a source address. It opens the search page.* Looks the address up in the local lists and asks the paid services whose keys are saved.

```spl
| makeresults | eval ip="<source address>" | `aeth_enrich_ip(ip)`
```

**`promoteForm`**, line 1404. *Send hunt results to queue, at the bottom of the Triage page.* Runs a saved search whose name begins with AETH - over the last 7 days and opens alerts from up to 500 rows. The queue is reloaded when it is done.

```spl
| savedsearch "<name>" | head 500 | sendalert aeth_queue param.severity="<severity>" param.entity_fields="<fields>" param.rule="Hunt: <name>"
```


### Searches of aeth_tuning.js

`aeternae_threat_hunting/appserver/static/aeth_tuning.js`

**`nameQueries`**, line 569. *The Tuning page is loaded or changed; up to 100 unknown rule IDs at a time (function askNames sends it).* Finds the titles for the rule IDs on the cards. A card shows its ID until the title is there.

```spl
| inputlookup <aeth_detections or aeth_pack_rules> where rule_id="<rule id>" OR rule_id="<rule id>" ... | fields rule_id title
```


### Searches of aeth_optimize.js

`aeternae_threat_hunting/appserver/static/aeth_optimize.js`

**`ask`**, line 185. *The Optimizer page is opened, reloads itself, or a change went wrong.* Reads what the last check found, without measuring anything. The whole page is drawn from this one row.

```spl
| aethoptimize action=status
```

**`runCheck`**, line 192. *Check now is pressed. It runs as a background job, and the page asks for its end from time to time.* Measures the last 24 hours. The findings are stored, and the page shows them.

```spl
| aethoptimize action=check
```

**`act`**, line 219. *A button on a card: switch the noise off, undo, leave it alone, or bring it back.* Carries out or takes back one change on the server. The answer is the new state of the page.

```spl
| aethoptimize action=<apply, undo, ignore or unignore> id="<finding or change>"
```

**`act`**, line 219. *Another mode is chosen on the Optimizer page.* Stores whether the hourly look runs and whether it may apply safe fixes by itself.

```spl
| aethoptimize action=mode value=<off, tell or fix>
```


### Searches of aeth_packs.js

`aeternae_threat_hunting/appserver/static/aeth_packs.js`

**`testSearch`**, line 110. *A pack is installed: once for each detection that brings tests (function testOne sends it).* Feeds the pack's own test events to its search. A detection that does not match exactly the events it should is parked with that reason.

```spl
| makeresults count=<number of tests> | streamstats count as aeth_n | eval _raw=case(aeth_n=1, "<test event 1>", ...) | spath | search <first part of the detection> | stats values(aeth_n) as hit
```

**`checkOne`**, line 416. *A pack is installed: once for each detection, over a single second in 1970.* Finds out whether the search returns rows where there is no data. Such a detection would alert every hour, so it is parked.

```spl
<search of the detection> | head 5 | stats count
```

**`checkOne`**, line 416. *A pack is installed: once for each detection that passed the test before, over the last 24 hours.* Looks how often it would fire here. With more than 10 results in a day it is parked as too noisy.

```spl
<search of the detection> | head 11 | stats count
```

**`packSearches`**, line 153. *Written when a pack is installed, as saved searches named AETHP; from then on Splunk runs each of them once an hour.* Runs up to 15 detections of a pack together, drops the ones that are switched off, and labels each row with rule, severity and client. The alert action opens the alerts.

```spl
| union maxtime=600 timeout=600 maxout=10000000 [search <detection> | eval aeth_rule_id="pack:<pack>:<detection>"] ... | lookup aeth_rule_state rule_id AS aeth_rule_id OUTPUT state AS aeth_state | where isnull(aeth_state) OR aeth_state!="off" | fields - aeth_state | lookup aeth_pack_rules rule_id AS aeth_rule_id OUTPUT title AS aeth_rule severity AS aeth_severity mitre AS aeth_mitre spl AS aeth_spl | eval aeth_rule="<pack name>: ".aeth_rule | `aeth_client_tail`
```

**`one`**, line 944. *Set everything up and check it, in Setup, step 3.* Counts the shipped detections. The report compares the number with the list the app was built with, to find a half-installed package.

```spl
| inputlookup aeth_detections | stats count sum(eval(if(enabled="1",1,0))) as live
```

**`one`**, line 944. *The same check, over the last 24 hours.* Counts detection runs that failed or were skipped, for the report of the first run.

```spl
index=_internal sourcetype=scheduler app=aeternae_threat_hunting (status=failed OR status=skipped) (savedsearch_name="AETHD*" OR savedsearch_name="AETHP*" OR savedsearch_name="AETH Custom*") | stats count
```

**`askDetections`**, line 743. *Setup is opened (status); an admin presses "Download and install the detections", "Install all packs" or "Set everything up and check it" (install).* Asks whether the detections are installed, or installs them. "Install them again" adds force=1. It runs as a job of its own, and the page looks at it until it is done.

```spl
| aethdetections action=<status|install>
```


### Searches of setup_token.js

`aeternae_threat_hunting/appserver/static/setup_token.js`

**`call`**. *Check the connection, in Setup, Tickets.* Signs in to the ticket system with the saved token. For Jira it makes the project if it is missing and says which issue types there are.

```spl
| aethticket action=setup text="Aeternae SOC"
```

**`loadModels`**, line 569. *Setup, AI: a provider with a saved key is shown, or Refresh the model list is pressed. The function loadWork sends the same for the job board's provider.* Asks the provider which models this key may use. They fill the list to choose from.

```spl
| aethai action=models provider=<provider>
```

**`run`**. *Test the models, in Setup, AI.* Asks the saved model one short question. The page says how long the answer took, or what went wrong.

```spl
| aethai action=test provider=<provider>
```

**`run`**. *The same button, right after, when the job board and burnout mode use a model of their own.* Tests that second model too, so that a chat that works does not hide a job board that does not.

```spl
| aethai action=test part=board
```

**`buildClientMap`**, line 1256. *Clients are saved in Setup.* Writes the two tables that tell the detections which client a log line belongs to, and counts the rows of the pattern table.

```spl
| savedsearch "AETH Clients - Rebuild map" | stats count
```

**`buildClientMap`**, line 1256. *Directly after the rebuild.* Reads the tables back. Only when the file holds as many rows as the search built is the lookup pointed at it.

```spl
| inputlookup aeth_client_map_local.csv | stats count as rows count(eval(client_id!="-")) as rules | appendcols [| inputlookup aeth_client_index | stats count as own]
```

**`evidenceTrouble`**, line 1278. *Clients are saved and one has a new evidence index; the last 30 days.* Checks whether other logs already go into that index. If so, the save is refused, because evidence and logs would mix.

```spl
| tstats count where (index="<evidence index>" OR ...) NOT sourcetype=aeth:* by index sourcetype
```

**`scan`**, line 2289. *Setup is opened, Scan again is pressed, or a source was switched; the look-back time chosen there.* Lists all that this Splunk receives. The code matches it with the signature of every source and offers the ones that fit.

```spl
| tstats count where <index=* or the chosen indexes> by index sourcetype
```

**`scan`**, line 2289. *The same scan, when data with these two source types was found.* The Windows add-on gives all logs one source type and keeps the name of the log in source, so that has to be asked for as well.

```spl
| tstats count where <indexes> (sourcetype=WinEventLog OR sourcetype=XmlWinEventLog) by index sourcetype source
```

**`scan`**, line 2289. *The same scan.* Reads the list of log sources the detections know, with the signature that recognises each.

```spl
| inputlookup aeth_sources | table source macro vendor available rules live ready signature field_checked
```

**`scan`**, line 2289. *The same scan.* Reads where each source's macro points now. From that the page knows what is on, what is off, and what misses an index.

```spl
| rest /servicesNS/nobody/aeternae_threat_hunting/admin/macros count=0 splunk_server=local | search title="aeth_ls_*" OR title="aeth_escu_src_*" | table title definition
```

**`loadTables`**, line 2349. *The first field check after a scan.* Reads which fields the detections of each source need, and how many detections need each.

```spl
| inputlookup aeth_source_fields.csv | table macro field rules
```

**`loadTables`**, line 2349. *The first field check after a scan.* Reads other names under which products write the same field. They become the proposals for a mapping.

```spl
| inputlookup aeth_field_synonyms.csv | table field candidates
```

**`loadTables`**, line 2349. *The first field check after a scan.* Reads the documented source types with their fields, so that unknown data can be recognised by the fields it carries.

```spl
| inputlookup aeth_known_data.csv | table sourcetype source label addon addon_url fields
```

**`sample`**, line 2358. *After a scan, for each source that has data, and for up to 12 unknown source types. The answers are kept for half an hour.* Finds out which fields the newest events really have. The page shows how many detections can work, and which field names to map. It is the expensive part of the scan.

```spl
<definition of a source, or index and sourcetype> | head 20000 | fieldsummary maxvals=0 | where count>0 | fields field
```

**`search`**. *Read it, in Add a data source, with data that is already arriving.* Fetches the newest event, to tell JSON, XML and plain text apart.

```spl
index="<index>" sourcetype="<sourcetype>" | head 1 | eval r=substr(_raw,1,4000) | table r
```

**`search`**. *The same button.* Lists the fields of the newest 2,000 events with an example value each. The code guesses from them what the data is.

```spl
index="<index>" sourcetype="<sourcetype>" | head 2000 | spath | fieldsummary maxvals=1 | where count>0 | fields field values
```

**`search`**. *Map and preview, in Add a data source.* Reads the detections of the chosen source and the fields they need. The page works out how many could run on this data.

```spl
| inputlookup aeth_detections where macro="<macro of the source>" AND status="converted" | table rule_id title fields spl | streamstats count as n | eval spl=if(n<=400,spl,"")
```

**`one`**. *The same preview: for up to 40 detections, three at a time.* Tries the detections on the real data before anything is saved. The page names the ones that would fire.

```spl
<search of a detection, with its macro replaced by index="<index>" sourcetype="<sourcetype>" | spath | eval <mapped fields>> | head 1 | stats count
```

**`search`**. *Ask the AI for the rest, in Add a data source.* Has the AI propose a field for each one that is still missing. Only names that occur in the data are accepted, and nothing is saved.

```spl
| aethai action=ask prompt="Map log field names. NEEDED: <fields>. OBSERVED (name=example): <fields with examples> ..."
```

**`search`**. *Setup, Access, is opened, Check beside Keys for analysts is pressed, or a key was saved.* Asks which saved keys the analysts' commands can use. It never returns a key.

```spl
| aethai action=keys | table ok error realm key_for in_store for_analysts
```

**`search`**. *Setup, Access, is opened.* Reads the detections that cannot be told apart by client. The admin decides whether they run or are held.

```spl
| inputlookup aeth_unsplittable.csv | table rule_id
```

**`call`**. *Test the key and domains, in Setup, Hudson Rock.* Sends one request with the saved key and domains and stores nothing. The page shows how many computers and passwords the first page holds.

```spl
| aethhudson action=test
```

**`run`**. *Setup, Test data: opening the section, its buttons, and every 20 seconds while the install is on.* Starts, stops or asks about the install of recorded attacks. The page shows files, licence and disk space from the answer.

```spl
| aethdata action=<status, start, run, pause or mark_installed> [max_seconds=45]
```

**`search`**. *Setup, Detection packs, is opened.* Counts the built-in detections by origin: live, waiting and parked, with their licences. They become the table of built-in packs.

```spl
| `aeth_detections_now` | eval live=if(enabled="1" OR enabled=1,1,0), waiting=if(live=0 AND in(reason,"ready_when_source_on","ready_when_cim_on"),1,0) | stats count as total sum(live) as live sum(waiting) as waiting values(license) as licence by source | sort - total
```

**`alertBody`**, line 3703. *Try it, on an alert of your own; the time range of its schedule. Saved with Add the alert, it runs by schedule under the name AETH Custom - <name>.* Shows whether Splunk accepts the search, how many rows it finds and whether the entity fields are in them. A search that writes, deletes or sends is refused.

```spl
<the search of the user>
```

**`draw`**. *Open in Search, beside an alert of your own in Setup.* Opens the search page, to look at what the alert finds.

```spl
<the search of an alert of your own>
```


### Searches of aeth_queue.py

`aeternae_threat_hunting/bin/aeth_queue.py`

**`osint_local`**, line 949. *The alert action opens a new alert with a public source address; once per address and run.* Notes in the field osint which threat lists know the address, whose network it is and the country. No paid service is asked.

```spl
| makeresults | eval ip="<public address>" | `aeth_enrich_ip_local(ip)` | table osint_lists asn as_name geo_Country
```


### Searches of aeth_ai.py

`aeternae_threat_hunting/bin/aeth_ai.py`

**`_search`**, line 1244. *The model uses its tool splunk_search, in the chat, in triage or on the job board; 12 times per question at most.* Gives the model up to 30 rows. The search is checked before and after its macros are expanded: only reading commands pass, and a task of one client is bound to that client's indexes.

```spl
<a read-only search the model wrote>
```

**`_apply`**, line 1437. *The analyst confirms an escalation the AI proposed.* Makes the ticket. The answer with its number goes into the chat, and the reason is noted on the alert.

```spl
| aethticket action=create alert_id="<alert>"
```

**`_close_ticket`**, line 1599. *The AI chat or the triage by AI has closed an alert that has a ticket.* Closes the ticket as well. If that fails, the alert stays closed and the answer says that the ticket is still open.

```spl
| aethticket action=close alert_id="<alert>" text="Alert closed as <verdict>: <reason>"
```

**`_alert_bundle`**, line 1614. *The model is asked about an alert, or triages one.* Tells the model what the detection looks for and what is known to set it off by mistake.

```spl
| inputlookup <aeth_detections or aeth_pack_rules> where rule_id="<rule id>" | head 1 | fields title description falsepositives source spl
```

**`_alert_bundle`**, line 1614. *The same; the last 30 days.* Gives the model up to six result rows of the alert as evidence.

```spl
search `aeth_audit_idx` sourcetype=aeth:evidence alert_id="<alert>" | head 6 | fields _raw
```


### Searches of aeth_ticket.py

`aeternae_threat_hunting/bin/aeth_ticket.py`

**`gather_evidence`**, line 174. *A ticket is made for an alert that carries no search of its own.* Fetches the search of the detection, so that the ticket says how the alert was found.

```spl
| inputlookup <aeth_detections or aeth_pack_rules> where rule_id="<rule id>" | fields spl
```

**`gather_evidence`**, line 174. *A ticket is made; over all time.* Puts a sample of the events into the ticket, up to eight, each cut to 1,500 characters.

```spl
search `aeth_audit_idx` sourcetype="aeth:evidence" alert_id="<alert>" | head 8 | eval e=substr(_raw,1,1500) | table e
```

**`gather_evidence`**, line 174. *A ticket is made for an alert with a host or a user.* Lists other open alerts on the same host or user in the ticket. The client is compared exactly, so a ticket never names another client's alert.

```spl
| inputlookup aeth_alerts where (host="<host>" OR user="<user>") | eval aeth_c=if(isnull(client_id) OR client_id="-","",client_id) | where aeth_c=="<client id>" | search alert_id!="<alert>" status IN (new, triage, in_progress, escalated) | sort - severity_rank | head 8 | table alert_id severity status rule
```

**`email_search`**, line 786. *A ticket is made, commented or closed and mail addresses are set in Setup (function splunk_mailer sends it).* Mails the ticket through Splunk's own mail settings. The values are encoded, so nothing in an alert can break out of the search.

```spl
| makeresults | eval f00=urldecode("<field and value>"), ... | fields - _time | transpose 0 | rex field="row 1" "(?s)^(?<Field>[^\t]*)\t(?<Value>.*)$" | table Field Value | sendemail to="<recipients>" subject="<subject>" message="<text>" sendresults=true inline=true format=table sendpdf=false
```


### Searches of aeth_hudson.py

`aeternae_threat_hunting/bin/aeth_hudson.py`

**`generate`**, line 427. *The saved search AETH Hudson - Auto ticket, for up to 10 new alerts, if the option is on.* Escalates alerts about stolen passwords. The ticket number or the error is the result row.

```spl
| aethticket action=create alert_id="<alert>"
```


### Searches of aeth_optimize.py

`aeternae_threat_hunting/bin/aeth_optimize.py`

**`measure`**, line 1444. *A check of the Optimizer: by hand, or every night; the last 24 hours.* Counts the events of every log and machine. It is the ground for all other numbers of the check.

```spl
| tstats count where index=* by index sourcetype host
```

**`measure`**, line 1444. *The same check.* Reads how many bytes each log cost of the licence. Without this log the sizes are estimated.

```spl
index=_internal source=*license_usage.log* type=Usage | stats sum(b) as b by idx st
```

**`measure`**, line 1444. *The same check.* Finds the Security and Sysmon logs that are big enough to be looked into, four at most.

```spl
| tstats count where index=* (sourcetype="WinEventLog*" OR sourcetype="XmlWinEventLog*") by index sourcetype source
```

**`sample_search`**, line 594. *The same check, once for each of those logs (function measure sends it).* Takes all or some events of twelve short windows, spread over the day. From this sample the code works out which program and rule makes the noise and what a filter would save.

```spl
| multisearch [search index="<index>" sourcetype="<sourcetype>" source="<source>" earliest=<start> latest=<end> | where random()%<k>=0 | eval w=<window>] ... | eval n=len(_raw), t=_time, raw=replace(_raw,"(?s)Token Elevation Type indicates.*","") | table w t host n raw
```

**`measure`**, line 1444. *The same check.* Adds up how long scheduled searches ran and how many were skipped, for the finding on search load.

```spl
index=_internal sourcetype=scheduler savedsearch_name=* | eval h=floor(_time/3600) | stats count as n sum(run_time) as s max(run_time) as mx by savedsearch_name app status h
```

**`app_use`**, line 1427. *The same check, for known Splunk apps that start programs; the last 30 days.* Finds out whether anybody opened the app. Only an unused one is proposed for switching off.

```spl
index=_internal sourcetype=splunk_web_access "/app/<page of the app>/" | stats count
```

**`changed_by`**, line 1725. *Undo finds that a setting is no longer what the Optimizer wrote.* Names the user who changed it since. The setting is then left alone.

```spl
index=_internal sourcetype=splunkd_access method=POST uri_path="*inputs*<stanza>*" | stats latest(user) as user
```

**`watch`**, line 1842. *The hourly look; the last full hour, or three days the first time.* Compares each source with its usual hour. A source far above it opens one low alert a day.

```spl
| tstats count where index=* by _time span=1h index sourcetype host | eval h=floor(_time/3600)
```

**`watch`**, line 1842. *The hourly look, except the first one; events of the three days before that were taken in now.* Finds logs that Splunk has read a second time, which costs licence and doubles counts.

```spl
| tstats count where index=* _index_earliest=<start> _index_latest=<end> by _time span=1h index sourcetype host | eval h=floor(_time/3600)
```


### Searches of aeth_replay.py

`aeternae_threat_hunting/bin/aeth_replay.py`

**`run_search`**, line 100. *An admin runs the command aethreplay by hand.* Compares the number and the content of the results. Searches that write or send are refused, and nothing is stored.

```spl
<a detection as it was before a change, then the same after it>
```

---

[Contents](README.md) | [Back: Saved searches and schedules](25-saved-searches-and-schedules.md) | [Next: Function encyclopedia](27-function-encyclopedia.md)

Aeternae SOC Community Edition, version 0.11.0 build 192. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
