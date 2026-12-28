[Contents](README.md) | [Back: Page: Detections](18-page-detections.md) | [Next: Page: Investigate](20-page-investigate.md)

## Page: Engine health

`aeternae_threat_hunting/default/data/ui/views/aeth_health.xml`, 17 searches.


### Detection searches

*Line 19. One number*

**What it shows.** How many of the scheduled searches that carry the detections are switched on. It should stay the same from day to day. It rises when a pack is installed. If it falls, somebody has disabled one or removed a pack.

**How it works.** `rest` lists the saved searches of the app on this search head and keeps the ones that are enabled and scheduled and whose names begin with AETHD (the detections that come with the app) or AETHP (installed packs).

```spl
| rest /servicesNS/nobody/aeternae_threat_hunting/saved/searches count=0 splunk_server=local | search (title="AETHD*" OR title="AETHP*") disabled=0 is_scheduled=1 | stats count
```


### Runs

*Line 20. One number. Time: -24h@h to now*

**What it shows.** How often the detection searches ran in the last 24 hours. The number should be steady. Zero means that nothing is being detected.

**How it works.** Counts lines of Splunk's scheduler log (index _internal, source type scheduler) for searches named AETHD (the app's detections) or AETHP (installed packs). Failed and skipped runs are in this number too. The reader needs a role that may search _internal.

```spl
index=_internal sourcetype=scheduler (savedsearch_name="AETHD*" OR savedsearch_name="AETHP*") | stats count
```


### Failed or skipped runs

*Line 21. One number. Time: -24h@h to now*

**What it shows.** How many detection runs did not end well in the last 24 hours. Zero is normal. A few skipped ones mean that Splunk was busy; many mean that attacks could pass unseen.

**How it works.** The scheduler log again, with `status!=success`. That covers every other status the scheduler writes. The table further down names the searches.

```spl
index=_internal sourcetype=scheduler (savedsearch_name="AETHD*" OR savedsearch_name="AETHP*") status!=success | stats count
```


### Longest run

*Line 22. One number. Time: -24h@h to now*

**What it shows.** How many seconds the slowest detection search took in the last 24 hours. Up to 120 it is grey. Above that it turns orange.

**How it works.** The highest `run_time` in the scheduler log of the successful AETHD and AETHP runs. `count` is taken along so that no run at all reads "no run" and not an empty tile.

```spl
index=_internal sourcetype=scheduler (savedsearch_name="AETHD*" OR savedsearch_name="AETHP*") status=success | stats count as runs max(run_time) as s | eval s=case(runs=0,"no run",isnull(s),"unknown",true(),round(s,1)) | fields s
```


### Queue errors

*Line 25. One number. Time: -24h@h to now*

**What it shows.** Did a detection find something that did not reach the triage queue? Zero is the only good number. Anything else means that alerts may be missing.

**How it works.** Splunk's own log (index _internal, component sendmodalert) for the alert action `aeth_queue`: errors and exit codes. The two `NOT` terms take out the action's normal messages and the runs that ended with exit code 0.

```spl
index=_internal sourcetype=splunkd component=sendmodalert action="aeth_queue" (log_level=ERROR OR "exit code") NOT "INFO aeth_queue" NOT "exit code=0" | stats count
```


### Runs held / filed later

*Line 26. One number. Time: -24h@h to now*

**What it shows.** How many alert runs had to keep their rows in the last 24 hours because Splunk's store did not answer, and how many held files were filed since. "0 / 0" is normal. A first number that stays above the second means that rows still wait, or were given up.

**How it works.** Reads the log lines of the alert action (index _internal, component sendmodalert) that contain `HELD:` or `FILED FROM HOLD:`, takes the name of the held file out of each, and counts every file once on each side. In a long outage not every waiting file is named in the log.

```spl
index=_internal sourcetype=splunkd component=sendmodalert action="aeth_queue" ("HELD:" OR "FILED FROM HOLD:") | rex "file (?<held_file>aeth-[0-9]+-[0-9]+-[0-9a-f]+\.json\.gz)" | stats dc(eval(if(like(_raw,"%HELD:%"),held_file,null()))) as held dc(eval(if(like(_raw,"%FILED FROM HOLD:%"),held_file,null()))) as filed | eval r=held." / ".filed | fields r
```


### Unit tests passed

*Line 27. One number*

**What it shows.** How many of the app's own detections passed their unit tests, as passed/run. On a normal install it reads "not run": the tests are made where the app is built.

**How it works.** Reads the KV collection `aeth_validation` and counts the rows with a test result. Nothing inside the app writes to that collection. The validation tools of the pipeline fill it on the test server.

```spl
| inputlookup aeth_validation where test_result=* | stats count as t count(eval(test_result="pass")) as p | eval r=if(t=0,"not run",p."/".t) | fields r
```


### Too noisy

*Line 28. One number*

**What it shows.** How many detections are parked because they fired more than 25 times in seven days when they were tested. They run again only after somebody has tuned them.

**How it works.** Counts the lookup `aeth_detections` by the reason code `noisy_needs_tuning`. It is a fact of the version you installed, not a measurement of your Splunk, and it changes only with an upgrade.

```spl
| inputlookup aeth_detections where reason="noisy_needs_tuning" | stats count
```


### Never tried on real logs

*Line 29. One number*

**What it shows.** How many of the running detections had no real data to be tested on before the release. They may turn out noisy at your place, so look at their first alerts with that in mind.

**How it works.** Counts the shipped lookup `aeth_detections` with `enabled=1` and an empty or negative `local_hits`, which both mean: not tried. It does not use the macro `aeth_detections_now`, so detections that started because Setup switched on their log source are missing from the number.

```spl
| inputlookup aeth_detections where enabled=1 | where isnull(local_hits) OR local_hits="" OR tonumber(local_hits)<0 | stats count
```


### How long the detection searches ran (24 hours)

*Line 35. Chart. Time: -24h@h to now*

**What it shows.** How much work do the detections make, hour by hour? Bars are seconds of searching, the line is the number of runs. Bars that grow while the line stays level mean that there is more log to read.

**How it works.** `timechart` over the scheduler log (index _internal), successful AETHD and AETHP runs only. The seconds of searches that ran side by side are added up, so an hour can hold more than 3,600.

```spl
index=_internal sourcetype=scheduler (savedsearch_name="AETHD*" OR savedsearch_name="AETHP*") status=success | timechart span=1h sum(run_time) as "search seconds" count as runs
```


### Detections by origin and state

*Line 43. Chart*

**What it shows.** Where do the detections come from, and how many of each collection run here? A collection that mostly waits needs log sources you have not connected.

**How it works.** `aeth_detections_now` is the catalogue as this Splunk stands. `aeth_rule_state_text` gives the state and `aeth_source_text` turns the source tag into a name, for example escu into Splunk Security Content. `chart` counts one by the other.

```spl
| `aeth_detections_now` | `aeth_rule_state_text` | `aeth_source_text` | chart count over from by state
```


### Detection searches: failing and slowest first (24 hours)

*Line 54. Table. Time: -24h@h to now*

**What it shows.** Which detection search has trouble? Failures come first, then the slowest. A search that finds very many rows every hour is a candidate for tuning. Last status tells whether the trouble is over.

**How it works.** The scheduler log (index _internal) of 24 hours, grouped by search name. Failed counts every run that was not a success, so skipped runs are in it. A search of the app itself (AETHD) holds up to 20 detections of one log source, and its name ends with that source; names that begin with AETHP belong to installed packs.

```spl
index=_internal sourcetype=scheduler (savedsearch_name="AETHD*" OR savedsearch_name="AETHP*") | stats count as runs sum(eval(if(status="success",0,1))) as failed avg(run_time) as avg_s max(run_time) as max_s sum(result_count) as rows latest(status) as last_status latest(_time) as t by savedsearch_name | eval avg_s=round(avg_s,1), max_s=round(max_s,1), last_run=strftime(t,"%m-%d %H:%M") | sort - failed - max_s | rename savedsearch_name as Search, runs as Runs, failed as Failed, avg_s as "Average (s)", max_s as "Longest (s)", rows as "Rows found", last_status as "Last status", last_run as "Last run" | table Search Runs Failed "Average (s)" "Longest (s)" "Rows found" "Last status" "Last run"
```


### Why detections are not running

*Line 64. Table*

**What it shows.** What keeps detections from running, and how many does each reason cost? A click opens the detections behind the line.

**How it works.** The same question as on the Detections page, with its own search: the catalogue through `aeth_detections_now`, the state and the reason in words. The hidden column `reason` carries the code for the click.

```spl
| `aeth_detections_now` | `aeth_rule_state_text` | where state!="live" | `aeth_reason_text` | stats count by state why reason | sort - count | rename state as State, why as Why, count as Detections | table State Why Detections reason
```


### Muted for one entity

*Line 74. Table*

**What it shows.** Which detections stay silent for one host, user or address, who decided that and why? Read the list from time to time: an attacker on a muted machine is not reported by that detection.

**How it works.** `aethq` reads the KV collection `aeth_suppress`, narrowed to the clients the reader may work. The lookup adds the title of the detection. A mute from the Triage page or the AI ends after 30 days, but the field `until` is neither shown nor checked here: a mute that has run out stays in the list although the queue ignores it.

```spl
| aethq collection=aeth_suppress | lookup aeth_detections rule_id OUTPUT title | eval when=strftime(at,"%m-%d %H:%M"), title=coalesce(title,rule_id) | sort - at | rename title as Detection, entity as Entity, by as "Muted by", reason as Why, when as When | table Detection Entity "Muted by" Why When
```


### Detections switched off in this Splunk

*Line 83. Table*

**What it shows.** Which detections has somebody switched off for everybody, and why? A critical detection in this list needs a good reason. An empty list means that nobody did.

**How it works.** Reads the KV collection `aeth_rule_state` and adds title, origin and severity from the catalogue. A detection that is gone from the catalogue is still listed. What is off for one client only, and everything the noise governor silences, is in another collection (`aeth_client_rules`) and appears on the Tuning page.

```spl
| inputlookup aeth_rule_state where state="off" | lookup aeth_detections rule_id OUTPUT title source severity | `aeth_source_text` | eval when=strftime(at,"%m-%d %H:%M"), title=coalesce(title,"(not in the catalogue)") | sort - at | rename title as Detection, from as From, severity as Severity, by as "Switched off by", reason as Why, when as When, rule_id as "Rule id" | table Detection From Severity "Switched off by" Why When "Rule id"
```


### Errors from the app (24 hours)

*Line 94. Table. Time: -24h@h to now*

**What it shows.** What did the app's own programs complain about? An empty table is best. The same message again and again is a fault to repair; a single one is often a restart or a lost connection.

**How it works.** Searches Splunk's own logs (index _internal) for warnings and errors that mention one of the app's programs. The words are looked for in the whole text of the event, in a busy index, so it is a heavy panel. `coalesce` finds the message whichever log it comes from.

```spl
index=_internal (sourcetype=splunkd OR sourcetype=splunk_python OR sourcetype=scheduler) (log_level=ERROR OR log_level=WARN) (AETHD OR aeth_queue OR aeth_osint OR aethenrich) NOT "INFO aeth_queue" | eval message=coalesce(message,event_message,_raw), component=coalesce(component,sourcetype,"unknown") | stats count latest(_time) as t by component message | eval last=strftime(t,"%m-%d %H:%M") | sort - t | rename last as "Last seen", component as "Part of Splunk", count as Count, message as Message | table "Last seen" "Part of Splunk" Count Message
```


### Threat lists

*Line 103. Table. Time: -8d@d to now*

**What it shows.** Are the free threat lists up to date? Every list should say ok, with a time of today or yesterday; the list of network owners comes once a week. An error means that the app goes on with the last good copy.

**How it works.** Each download writes one status event (index aeternae, source type aeth:osint); `latest` takes the newest per list. `fillnull` gives a good run an empty message, because `latest(message)` would otherwise bring up the error of an older run. Eight days, so that the weekly list is included.

```spl
index=aeternae sourcetype=aeth:osint | fillnull value="" message | stats latest(status) as status latest(rows) as networks latest(message) as message latest(_time) as t by list | eval updated=strftime(t,"%m-%d %H:%M") | rename list as List, status as Status, networks as Networks, updated as Updated, message as Message | table List Status Networks Updated Message
```

---

[Contents](README.md) | [Back: Page: Detections](18-page-detections.md) | [Next: Page: Investigate](20-page-investigate.md)

Aeternae SOC Community Edition, version 0.11.0 build 184. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
