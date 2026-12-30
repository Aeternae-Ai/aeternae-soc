[Contents](README.md) | [Back: Page: BOTS v3 lab](15-page-bots-v3-lab.md) | [Next: Page: Data sources](17-page-data-sources.md)

## Page: Command center

`aeternae_threat_hunting/default/data/ui/views/aeth_soc.xml`, 16 searches.


### Open alerts

*Line 20. One number*

**What it shows.** How much work is waiting? The four open states count: new, triage, in progress and escalated. What matters is the trend from shift to shift.

**How it works.** `aeth_my_alerts` stands for `aethq collection=aeth_alerts`: it reads the whole queue from the KV store and gives only the clients the reader may work. Then `search` and `stats count`. Seven panels of this page do that read each for themselves, every five minutes.

```spl
| `aeth_my_alerts` | search status IN ("new","triage","in_progress","escalated") | stats count
```


### Critical and high

*Line 21. One number*

**What it shows.** How many of the open alerts are critical or high? This is the number that should be zero at the end of a shift. It turns red with the first one.

**How it works.** The same read of the queue as Open alerts, with a filter on severity.

```spl
| `aeth_my_alerts` | search status IN ("new","triage","in_progress","escalated") severity IN ("critical","high") | stats count
```


### Unassigned

*Line 22. One number*

**What it shows.** How many open alerts belong to nobody yet? They are the ones that get forgotten. A click opens them in the triage queue.

**How it works.** The same read of the queue as Open alerts. `isnull(owner) OR owner=""` is needed, because a new alert is written with an empty owner, not without one.

```spl
| `aeth_my_alerts` | search status IN ("new","triage","in_progress","escalated") | where isnull(owner) OR owner="" | stats count
```


### New alerts

*Line 23. One number. Time: -24h to now*

**What it shows.** How many alerts were opened in the last 24 hours. A sudden jump is an attack or a noisy detection: the table Rules firing most tells which. Zero for a whole day is a reason to open Engine health.

**How it works.** Counts events in the audit trail, not in the queue: macro `aeth_audit_idx`, source type aeth:audit, `action=created`. So alerts that were closed or purged since then still count. `aethmine` drops alerts of clients the reader may not see; for that it reads the whole queue once.

```spl
`aeth_audit_idx` sourcetype=aeth:audit action=created | aethmine | stats count
```


### Median time to close

*Line 24. One number*

**What it shows.** How long an alert lives, from opening to closing, over everything in the queue. "no data yet" means that nothing has been closed so far.

**How it works.** The queue, closed alerts of all time. `coalesce(nullif(closed_at,0),updated)` takes the last change where no closing time was written, as in alerts from older versions. For a chosen period use the Service report. The count beside the median keeps one row while nothing is closed; without it the tile would be blank (build 192).

```spl
| `aeth_my_alerts` | search status="closed_*" | eval h=(coalesce(nullif(closed_at,0),updated)-created)/3600 | stats median(h) as h count as n | eval h=if(isnull(h),"no data yet",round(h,1)." h") | fields h
```


### Live detections

*Line 25. One number*

**What it shows.** How many detections run in this Splunk. If the number falls, a log source was switched off or an upgrade changed something.

**How it works.** The catalogue as this Splunk stands (`aeth_detections_now`: the lookup `aeth_detections` joined with the macros), rows with `enabled=1`. It loads the whole catalogue for one number. Detections that an analyst has switched off are still counted.

```spl
| `aeth_detections_now` | where enabled="1" | stats count
```


### Alerts created, by severity (7 days)

*Line 31. Chart. Time: -7d@h to now*

**What it shows.** How does this week compare: how many alerts came in, and how bad were they? A steady low height is normal. A tower of one colour is one event or one noisy rule.

**How it works.** The audit trail (macro `aeth_audit_idx`), events with `action=created`, in steps of six hours. The severity is the one the alert had when it was opened. `aethmine` narrows it to the reader's clients.

```spl
`aeth_audit_idx` sourcetype=aeth:audit action=created | aethmine | timechart span=6h count by severity
```


### Open alerts by ATT&CK tactic

*Line 38. Chart*

**What it shows.** In which phase of an attack are the open alerts? Alerts in several tactics that follow each other, such as execution, persistence and command and control, can belong to one attack.

**How it works.** The open alerts; `mitre` holds several techniques with commas, so it is split and expanded, and the lookup `aeth_attack` gives the tactic. `dc(alert_id)` counts an alert once per tactic. Alerts without a technique are missing here.

```spl
| `aeth_my_alerts` | search status IN ("new","triage","in_progress","escalated") | makemv delim="," mitre | mvexpand mitre | lookup aeth_attack technique AS mitre OUTPUT tactic tactic_order | where isnotnull(tactic) | stats dc(alert_id) as alerts by tactic tactic_order | sort tactic_order | fields tactic alerts
```


### Needs attention

*Line 48. Table*

**What it shows.** What should be worked on next? The 25 most urgent open alerts, the most severe first and then the most recent. A click opens the alert in the queue.

**How it works.** The open alerts, sorted by `severity_rank` (critical is 4) and `last_seen`. Age is worked out in minutes, hours or days. It sorts by the last hit, not by age, so an old quiet alert can fall out of the 25: the Service report lists those.

```spl
| `aeth_my_alerts` | search status IN ("new","triage","in_progress","escalated") | eval s=now()-created, Age=case(s<3600,floor(s/60)."m",s<86400,floor(s/3600)."h",true(),floor(s/86400)."d"), "Last seen"=strftime(last_seen,"%m-%d %H:%M"), owner=if(isnull(owner) OR owner="","-",owner), status=replace(status,"_"," "), mitre=replace(mitre,",",", ") | sort - severity_rank - last_seen | head 25 | rename alert_id as Alert severity as Severity rule as Rule entity as Entity hits as Hits status as Status owner as Owner mitre as Technique | table Alert Severity Rule Entity Hits Status Owner Age "Last seen" Technique
```


### Entities with the most open alerts

*Line 59. Table*

**What it shows.** Which host, user or address collects alerts? Several different rules on one machine weigh more than many hits of one rule. The most severe come first.

**How it works.** The open alerts, grouped by the first filled field of host, user, source and entity. `nullif` turns an empty text into a missing value so that `coalesce` goes on to the next. Three rule names are shown and the rest counted. The 15 biggest.

```spl
| `aeth_my_alerts` | search status IN ("new","triage","in_progress","escalated") | eval entity=coalesce(nullif(host,""),nullif(user,""),nullif(src,""),entity) | stats count as alerts max(severity_rank) as r sum(hits) as hits values(rule) as rules by entity | eval severity=case(r=4,"critical",r=3,"high",r=2,"medium",true(),"low"), more=mvcount(rules)-3, rules=mvjoin(mvindex(rules,0,2)," | ").if(more>0," | and ".more." more","") | sort - r - alerts | head 15 | rename entity as Entity severity as Severity alerts as Alerts hits as Hits rules as Rules | table Entity Severity Alerts Hits Rules
```


### Rules firing most (7 days)

*Line 67. Table. Time: -7d@h to now*

**What it shows.** Which detections make the most work? Many hits in few alerts mean that the same thing repeats: a candidate for an exclusion. Many alerts mean that it hits many machines.

**How it works.** The audit trail, `action` created or updated. Each event says how many result rows that run brought, so the sum is the true number of hits. The 15 biggest by hits.

```spl
`aeth_audit_idx` sourcetype=aeth:audit action IN ("created","updated") | aethmine | stats sum(hits) as hits dc(alert_id) as alerts latest(severity) as severity latest(_time) as t by rule | eval "Last seen"=strftime(t,"%m-%d %H:%M") | sort - hits | head 15 | rename rule as Rule severity as Severity alerts as Alerts hits as Hits | table Rule Severity Alerts Hits "Last seen"
```


### Work on the queue (7 days)

*Line 77. Chart. Time: -7d@d to now*

**What it shows.** What did people and the AI do with the alerts each day: status changes, notes, tickets, tunings? Days without any bar are days when nobody worked the queue.

**How it works.** The audit trail without the events of the machine (created, updated). `replace` turns codes such as `ai_chat_close_fp` into readable words. `timechart` shows the ten most frequent actions; the rest is OTHER.

```spl
`aeth_audit_idx` sourcetype=aeth:audit action!=created action!=updated | aethmine | eval action=replace(replace(replace(action,"^ai_chat_","AI chat: "),"^ai_","AI "),"_"," ") | timechart span=1d count by action
```


### Detection engine: Searches, last 24 hours

*Line 86. Table. Panel: Detection engine. Time: -24h to now*

**What it shows.** Do the scheduled searches run? Two rows: the detection packs and the built-in alerts. Failed should be zero; it turns red with the first one. A click opens Engine health.

**How it works.** Splunk's scheduler log (index _internal), searches named AETHD or AETH Alert. Failed is every run without status success, so skipped runs count. Searches of installed packs are not in it.

```spl
index=_internal sourcetype=scheduler savedsearch_name="AETHD*" OR savedsearch_name="AETH Alert*" | eval kind=if(like(savedsearch_name,"AETHD%"),"detection packs","built-in alerts") | stats dc(savedsearch_name) as Searches count as Runs sum(eval(if(status="success",0,1))) as Failed sum(result_count) as Results avg(run_time) as a max(run_time) as m by kind | eval "Average (s)"=round(a,1), "Longest (s)"=round(m,1) | rename kind as Kind | table Kind Searches Runs Failed Results "Average (s)" "Longest (s)"
```


### Detection engine: Detections by state

*Line 93. Table. Panel: Detection engine*

**What it shows.** How many detections are live, wait for data or are parked, and why? A large group that waits for data is the quickest way to more coverage.

**How it works.** The catalogue as this Splunk stands (`aeth_detections_now`), with the state from `aeth_rule_state_text` and the reason from `aeth_reason_text`. Only for the parked ones is the reason added to the name of the group.

```spl
| `aeth_detections_now` | `aeth_rule_state_text` | `aeth_reason_text` | eval state=if(state="parked","parked: ".why,state) | stats count as Detections by state | sort - Detections | rename state as State
```


### Telemetry heartbeat

*Line 103. Table*

**What it shows.** Is every log still talking? Quiet means that nothing arrived for three hours. A quiet security log is an alarm in itself, because detections that read it see nothing. Some logs are quiet by nature.

**How it works.** `tstats` reads only the index files of wineventlog (macro `aeternae_win_all`) and aeternae for 24 hours; the range stands in the search. A log that has sent nothing for a whole day is not marked quiet: its row is gone.

```spl
| tstats count latest(_time) as last where `aeternae_win_all` OR index=aeternae earliest=-24h by index sourcetype | eval State=if(now()-last>10800,"quiet","live"), "Last event"=strftime(last,"%m-%d %H:%M") | sort - count | rename index as Index sourcetype as "Source type" count as Events | table Index "Source type" Events "Last event" State
```


### OSINT lists

*Line 113. Table. Time: -8d@d to now*

**What it shows.** Are the free threat lists fresh? Every list should be ok. When one fails, the app goes on with the last good copy.

**How it works.** The newest status event of each download (index aeternae, source type aeth:osint). Eight days, because the list of network owners is loaded once a week. The message of an error is on the page OSINT.

```spl
index=aeternae sourcetype=aeth:osint | stats latest(status) as Status latest(rows) as Networks latest(_time) as t by list | eval "Last run"=strftime(t,"%m-%d %H:%M") | rename list as List | table List Status Networks "Last run"
```

---

[Contents](README.md) | [Back: Page: BOTS v3 lab](15-page-bots-v3-lab.md) | [Next: Page: Data sources](17-page-data-sources.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
