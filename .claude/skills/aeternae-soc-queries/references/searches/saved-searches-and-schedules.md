# Saved searches and schedules

**In this file.** AETH - Audit coverage; AETH Alert - Outbound connection to a listed network; AETH Alert - Listed network reached a sign-in or admin page; AETH Clients - Rebuild map; AETH Alert - SOC engine problem; AETH Backup - Nightly copy of the queue; AETH Backup - Delete old closed alerts; AETH Data - Install test data; AETH Audit - Move analysts' audit events; AETH Queue - File held rows; AETH AI - Burnout shift; AETH Alert - Hudson Rock: credentials in infostealer logs; AETH Alert - Detection on an account found in infostealer logs; AETH Hudson - Auto ticket; AETH Optimizer - Watch; AETH Optimizer - Daily check; AETH AI - Swarm worker

In `aeternae_threat_hunting/default/savedsearches.conf`, above the generated part. The schedule is minute, hour, day, month, weekday.


### AETH - Audit coverage

*Line 28. No schedule. Time: -7d@h to now*

**What it shows.** Which of nine important kinds of Windows event really arrive? Missing means that the detections on that log are blind.

**How it works.** One `tstats` counts all Windows logs, six more count single events with `TERM(EventCode=4688)` and so on. That works because the classic log format writes these words unbroken; logs in XML format are not found this way. `makeresults` adds rows with zero for logs that never came. For failed logons and new services the state is "none seen" when their log does arrive. Not scheduled; it names its own time, the last seven days to now. The Telemetry page shows it.

```spl
| tstats count as events where `aeternae_win_all` by sourcetype
| eval signal=case(sourcetype="WinEventLog:Security","zz log Security", sourcetype="WinEventLog:System","zz log System", like(sourcetype,"%Sysmon%"),"Sysmon", sourcetype="WinEventLog:Microsoft-Windows-Windows Defender/Operational","Defender", sourcetype="WinEventLog:Microsoft-Windows-TaskScheduler/Operational","Scheduled tasks")
| where isnotnull(signal)
| append [| tstats count as events where `aeternae_win_all` sourcetype="WinEventLog:Security" TERM(EventCode=4688) | eval signal="Process creation (4688)"]
| append [| tstats count as events where `aeternae_win_all` sourcetype="WinEventLog:Security" TERM(EventCode=4625) | eval signal="Failed logons (4625)"]
| append [| tstats count as events where `aeternae_win_all` sourcetype="WinEventLog:Security" TERM(EventCode=4624) | eval signal="Logons (4624)"]
| append [| tstats count as events where `aeternae_win_all` sourcetype="WinEventLog:Microsoft-Windows-PowerShell/Operational" TERM(EventCode=4104) | eval signal="PowerShell script blocks (4104)"]
| append [| tstats count as events where `aeternae_win_all` sourcetype="WinEventLog:System" TERM(EventCode=7045) | eval signal="Service installs (7045)"]
| append [| tstats count as events where `aeternae_win_all` sourcetype="WinEventLog:Windows PowerShell" TERM(EventCode=400) | eval signal="PowerShell command lines (400)"]
| append [| makeresults | eval signal=split("Sysmon;Defender;Scheduled tasks",";"), events=0 | mvexpand signal | fields signal events]
| stats sum(events) as events by signal
| eventstats max(eval(if(signal="zz log Security",events,null()))) as sec max(eval(if(signal="zz log System",events,null()))) as sys
| where NOT like(signal,"zz log %")
| eval status=case(events>0,"collecting", signal="Failed logons (4625)" AND sec>0,"none seen", signal="Service installs (7045)" AND sys>0,"none seen", true(),"missing"),
o=case(signal="Process creation (4688)",1, signal="Failed logons (4625)",2, signal="Logons (4624)",3, signal="PowerShell script blocks (4104)",4, signal="Service installs (7045)",5, signal="Sysmon",6, signal="Defender",7, signal="PowerShell command lines (400)",8, true(),9)
| sort o
| fields signal events status
```


### AETH Alert - Outbound connection to a listed network

*Line 50. Schedule `23 * * * *`. Time: -65m@m to -5m@m. Action: aeth_queue*

**What it shows.** A program connected to an address on a threat list: botnet control servers, hijacked networks or Tor. Look at the program first. A browser that opened a Tor address is something else than a script host.

**How it works.** Every hour at minute 23, over the hour that ended five minutes ago. Sysmon event 3 (macro `aeth_ls_windows_network_connection`) with `Initiated=true`, grouped first, then compared with the lookup `aeth_osint_ip`. `aeth_private_ip` removes private ranges, which FireHOL lists on purpose. Severity high, technique T1071. The alert action `aeth_queue` opens one alert per host and destination, or updates the one that is still open and was seen in the last 24 hours.

```spl
`aeth_ls_windows_network_connection` Initiated=true | `aeth_client` | stats count values(DestinationPort) as ports values(DestinationHostname) as hostname latest(_time) as _time by host Image User DestinationIp aeth_client | where NOT `aeth_private_ip(DestinationIp)` | lookup aeth_osint_ip cidr AS DestinationIp OUTPUT list_name AS threat_list category AS list_category | where isnotnull(threat_list) | eval src_ip=DestinationIp, process=mvindex(split(Image,"\\"),-1), threat_list=mvjoin(mvdedup(threat_list),", ") | table _time host User process Image DestinationIp ports hostname threat_list list_category src_ip count aeth_client
```


### AETH Alert - Listed network reached a sign-in or admin page

*Line 69. Schedule `29 * * * *`. Time: -65m@m to -5m@m. Action: aeth_queue*

**What it shows.** An address from a botnet or hijacked network got an answer below HTTP 400 to a POST on any path, or to a request for a sign-in, owner or admin page. That alone is no logon: look at what was asked for and what followed.

**How it works.** Every hour at minute 29, over the hour that ended five minutes ago: status below 400 and a POST or such a path in the web log (macro `aeth_ls_webserver`). Only the lists feodo, sslbl and spamhaus_drop count. The window goes by event time, so a web log that is delivered once a day never falls into it. Severity medium, techniques T1078 and T1190. The alert action `aeth_queue` opens one alert per address, or updates the one that is still open and was seen in the last 24 hours.

```spl
`aeth_ls_webserver` status<400 (method=POST OR uri_path="*login*" OR uri_path="/owner*" OR uri_path="*admin*") | `aeth_client` | stats count values(uri_path) as paths values(status) as status values(method) as methods latest(_time) as _time by clientip aeth_client | where NOT `aeth_private_ip(clientip)` | lookup aeth_osint_ip cidr AS clientip OUTPUT list AS list_id list_name AS threat_list | where isnotnull(mvfilter(match(list_id,"^(feodo|sslbl|spamhaus_drop)$"))) | eval src_ip=clientip, threat_list=mvjoin(mvdedup(threat_list),", "), paths=mvjoin(mvindex(paths,0,5)," ") | table _time clientip threat_list methods status paths count src_ip aeth_client
```


### AETH Clients - Rebuild map

*Line 88. No schedule. Time: -1m to now*

**What it shows.** It tells the detections which client a log line belongs to. Nobody reads its result as a report: it writes two tables.

**How it works.** Not scheduled: Setup runs it when clients are saved. It reads the registry `aeth_clients` without removed clients and turns the comma lists into one row per index, host, source type and server; a client's own evidence index comes first, then the most specific, and equal ones by the lower client id. Exact index names go to the KV collection `aeth_client_index` inside an `appendpipe` that passes nothing on, with a key that begins with `ev:` for an evidence index and `ix:` for any other; patterns go to `aeth_client_map_local.csv`, with a dummy row so that the file is never empty. The macro `aeth_client` reads both.

```spl
| inputlookup aeth_clients | where isnull(removed) OR removed="" | eval client_id=_key, client=name
| eval index=split(lower(replace(indexes,"\s","")),",") | mvexpand index | where len(index)>0
| eval index=if(lower(trim(mode))="federated", mvappend(replace(index,"^federated:",""), "federated:".replace(index,"^federated:","")), index) | mvexpand index
| eval host=split(if(isnull(hosts) OR trim(hosts)="","*",lower(replace(hosts,"\s",""))),",") | mvexpand host | where len(host)>0
| eval sourcetype=split(if(isnull(sourcetypes) OR trim(sourcetypes)="","*",lower(replace(sourcetypes,"\s",""))),",") | mvexpand sourcetype | where len(sourcetype)>0
| eval server=split(if(isnull(servers) OR trim(servers)="","*",lower(replace(servers,"\s",""))),",") | mvexpand server | where len(server)>0
| eval spec=if(server!="*",8,0)+if(host!="*",4,0)+if(sourcetype!="*",2,0)+if(like(index,"%*%"),0,1), plen=len(index)
| append [| inputlookup aeth_clients | where (isnull(removed) OR removed="") AND isnotnull(evidence_index) | eval index=lower(replace(evidence_index,"^\s+|\s+\z","")) | where match(index,"^[a-z0-9]") AND NOT match(index,"[^a-z0-9_-]") AND index!="aeth_audit" AND len(index)<=255 | eval host="*", sourcetype="*", server="*", client_id=_key, client=name, spec=16, plen=len(index) | table index host sourcetype server client_id client spec plen]
| sort 0 -num(spec), -num(plen), +str(client_id) | dedup index host sourcetype server
| appendpipe [ where spec=1 OR spec=16 | eval _key=if(spec=16,"ev:","ix:").index | table _key index client_id client | outputlookup aeth_client_index | where false() ]
| where spec!=1 AND spec!=16
| append [| makeresults | eval index="aeth_no_such_index_", host="*", sourcetype="*", server="*", client_id="-", client="", spec=0 | fields - _time]
| table index host sourcetype server client_id client spec | outputlookup aeth_client_map_local.csv
```


### AETH Alert - SOC engine problem

*Line 107. Schedule `11,41 * * * *`. Time: -70m to now. Action: aeth_queue*

**What it shows.** The app watches itself: no detection search finished, many were skipped, audit events are stuck, rows that a search found were not filed and are not tried again ("alerts not filed"), or rows have waited more than 10 minutes to be filed ("alerts waiting", nothing is lost yet). Take it seriously, because a quiet queue means nothing while it is open. If Splunk itself is down, this alert cannot come.

**How it works.** At minutes 11 and 41, over 70 minutes. It counts finished and skipped detection packs in the scheduler log (index _internal). `appendcols` adds audit events that waited more than 30 minutes in the KV collection `aeth_audit_outbox`, the log lines of the alert action with `NOTHING FILED`, and the held files whose newest line still says `HELD:` and whose oldest is more than 10 minutes old. More than 20 skipped runs count as a problem. Severity high. The alert action `aeth_queue` opens one alert per kind of problem, or updates the one that is still open and was seen in the last 24 hours.

```spl
index=_internal sourcetype=scheduler app=aeternae_threat_hunting savedsearch_name="AETHD Pack*"
| stats count(eval(status="success")) as ok count(eval(status="skipped")) as skipped
| appendcols [| inputlookup aeth_audit_outbox | where t < now()-1800 | stats count as stuck]
| appendcols [search index=_internal sourcetype=splunkd component=sendmodalert action="aeth_queue" "NOTHING FILED" | stats count as unfiled]
| appendcols [search index=_internal sourcetype=splunkd component=sendmodalert action="aeth_queue" ("HELD:" OR "FILED FROM HOLD:" OR "NOTHING FILED:") | rex "file (?<held_file>aeth-[0-9]+-[0-9]+-[0-9a-f]+\.json\.gz)" | where isnotnull(held_file) | stats min(_time) as since latest(eval(if(like(_raw,"%HELD:%"),1,0))) as waits by held_file | where waits=1 AND since<now()-600 | stats count as waiting]
| fillnull value=0 ok skipped stuck unfiled waiting
| eval problem=mvappend(if(ok=0,"No detection pack finished in the last 70 minutes: detections are not running.",null()), if(skipped>20,skipped." detection pack runs were skipped in the last 70 minutes: Splunk cannot keep up.",null()), if(stuck>0,stuck." audit events have waited in the outbox for more than 30 minutes: the scheduled move to the audit index is not working.",null()), if(unfiled>0,unfiled." times in the last 70 minutes rows that a search had found were not filed in the queue and are not tried again: something could not be read or saved, Splunk refused it, they were too old, their file could not be used, or the clients were changed while they waited. The lines with NOTHING FILED in index _internal say why, and how to send them again.",null()), if(waiting>0,waiting." or more held runs of searches have waited for more than 10 minutes to be filed in the queue. Nothing is lost yet: their rows are in files in Splunk's folder var/aeternae_held (count them there: in a long outage not every one is named in the log) and are filed by themselves when Splunk's KV store answers, up to 7 days later. Check the KV store (splunk show kvstore-status); the lines with HELD in index _internal say what could not be read.",null()))
| where isnotnull(problem) | mvexpand problem
| eval kind=case(like(problem,"No detection%"),"detections stopped",like(problem,"%skipped%"),"detections skipped",like(problem,"%NOTHING FILED%"),"alerts not filed",like(problem,"%held runs%"),"alerts waiting",true(),"audit stuck"), host="this Splunk"
| table kind problem host
```


### AETH Backup - Nightly copy of the queue

*Line 134. Schedule `17 3 * * *`. Time: -1m to now*

**What it shows.** It saves alerts, notes, tasks, tunings, clients and settings every night, so a broken KV store or a mistaken bulk change can be undone.

**How it works.** Every night at 3:17, with 30 minutes of leeway. The command `aethbackup action=run` (bin/aeth_backup.py) writes every collection of the app into one compressed file under var/aeternae_backup and keeps the last 14. Two collections are left out: the outbox and the cache of lookups. Keys are not in it. Restoring is done by hand with the same command.

```spl
| aethbackup action=run
```


### AETH Backup - Delete old closed alerts

*Line 145. Schedule `43 4 * * 0`. Time: -1m to now*

**What it shows.** It keeps the queue small by deleting alerts that were closed more than a year ago, with their notes. It is off until you switch it on: think of your duty to keep records first.

**How it works.** Switched off as shipped. When on: Sundays at 4:43. `aethbackup action=purge days=365` writes a backup first, then deletes, and notes it in the audit trail. Fewer than 90 days are refused. Open alerts are never touched.

```spl
| aethbackup action=purge days=365
```


### AETH Data - Install test data

*Line 155. Schedule `3-59/10 * * * *`. Time: -1m to now*

**What it shows.** It fills an index with recorded attacks to test the detections with, bit by bit, after somebody has switched that on in Setup.

**How it works.** Every 10 minutes, beginning at minute 3. `aethdata action=run` (bin/aeth_data.py) downloads the next files of Splunk's attack_data, has them indexed into aeth_attackdata and deletes the raw files. It stops while less than a fifth of the day's licence would be left, or when the disk gets full. A run lasts at most 15 minutes. It does nothing when it is switched off or done.

```spl
| aethdata action=run
```


### AETH Audit - Move analysts' audit events

*Line 167. Schedule `*/5 * * * *`. Time: -1m to now*

**What it shows.** It completes the audit trail: what analysts did reaches the index even though they may not write to it themselves.

**How it works.** Every 5 minutes. `aethai action=drain` takes the waiting events from the KV collection `aeth_audit_outbox`, oldest first and 5,000 at most, and writes them to index aeth_audit with the mark `"via": "outbox"`, because anybody who can fill the outbox could have written anything. An event is deleted only after it was written. All panels on the audit trail read the result.

```spl
| aethai action=drain
```


### AETH Queue - File held rows

*Line 178. Schedule `2-59/5 * * * *`. Time: -1m to now. Action: aeth_queue*

**What it shows.** Nothing to look at: it starts the alert action, which files the rows that earlier alert runs had to hold because Splunk's KV store did not answer. When nothing waits it does nothing.

**How it works.** Every 5 minutes, at minutes 2, 7, 12 and so on. `makeresults` makes one row, which only serves to start the alert action `aeth_queue`; `replay = 1` tells the action to read no results and to file what lies in `$SPLUNK_HOME/var/aeternae_held`. It belongs to nobody, so it runs with the rights of Splunk's system user. In a search head cluster it runs on one member at a time and files only what waits there.

```spl
| makeresults | eval note="files the rows that wait"
```


### AETH AI - Burnout shift

*Line 195. Schedule `*/10 * * * *`. Time: -1m to now*

**What it shows.** In burnout mode the AI looks through new alerts when no analyst has the time. Its verdicts are in the notes of the alerts. High and critical alerts are never closed by it.

**How it works.** Every 10 minutes. `aethai action=triage` (bin/aeth_ai.py) takes the most severe alerts that nobody owns and the AI has not seen, 10 a run unless Setup says otherwise. In the mode recommend it only writes notes; in the mode act it may close low and medium ones it is sure about, or make a ticket. With burnout mode off it returns at once. Each step goes to the audit trail, and each alert is at least one request to the AI provider.

```spl
| aethai action=triage
```


### AETH Alert - Hudson Rock: credentials in infostealer logs

*Line 206. Schedule `17 */6 * * *`. Time: -1m to now. Action: aeth_queue*

**What it shows.** Malware on some computer has stolen a password for one of your domains. Reset the password, end the sessions and find the computer that is named.

**How it works.** At minute 17 of every sixth hour. `aethhudson action=pull` (bin/aeth_hudson.py) asks the service for new records of the watched domains, stores them in the KV collection `aeth_hudson` and returns only new ones, so nothing alerts twice. The severity comes with the row: employee high, third party medium, customer low. The alert action `aeth_queue` opens one alert per user and computer, or updates the one that is still open and was seen in the last 24 hours. 200 alerts a run and client at most. Off until Setup switches it on.

```spl
| aethhudson action=pull
```


### AETH Alert - Detection on an account found in infostealer logs

*Line 226. Schedule `41 * * * *`. Time: -1m to now. Action: aeth_queue*

**What it shows.** A detection fired for a user whose password is known to be stolen. That is how the use of a stolen password looks: treat both alerts together, and reset the password first.

**How it works.** Every hour at minute 41. It reads the queue (new, triage, in progress), cuts the user name down to the bare account and looks it up in `aeth_hudson` together with the client (`acct_client`), so the same name at another client is no match. Its own alerts and those of Hudson Rock are left out. It reads collections, so the time range has no effect. Severity high. The alert action `aeth_queue` opens one alert per user and alert, or updates the one that is still open and was seen in the last 24 hours.

```spl
| inputlookup aeth_alerts where status="new" OR status="triage" OR status="in_progress" | search user=* NOT rule_id="aeth:hudson*" NOT rule="AETH Alert - Detection on an account found in infostealer logs" | eval account=lower(mvindex(split(mvindex(split(user,"\\"),-1),"@"),0)) | eval acct_client=account."|".if(isnull(client_id) OR client_id="","-",client_id) | lookup aeth_hudson acct_client OUTPUT _key AS hr_key | where isnotnull(hr_key) | mvexpand hr_key | lookup aeth_hudson _key AS hr_key OUTPUT stealer_family date_compromised computer_name AS infected_computer cred_domain cred_type | where isnotnull(date_compromised) | fields - hr_key acct_client | eval stolen_on=strftime(mvindex(date_compromised,0),"%Y-%m-%d"), _time=last_seen, related_alert=alert_id, related_rule=rule, aeth_client=if(isnull(client_id) OR client_id="","-",client_id), summary="Alert ".alert_id." (".rule.") names ".user.", whose password for ".mvindex(cred_domain,0)." was taken by ".mvindex(stealer_family,0)." malware on ".stolen_on.". Treat the activity as possible use of a stolen credential." | table _time user host src related_alert related_rule stealer_family stolen_on infected_computer cred_domain cred_type summary aeth_client
```


### AETH Hudson - Auto ticket

*Line 245. Schedule `8-59/15 * * * *`. Time: -1m to now*

**What it shows.** It turns new alerts about stolen passwords into tickets by itself, if that is ticked in Setup.

**How it works.** Every 15 minutes, beginning at minute 8. `aethhudson action=tickets` takes up to 10 new Hudson Rock alerts without a ticket and runs `aethticket action=create` for each. It works only when the scheduler runs it. It does nothing while the option is off.

```spl
| aethhudson action=tickets
```


### AETH Optimizer - Watch

*Line 256. Schedule `6 * * * *`. Time: -1m to now*

**What it shows.** It notices when a log suddenly floods Splunk or is about to use up the day's licence, and opens a low alert about it. The Optimizer page shows the way out.

**How it works.** Every hour at minute 6. `aethoptimize action=watch` (bin/aeth_optimize.py) compares the counts of the last full hour with what each source usually sends. Five times the usual and 3,000 events are a flood. One alert per source and day, three a day. In the mode Fix the safe ones it also applies safe filters. With the Optimizer off it does nothing.

```spl
| aethoptimize action=watch
```


### AETH Optimizer - Daily check

*Line 268. Schedule `33 2 * * *`. Time: -1m to now*

**What it shows.** It measures once a night who makes the most logs, starts the most programs, uses the most search time and opens the most alerts. The Optimizer page shows the result in the morning.

**How it works.** Every night at 2:33, with an hour of leeway and at most 10 minutes. `aethoptimize action=check` measures the last 24 hours with several searches and a sample of the Windows logs, and stores the findings in the KV collection `aeth_optimizer`. It changes nothing, except in the mode Fix the safe ones. It runs even when the hourly look is off.

```spl
| aethoptimize action=check
```


### AETH AI - Swarm worker

*Line 280. Schedule `2-59/5 * * * *`. Time: -1m to now*

**What it shows.** It works on the tasks of the job board that are given to the AI. The Job board shows who found what, and the conclusion is also a note on the alert.

**How it works.** Every 5 minutes, beginning at minute 2. `aethai action=work limit=1` (bin/aeth_ai.py) takes the oldest waiting task and lets up to three AI profiles look at it one after the other; they may only read. In burnout mode it first puts up to three open high or critical alerts on the board. It uses the model that Setup names for the job board, or else the chat's; a task whose provider fails waits and is tried again. One that got stuck goes back to To do after 30 minutes.

```spl
| aethai action=work limit=1
```
