[Contents](README.md) | [Back: Page: Engine health](19-page-engine-health.md) | [Next: Page: OSINT](21-page-osint.md)

## Page: Investigate

`aeternae_threat_hunting/default/data/ui/views/aeth_investigate.xml`, 11 searches.


### Alerts in the queue

*Line 32. Table. Time: the time chosen on the page*

**What it shows.** Is there already an alert about this host, user, address or file? Start here: it shows what is known and who works on it. A click opens the alert.

**How it works.** Reads the queue through `aeth_my_alerts` (the command `aethq` on the KV collection `aeth_alerts`, only the clients the reader may work). A collection has no event time, so `addinfo` fetches the chosen range and `where` compares it with `last_seen`. The term must equal ID, entity, host, user or source, or stand as a whole word in rule, summary, techniques or OSINT text: the `\Q...\E` pattern keeps web1 from finding web10.

```spl
| `aeth_my_alerts` | addinfo | where last_seen>=info_min_time AND (info_max_time="+Infinity" OR last_seen<info_max_time) | eval hay=lower(mvjoin(mvappend(rule,summary,mitre,osint)," ")), needle=lower($entity|s$) | where len(needle)>0 AND (lower(alert_id)=needle OR lower(entity)=needle OR lower(host)=needle OR lower(user)=needle OR lower(src)=needle OR match(hay,"(?<![\\w.-])\\Q".needle."\\E(?![\\w.-])")) | eval "Last seen"=strftime(last_seen,"%m-%d %H:%M"), status=replace(status,"_"," "), owner=if(isnull(owner) OR owner="","-",owner), mitre=replace(mitre,",",", ") | sort - last_seen | rename alert_id as Alert severity as Severity status as Status rule as Rule entity as Entity hits as Hits owner as Owner mitre as Technique | table Alert Severity Rule Entity Hits Status Owner "Last seen" Technique
```


### Detections that matched it

*Line 42. Table. Time: the time chosen on the page*

**What it shows.** In which stored evidence does this term occur? It also finds alerts that are about something else and only mention it, for example the parent program or the target of a connection.

**How it works.** Searches the evidence events (source type aeth:evidence, index by the macro `aeth_audit_idx`) for the term. The inner `join` with the reader's own queue removes evidence of clients he may not see. `mvcount(alert_id)=1` skips events with a doubled ID. Evidence is a sample of at most 200 rows per alert and run, and `join` takes 50,000 alerts at most.

```spl
`aeth_audit_idx` sourcetype=aeth:evidence $entity|s$ | where mvcount(alert_id)=1 AND len(alert_id)>0 | join type=inner alert_id [ | `aeth_my_alerts` | where mvcount(alert_id)=1 AND len(alert_id)>0 | fields alert_id ] | stats count as rows earliest(_time) as f latest(_time) as l by rule alert_id | eval "First seen"=strftime(f,"%m-%d %H:%M"), "Last seen"=strftime(l,"%m-%d %H:%M") | sort - l | rename alert_id as Alert rule as Rule rows as Results | table Alert Rule Results "First seen" "Last seen"
```


### IP address (OSINT)

*Line 51. Table. Panel: OSINT*

**What it shows.** For an IP address: is it on a threat list, whose network is it, and where is it? "none" means that no free list knows it, not that it is harmless. For anything else than an IPv4 address the table stays empty.

**How it works.** Reads no events. `makeresults` makes one row, `where match` lets only an IPv4 address through, and the macro `aeth_enrich_ip_local` looks it up in the local lists (`aeth_osint_ip`, `aeth_asn`, `aeth_asn_name`) and with `iplocation`. No paid service is asked and nothing leaves the server.

```spl
| makeresults | eval ip=$entity|s$ | where match(ip,"^\d{1,3}(\.\d{1,3}){3}$") | `aeth_enrich_ip_local(ip)` | eval network="AS".asn." ".as_name | eval osint_lists=coalesce(mvjoin(osint_lists,", "),"none"), place=mvjoin(mvappend(nullif(geo_City,""),nullif(geo_Country,"")),", ") | rename ip as IP osint_lists as "Threat lists" osint_category as Category network as "Network owner" as_country as "Owner country" place as Place | table IP "Threat lists" Category "Network owner" "Owner country" Place
```


### Activity over time

*Line 62. Chart. Time: the time chosen on the page*

**What it shows.** When was this host, user or address active, and in which log? A burst at an unusual hour, or a start on a certain day, tells where to look in the panels below.

**How it works.** Searches index wineventlog (macro `aeternae_win_all`) and index aeternae, in brackets of their own, for the term as text or as the host field, and counts by source type. The host field matters for logs that do not carry the machine's name in the event itself. It opens every matching event, so a busy host over a long range is slow.

```spl
((`aeternae_win_all`) OR index=aeternae) ($entity|s$ OR host=$entity|s$) | timechart count by sourcetype
```


### Processes

*Line 71. Table. Time: the time chosen on the page*

**What it shows.** What ran there, started by whom, with which command line? Read it from the newest down and look for shells and scripts with odd parents. A click on a value investigates that value.

**How it works.** `aeth_ls_windows_process_creation` is the macro for process starts, among them Sysmon event 1 and Security event 4688. `props.conf` gives both the same field names. `sort 500 - _time` keeps the 500 newest of all that match, so older ones are missing without a note on a busy machine.

```spl
`aeth_ls_windows_process_creation` $entity|s$ | sort 500 - _time | eval Time=strftime(_time,"%m-%d %H:%M:%S") | rename dest as Host parent_process_name as Parent process_name as Process CommandLine as "Command line" | table Time Host User Parent Process "Command line"
```


### Logons and account activity

*Line 81. Table. Time: the time chosen on the page*

**What it shows.** Who logged on, failed, got rights, was created or added to a group? Many failures (4625) followed by a success (4624) for one account is the pattern of a guessed password.

**How it works.** The Security log (macro `aeth_ls_windows_security`), twelve event codes for logons, privileges and account changes that contain the term. Empty fields become a dash first, because `stats by` drops rows with an empty field. Sorted by count, no limit on rows.

```spl
`aeth_ls_windows_security` EventCode IN (4624,4625,4634,4648,4672,4720,4722,4724,4728,4732,4740,4776) $entity|s$ | eval TargetUserName=coalesce(TargetUserName,"-"), Logon_Type=coalesce(Logon_Type,"-"), Source_Network_Address=coalesce(Source_Network_Address,"-") | stats count latest(_time) as l by EventCode TargetUserName Logon_Type Source_Network_Address | eval "Last seen"=strftime(l,"%m-%d %H:%M") | sort - count | rename EventCode as Event TargetUserName as Account Logon_Type as "Logon type" Source_Network_Address as "Source address" count as Count | table Event Account "Logon type" "Source address" Count "Last seen"
```


### Network connections and DNS: Connections

*Line 90. Table. Panel: Network connections and DNS. Time: the time chosen on the page*

**What it shows.** Which programs talked to which addresses, and is one of them on a threat list? Read the rows with an entry in Threat list first.

**How it works.** Sysmon event 3 (macro `aeth_ls_windows_network_connection`) with the term, grouped by program, address and host name. `aeth_osint_ip` adds the list name by network range. Six ports are shown and the others counted. The table is cut to the 200 most frequent, and single connections, often the interesting ones, are at the end.

```spl
`aeth_ls_windows_network_connection` $entity|s$ | eval Image=coalesce(Image,"-"), DestinationHostname=coalesce(DestinationHostname,"-") | stats count values(DestinationPort) as ports by Image DestinationIp DestinationHostname | lookup aeth_osint_ip cidr AS DestinationIp OUTPUTNEW list_name AS threat_list | eval process=mvindex(split(Image,"\\"),-1), more=mvcount(ports)-6, ports=mvjoin(mvindex(ports,0,5),", ").if(more>0," and ".more." more","") | sort 200 - count | rename process as Process DestinationIp as "Destination IP" DestinationHostname as "Destination host" ports as Ports threat_list as "Threat list" count as Count | table Process "Destination IP" "Destination host" Ports "Threat list" Count
```


### Network connections and DNS: DNS lookups

*Line 96. Table. Panel: Network connections and DNS. Time: the time chosen on the page*

**What it shows.** Which names were asked for, and by which program? A domain nobody knows, asked for by a script host, is worth a click.

**How it works.** Sysmon event 22 (macro `aeth_ls_windows_dns_query`) with the term, counted by name and program, the 200 most frequent.

```spl
`aeth_ls_windows_dns_query` $entity|s$ | eval process=mvindex(split(Image,"\\"),-1) | stats count by QueryName process | sort 200 - count | rename QueryName as Domain process as Process count as Count
```


### PowerShell script blocks

*Line 106. Table. Time: the time chosen on the page*

**What it shows.** Which PowerShell code ran there? It is the code itself, already decoded. Look for downloads, long encoded texts and names of attack tools.

**How it works.** Event 4104 of PowerShell 5 and 7 (macro `aeth_ls_windows_ps_script`) with the term, the 100 newest. A long script is written in several events, so one script can fill several rows. The page puts very long texts in a box that scrolls.

```spl
`aeth_ls_windows_ps_script` $entity|s$ | sort 100 - _time | eval Time=strftime(_time,"%m-%d %H:%M:%S") | rename host as Host ScriptBlockText as Script | table Time Host Script
```


### Website requests

*Line 113. Table. Time: the time chosen on the page*

**What it shows.** What did this address ask the web server for, and what did it get, or what was asked of this web server? Many different paths with status 404 look like a scan. A 200 on an admin page is worth a question.

**How it works.** The web server log that Setup has switched on (macro `aeth_ls_webserver`, by default index aeternae, source type access_combined) with the term as text or as the host field, grouped by address, method, status and path, the 200 most frequent. An access log does not hold the name of its own server, so a host name is found only through the host field.

```spl
`aeth_ls_webserver` ($entity|s$ OR host=$entity|s$) | stats count latest(_time) as l by clientip method status uri_path | sort 200 - count | eval "Last seen"=strftime(l,"%m-%d %H:%M") | rename clientip as "Client IP" method as Method status as Status uri_path as Path count as Count | table "Client IP" Method Status Path Count "Last seen"
```


### Files, registry and services

*Line 123. Table. Time: the time chosen on the page*

**What it shows.** What changed on the machine: files created, registry values set, services installed? These are the traces of something that wants to stay. New programs in user folders, Run keys and unknown services come first.

**How it works.** Three sources in one search: Sysmon event 11, Sysmon events 12 to 14, and event 7045 of the System log. `case` names what happened, and `coalesce` picks the field that this kind of event has. The 300 newest events that contain the term.

```spl
(`aeth_ls_windows_file_event`) OR (`aeth_ls_windows_registry_event`) OR (`aeth_ls_windows_system` EventCode=7045) $entity|s$ | sort 300 - _time | eval Time=strftime(_time,"%m-%d %H:%M:%S"), what=case(EventCode=11,"file created",EventCode=7045,"service installed",true(),"registry ".coalesce(EventType,"")), object=coalesce(TargetFilename,TargetObject,Service_Name), detail=coalesce(Details,Service_File_Name,""), process=mvindex(split(Image,"\\"),-1) | rename what as Action process as Process object as Object detail as Detail | table Time Action Process Object Detail
```

---

[Contents](README.md) | [Back: Page: Engine health](19-page-engine-health.md) | [Next: Page: OSINT](21-page-osint.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
