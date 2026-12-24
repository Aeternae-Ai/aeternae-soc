[Contents](README.md) | [Back: Page: Investigate](20-page-investigate.md) | [Next: Page: Service report](22-page-service-report.md)

## Page: OSINT

`aeternae_threat_hunting/default/data/ui/views/aeth_osint.xml`, 7 searches.


### Lookup

*Line 26. Table*

**What it shows.** What do the free lists say about this IPv4 address: threat lists, owner of the network, country and city? "none" means not listed. The link below the table asks the paid services, if you saved keys.

**How it works.** Reads no events: one row from `makeresults`, checked to be an IPv4 address, then the macro `aeth_enrich_ip_local`. The page waits for the result: a row sets the token `lookup_ip`, which shows the two links; no row shows the note that this is no IPv4 address.

```spl
| makeresults | eval ip=$ip|s$ | where match(ip,"^\d{1,3}(\.\d{1,3}){3}$") | `aeth_enrich_ip_local(ip)` | eval threat_lists=coalesce(mvjoin(osint_lists,", "),"none"), network="AS".asn." ".as_name, place=mvjoin(mvappend(geo_City,geo_Region,geo_Country),", ") | rename ip as Address, threat_lists as "Threat lists", osint_category as Category, network as Network, as_country as "Network country", place as Place | table Address "Threat lists" Category Network "Network country" Place
```


### Threat lists

*Line 42. Table. Time: -8d@d to now*

**What it shows.** Are the lists behind this page fresh? Every list should say ok. Right after the install the table is empty for a few minutes, and the server needs to reach the internet.

**How it works.** The same search as on the Engine health page: one status event per download (index aeternae, source type aeth:osint), the newest per list. `fillnull` keeps `latest(message)` from bringing up the error of an older run. Eight days, because the list of network owners comes once a week.

```spl
index=aeternae sourcetype=aeth:osint | fillnull value="" message | stats latest(status) as status latest(rows) as networks latest(message) as message latest(_time) as t by list | eval updated=strftime(t,"%m-%d %H:%M") | rename list as List, status as Status, networks as Networks, updated as Updated, message as Message | table List Status Networks Updated Message
```


### Website visitors on a threat list (24 hours)

*Line 53. Table. Time: -24h@h to now*

**What it shows.** Which visitors of your website are on a list of known bad networks, and what did the server answer them? Some are normal, since scanners live on such lists. Look closer when one of them got status 200 on many paths.

**How it works.** The web server log (macro `aeth_ls_webserver`) is first cut to one row per address, and only then compared with the lookup `aeth_osint_ip`: matching network ranges is slow, so it is done once per address and not per request. `where isnotnull` keeps the matches; owner and country come from two more lookups. 100 rows at most.

```spl
`aeth_ls_webserver` | stats count as requests dc(uri_path) as paths values(status) as status by clientip | lookup aeth_osint_ip cidr AS clientip OUTPUT list_name AS threat_list category | where isnotnull(threat_list) | lookup aeth_asn cidr AS clientip OUTPUT asn | lookup aeth_asn_name asn OUTPUT as_name as_country | eval threat_list=mvjoin(mvdedup(threat_list),", "), status=mvjoin(status,", "), network=as_name." (".as_country.")" | sort - requests | head 100 | rename clientip as Address, threat_list as "Threat lists", requests as Requests, paths as Paths, status as Answers, network as Network | table Address "Threat lists" Requests Paths Answers Network
```


### Outbound connections to listed networks (7 days)

*Line 64. Table. Time: -7d@h to now*

**What it shows.** Does a program in your network talk to a known bad address? The table should be empty. A row names the program: treat it as an incident until it is explained. New matches also open an alert.

**How it works.** Sysmon event 3 with `Initiated=true`, one row per program and address. The long `where` takes out private, reserved and documentation ranges, for IPv4 and IPv6, because FireHOL Level 1 lists private ranges on purpose. It carries a longer list than the macro `aeth_private_ip`, which the alert uses. It reads a week of raw network events, so it is heavy.

```spl
`aeth_ls_windows_network_connection` Initiated=true | stats count values(DestinationPort) as ports latest(_time) as l by Image DestinationIp | eval ip=DestinationIp | where NOT (cidrmatch("10.0.0.0/8",ip) OR cidrmatch("172.16.0.0/12",ip) OR cidrmatch("192.168.0.0/16",ip) OR cidrmatch("127.0.0.0/8",ip) OR cidrmatch("169.254.0.0/16",ip) OR cidrmatch("224.0.0.0/3",ip) OR cidrmatch("0.0.0.0/8",ip) OR cidrmatch("100.64.0.0/10",ip)
OR cidrmatch("192.0.2.0/24",ip) OR cidrmatch("198.51.100.0/24",ip) OR cidrmatch("203.0.113.0/24",ip) OR cidrmatch("198.18.0.0/15",ip)
OR (cidrmatch("192.0.0.0/24",ip) AND ip!="192.0.0.9" AND ip!="192.0.0.10")
OR cidrmatch("::/128",ip) OR cidrmatch("::1/128",ip) OR cidrmatch("fc00::/7",ip) OR cidrmatch("fe80::/10",ip) OR cidrmatch("ff00::/8",ip)
OR cidrmatch("2001:db8::/32",ip) OR cidrmatch("3fff::/20",ip) OR cidrmatch("2001:2::/48",ip) OR cidrmatch("100::/64",ip) OR cidrmatch("100:0:0:1::/64",ip) OR cidrmatch("64:ff9b:1::/48",ip)) | lookup aeth_osint_ip cidr AS DestinationIp OUTPUT list_name AS threat_list category | where isnotnull(threat_list) | eval process=mvindex(split(Image,"\\"),-1), threat_list=mvjoin(mvdedup(threat_list),", "), ports=mvjoin(mvindex(ports,0,5),", "), last=strftime(l,"%m-%d %H:%M") | sort - count | rename process as Program, DestinationIp as Address, ports as Ports, threat_list as "Threat lists", count as Count, last as "Last seen" | table Program Address Ports "Threat lists" Count "Last seen"
```


### Networks sending the most website traffic (24 hours)

*Line 79. Table. Time: -24h@h to now*

**What it shows.** Who sends the most requests: which provider, from which country, with how many addresses? A provider at the top with a single address looks like a program, not like visitors.

**How it works.** The web server log, first cut to one row per address, then joined with `aeth_asn` (range to network number) and `aeth_asn_name` (number to owner and country). Addresses without a known owner drop out in the second `stats by`. The 15 biggest.

```spl
`aeth_ls_webserver` | stats count by clientip | lookup aeth_asn cidr AS clientip OUTPUT asn | lookup aeth_asn_name asn OUTPUT as_name as_country | stats sum(count) as requests dc(clientip) as addresses by asn as_name as_country | sort - requests | head 15 | eval asn="AS".asn | rename asn as Network, as_name as Owner, as_country as Country, requests as Requests, addresses as Addresses | table Network Owner Country Requests Addresses
```


### Where website traffic comes from (24 hours)

*Line 86. Chart. Time: -24h@h to now*

**What it shows.** From which countries do your visitors come? Learn the usual picture; a country that suddenly leads is worth a look at the panel beside it.

**How it works.** The web server log, one row per address, then `iplocation`, the location database that comes with Splunk. The 12 countries with the most requests. Country and network owner can differ, because they come from two sources.

```spl
`aeth_ls_webserver` | stats count by clientip | iplocation clientip | stats sum(count) as requests by Country | sort - requests | head 12
```


### Alerts with OSINT findings

*Line 95. Table*

**What it shows.** Which alerts have a source address about which the lists know something? The text says lists, network owner and country, as noted when the alert was opened.

**How it works.** Reads the queue (`aeth_my_alerts`) and keeps alerts with a filled `osint`. `aeth_queue` writes that field once, when it opens the alert, so it does not follow later changes of the lists. Closed alerts are included. The 50 last seen.

```spl
| `aeth_my_alerts` | where osint!="" | eval last=strftime(last_seen,"%m-%d %H:%M"), status=replace(status,"_"," ") | sort - last_seen | head 50 | rename alert_id as Alert, severity as Severity, status as Status, rule as Rule, src as Address, osint as Findings, last as "Last seen" | table Alert Severity Status Rule Address Findings "Last seen"
```

---

[Contents](README.md) | [Back: Page: Investigate](20-page-investigate.md) | [Next: Page: Service report](22-page-service-report.md)

Aeternae SOC Community Edition, version 0.11.0 build 176. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
