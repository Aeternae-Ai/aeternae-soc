[Contents](README.md) | [Back: Page: ATT&CK coverage](14-page-att-ck-coverage.md) | [Next: Page: Command center](16-page-command-center.md)

## Page: BOTS v3 lab

`aeternae_threat_hunting/default/data/ui/views/aeternae_bots.xml`, 14 searches.


### Shared check: is the practice data installed?

*Line 28. Shared by several panels. Time: all time*

**What it shows.** Answers one question before anything else runs: is the public data set Boss of the SOC v3 in this Splunk? If not, the page hides all its panels and shows how to get the data.

**How it works.** Counts index botsv3 over all time, whatever the time picker says. `where count>0` turns an empty index into zero rows, so that `job.resultCount` is 0 and the page sets the token `no_bots`; the rows of the page depend on that token. It costs next to nothing, because `tstats` reads only the index files.

```spl
| tstats count where index=botsv3 | where count>0
```


### Events

*Line 43. One number. Time: the time chosen on the page*

**What it shows.** How many events of the practice data lie in the chosen time range. The data is from August 2018, so a recent time range shows 0. That is no fault.

**How it works.** `tstats count` over index botsv3, without opening an event. It follows the time picker, which starts at all time, and ignores the host box.

```spl
| tstats count where index=botsv3
```


### Hosts

*Line 49. One number. Time: the time chosen on the page*

**What it shows.** How many different machines sent events in the chosen time range. It tells a student how big the network of the exercise is.

**How it works.** `tstats dc(host)` over index botsv3 for the time of the picker. The host box does not narrow it.

```spl
| tstats dc(host) as hosts where index=botsv3
```


### Sourcetypes

*Line 55. One number. Time: the time chosen on the page*

**What it shows.** How many kinds of log the practice data holds in the chosen time range: Windows, Sysmon, network, web, AWS, Office 365 and more.

**How it works.** `tstats dc(sourcetype)` over index botsv3 for the time of the picker. The host box does not narrow it.

```spl
| tstats dc(sourcetype) as sourcetypes where index=botsv3
```


### Suspicious process launches (Security 4688)

*Line 63. Table. Time: the time chosen on the page*

**What it shows.** Which programs were started in a way attackers like? Each row is one command line with its parent program, and Signs says what was recognised, for example encoded-powershell or credential-dumping. Read the parent next to the program: Office starting a shell is far more telling than one discovery command.

**How it works.** `aeternae_bots_win_security` is index botsv3, source type wineventlog:security. The macro `aeternae_lolbin_flags` runs 15 pattern tests on program, parent and command line and puts the names of the hits into `flags`; rows without a hit go. Empty fields become (unknown), because `stats by` drops a row when one of its fields is empty. `$host_filter|s$` puts the host box in quotes.

```spl
`aeternae_bots_win_security` EventCode=4688 host=$host_filter|s$
| eval user=mvindex(Account_Name,0)
| `aeternae_lolbin_flags(New_Process_Name,Creator_Process_Name,Process_Command_Line)`
| where mvcount(flags)>0 | eval flags=mvjoin(flags,", ")
| eval user=coalesce(user,"(unknown)"), Creator_Process_Name=coalesce(Creator_Process_Name,"(unknown)"), New_Process_Name=coalesce(New_Process_Name,"(unknown)"), Process_Command_Line=coalesce(Process_Command_Line,"(unknown)")
| stats count min(_time) as first_seen by host user Creator_Process_Name New_Process_Name Process_Command_Line flags
| convert timeformat="%Y-%m-%d %H:%M" ctime(first_seen) | sort - count
| rename host as Host, user as User, Creator_Process_Name as "Parent program", New_Process_Name as Program, Process_Command_Line as "Command line", flags as Signs, count as Count, first_seen as "First seen" | table Host User "Parent program" Program "Command line" Signs Count "First seen"
```


### Suspicious process launches (Sysmon 1)

*Line 82. Table. Time: the time chosen on the page*

**What it shows.** The same question as the panel above, asked of Sysmon. It has the SHA-256 of each program as well, so a hit can be looked up by its hash. A row that shows up here and not above is worth comparing: the two logs cover different machines and fields.

**How it works.** `aeternae_bots_sysmon` is index botsv3 with the Sysmon source type; event 1 is a process start. The macro `aeternae_lolbin_flags` names what it recognised, `rex` cuts the SHA-256 out of the field Hashes, and `coalesce` fills empty fields so that `stats by` does not drop the row. Command lines cannot be clicked: only host, user, programs and hash open the Investigate page.

```spl
`aeternae_bots_sysmon` EventCode=1 host=$host_filter|s$
| `aeternae_lolbin_flags(Image,ParentImage,CommandLine)`
| where mvcount(flags)>0 | eval flags=mvjoin(flags,", ")
| rex field=Hashes "SHA256=(?<sha256>[A-Fa-f0-9]{64})"
| eval Computer=coalesce(Computer,host), User=coalesce(User,"(unknown)"), ParentImage=coalesce(ParentImage,"(unknown)"), Image=coalesce(Image,"(unknown)"), CommandLine=coalesce(CommandLine,"(unknown)")
| stats count min(_time) as first_seen values(sha256) as sha256 by Computer User ParentImage Image CommandLine flags
| convert timeformat="%Y-%m-%d %H:%M" ctime(first_seen) | sort - count
| rename Computer as Host, ParentImage as "Parent program", Image as Program, CommandLine as "Command line", flags as Signs, count as Count, first_seen as "First seen", sha256 as "SHA-256" | table Host User "Parent program" Program "Command line" Signs Count "First seen" "SHA-256"
```


### Rare executables (seen on one host only, Sysmon 1)

*Line 107. Table. Time: the time chosen on the page*

**What it shows.** Which programs ran on exactly one machine? Software that a company rolls out runs on many, so a program on a single machine is a good place to begin. The rarest come first. Look at the parent program and the folder.

**How it works.** Groups Sysmon process starts by SHA-256, so a renamed copy still counts as the same program, and keeps those with `hosts=1`. The host box is applied after the count (`observed_host`): applied before it, every program would look rare. An event without a SHA-256 falls out of `stats by sha256`. At most 50 rows.

```spl
`aeternae_bots_sysmon` EventCode=1
| rex field=Hashes "SHA256=(?<sha256>[A-Fa-f0-9]{64})"
| eval sha256=lower(sha256), Computer=coalesce(Computer,host)
| stats count dc(Computer) as hosts values(Computer) as computer values(ParentImage) as parents values(Image) as Image values(host) as observed_host by sha256
| where hosts=1 | search observed_host=$host_filter|s$ | fields - observed_host
| sort count | head 50
| rename Image as Program, parents as "Parent programs", computer as Host, count as Count, sha256 as "SHA-256" | table Program "Parent programs" Host Count "SHA-256"
```


### Rare outbound connections to the internet (Sysmon 3)

*Line 128. Table. Time: the time chosen on the page*

**What it shows.** Which program talked to an internet address only once or a few times? Beacons and one-time downloads hide there, while browsers and updaters fill the top of any list. Look closer when the program has no business on the internet.

**How it works.** Sysmon event 3 for the chosen host. `Initiated=true OR NOT Initiated=*` keeps outgoing connections and events that do not say the direction. The long `where` keeps only public addresses: IPv4 without the private, reserved and documentation ranges, or IPv6 in 2000::/3 without its special ranges. Sorted by fewest connections, 50 rows at most.

```spl
`aeternae_bots_sysmon` EventCode=3 host=$host_filter|s$ DestinationIp=* (Initiated=true OR NOT Initiated=*)
| where (cidrmatch("0.0.0.0/0",DestinationIp) AND NOT (
cidrmatch("0.0.0.0/8",DestinationIp) OR cidrmatch("10.0.0.0/8",DestinationIp) OR cidrmatch("100.64.0.0/10",DestinationIp)
OR cidrmatch("127.0.0.0/8",DestinationIp) OR cidrmatch("169.254.0.0/16",DestinationIp) OR cidrmatch("172.16.0.0/12",DestinationIp)
OR cidrmatch("192.0.0.0/24",DestinationIp) OR cidrmatch("192.0.2.0/24",DestinationIp) OR cidrmatch("192.88.99.0/24",DestinationIp)
OR cidrmatch("192.168.0.0/16",DestinationIp) OR cidrmatch("198.18.0.0/15",DestinationIp) OR cidrmatch("198.51.100.0/24",DestinationIp)
OR cidrmatch("203.0.113.0/24",DestinationIp) OR cidrmatch("224.0.0.0/4",DestinationIp) OR cidrmatch("240.0.0.0/4",DestinationIp)))
OR (cidrmatch("2000::/3",DestinationIp) AND NOT (
cidrmatch("2001::/23",DestinationIp) OR cidrmatch("2001:db8::/32",DestinationIp)
OR cidrmatch("2002::/16",DestinationIp) OR cidrmatch("3fff::/20",DestinationIp)))
| stats count dc(Computer) as hosts values(Computer) as computer by Image DestinationIp DestinationPort
| sort count | head 50
| rename Image as Program, DestinationIp as Address, DestinationPort as Port, computer as Hosts, count as Count | table Program Address Port Hosts Count
```


### Rarest DNS names queried (Stream)

*Line 156. Table. Time: the time chosen on the page*

**What it shows.** Which names were asked for hardly ever? Malware domains and data smuggled out in DNS names are rare, and often long. For the same count, the longest names come first.

**How it works.** `aeternae_bots_dns` is index botsv3, source type stream:dns. One event can hold several names in `query{}`, so it is renamed and split with `mvexpand`. The `where NOT match` leaves out big known domains and froth.ly, the company of the exercise. At most 50 rows. The split makes it one of the heavier panels of this page.

```spl
`aeternae_bots_dns` | rename "query{}" as query | mvexpand query
| where NOT match(query,"(?i)(?:^|\.)(froth\.ly|amazonaws\.com|in-addr\.arpa|microsoft\.com|windows\.com|windowsupdate\.com|office\.com|live\.com|msftncsi\.com|google\.com|gstatic\.com|akamai)\.?$")
| stats count dc(src_ip) as clients values(src_ip) as src by query | eval length=len(query)
| sort count - length | head 50
| rename query as "DNS name", length as Length, count as Count, src as "Asked by" | table "DNS name" Length Count "Asked by"
```


### Rarest HTTP user agents (Stream)

*Line 173. Table. Time: the time chosen on the page*

**What it shows.** Which browsers or tools introduced themselves to web sites only rarely? Scripts and malware often use a user agent nobody else has. The site and the machine that used it stand beside it.

**How it works.** `aeternae_bots_http` is index botsv3, source type stream:http; events without a user agent are left out. `stats` counts per user agent, the rarest come first, 40 rows at most.

```spl
`aeternae_bots_http` http_user_agent=*
| stats count dc(src_ip) as clients values(site) as sites values(src_ip) as src by http_user_agent
| sort count | head 40
| rename http_user_agent as "User agent", sites as Sites, count as Count, src as "Used by" | table "User agent" Sites Count "Used by"
```


### AWS: denied calls and identity or storage changes (CloudTrail)

*Line 192. Table. Time: the time chosen on the page*

**What it shows.** Who was refused by AWS, and who changed users, access keys, bucket rights or the logging itself? Several refusals from one address look like somebody trying out a stolen key. StopLogging, DeleteTrail and a bucket opened to others deserve a look every time.

**How it works.** `aeternae_bots_cloudtrail` is index botsv3, source type aws:cloudtrail. It keeps two error codes and twelve named calls, then groups by user, address and call. The single quotes in `'userIdentity.userName'` are needed, because `eval` would read the dot as joining two fields. Without a user name the type of identity stands in.

```spl
`aeternae_bots_cloudtrail` (errorCode IN ("AccessDenied","Client.UnauthorizedOperation") OR eventName IN ("CreateUser","CreateAccessKey","DeleteAccessKey","UpdateAccessKey","AttachUserPolicy","PutUserPolicy","PutBucketAcl","PutBucketPolicy","DeleteBucketPolicy","ConsoleLogin","StopLogging","DeleteTrail"))
| eval user=coalesce('userIdentity.userName','userIdentity.type')
| stats count min(_time) as first_seen max(_time) as last_seen values(errorCode) as errors values(requestParameters.bucketName) as buckets by user sourceIPAddress eventName
| convert timeformat="%Y-%m-%d %H:%M" ctime(first_seen) ctime(last_seen) | sort - count
| rename user as User, sourceIPAddress as Address, eventName as Call, errors as Errors, buckets as Buckets, count as Count, first_seen as "First seen", last_seen as "Last seen" | table User Address Call Errors Buckets Count "First seen" "Last seen"
```


### Office 365: sharing, anonymous links and uploads

*Line 212. Table. Time: the time chosen on the page*

**What it shows.** Who shared files, made or used anonymous links, changed a mailbox or added an inbox rule? Anonymous links and new inbox rules are the ones to look at first: both are ways to get data out without being noticed.

**How it works.** `aeternae_bots_o365` is index botsv3, source type ms:o365:management. It keeps nine named operations and groups them by user, service and action, with the files and addresses as lists. Most frequent first, no limit on rows.

```spl
`aeternae_bots_o365` Operation IN ("AnonymousLinkUsed","AnonymousLinkCreated","SharingSet","SharingInheritanceBroken","FileUploaded","FileDownloaded","Add-MailboxPermission","Set-Mailbox","New-InboxRule")
| stats count min(_time) as first_seen values(SourceFileName) as files values(ClientIP) as client_ip by UserId Workload Operation
| convert timeformat="%Y-%m-%d %H:%M" ctime(first_seen) | sort - count
| rename UserId as User, Workload as Service, Operation as Action, files as Files, client_ip as Address, count as Count, first_seen as "First seen" | table User Service Action Files Address Count "First seen"
```


### Web: clients by errors and user agent (access_combined)

*Line 225. Table. Time: the time chosen on the page*

**What it shows.** Which web clients ran into errors most? A scanner asks for many pages that do not exist, so it has many errors, a high error percentage and many different paths. A normal visitor has few.

**How it works.** `aeternae_bots_web` is index botsv3, source type access_combined. An error is any status of 400 or more. One row per client address, sorted by number of errors, 30 rows at most.

```spl
`aeternae_bots_web`
| stats count count(eval(status>=400)) as errors dc(uri_path) as paths values(useragent) as agents by clientip
| eval error_pct=round(errors*100/count,1) | sort - errors | head 30
| rename clientip as Address, count as Requests, errors as Errors, error_pct as "Errors (%)", paths as Paths, agents as "User agents" | table Address Requests Errors "Errors (%)" Paths "User agents"
```


### Web attack probes (access_combined)

*Line 240. Table. Time: the time chosen on the page*

**What it shows.** Which clients asked for things only an attacker or a scanner asks for? The column Looks like says what it was, for example sql-injection or path-traversal. A real browser should not be in this table.

**How it works.** The macro `aeternae_web_probe_flags` runs eight pattern tests on the address (`uri`) and the user agent and puts the hits into `probe`; rows without a hit go. Grouped by client and kind of probe, with three example addresses. All patterns run on every request, so the cost grows with the size of the web log.

```spl
`aeternae_bots_web` | `aeternae_web_probe_flags` | where mvcount(probe)>0 | eval probe=mvjoin(probe,", ")
| stats count min(_time) as first_seen values(uri) as sample_uris values(useragent) as agents by clientip probe
| eval sample_uris=mvindex(sample_uris,0,2) | convert timeformat="%Y-%m-%d %H:%M" ctime(first_seen) | sort - count
| rename clientip as Address, probe as "Looks like", count as Requests, first_seen as "First seen", sample_uris as Examples, agents as "User agents" | table Address "Looks like" Requests "First seen" Examples "User agents"
```

---

[Contents](README.md) | [Back: Page: ATT&CK coverage](14-page-att-ck-coverage.md) | [Next: Page: Command center](16-page-command-center.md)

Aeternae SOC Community Edition, version 0.11.0 build 175. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
