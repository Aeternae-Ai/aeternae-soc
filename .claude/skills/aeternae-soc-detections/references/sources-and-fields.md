# Sources, field names and clients in a detection

From the Aeternae SOC manual, version 0.11.0 build 175. Section numbers are the book's.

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

#### Clients: the macro `aeth_client`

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
