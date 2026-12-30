# Writing AETH original detections

Original rules live in `pipeline/rules/aeth/<area>/*.yml` as **Sigma YAML** plus one extra key, `aeth_tests`.
The pipeline converts them to SPL over the logsource macros, so a rule works in any environment that points the
macros at its data. Check your work with:

```
cd pipeline && python3 -m aeth_pipeline lint rules/aeth/<area>
```

Lint must report 0 failing. It checks the format, the field schema, the conversion, and runs your test events.

## Rules of the road

1. **Only the logsources and field names in the table below.** Anything else is rejected. Never invent a field.
2. **Detect behaviour, not one hash or one malware sample.** A good rule keeps working when the tool is renamed or
   the flags are reordered. Prefer OriginalFileName + Image pairs, parent/child relations, flag combinations.
3. **Low noise on a normal Windows PC or server.** A rule with more than 25 results in the last 7 days, over all the
   data of the Splunk that validates it, is parked (`noisy_needs_tuning`). Add `filter_main_*` selections for legitimate software you know does this.
4. **Do not copy rules.** Write from your own knowledge of the technique. Before writing, search SigmaHQ's rules for the behaviour (after
   `python3 -m aeth_pipeline fetch` they are under `pipeline/state/sources/sigma/`). If a rule already covers it, write something that adds
   coverage (a variant, another data source, a bypass of the existing logic) or pick another behaviour.
5. **Every rule ships tests.** `aeth_tests.match` holds realistic events that must fire (at least 1; 2 is better,
   one of them an evasive variant). `aeth_tests.no_match` holds realistic benign events that look similar and must
   not fire (at least 1). Test events use the same Sigma field names as the rule. Use documentation IP ranges
   (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and `example.test` domains.
6. Allowed modifiers: `contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `windash`, `exists`. Avoid `re`
   unless nothing else works. No field-less keyword selections. No correlations, timeframes or aggregations.
7. Windows paths: use single-quoted YAML strings and write each backslash once, exactly as it appears in the log.
   The example file is the reference for escaping.
8. Required keys: `title` (unique, at most 100 chars), `id` (fresh UUID4), `status: experimental`, `description`
   (what it detects and why it matters, 1-3 sentences), `author: Aeternae Research`, `date`, `tags` (tactic plus at
   least one `attack.tNNNN[.NNN]`), `logsource`, `detection`, `falsepositives` (real ones, not "Unknown"), `level`
   (low / medium / high / critical; critical only for near-certain compromise), `aeth_tests`.
9. File name: `<category>_<short_snake_case>.yml`, one rule per file.

Reference example: `rules/aeth/_example/proc_creation_certutil_urlcache_split_flags.yml`.

## Logsources and fields

| logsource | allowed fields |
|---|---|
| `product: windows, category: file_event` | Channel, CreationUtcTime, EventID, Image, ProcessGuid, ProcessId, Provider_Name, RuleName, TargetFilename, User, UtcTime |
| `product: windows, category: file_change` | Channel, CreationUtcTime, EventID, Image, PreviousCreationUtcTime, ProcessGuid, ProcessId, Provider_Name, RuleName, TargetFilename, User, UtcTime |
| `product: windows, category: file_delete` | Archived, Channel, EventID, Hashes, Image, IsExecutable, ProcessGuid, ProcessId, Provider_Name, RuleName, TargetFilename, User, UtcTime |
| `product: windows, category: registry_add` | Channel, EventID, EventType, Image, ProcessGuid, ProcessId, Provider_Name, RuleName, TargetObject, User, UtcTime |
| `product: windows, category: registry_delete` | Channel, EventID, EventType, Image, ProcessGuid, ProcessId, Provider_Name, RuleName, TargetObject, User, UtcTime |
| `product: windows, category: registry_set` | Channel, Details, EventID, EventType, Image, ProcessGuid, ProcessId, Provider_Name, RuleName, TargetObject, User, UtcTime |
| `product: windows, category: registry_rename` | Channel, EventID, EventType, Image, NewName, ProcessGuid, ProcessId, Provider_Name, RuleName, TargetObject, User, UtcTime |
| `product: windows, category: registry_event` | Channel, Details, EventID, EventType, Image, NewName, ProcessGuid, ProcessId, Provider_Name, RuleName, TargetObject, User, UtcTime |
| `product: windows, category: image_load` | Channel, Company, Description, EventID, FileVersion, Hashes, Image, ImageLoaded, OriginalFileName, ProcessGuid, ProcessId, Product, Provider_Name, RuleName, Signature, SignatureStatus, Signed, User, UtcTime |
| `product: windows, category: network_connection` | Channel, DestinationHostname, DestinationIp, DestinationIsIpv6, DestinationPort, DestinationPortName, EventID, Image, Initiated, ProcessGuid, ProcessId, Protocol, Provider_Name, RuleName, SourceHostname, SourceIp, SourceIsIpv6, SourcePort, SourcePortName, User, UtcTime |
| `product: windows, category: dns_query` | Channel, EventID, Image, ProcessGuid, ProcessId, Provider_Name, QueryName, QueryResults, QueryStatus, RuleName, User, UtcTime |
| `product: windows, category: process_access` | CallTrace, Channel, EventID, GrantedAccess, ProcessGuid, ProcessId, Provider_Name, RuleName, SourceImage, SourceProcessGUID, SourceProcessId, SourceUser, TargetImage, TargetProcessGUID, TargetProcessId, TargetUser, User, UtcTime |
| `product: windows, category: pipe_created` | Channel, EventID, EventType, Image, PipeName, ProcessGuid, ProcessId, Provider_Name, RuleName, User, UtcTime |
| `product: windows, category: create_remote_thread` | Channel, EventID, NewThreadId, ProcessGuid, ProcessId, Provider_Name, RuleName, SourceImage, SourceProcessId, SourceUser, StartAddress, StartFunction, StartModule, TargetImage, TargetProcessId, TargetUser, User, UtcTime |
| `product: windows, category: driver_load` | Channel, EventID, Hashes, ImageLoaded, ProcessGuid, ProcessId, Provider_Name, RuleName, Signature, SignatureStatus, Signed, User, UtcTime |
| `product: windows, category: raw_access_thread` | Channel, Device, EventID, Image, ProcessGuid, ProcessId, Provider_Name, RuleName, User, UtcTime |
| `product: windows, category: process_termination` | Channel, EventID, Image, ProcessGuid, ProcessId, Provider_Name, RuleName, User, UtcTime |
| `product: windows, category: wmi_event` | Channel, Consumer, Destination, EventID, EventNamespace, EventType, Filter, Name, Operation, ProcessGuid, ProcessId, Provider_Name, Query, RuleName, Type, User, UtcTime |
| `product: windows, category: create_stream_hash` | Channel, Contents, CreationUtcTime, EventID, Hash, Image, ProcessGuid, ProcessId, Provider_Name, RuleName, TargetFilename, User, UtcTime |
| `product: windows, category: process_tampering` | Channel, EventID, Image, ProcessGuid, ProcessId, Provider_Name, RuleName, Type, User, UtcTime |
| `product: windows, category: sysmon_status` | Channel, Configuration, ConfigurationFileHash, EventID, ProcessGuid, ProcessId, Provider_Name, RuleName, SchemaVersion, State, User, UtcTime, Version |
| `product: windows, category: sysmon_error` | Channel, Description, EventID, ID, ProcessGuid, ProcessId, Provider_Name, RuleName, User, UtcTime |
| `product: windows, category: process_creation` | Channel, CommandLine, Company, CurrentDirectory, Description, EventID, FileVersion, Hashes, Image, IntegrityLevel, LogonGuid, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ParentUser, ProcessGuid, ProcessId, Product, Provider_Name, RuleName, TerminalSessionId, User, UtcTime |
| `product: windows, service: security` | AccessList, AccessMask, Application, AuthenticationPackageName, CallerProcessName, Channel, DestAddress, DestPort, EventID, FailureReason, IpAddress, IpPort, KeyLength, LogonProcessName, LogonType, NewProcessName, ObjectName, ObjectServer, ObjectType, ObjectValueName, ParentProcessName, PrivilegeList, ProcessName, Provider_Name, RelativeTargetName, SamAccountName, ServiceAccount, ServiceFileName, ServiceName, ServiceStartType, ServiceType, ShareName, SourceAddress, Status, SubjectUserName, TargetServerName, TargetUserName, TaskName, TicketEncryptionType, TicketOptions, WorkstationName; from single events also AttributeLDAPDisplayName, AttributeValue, NewTargetUserName, ObjectClass, ObjectDN, OldTargetUserName, OperationType, PreAuthType, SubStatus, TaskContent, UserAccountControl |
| `product: windows, service: system` | AccountName, Channel, EventID, ImagePath, Provider_Name, ServiceName, ServiceType, StartType |
| `product: windows, service: application` | Channel, Data, EventID, Provider_Name |
| `product: windows, service: windefend` | Channel, EventID, NewValue, OldValue, Path, ProcessName, Provider_Name, ThreatName |
| `product: windows, service: taskscheduler` | Channel, EventID, Provider_Name |
| `product: windows, service: wmi` | Channel, EventID, Provider_Name |
| `product: windows, service: bits-client` | Channel, EventID, Provider_Name |
| `product: windows, service: codeintegrity-operational` | Channel, EventID, Provider_Name |
| `product: windows, service: firewall-as` | Channel, EventID, Provider_Name |
| `product: windows, service: terminalservices-localsessionmanager` | Channel, EventID, Provider_Name |
| `product: windows, service: applocker` | Channel, EventID, Provider_Name |
| `product: windows, category: ps_script` | Channel, EventID, Provider_Name, ScriptBlockText |
| `product: windows, category: ps_module` | Channel, ContextInfo, EventID, Payload, Provider_Name |
| `product: windows, category: ps_classic_start` | Channel, Data, EventID, Provider_Name |
| `product: windows, category: ps_classic_provider_start` | Channel, Data, EventID, Provider_Name |
| `product: windows, category: ps_classic_script` | Channel, Data, EventID, Provider_Name |
| `category: webserver` | c-ip, cs-method, cs-referer, cs-uri, cs-uri-query, cs-uri-stem, cs-user-agent, cs-username, sc-status |

Notes on the data behind these sources:

- `process_creation` is fed by Sysmon event 1 and Security event 4688. Event 4688 only has Image, ParentImage,
  CommandLine, User and IntegrityLevel, so rules that must work without Sysmon should stick to those.
- `service: security` uses the Sigma names (EventID, TargetUserName, LogonType, IpAddress, ...).
- `ps_script` is PowerShell event 4104 (ScriptBlockText). `ps_module` is event 4103 (Payload, ContextInfo).
- `webserver` is an access log (cs-method, cs-uri-stem, cs-uri-query, cs-user-agent, sc-status, c-ip, cs-referer).
