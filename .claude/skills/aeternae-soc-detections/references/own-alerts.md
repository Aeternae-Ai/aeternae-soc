# An alert of your own

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

**Contents.** B. An alert of your own; B.1 What it is; B.2 The form, field by field; How often, and over which logs; B.3 Which columns the queue understands; B.4 Three examples, from the sentence to the alert; Example 1: "I want to know when somebody becomes a local administrator"; Example 2: "I want to know when somebody tries passwords on our VPN"; Example 3: "I want to know when a server stops sending logs"; B.5 Testing without waiting; B.6 Clients; B.7 In triage, and how to make the alert tunable; B.8 Changing, switching off, deleting; B.9 When no alert comes; B.10 The other way: from Splunk's own alerts; From the search page, once; Save as > Alert; All parameters of the action `aeth_queue`; Who owns the alert; B.11 Messages of the form

## B. An alert of your own

### B.1 What it is

An alert of your own is one search that you write in a form. It runs on a schedule. Whenever it finds something, an alert opens in the triage queue,
like those of the app. You find it in **Setup > Detection packs**, at the bottom, under **Your own alerts**.

```text
 "I want to know when ..."
        |
        v
 a search that finds exactly that        one row for each thing you want to hear about
        |
        v
 the form in Setup                       name, severity, how often, what it is about
        |
        v
 "Try it"                                does it run, and what does it find right now?
        |
        v
 "Add the alert" ----> every 5 minutes / 15 minutes / hour / 4 hours / day
                              |
                              v
                       triage queue: new alert, or one more hit on the open one
```

The most important sentence of this part: **every row the search returns is handed to the queue, and opens an alert or updates the one that is open for
the same thing**, unless a mute, a tuning, a switch or a limit you set holds it back (B.9). So the search has to return nothing on a normal day.

### B.2 The form, field by field

Press **+ Add an alert**.

| Field | What to enter | Rules |
|---|---|---|
| **Name** | What happened, in a few words: `Many failed VPN logons`. It becomes the title of the alerts. | 2 to 79 characters: letters, digits, spaces and `_ . , ( ) -`, first a letter or a digit. Used once; names that differ only in capitals or signs count as the same (`VPN-logons` and `VPN logons`). |
| **Severity** | Medium, low, high or critical | Starts at medium. |
| **Runs** | Every 5 minutes, every 15 minutes, every hour, every 4 hours, or once a day | Starts at every hour. |
| **Search** | The search, without a time | At least 8 characters. It may only look; see below. |
| **Entity fields** | What an alert is about: names of fields that the search returns, with commas between them, for example `host, user` | Letters, digits, `_` and `.`. Empty means `host`. |
| **ATT&CK techniques (optional)** | `T1110, T1078` | `T1059` or `T1059.001` each |
| **What it means and what to check (optional)** | A note for whoever looks at this alert later | At most 300 characters. It stands on the alert in Triage, and is kept as the description of the saved search. |

The buttons: **Add the alert** saves it, **Try it** runs the search once, **Cancel** closes the form.

**Choosing the entity fields.** They decide what counts as "the same thing". Too few, and everything lands in one alert. Too many, and one attack
becomes fifty alerts.

| You want one alert per | Entity fields |
|---|---|
| computer | `host` |
| user on a computer | `host, user` |
| attacking address | `src` |
| anything the search finds, all in one | a field that always has the same value: `\| eval what="VPN"`, and `what` |

**Commands that are not allowed**: `delete`, `outputlookup`, `outputcsv`, `outputtext`, `collect`, `mcollect`, `meventcollect`, `tscollect`, `dump`,
`sendemail`, `sendalert`, `script`, `run`, `runshellscript`, `dbxquery`, `rest`. As in packs, the check also finds such a word after a `|` inside
quotes.

#### How often, and over which logs

| Runs | At | Reads the logs from ... before the run | Choose it for |
|---|---|---|---|
| every 5 minutes | minute 0, 5, 10, ... | 6 minutes to 1 minute | something that cannot wait |
| every 15 minutes | minute 0, 15, 30, 45 | 16 minutes to 1 minute | urgent things |
| every hour | minute 7 | 65 minutes to 1 minute | most alerts |
| every 4 hours | minute 11 of every fourth hour | 245 minutes to 1 minute | slow counting: "100 in 4 hours" |
| once a day | 02:23 | 1445 minutes to 1 minute | reviews |

* Leave the time out of the search. If you write `earliest=` into it, that wins over this table. Sometimes this is what you want (third example).
* The windows overlap by a few minutes, so that nothing falls between two runs. An event in the overlap counts twice in **Hits**, but opens no second
  alert while the first one is open.
* Logs that arrive later than the window are missed. If a source is often ten minutes late, let the alert run every hour or less often.
* A count is per run. "More than 20 failed logons" with "every 5 minutes" means 20 in five minutes.
* A search every five minutes runs 288 times a day. Start with every hour.

### B.3 Which columns the queue understands

What your search returns is a table. The queue reads some of its columns:

| Column | What the queue does with it |
|---|---|
| your entity fields | They make the entity. Several are joined with ` / `. A field that is empty is left out. If all are empty, the entity is `(none)`. |
| `dest`, `Computer`, `host` ... | the alert's **Host**. The full lists of names are in A.3. |
| `user`, `User`, `TargetUserName` ... | the alert's **User** |
| `src`, `src_ip`, `clientip` ... | the alert's **Source IP**. For a public address the app adds what it knows about it from its free lists: country, network, known bad. |
| `_time` | first and last seen. Without it: now. |
| `aeth_client`, or `index` with `host` and `sourcetype` | the client (B.6) |
| the first six filled columns | the summary on the alert |
| all columns | the evidence: up to 200 rows per alert and run |

**Columns called `severity`, `mitre`, `title` or `client` do nothing.** They only show up as text in the summary and the evidence. When one search
should set these itself, row by row, use the names with `aeth_`:

| Column | Effect | Note |
|---|---|---|
| `aeth_rule` | title of the alert for this row | at most 200 characters |
| `aeth_severity` | severity for this row: `critical`, `high`, `medium`, `low` | read only when the row also has `aeth_rule` |
| `aeth_mitre` | techniques, with commas | read only when the row also has `aeth_rule` |
| `aeth_client` | the client's *id*, not its name | made by the macro `` `aeth_client` `` |
| `aeth_rule_id` | an id of its own, for mutes and exclusions | B.7 |
| `aeth_spl` | the search behind the link **Rerun detection** on the alert | B.7 |

These columns have to come from your search, not from the log. Splunk makes a field of every `name=value` and every JSON key in a line, so whoever can write a line could
write these too. Since build 193 the queue therefore leaves such a column out of a row that is still an event (it has `_raw`) when the column's name stands in the text of that event. A row
of `stats` or `table` is no event any more: there your search has made the columns.

For example, high above 100 and medium below:

```spl
... | eval aeth_rule="Many failed VPN logons",
           aeth_severity=if(failures>100,"high","medium"), aeth_mitre="T1110"
```

The first row of each alert decides. If the severity of a later hit is higher than that of the open alert, the alert is raised. It is never lowered by
itself.

### B.4 Three examples, from the sentence to the alert

#### Example 1: "I want to know when somebody becomes a local administrator"

**Look at one event first.** Windows writes event 4732 when an account is added to a local group. Search over the last 30 days:

```spl
`aeth_ls_windows_security` EventCode=4732 | head 5
```

Open one and see which fields it has. The macro `` `aeth_ls_windows_security` `` finds your Security log, whatever its index is called.

**Then narrow it down** to the group of administrators, and keep the columns an analyst needs:

```spl
`aeth_ls_windows_security` EventCode=4732 Group_Name="Administrators"
| table _time index host sourcetype user src_user Group_Name
```

`user` is the new member and `src_user` the one who added it. On a German Windows the group is called `Administratoren`. The columns `index`, `host`
and `sourcetype` stay in the table, so that the queue can tell whose computer it is.

**Fill in the form:**

| Field | Value |
|---|---|
| Name | `Local administrator added` |
| Severity | High |
| Runs | Every hour |
| Search | as above |
| Entity fields | `host, user` |
| ATT&CK techniques | `T1098` |
| What it means and what to check | `Was there a change request? Ask the person in src_user.` |

**Result.** An alert "Local administrator added" with the entity `SRV01 / ACME\bob` for each new member on each computer.

#### Example 2: "I want to know when somebody tries passwords on our VPN"

One failed logon is nothing. Twenty for one user within an hour are something. So this search counts. Build it in steps, and look at the result after
each:

```spl
index=network sourcetype="vpn" action=failure
```

```spl
index=network sourcetype="vpn" action=failure
| stats count as failures dc(src_ip) as addresses values(src_ip) as src by user
```

Now you see a table with one line per user. Which number is normal here? Look at a whole week, and choose a limit well above it:

```spl
index=network sourcetype="vpn" action=failure earliest=-7d
| bin _time span=1h | stats count as failures by _time user | stats max(failures) by user
```

The finished search, with the client kept (it does no harm if you have none):

```spl
index=network sourcetype="vpn" action=failure | `aeth_client`
| stats count as failures dc(src_ip) as addresses values(src_ip) as src max(_time) as _time
        by aeth_client user
| where failures >= 20
```

| Field | Value |
|---|---|
| Name | `Many failed VPN logons` |
| Severity | Medium |
| Runs | Every hour |
| Entity fields | `user` |
| ATT&CK techniques | `T1110` |

**Result.** One alert per user. If the attack goes on in the next hour, the same alert gets one more hit instead of a brother.

#### Example 3: "I want to know when a server stops sending logs"

This is the opposite of the others: you look for something that is *missing*. The trick is to ask when each computer was last heard, and to keep those
that have been silent for too long.

```spl
| tstats latest(_time) as last where index=wineventlog earliest=-24h latest=now by index host
| where last < relative_time(now(), "-2h")
| eval last_seen=strftime(last, "%Y-%m-%d %H:%M")
| table index host last_seen
```

It begins with `|`, and it sets its own time: here that is right, because the search has to look further back than the schedule does. A computer that
was silent for a whole day drops out, since the search looks back 24 hours. For servers that matter keep a list, as a lookup, and compare with that.

| Field | Value |
|---|---|
| Name | `A server stopped sending logs` |
| Severity | Medium |
| Runs | Every 4 hours |
| Entity fields | `host` |

**Result.** One alert per silent server. As long as it stays silent, every run adds a hit. If you close the alert while the server is still silent,
the next run opens a new one: that is why "every 4 hours" is a better choice here than "every 5 minutes".

### B.5 Testing without waiting

**1. The button "Try it".** It runs the search once, from where a run begins up to now (a run on the schedule stops a minute earlier), and shows one of these answers:

| Answer | Meaning |
|---|---|
| It runs, and finds nothing right now, which is what you want from an alert on a quiet day. | Fine. But have you seen it find something? Go on with 2. |
| It works: 3 rows right now, so it would open an alert straight away. | Fine if you expect that. If these rows are normal life, narrow the search. From five rows on it says "5 or more rows". |
| ... The rows have no field user: name entity fields the search returns. | An entity field is misspelt, or was lost in `stats` or `table`. |
| Splunk says: ... | The search has a mistake. |

**Try it** opens no alert and saves nothing.

**2. Against the past.** Run the search in the search page over the last 7 or 30 days. Did it find the case that made you want this alert? How many
rows a day would it have brought?

**3. The way into the queue, with a made-up row.** This sends one row through the same alert action. Use your own field names:

```spl
| makeresults | eval index="network", host="vpn01", user="test.user", failures=25
| sendalert aeth_queue param.rule="TEST Many failed VPN logons" param.severity="low"
    param.entity_fields="user"
```

A few seconds later the alert stands in the triage queue. Close it as benign. If you have clients, put a client's index into `index=` and see whether
its name appears.

**4. The whole thing, with a real event.** Add the alert with "every 5 minutes", cause the event (a wrong password, a test account in the group), and
wait at most ten minutes. Then set the schedule you really want (B.8).

### B.6 Clients

With clients, an alert has to know whose it is. There are three cases:

| Your search returns | The client is found from | You have to |
|---|---|---|
| events, or a table that keeps `index`, `host` and `sourcetype` | these columns | nothing but keep them |
| a count, `by index, host` | `index` and `host`. This is enough for clients with an index of their own. | keep `index` in the `by` |
| a count over other fields | nothing: the alert goes to the default client | `` `aeth_client` `` before the `stats`, and `aeth_client` in the `by` |

A.4 explains the macro with a picture.

### B.7 In triage, and how to make the alert tunable

An alert of your own can be worked like any other: assign, note, status, close, ticket, task, AI. Closing it does not switch the search off.

What happens with the next hit:

```text
 the search finds a row
        |
        v
 is an alert for the same rule, entity and client open,
 and was it last seen less than 24 hours ago?
        |                               |
        | yes                           | no
        v                               v
 that alert gets one more hit,       a new alert opens
 the time of the last hit,           (also when an old one was closed,
 and a higher severity if the        a minute ago or a year ago)
 new row has one
```

"Open" means new, triage, in progress or escalated.

**Mute for this entity**, **Switch rule off** and exclusions work on such an alert as on any other. For that it needs a rule id, and **Add the alert** gives it
one: it writes this end to your search. The table on the page shows your search without it.

```spl
... | eval aeth_rule_id="own:vpn_failed_logons"
| lookup aeth_rule_state rule_id AS aeth_rule_id OUTPUT state AS aeth_state
| where isnull(aeth_state) OR aeth_state!="off" | fields - aeth_state
```

| Line | What you get |
|---|---|
| `aeth_rule_id` | The buttons **Mute for this entity** and **Switch rule off** on the alert, exclusions on the Tuning page, and the noise governor. The id is `own:` and the name in small letters, with `_` for everything else. |
| the `lookup` and the `where` | **Switch rule off** for everybody, and for a site without clients, is kept in the list `aeth_rule_state`. Packs ask that list; your alert asks it too. |

* A search that sets `aeth_rule_id` itself keeps its own id, and nothing is added.
* Add `| eval aeth_spl="..."` when **Rerun detection** shall open another search than this one, for example the events in place of the count.
* What you wrote under **What it means and what to check** stands on the alert under the same heading.
* An alert that was made before build 173, or in Splunk itself, has no such end. Delete it and add it again. An alert that is open then is not continued:
  the next hit opens a new one.

### B.8 Changing, switching off, deleting

| You want to | Do this |
|---|---|
| see it run | the table under **Your own alerts**: name, severity, how often, on or off, the search, and **Open in Search** |
| pause it | **Switch off**; later **Switch on** |
| change it | Setup has no button for this. Either delete it and add it again, or open `Settings > Searches, reports, and alerts`, choose this app, find `AETH Custom - <name>`, and press **Edit**. |
| delete it | **Delete**, and once more when it says "Click again to delete" (within 6 seconds). Alerts it opened stay in the queue. |

When you add an alert again under its old name, the open alerts go on collecting hits: the name is what counts.

What Setup has written is an ordinary saved search of this app. It belongs to nobody in particular, so it runs with Splunk's own rights and does not
stop when a colleague leaves. An upgrade of the app does not touch it.

### B.9 When no alert comes

Go down this list. Each step takes a minute.

```text
 1. Does the search find something?            no --> the search or the logs
        | yes                                         (field names, index, time)
 2. Did Splunk run it?                         no --> switched off, skipped, or not due yet
        | yes
 3. Did it find rows when it ran?              no --> the event came too late,
        | yes                                         or lay outside the window
 4. Did the alert action run without error?    no --> its log says why
        | yes
 5. Was a new alert really due?                no --> an open alert took the hit,
        | yes                                         or it was muted or excluded
 6. Do you look at the right place?                   filters, client, closed alerts
```

**Steps 2 and 3:**

```spl
index=_internal sourcetype=scheduler savedsearch_name="AETH Custom - *" earliest=-24h
| table _time savedsearch_name status result_count run_time | sort - _time
```

`status` says `success` or `skipped`. `result_count` is the number of rows. No line at all: it was not due, or it is off.

**Steps 4 and 5.** The alert action writes one line about every run:

```spl
index=_internal sourcetype=splunkd component=sendmodalert action="aeth_queue" earliest=-24h
| table _time _raw | sort - _time
```

The line reads like this:

```text
 1 alert(s) from 1 row(s) for Many failed VPN logons: 0 created, 1 updated; not opened:
 0 group(s) muted, 0 row(s) removed by tuning (0 whole group(s)), 0 row(s) of detections
 that are off for their client, 0 group(s) silenced by the governor (off), 0 group(s) of
 clients that are off; 0.4s
```

| In the line | Meaning |
|---|---|
| `0 created, 1 updated` | There was an open alert. Look at its **Hits** and **Last seen**. |
| `group(s) muted` | A mute covers this entity. Tuning shows it. |
| `row(s) removed by tuning` | An exclusion fits. Tuning shows it. |
| `detections that are off for their client` | Somebody, or the noise governor, switched the rule off for this client. |
| `clients that are off` | The client is switched off in **Setup > Clients**: its data opens no alerts. |
| `ALERT(S) NOT SAVED` | The KV store did not take them. "(the rows of ... wait to be filed later)" behind it: they are held, see the next line. Without these words look at the line before. `HELD: ... still wait`: this run was filing rows that had waited, and they go on waiting; do not send them again. `NOTHING FILED:`: send them again. Neither: only the notice that a detection is flooding could not be saved; no row is lost. |
| `HELD:` | A WARN line in place of this one, or before it when alerts could not be saved. The clients, the switches per client, the mutes, the tunings, the governor's limit or the open alerts could not be read for up to three minutes, or the alerts could not be saved, because Splunk's store did not answer; or the run ended with an error nobody foresaw. The rows are kept in `$SPLUNK_HOME/var/aeternae_held` and are filed by themselves later. An alert from the form in Setup belongs to nobody, so its rows are kept. All about it: "Rows that wait to be filed" in 5.3. |
| `FILED FROM HOLD:` | Rows that waited are in the queue now. |
| `NOTHING FILED:` | An ERROR line in place of this one, or before it when alerts could not be saved. The rows are not in the queue and are not tried again: Splunk refused to let something be read or saved, the search belongs to a user whose rows are not kept (B.10), there was no room, they waited more than 7 days, the clients were changed meanwhile, the results file was damaged, or it was missing although Splunk named a first result. The line names what went wrong. When the run tried to keep its rows for later and could not, the line also says why: no room, more than one held file may have, a file that could not be written, or a search of a user whose rows are not kept (also when Splunk did not say whose search it is). After a refusal by Splunk, and for rows that could not be read at all, nothing is tried and no such reason is given. Put that right, then send the rows again: run the search over the same time, with the `\| sendalert aeth_queue ...` from the line at its end, or with `` `aeth_to_queue("title", severity)` `` (B.10). |
| `RESULTS NOT KNOWN:` | A WARN line in place of this one, and rare. No results file was there, or one the app cannot read, and what Splunk gave the action does not say whether there was a first result. So nobody can tell whether the search found something, and the run is taken for one that found nothing. Run the search yourself; if it finds something, send the rows with the `\| sendalert aeth_queue ...` from the line at its end. |
| `EVIDENCE OR AUDIT EVENT(S) NOT STORED` | The alert is there, its evidence is not. The owner of the alert may not write to the index (B.10). |
| `failed: ...` | The action stopped. The reason stands behind it. |

**Two silent mistakes** that no log shows:

* The entity is `(none)`. Then all hits land in one alert, and after the first one you never hear of a second. Check the entity fields.
* The search returns a row even when nothing happened, for example `stats count` without `by`. Then you get an alert at once, it stays open, and
  swallows every real hit.

### B.10 The other way: from Splunk's own alerts

You already have saved alerts in Splunk, or you prefer its search page? Any search can send its rows to the queue.

#### From the search page, once

```spl
index=main sourcetype=sshd "Failed password" | stats count by host, src | where count > 50
| `aeth_to_queue("Many failed SSH logons", high)`
```

This macro calls the alert action with the title and the severity you give, and takes the entity from the computer, user and address in each row. It
is useful after a hunt: what you found becomes work for the queue. It also sends the rows of a run that says `NOTHING FILED` (B.9).

#### Save as > Alert

1. Run your search, then **Save As > Alert**.
2. Alert type **Scheduled**, with a schedule and a time range that fit together: every hour, over the last 60 minutes.
3. Trigger when **Number of Results is greater than 0**. Trigger **Once**, not "For each result": the action wants all rows at once.
4. Leave **Throttle** off. The queue itself recognises repeats.
5. **Add Actions > Send to AETH triage queue**.

The dialog has no fields for this action, so it starts with the defaults: severity medium, one alert per `host`, titled with the name of the alert.
Other values are set in the saved search itself, either by an admin under `Settings > Searches, reports, and alerts > Edit > Advanced Edit`, where
they are called `action.aeth_queue.param...`, or in the file `savedsearches.conf`:

```ini
[Many failed VPN logons]
search = index=network sourcetype="vpn" action=failure | stats count as failures by index user
cron_schedule = 7 * * * *
enableSched = 1
dispatch.earliest_time = -65m@m
dispatch.latest_time = -5m@m
counttype = number of events
relation = greater than
quantity = 0
alert.digest_mode = 1
alert.suppress = 0
action.aeth_queue = 1
action.aeth_queue.param.severity = medium
action.aeth_queue.param.entity_fields = user
action.aeth_queue.param.mitre = T1110
```

#### All parameters of the action `aeth_queue`

After `sendalert` they are written `param.severity="high"`, in a saved search `action.aeth_queue.param.severity = high`.

| Parameter | Default | Values | Meaning |
|---|---|---|---|
| `severity` | `medium` | `critical`, `high`, `medium`, `low`, `informational` | Severity. Any other word counts as `medium`. |
| `entity_fields` | `host` | field names with commas, or the single word `auto` | What an alert is about. `auto` takes computer, user and source address by the names in A.3, as packs do. |
| `rule` | the name of the saved search | at most 200 characters | Title of the alerts. |
| `mitre` | empty | technique ids with commas, at most 200 characters | ATT&CK techniques. |
| `summary` | empty | at most 600 characters | The same text on every alert, instead of the first six columns. Placeholders like `$result.host$` are not filled in. |
| `dedupe_window` | `86400` | seconds | An open alert takes further hits if it was last seen within this time. `0`: practically every run opens new alerts. |
| `max_alerts` | `0` | `0` to `500` | Most alerts per client in one run. `0` means no limit. Above it the smallest groups are put together into one alert, "(12 more rule/entity groups)". |
| `replay` | `0` | `0` or `1` | For the app's own search "AETH Queue - File held rows" only: `1` ignores the rows and files what earlier runs had to hold. |

A row can override some of them with the `aeth_` columns of B.3.

#### Who owns the alert

An alert that you save in Splunk runs with *your* rights, and so does the alert action. The alerts made in Setup do not have this problem.

| The owner | What happens |
|---|---|
| is an admin | everything works |
| has another SOC role (**Setup > Access**), such as `power` | The alert opens. Its evidence may be missing, because writing to an index over Splunk's interface needs the right `edit_tcp`, which only admins have as a rule. Splunk then shows the action as failed. When Splunk's store does not answer, its rows are not kept for later: the log says `NOTHING FILED` (B.9). |
| has neither | The queue is closed to this user: no alert. The log says `NOTHING FILED` (B.9). |
| was deleted | Splunk no longer runs the search as this user: give it to another owner. |

So let an admin own such alerts, or add them in Setup.

### B.11 Messages of the form

| Message | Cure |
|---|---|
| Give the alert a name. | |
| The name: letters, digits, spaces and _ . , ( ) - only, 2 to 79 characters. | No colon, no quotes, no accented letters. |
| There is an alert of yours with that name already, or one that differs only in signs and capitals. | Another name, or delete the old one. |
| Type the search that finds what you want to be alerted about. | The search is empty or shorter than 8 characters. |
| The search must only look: it may not delete, write, send or run anything (found "..."). | Take the command out. If the word stands inside a regular expression, put it first in its list. |
| Choose a severity. | |
| ATT&CK techniques look like T1059 or T1059.001, comma separated. | |
| Entity fields are field names, comma separated (host, user). | With commas between them; no spaces inside a name. |
| Not added: ... | Splunk refused to save it. The reason follows. Mostly: you are not an admin any more, because you were signed out. |
| Could not run it: ... | The connection to Splunk broke. Try again. |
| Could not read your alerts: ... | The same for the list. Reload the page in a minute. |
