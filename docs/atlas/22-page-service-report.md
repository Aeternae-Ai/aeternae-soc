[Contents](README.md) | [Back: Page: OSINT](21-page-osint.md) | [Next: Page: Telemetry](23-page-telemetry.md)

## Page: Service report

`aeternae_threat_hunting/default/data/ui/views/aeth_service.xml`, 9 searches.


### Alerts opened

*Line 25. One number. Time: the time chosen on the page*

**What it shows.** How many alerts were opened in the period you chose. Compare it with Alerts closed: when more are opened than closed, the queue grows.

**How it works.** Reads the whole queue (`aeth_my_alerts`). `addinfo` brings the chosen range, and `where` compares it with `created`. For All time the end is the text "+Infinity", which has to be handled by itself. Alerts that the backup's purge has deleted are missing, if you switched it on.

```spl
| `aeth_my_alerts` | addinfo | where created>=info_min_time AND (info_max_time="+Infinity" OR created<info_max_time) | stats count
```


### Alerts closed

*Line 26. One number. Time: the time chosen on the page*

**What it shows.** How many alerts were closed in the period, whenever they were opened. It should keep up with the alerts that were opened.

**How it works.** As the tile beside it, with `closed_at` in place of `created`, and only alerts that are closed now: one that was reopened does not count.

```spl
| `aeth_my_alerts` | addinfo | where closed_at>=info_min_time AND (info_max_time="+Infinity" OR closed_at<info_max_time) AND like(status,"closed%") | stats count
```


### Time to pick up

*Line 27. One number. Time: the time chosen on the page*

**What it shows.** How long does a new alert wait until somebody takes it or changes its status? It is the median, so a few forgotten alerts do not spoil it. A growing number means that the shift does not keep up.

**How it works.** The median of `ack_at-created` for alerts that were opened and picked up inside the period. The field exists from version 0.10.6 on; older alerts have none and are left out.

```spl
| `aeth_my_alerts` | addinfo | where created>=info_min_time AND ack_at>=created AND (info_max_time="+Infinity" OR ack_at<info_max_time) | eval m=(ack_at-created)/60 | stats median(m) as m count as n | eval m=case(isnull(m),"no data yet",m<120,round(m,0)." min",true(),round(m/60,1)." h") | fields m
```


### Time to close

*Line 28. One number. Time: the time chosen on the page*

**What it shows.** How long does it take from opening an alert to closing it? Median of the alerts closed in the period. Read it with the number of closed alerts: a few quick closes can make it look good.

**How it works.** The median of `closed_at-created` in hours, for alerts closed in the period. `closed_at>=created` leaves out records with a missing or impossible time.

```spl
| `aeth_my_alerts` | addinfo | where closed_at>=info_min_time AND (info_max_time="+Infinity" OR closed_at<info_max_time) AND like(status,"closed%") AND closed_at>=created | eval h=(closed_at-created)/3600 | stats median(h) as h count as n | eval h=if(isnull(h),"no data yet",round(h,1)." h") | fields h
```


### Open for more than a day

*Line 29. One number*

**What it shows.** How many alerts have been open for more than 24 hours, right now? Zero is the goal. It turns orange as soon as there is one; the table at the end of the page names them.

**How it works.** The queue, the four open states, `created` older than 86,400 seconds. It ignores the period of the page on purpose.

```spl
| `aeth_my_alerts` | search status IN ("new","triage","in_progress","escalated") | where created<now()-86400 | stats count
```


### Per client, in the period

*Line 35. Table. Time: the time chosen on the page*

**What it shows.** What did each client get: alerts, tickets, real findings, false alarms, and how fast? It is the table for a monthly report. A client with many false positives needs tuning; one with slow pick-up needs attention.

**How it works.** One pass over the queue. `eval` marks each alert as opened, closed or still open, each measured against the period from `addinfo`; then `stats` adds up the marks by client. An alert can count in several columns. True and false positives refer to alerts closed in the period, tickets and severity to alerts opened in it. Alerts without a client are listed as This site.

```spl
| `aeth_my_alerts` | addinfo | eval client=if(isnull(client) OR client="","This site",client), opened=if(created>=info_min_time AND (info_max_time="+Infinity" OR created<info_max_time),1,0), shut=if(like(status,"closed%") AND closed_at>=info_min_time AND (info_max_time="+Infinity" OR closed_at<info_max_time),1,0), still=if(status IN ("new","triage","in_progress","escalated"),1,0) | where opened=1 OR shut=1 OR still=1 | eval pick=if(opened=1 AND ack_at>=created AND (info_max_time="+Infinity" OR ack_at<info_max_time),(ack_at-created)/60,null()), close=if(shut=1 AND closed_at>=created,(closed_at-created)/3600,null()) | stats sum(opened) as "Opened" sum(shut) as "Closed" sum(eval(if(shut=1 AND status="closed_tp",1,0))) as "True positive" sum(eval(if(shut=1 AND status!="closed_tp",1,0))) as "False positive or benign" sum(eval(if(opened=1 AND isnotnull(ticket_id) AND ticket_id!="",1,0))) as "Ticketed" sum(eval(if(opened=1 AND (severity="critical" OR severity="high"),1,0))) as "Critical or high" sum(still) as "Open now" median(pick) as pick p90(pick) as pick90 median(close) as close by client | eval "Pick-up, median (min)"=round(pick,0), "Pick-up, 9 in 10 within (min)"=round(pick90,0), "Close, median (h)"=round(close,1) | rename client as Client | sort - Opened | table Client Opened Closed "True positive" "False positive or benign" Ticketed "Critical or high" "Open now" "Pick-up, median (min)" "Pick-up, 9 in 10 within (min)" "Close, median (h)"
```


### Opened and closed per day

*Line 44. Chart. Time: the time chosen on the page*

**What it shows.** Does the work keep up with what comes in? Both bars should be about equal over a week. Days with many more opened than closed are the ones that fill the queue.

**How it works.** An alert can give two marks, one for its opening and one for its closing. `mvappend` writes both into one field, `mvexpand` makes a row of each, and `_time` is set from the mark so that `timechart` can count per day.

```spl
| `aeth_my_alerts` | addinfo | eval when=mvappend(if(created>=info_min_time AND (info_max_time="+Infinity" OR created<info_max_time),"Opened|".created,null()), if(like(status,"closed%") AND closed_at>=info_min_time AND (info_max_time="+Infinity" OR closed_at<info_max_time),"Closed|".closed_at,null())) | mvexpand when | eval kind=mvindex(split(when,"|"),0), _time=tonumber(mvindex(split(when,"|"),1)) | timechart span=1d count by kind
```


### How alerts were closed, and whether the AI had looked at them

*Line 52. Chart. Time: the time chosen on the page*

**What it shows.** Were the alerts of the period real, false or benign, and how many had an AI verdict before? Many false positives call for tuning. The chart does not say whether the AI was right.

**How it works.** Alerts closed in the period, counted by the way they were closed and by whether `ai_verdict` is filled.

```spl
| `aeth_my_alerts` | addinfo | where like(status,"closed%") AND closed_at>=info_min_time AND (info_max_time="+Infinity" OR closed_at<info_max_time) | eval how=case(status="closed_tp","true positive",status="closed_fp","false positive",status="closed_benign","benign",true(),replace(status,"_"," ")), verdict=if(isnull(ai_verdict) OR ai_verdict="","no AI verdict","AI verdict") | chart count over how by verdict
```


### Handover: what the next shift inherits, right now

*Line 61. Table*

**What it shows.** What must the next shift know? Open alerts that are critical or high, escalated, or older than a day, with the reason why each is listed. Nothing in the table means a clean handover.

**How it works.** The queue now, without regard to the period. `mvappend` collects the reasons, and the second half of the `where` decides who gets in: "nobody owns it" is shown as a reason, but is not enough by itself. Sorted by severity, then the oldest first, 200 at most.

```spl
| `aeth_my_alerts` | search status IN ("new","triage","in_progress","escalated") | eval s=now()-created, Age=case(s<3600,floor(s/60)."m",s<86400,floor(s/3600)."h",true(),floor(s/86400)."d"), client=if(isnull(client) OR client="","This site",client), why=mvappend(if(severity="critical" OR severity="high","critical or high",null()), if(status="escalated","escalated, waiting",null()), if(isnull(owner) OR owner="","nobody owns it",null()), if(now()-created>86400,"open more than a day",null())) | where isnotnull(why) AND (severity="critical" OR severity="high" OR status="escalated" OR now()-created>86400) | eval why=mvjoin(why,"; "), sev=case(severity="critical",4,severity="high",3,severity="medium",2,true(),1) | eval owner=if(isnull(owner) OR owner="","-",owner), status=replace(status,"_"," ") | sort - sev - s | head 200 | rename alert_id as Alert severity as Severity client as Client rule as Rule entity as Entity status as Status owner as Owner ticket_id as Ticket why as "Why it is here" | table Alert Severity Client Rule Entity Status Owner Age Ticket "Why it is here"
```

---

[Contents](README.md) | [Back: Page: OSINT](21-page-osint.md) | [Next: Page: Telemetry](23-page-telemetry.md)

Aeternae SOC Community Edition, version 0.11.0 build 175. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
