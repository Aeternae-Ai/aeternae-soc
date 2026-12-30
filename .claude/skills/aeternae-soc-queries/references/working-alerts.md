# Working an alert, making it stay away, healthy numbers

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

### 4.4 Working one alert

Open **Triage queue**. The list is on the left, the alert you picked on the right. Keys: `j` next, `k` previous, `a` assigns it to you.

1. **Press "Assign to me".** So nobody does it twice, and burnout mode keeps its hands off.
2. **Read the title and the summary.** What did the rule see, on which host, by which user?
3. **Open "Evidence".** It shows the log lines behind the alert: up to 200 from each run that added to it.
4. **Read "Detection"** below: what the rule looks for, and **Known false positives**. Very often your answer stands there.
5. **Press "Investigate ..."** with the host or the user. One page shows everything around it: programs, sign-ins, connections, other alerts.
6. **Ask the person.** "Did you install this on Tuesday at ten?" ends more alerts than any tool.
7. **Decide**, and write one sentence why.

| Your finding | Button | What to write |
|---|---|---|
| It was an attack or against the rules | **Close: true positive**, after you did something about it. Before that **Escalate to ticket** | What was done |
| The rule was wrong | **Close: false positive** | Why it matched |
| It was real and allowed | **Close: benign** | Who or what it was |
| You do not know | Leave it open, write a note, **Create task**, or ask the AI | What you looked at so far |

A reason is required, three letters at least. It is saved as a note, and in the audit trail. **Reopen** brings a closed alert back.
Several alerts of one kind: tick them, **Close ticked**, one reason for all.

**When it is real.** Do not switch the computer off. Take it off the network, change the passwords of the accounts that were used on it from another machine, and call the person on your checklist.


### 4.5 Making an alert stay away

From the narrow tool to the broad one. Take the narrowest that works:

| Tool | Where | What it does | Ends |
|---|---|---|---|
| **Exclusion** | Detect > Tuning, **Add exclusion** | The detection leaves out rows where one or two fields have a certain value, for example program = your backup program and user = its account | Never. **Undo** |
| **Mute for this entity** | On the alert | This detection is silent for this one host, user or address | After 30 days by itself. **Unmute** on Tuning |
| **Switch rule off** | On the alert | This detection opens no alerts any more | Never. **Switch back on** on Tuning |
| **Switch off** a log source | Setup > Data | All detections on this kind of log are silent | Never. **Switch on** |

Which one, by an example. "Suspicious scheduled task" fires each night at 2:00 on the server FILE01, because of the backup.

* Good: an exclusion with the field `Image` and the value `*\backup.exe`, and the field `User` with the backup's account. An attacker who makes a task on FILE01 still sets it off.
* Weaker: mute it for FILE01. For 30 days no scheduled task on that server is seen.
* Bad: switch the rule off. Nowhere is a scheduled task seen any more.

**Filling in "Add an exclusion":**

| Field | What to enter |
|---|---|
| **Rule id** | It stands under **Detect > Detections** when you click the rule. The Optimizer fills it in when you come from there |
| **Field**, **Value (\* matches anything)** | A field name exactly as in the evidence, and its value. `*` stands for any text |
| **Second field**, **Value of the second field** | Optional, but take it: two conditions are much safer than one |
| **Why this is harmless** | For the colleague who reads it next year |

The values need at least 8 characters that are not `*`, so that nobody excludes everything by mistake. After a day look at the card: "Removed 14 result rows so far" shows that it works; 0 means that a name or a value is written wrongly.

The AI can do the first draft: open the box on the alert, tick "selected alert", ask "is this harmless here, and what exclusion would you propose?". It shows a card; nothing changes until you press **Do it**.


### 4.7 What a healthy system looks like

Print this and fill in the last column after a week.

| Where | Number | Healthy | Yours |
|---|---|---|---|
| Engine health | **Detection searches** | 509, or 516 with the Common Information Model add-on, plus the searches of the packs you installed (Okta 4, Panther 12) | |
| Engine health | **Runs**, 24 hours | 24 for each of these searches: about 12,200, and 380 more with the two packs of the first run | |
| Engine health | **Failed or skipped runs** | 0. A few after a restart are normal | |
| Engine health | **Longest run** | Under 120 seconds; above it turns orange | |
| Engine health | **Queue errors** | 0 | |
| Engine health | **Runs held / filed later** | 0 / 0. After an outage of Splunk's store the second number follows the first (5.3) | |
| Engine health | **Too noisy** | 12. These are parked, nothing to do | |
| Engine health | **Never tried on real logs** | About 5,300. Nobody has measured on your Splunk; it only means: expect to tune | |
| Engine health | **Threat lists** | Six lines, all "ok" | |
| Detections | Live / waiting for data / waiting for the add-on / parked | 5,344 / 1,660 / 129 / 637 before you change anything | |
| Command center | **Telemetry heartbeat** | "live" for each log you collect | |
| Command center | **Unassigned** | Goes to 0 each day | |
| Optimizer | **Logs a day** | Below 70 percent of the licence | |
| Optimizer | **Searches at once** | Below 60 percent of the places, none skipped | |
| Triage | New alerts a day, small site, after a week | 0 to 10 | |
| Telemetry | **Do the important Windows logs arrive?** | "collecting" on all you switched on | |
