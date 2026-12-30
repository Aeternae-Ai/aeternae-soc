[Contents](README.md) | [Back: 3. Setup, section by section](05-setup-section-by-section.md) | [Next: 5. When something does not work](07-when-something-does-not-work.md)

## 4. The first day and the first week


### 4.1 What to expect

* **The first alerts are mostly your own software.** Backup programs, remote support tools, update services and administrators do things that attackers do as well. Nobody could tell them apart for you in advance.
* **The first two or three days are the loudest.** Each decision you make now saves you the same alert for the rest of the year.
* **Quiet can mean two things:** all is well, or nothing is being read. Engine health tells you which.

Plan an hour on the first day, half an hour on each day of the first week, then ten minutes a day.


### 4.2 Where to look, in this order

```text
  1 Engine health      did every search run?               no --> part 5 first
        |
  2 Setup > Data       does every machine still send?      no --> forwarder, part 5
        |
  3 Command center     critical and high?                  yes -> these first
        |
  4 Triage queue       one alert after the other           close, mute, exclude, escalate
        |
  5 Tuning             what did I silence this week, and is it still right?
        |
  6 Optimizer          once a week: what floods this Splunk?
```


### 4.3 Day by day

| Day | Do | Time |
|---|---|---|
| **1, morning** | Install (part 2). Finish setup. Access: who works the queue | 1 hour |
| **1, one to two hours later** | Engine health: all runs good? Triage: sort by severity, open the first five alerts and read them. Close only what you are sure of | 30 minutes |
| **2** | Command center, **Rules firing most (7 days)**. Take the first three rules. For each decide: exclude, mute or switch off (4.5) | 30 minutes |
| **3** | The same again. Setup > Data: look at the column **Fields**; press **Map** where it is offered | 30 minutes |
| **4** | Connect the next machines, two or three | 30 minutes |
| **5** | Optimizer: **Check now**. Switch off what is marked **Safe** and you do not need | 20 minutes |
| **6** | Setup > Tickets, if you want one. Escalate one harmless alert as a trial | 20 minutes |
| **7** | Tuning: read the whole list once. Would you still sign each line? Then print the numbers of 4.7 and compare | 30 minutes |
| **Then, each day** | Engine health, then Triage | 10 minutes |
| **Each week** | Optimizer, Tuning, a look at Service report | 15 minutes |
| **Each month** | Copy the backup folder elsewhere. Look for a new version. Test one detection (4.8) | 20 minutes |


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


### 4.6 The Optimizer

**Detect > Optimizer** finds what floods the Splunk. **Check now** takes about a minute. It only measures, as long as the Optimizer does not stand on **Fix the safe ones**: then it also makes the fixes it marks as safe.

| Part of a card | Meaning |
|---|---|
| The number on the left | What it costs: a day, an hour, share of all logs |
| **You lose**, **You keep** | What you no longer see, and what you still see |
| **Safe** | May go without a second thought. One press switches it off |
| "This one is not marked safe. Read "You lose" first." | Read it, then **Yes, do it** or **No** |
| **Leave it** | It may stay; it moves to "Left alone" |
| **Undo** | Puts the old setting back |
| **Show the lines for a forwarder** | The log comes from another machine and has to be thinned out there: copy the lines into its `inputs.conf` |

A normal finding on the first day: Splunk logs its own programs. These filters are marked safe. Only an admin can press; the SOC roles can read the page.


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


### 4.8 A fire drill

An alarm you never tried is a hope. Once a month, on your own machine, with your colleagues knowing:

1. Open a PowerShell window and type `whoami /all`, then `net user testalarm Str0ng-Pass-Once! /add` and `net user testalarm /delete` as administrator.
2. Note the time. Search after ten minutes: `index=wineventlog (EventCode=4688 OR EventCode=1) testalarm`. The commands must be there.
3. After about 75 minutes look at Triage. A new local account and the discovery command are things several detections look for.
4. If step 2 shows nothing, the log does not arrive: part 5, second row. If step 2 is good and step 3 stays empty, look at the detections' state under **Detect > Detections**.
5. Close the alerts as benign, "fire drill".

---

[Contents](README.md) | [Back: 3. Setup, section by section](05-setup-section-by-section.md) | [Next: 5. When something does not work](07-when-something-does-not-work.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
