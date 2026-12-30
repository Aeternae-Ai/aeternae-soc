# Setup: tickets and e-mail

From the Aeternae SOC manual, version 0.11.0 build 192. Section numbers are the book's.

### 3.7 Tickets

**What it is for.** The button **Escalate to ticket** on an alert sends it to the people who fix things.
**When you need it.** When these people work with a ticket system or a mailbox. Alone, the shipped "Local" is enough: the ticket stays inside Splunk.

#### The fields

| Field | Shown for | What to enter | Default |
|---|---|---|---|
| **Ticket system** | all | Local, Jira, Email, Webhook, and nine more. Switch whenever you like: an open ticket stays with the system that opened it | Local (inside Splunk) |
| **Also email escalations and closures to** | all | Up to 20 addresses, separated by commas. Needed for Email | empty |
| **Jira URL**, **Jira project key**, **Jira sign-in**, **Jira account email**, **Jira issue type**, **Jira labels**, **Send severity as Jira priority**, **Close the Jira ticket when its alert is closed** | Jira | See below | |
| **Webhook URL** | Webhook | The address that takes the ticket. Kept with the keys, not shown again | empty |
| **API token** (the name changes with the system) | all that need one | The secret. Empty keeps the saved one | |
| **Splunk Web address** | all | How your colleagues reach this Splunk, for the link in the ticket. The page fills in the address you use right now. `http://127.0.0.1:8000` helps nobody else: type the name | the address of this page |
| **Save ticketing** | | Stores the settings (`aeth_settings`, record `ticketing`) and the token | |
| **Check the connection** | Jira and the described systems | Signs in with what is **saved**. With another system chosen and not saved yet it says "Save the ticket settings first" | |

#### What a ticket contains

* The rule, severity, host, user, address, first and last time, number of hits, and a link back to the alert.
* The detection's search and the time window to run it over.
* Up to eight of the matching log lines, as logged. Think about who may read them.
* Other open alerts on the same host or user, notes, and the AI's verdict if there is one.

#### Tokens and addresses belong together

A token is saved for one system and one address. Change the address, and the page asks for the token again: "The destination changed: type its token again. A saved token is
never sent to a new address." When a save stops halfway, nothing is sent until you save again. All addresses must begin with `https://`; for a webhook `http://` is allowed to this server itself.

#### Local

Nothing to set. A ticket has a number like `TKT-261224-1A2B3C` and closes with its alert.

#### Jira

**On the Jira side**

1. A project for security, or none yet: **Check the connection** makes one when the key does not exist, if the account is a Jira administrator.
2. An account for the app. It needs in this project: browse, create issues, add comments, move issues ("transition").
3. Jira Cloud: sign in as this account, Atlassian account settings > Security > **API tokens** > Create. Data Center: profile > **Personal Access Tokens**.

| Field | What to enter |
|---|---|
| **Jira URL** | `https://yourcompany.atlassian.net`, or the address of your Data Center |
| **Jira project key** | The short name in front of every issue number, for example `SOC`. 2 to 10 letters, digits or `_`, beginning with a letter |
| **Jira sign-in** | "Cloud: email + API token" or "Data Center: personal access token" |
| **Jira account email** | The address of the account. Cloud only |
| **Jira issue type** | `Task` when empty. The check changes it to one that exists |
| **Jira labels** | Optional, separated by commas, for example `soc`. Empty: no labels |
| **Send severity as Jira priority** | Yes only if the project has the field Priority. Critical becomes Highest, the others keep their name |
| **Close the Jira ticket when its alert is closed** | Yes: adds a comment and moves the issue to a finished status. No: comment only |

**Check the connection** is written for Jira Cloud. With Data Center make the project yourself, and test with one real escalation.

| Message | What to do |
|---|---|
| "Signed in as ... Space SOC exists (...). Issue types: ... Tickets will be created as "Task"." | Good. |
| "Jira refused to sign in (check the account email and the API token) (HTTP 401)" | Email and token must be of the same account. A token has an end date. |
| "Jira did not create space SOC (the account must be a Jira admin)..." | Make the project by hand, then check again. |
| "Jira refused to create the issue (HTTP 400): ..." | Jira names the field. Often the issue type or a field your project demands. |
| "the comment was added, but Jira offers no step from ... to a finished status; close ... in Jira" | The project's workflow has no direct way to "done". Close it there, or add such a step. |
| "the comment was added, but Jira wants ... filled in first" | The same, with a field only a person can fill. |

#### Email

Uses Splunk's own mail settings: see 3.8. Fill in **Also email escalations and closures to**. A small local ticket keeps track of it. The status does not come back.

#### Webhook

The app posts JSON to your address. Your side has to accept this shape:

```text
when you escalate                              when the alert is closed
{ "event": "create",                           { "event": "comment",
  "ticket_id": "TKT-261224-1A2B3C",              "ticket_id": "...",
  "summary": "[HIGH] rule on host (AETH-...)",   "text": "Alert closed as benign: ..." }
  "description": "the whole text",
  "alert": { "alert_id", "rule", "severity",
             "entity", "host", "user",
             "src", "mitre", "hits" } }
```

If the answer is JSON with `key`, `number` or `id`, that becomes the ticket number, and `url` becomes the link. **Bearer token (optional)** is sent as the header
`Authorization: Bearer ...`. A chat channel's own webhook usually wants another shape: put an automation of that chat product in between that takes these fields.

#### The nine described systems

They follow what each maker publishes about its interface and have not been run against the real thing by the author. So press **Check the connection**, then escalate one harmless alert and look at it there.

| System | Make on the other side | Rights | Fields here | Secret |
|---|---|---|---|---|
| **ServiceNow** | A user for the app | Role `itil`, or the right to create records in the table | **Instance address** `https://yourinstance.service-now.com`, **User name**, **Table** (`incident`) | Password of that user |
| **Zendesk** | Admin Center > Apps and integrations > Zendesk API: an API token | An agent | **Zendesk address**, **Agent email** | API token |
| **Freshservice** | Take the API key from the agent's profile page | An agent who may create tickets | **Freshservice address**, **Requester email** | API key |
| **SolarWinds Service Desk** | Setup > Users, open the user, Actions > Generate JSON Web Token | An administrator makes it | **API address** (`https://api.samanage.com`, in the EU `https://apieu.samanage.com`), **Requester email** | JSON web token |
| **Request Tracker (RT)** | Logged in as > Settings > Auth Tokens. RT 5, or RT 4.4 with the REST2 extension | May create tickets in the queue | **RT address**, **Queue** (`General`), **Requestor email** (optional) | Auth token |
| **osTicket** | Admin Panel > Manage > API Keys, for the address of this Splunk server | "Can Create Tickets" ticked | **osTicket address**, **Opened in the name of** (`Aeternae SOC`), **Opened from email address** | API key |
| **PagerDuty** | Open the service > Integrations > add "Events API v2" | None more | **Events address** (`https://events.pagerduty.com`), **Shown as source** (`Aeternae SOC`) | Integration key |
| **GitHub Issues** | A fine-grained token for one repository | Issues: read and write | **API address** (`https://api.github.com`), **Owner or organisation**, **Repository** | Token |
| **GitLab Issues** | A project or personal access token | Scope `api` | **GitLab address** (`https://gitlab.com`), **Project id or path** | Access token |

Take a **private** repository for GitHub or GitLab: the ticket holds log lines.

| System | When the alert is closed | Status read back |
|---|---|---|
| ServiceNow, Zendesk, Freshservice, SolarWinds, Request Tracker, GitHub, GitLab | A note is added. You close the ticket there | Yes. Freshservice gives a number: 2 open, 3 pending, 4 resolved, 5 closed |
| osTicket | Nothing: its interface cannot add notes | No |
| PagerDuty | Nothing | No |

| Message | What to do |
|---|---|
| "ServiceNow answered: the address and the sign-in work" | Good. Now one real escalation. |
| "PagerDuty has no test request: the settings are filled in; the first escalation will show whether they work" | Also said for osTicket. Escalate one alert. PagerDuty calls whoever is on duty: tell them. |
| "Zendesk needs: Agent email." | A field is empty. |
| "The address of ... must start with https://." | Write it with `https://`. |
| "... refused to sign in (HTTP 401): ..." | Wrong user or secret. |
| "... refused to open the ticket (HTTP 403): ..." | The account may sign in but not create. |
| "...: no API token is saved. Save it on the Setup page" | Type it and save. |

#### Add another ticket system

Under this fold you paste your own descriptions as a JSON list and press **Save my ticket systems**. They join the list at once. A description says which fields to ask for, how to sign in and which
request opens a ticket; the format with an example is in `TICKETS.md`. A description with the `id` of a shipped one replaces it. Stored in `aeth_settings`, record `ticket_systems`.

| Message | What to do |
|---|---|
| "That is not valid JSON: ..." | A comma or a quote is missing; the message says where. |
| "Paste a JSON list: [ { ... }, { ... } ]." | Put square brackets around it. |
| "Not saved. mydesk: create needs a method (GET, POST, PUT, PATCH) and a url that starts with {url}/" | Every request must begin with the address you type in Setup. |
| "The saved list of ticket systems is damaged and cannot be used (...). Correct the text in the box and press Save my ticket systems, ..." | The app does not take a damaged list for "none", or the next save would drop the settings of your systems. Correct the text in the box and press **Save my ticket systems**; or empty the box and press it, to have none of your own. |
| "Not saved: your saved list of ticket systems is damaged, and a save now would drop what is saved for them. ..." | Said by **Save ticketing**. The same cure. |

#### General ticket messages

| Message on the alert | What to do |
|---|---|
| "Ticket created, but the email failed: ..." | The ticket is there. See 3.8. |
| "this alert already has ticket ..." | One alert, one ticket. |
| "a ticket is being created for this alert right now; try again in a minute" | Somebody else pressed it, or the last try broke off. Wait two minutes. |
| "the ticket destination was changed and its token was not saved with it..." | Setup > Tickets, type the token, save. |
| "cannot reach ...: ..." | Name, firewall or certificate. The Splunk server must reach the address on port 443. |
| "The alert is closed. Its ticket ... is not: ..." | Close the ticket by hand. |

**For a small site:** Local for one person. Email for two to five. A real ticket system only if you have one already.

**How to check:** close nothing real. Take a low alert, **Escalate to ticket**, look at the ticket, then close the alert as benign and look at the ticket again.


### 3.8 E-mail

The app has no mail settings of its own. It uses Splunk's: **Settings > Server settings > Email settings**.

| Splunk's field | What to enter |
|---|---|
| Mail host | Your mail server with its port, for example `smtp.example.com:587` |
| Email security | TLS for port 587, SSL for port 465 |
| Username, password | A mailbox the app may send from. Many providers want a special password for programs |
| Link hostname | The name under which your colleagues reach this Splunk |
| Send emails as | The sender. It must be allowed for that mailbox |

**Try it without the app:** `| makeresults | eval test="hello" | sendemail to="you@example.com" subject="Test" sendresults=true`. If this fails, the app's mail fails too.

| Message | What to do |
|---|---|
| "no email address is set: fill in "Also email escalations and closures to" under Setup > Tickets" | Fill it in. |
| "not an email address: ..." | Correct the list. |
| "too many email addresses: configure at most 20 recipients" | Use a distribution list. |
| "Splunk could not send the email (check Settings > Server settings > Email settings): ..." | The rest is the mail server's answer. |

The app sends mail for tickets only. It does not send a mail for each new alert. If you want to be told about critical alerts, use an alert of your own that mails (Splunk's alert action "Send email"), or
the link **Notify me** in the top bar: while a page of the app is open, the browser shows a notice for each new critical alert. Browsers allow that only over https or on the server itself.
