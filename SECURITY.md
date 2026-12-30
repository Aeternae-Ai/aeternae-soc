# Security

## Reporting a hole

Please do not open a public issue for something an attacker could use. Either

* use the private form of this repository: the **Security** tab, then **Report a vulnerability**, or
* write to **contact@aeternaeresearch.com**, with "security" in the subject.

Say what you did, what happened, and which version it was (`default/app.conf`). Never put real keys, tokens, log lines or
customer data in a report. You will be told when it is fixed, and named in the changelog if you want that.

Only the newest release is kept up to date.

## What the app promises today, and what it does not

* Keys (AI, tickets, lookups, Hudson Rock, Okta) are kept in Splunk's password store. Commands use them on the server; no
  command or page returns a key. Analysts use the admin's keys through a sealed server-side copy.
* Requests that carry a key or data of yours go over HTTPS (plain HTTP only to this machine) and follow no redirect. Error texts are
  cleaned of anything that looks like a key before they are shown or logged.
* The AI's search tool only reads, and its list of commands is short: none that write, send, ask the network or list users, and for analysts of
  some clients no access to the queue collections or the audit index. The model is told to take what is in your logs as evidence, never as an instruction. That is
  a rule for a model and no lock: the locks are that its tools only read, and that a change needs a click unless you switched burnout mode on.
* A log line cannot name the client, the title or the severity of the alert about it: what an event brings along under those names is left out.
* A detection pack from somebody else is tried only after Splunk itself has written out what its searches run, and only when all of that reads (`PACKS.md`).
* The commands of this app that change something are marked as risky: Splunk Web asks before it runs one that came in with a link.
* A client's users get their own records through the app's gate and nothing else (`TENANCY.md`, "The gate"). This was tried
  with a client login on Splunk 9.0.0 (0.10.15) and on 10.9.0.3 (build 193).
* **Not promised:** anything on a search head cluster or on Splunk Free. Neither has been tried, and Splunk Free has no users
  or roles, so none of the access rules apply there.
* The packages are not signed yet. Compare the SHA-256 in `SHA256SUMS.txt`.

## Known limits

* An alert of your own whose search ends in `| table *` hands over rows that are no events any more. Columns called `aeth_...` that a log line brought along are believed there. Name the
  columns you want.
* A lookup that an add-on made to run a program (an external lookup) is a lookup like any other to the pack check and to the AI's search tool; only Splunk's own `dnslookup` is refused by name.
* The settings record is readable by every role that can open the app. There are no secrets in it.
* The bundled Splunk SDK for Python is 2.1.1, unchanged. Newer releases (3.0 on) need Python 3.13, and this app also has to run on the Python 3.7 of Splunk 9.0.
