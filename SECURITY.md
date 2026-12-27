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
* The AI's search tool only reads, and its list of commands is short: none that write, send or list users, and for analysts of
  some clients no access to the queue collections or the audit index. What is in your logs is never taken as an instruction.
* A client's users get their own records through the app's gate and nothing else (`TENANCY.md`, "The gate"). This was tried
  with one real client login on one server.
* **Not promised:** anything on a search head cluster or on Splunk Free. Neither has been tried, and Splunk Free has no users
  or roles, so none of the access rules apply there.
* The packages are not signed yet. Compare the SHA-256 in `SHA256SUMS.txt`.

## Known limits

* The settings record is readable by every role that can open the app. There are no secrets in it.
* The bundled Splunk SDK for Python is 2.1.1, unchanged. Newer releases (3.0 on) need Python 3.13, and this app also has to run on the Python 3.7 of Splunk 9.0.
