# Ticket systems

Aeternae SOC, by Aeternae Research. AETERNAE is a service mark of Ashley Perez and Joshua Ragland (USPTO application
serial no. 99917733). The name, logo and attribution stay in every copy: BRANDING.md, LICENSING.md.

Where "Escalate to ticket" sends an alert is chosen under Setup > Tickets. You can change it whenever you like: a
ticket that is already open keeps following the system that opened it.

## 1. What ships

| System | How | Opens | Adds a note on close | Reads status | Run against the real thing |
|---|---|---|---|---|---|
| Local | built in | yes (inside Splunk) | yes | yes | yes |
| Jira (Software, Service Management) | built in | yes | yes | yes | yes, Jira Cloud |
| Email | built in, Splunk's mail settings | yes | yes | no | yes |
| Webhook | built in | yes | yes | no | yes |
| ServiceNow | description | yes | yes | yes | no |
| Zendesk | description | yes | yes | yes | no |
| Freshservice | description | yes | yes | yes (a number) | no |
| SolarWinds Service Desk | description | yes | yes | yes | no |
| Request Tracker (RT) | description | yes | yes | yes | no |
| osTicket | description | yes | no (its API cannot) | no | no |
| PagerDuty | description | yes (pages on-call) | no | no | no |
| GitHub Issues | description | yes | yes | yes | no |
| GitLab Issues | description | yes | yes | yes | no |

"Description" means the system is not code. It is a few lines of JSON in
`aeternae_threat_hunting/appserver/static/aeth_ticket_systems.json`, carried out by one piece of code
(`GenericProvider` in `bin/aeth_ticket.py`). Those descriptions follow each vendor's published API. The author has no
account on those systems, so they are tested against stand-ins that answer what the API documents say
(`tests/test_ticket_systems.py`), not against the real services. **After saving one, press "Check the connection".**
If a field name is wrong for your instance, correct the description (section 3); no code changes.

## 2. Adding a system

Setup > Tickets > "Add another ticket system": paste a JSON list of descriptions and save. They appear in the Ticket
system list at once. A description with the id of a shipped one replaces it. They are kept in the settings record
`aeth_settings/ticket_systems`, which only an admin can write.

## 3. The format

```json
{
  "id": "mydesk",
  "label": "My desk",
  "note": "Shown under the fields in Setup.",
  "fields": [
    {"k": "url",   "label": "Address", "placeholder": "https://desk.example.com", "required": true},
    {"k": "queue", "label": "Queue",   "default": "Security"}
  ],
  "secret": "API token",
  "auth": {"type": "bearer"},
  "headers": {"Accept": "application/json"},
  "priority": {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"},
  "create":  {"method": "POST", "url": "{url}/api/tickets",
              "body": {"title": "{summary}", "text": "{description}", "queue": "{queue}", "prio": "{priority}"},
              "id": "ticket.number", "ref": "ticket.id", "link": "{url}/tickets/{id}"},
  "comment": {"method": "POST", "url": "{url}/api/tickets/{ref}/notes", "body": {"text": "{text}"}},
  "status":  {"method": "GET",  "url": "{url}/api/tickets/{ref}", "value": "ticket.state"},
  "test":    {"method": "GET",  "url": "{url}/api/me"}
}
```

| Part | Meaning |
|---|---|
| `id` | lower-case letters, digits and `_`. Not `local`, `jira`, `webhook`, `email`. |
| `fields` | what Setup asks for. One must be `url`. They are saved as `sys_<id>_<k>` in the ticketing settings. |
| `secret` | what the secret is called in Setup ("API token", "Password"). It goes to Splunk's credential store, never into the settings. Leave it out when the system needs none. |
| `auth` | `{"type": "bearer"}`; `{"type": "basic", "user": "{user}"}` (the secret is the password; `"password": "X"` and `"user": "{secret}"` for systems that want the key as the user name); `{"type": "header", "name": "X-API-Key"}` (add `"value": "Token {secret}"` when the header needs a prefix); `{"type": "none"}`. |
| `headers` | extra fixed headers. `Authorization`, `Host`, `Content-Type` and `Content-Length` cannot be set here. |
| `priority` | what `{priority}` becomes for each severity. A number stays a number. |
| `create` | required. `id`: where the answer carries the ticket number (a dotted path, `result.number`; `$text` when the answer is just the number). `ref`: the id later requests need, when it is not the number. `link`: the page of the ticket, or `link_from`: where the answer carries it. |
| `comment`, `status`, `test` | optional. Without `comment` nothing is sent when an alert is closed; without `status` the ticket reads "open"; without `test` the Check button only checks that the settings are filled in. |

Placeholders: every field (`{url}`, `{queue}`), `{secret}`, and per request `{summary}`, `{description}`, `{severity}`,
`{priority}`, `{alert_id}`, `{text}` (the note), `{id}`, `{ref}`.

## 4. What a description cannot do

* Run code. It is read as data; there is no expression language.
* Send the secret somewhere else. Every address must start with `{url}/`, the address you typed in Setup, and it must be
  `https://`. A redirect is never followed.
* Be steered by the other system. A ticket number that came back from it is percent-encoded before it goes into the
  next address, so it cannot change where that request goes.
* Reuse a token for a new address. The token is paired with the system and its address when it is saved; change the
  address and nothing is sent until the token is typed again.
