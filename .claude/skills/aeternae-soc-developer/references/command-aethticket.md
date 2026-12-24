# Command aethticket

From the Aeternae SOC manual, version 0.11.0 build 175. Section numbers are the book's.

### 3.4 `aethticket`: open, comment, close and refresh tickets

**Encoding**

```text
+------------+---------------------+----------------------+--------------------------------+
| aethticket | action=             | alert_id=            | text=                          |
| mnemonic   | required            | default ""           | default ""                     |
+------------+---------------------+----------------------+--------------------------------+
|            | create comment      | AETH-yymmdd-XXXXXXXX | <text>; the first 6000         |
|            | close sync setup    |                      | characters are sent            |
+------------+---------------------+----------------------+--------------------------------+
```

**Opcodes**

| Opcode | Operands used | Does |
|---|---|---|
| `create` | `alert_id` | opens a ticket for the alert, with its evidence, and moves the alert to `escalated`. An alert that has a ticket already is answered with that ticket |
| `comment` | `alert_id`, `text` | adds a comment to the alert's ticket |
| `close` | `alert_id`, `text` | adds the comment and finishes the ticket. Only for an alert whose status begins with `closed` |
| `sync` | `alert_id` | reads the ticket's status back onto the alert |
| `setup` | `text` (name of a new Jira space) | admin: Jira: checks the sign-in and creates the space if it is missing. Described system: runs its `test` request |

**Operands**

| Operand | Type | Default | Limit and meaning |
|---|---|---|---|
| `action` | word | none | the opcode |
| `alert_id` | text | `""` | the alert. Every opcode but `setup` needs it |
| `text` | text | `""` | `comment`, `close`: the comment. `setup`: the name of a new space, at most 80 characters, else `Aeternae SOC` |

**Privilege.** CLIENT needs `tickets`. The alert must belong to a client of the caller; if not, it is reported as not found. `setup` needs the
capability `admin_all_objects`.

**Operation**

```text
create:
    alert = read by alert_id, then again by _key; check may_work()
    if alert.ticket_id: return that ticket, ok = 1
    if alert.ticket_pending is younger than 120 s: error
    alert.ticket_pending = now; write
    evidence = the detection's search, 8 evidence events, 8 open alerts of the same client
    cfg.jira_project = the client's own project, when its record names one (Jira only)
    t = provider.create(alert, summary, description)  # and e-mail when email_to is set
    read the alert again; write ticket_* and status = "escalated"; remove ticket_pending
    add a note of kind "ticket"; audit ticket_create
    on any error: take ticket_pending back, raise
comment | close:
    provider = the system that opened the ticket, not today's setting
    provider.comment() | provider.close(); write ticket_status if it changed; audit
sync:
    write provider.status() if it changed; audit ticket_sync
```

| Provider | Class | Requests |
|---|---|---|
| `local` | `LocalProvider` | none: a record in `aeth_tickets` |
| `email` | `EmailProvider` | a local record, and a mail through Splunk's `sendemail` |
| `jira` | `JiraProvider` | `/rest/api/2/issue`, `.../comment`, `.../transitions`; `setup`: `/rest/api/3/myself`, `/rest/api/3/project` |
| `webhook` | `WebhookProvider` | `POST` of `{event, ticket_id, ...}` to the saved address |
| any other id | `GenericProvider` | the requests of its description, section 4.13 |

**State changed.** `aeth_alerts`, `aeth_notes`, `aeth_tickets` (local and e-mail), `aeth_settings/ticketing` (only `setup`, when Jira names another
issue type), the audit trail (`ticket_create`, `ticket_comment`, `ticket_close`, `ticket_sync`, `ticket_setup`). Network: the ticket system.
Redirects are never followed, because the request carries the credential.

**Result.** One row.

| Field | Meaning |
|---|---|
| `ok`, `error` | `1`, or `0` with the reason |
| `ticket_id`, `ticket_url`, `ticket_system`, `ticket_status` | the ticket |
| `email` | empty, `sent to ...` or `failed: ...` |
| `project`, `project_from`, `ticket_project` | Jira: the project, and whether it is the `client`'s or the `site`'s |
| `space`, `created`, `account`, `issue_types`, `issue_type`, `space_url` | `setup` with Jira |
| `label`, `checked`, `note` | `setup` with a described system |

**Exceptions**

| Message | Cause |
|---|---|
| `alert <id> not found` | no such alert, or it belongs to a client the caller does not work |
| `client users may not open or update tickets here (Setup > Access)` | CLIENT without `tickets` |
| `you are not assigned to a client: ask your Splunk admin (Setup > Access)` | the ticket system needs a key and the caller works no client |
| `a ticket is being created for this alert right now; try again in a minute` | `ticket_pending` is younger than 120 seconds |
| `this alert has no ticket yet` | `comment`, `close` or `sync` before `create` |
| `nothing to send: the comment is empty` | `comment` or `close` without `text` |
| `this alert is not closed, so its ticket stays open` | `close` on an open alert |
| `the ticket destination was changed and its token was not saved with it: ...` | `token_dest` does not match the system and address (`paired()`) |
| `the address must start with https:// (got ...)` | the saved address is not https (http is allowed only to this machine) |
| `cannot reach <host>: <reason>` | no connection |
| `Jira refused to <step> (HTTP <n>): <detail>` | Jira's own error text, with credentials cut out |
| `the comment was added, but Jira offers no step from "<status>" to a finished status; close <id> in Jira` | the workflow has no such step for this account |
| `<system> is not set up: fill in <fields> on the Setup page` | a required field of a described system is empty |
| `<system> answered without a ticket number` | the answer has nothing at the path `create.id` |
| `no email address is set: ...`, `not an email address: ...` | the `email_to` setting |
| `this client's Jira project key is not a valid key; nothing was sent` | the client record. No ticket is made, so it cannot land in the site's project |
| `the ticket action completed but the alert could not be reread; check the ticket before retrying` | the alert was removed meanwhile |
| `only an admin can set up ticketing` | `setup` without the capability |
| `ticket action failed: <Type>` | anything else; the detail is in the log of the command |

**Example**

```spl
| aethticket action=create alert_id="AETH-261220-4BA61D07"
| aethticket action=close alert_id="AETH-261220-4BA61D07"
    text="Alert closed as benign: our own scanner"
```
