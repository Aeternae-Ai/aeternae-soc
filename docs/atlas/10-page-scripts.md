[Contents](README.md) | [Back: 5. The gate](09-the-gate.md) | [Next: 7. Extending](11-extending.md)

## 6. Page scripts

A page is Simple XML (`default/data/ui/views/*.xml`) with an empty `<div>`, and a script in `static/` that fills it. There is no build step and no module
system: every script is one or more `require([...], function () { ... })` blocks in plain JavaScript.


### 6.1 Which script does what

| Script | Pages | Does |
|---|---|---|
| `dashboard.js` | every page of the app (Splunk loads this name by itself) | brand bar with the open-alert counters, AI box, long table cells |
| `aeth_triage.js` | Triage queue | the queue, one alert, close, escalate, mute, send a saved search to the queue |
| `aeth_jobs.js` | Job board | tasks and the swarm conversation |
| `aeth_tuning.js` | Tuning | exclusions, switches, mutes |
| `aeth_detections.js` | Detections | the panel of one detection |
| `aeth_optimize.js` | Optimizer | runs `aethoptimize` and draws its answer |
| `setup_token.js` | Setup | data sources, clients, users, access, keys, tickets, AI, test data |
| `aeth_packs.js` | Setup | the download of the detections, packs, add-ons, Okta, the first-run step |

The report pages (Command center, Engine health, Investigate, ATT&CK coverage, Service report, Data sources, OSINT, Telemetry, BOTS v3 lab) are
plain Simple XML with searches; only `dashboard.js` runs there.


### 6.2 How a page talks to Splunk

```text
  browser                         Splunk Web                     splunkd
 +-------------+  fetch, cookie  +-------------------------+    +--------------------------+
 | page script | --------------> | /<locale>/splunkd/__raw | -> | search/jobs              |
 |             | X-Splunk-Form-  | checks the CSRF key of  |    | storage/collections/data |
 |             | Key             | every POST and DELETE   |    | storage/passwords        |
 |             | <-------------- |                         | <- | saved/searches, configs  |
 +-------------+  JSON           +-------------------------+    | aeth/gate                |
                                                                +--------------------------+
```

| What | How |
|---|---|
| Address | `/<locale>/splunkd/__raw/servicesNS/nobody/aeternae_threat_hunting/...`; the locale is the first part of the page's path. `output_mode=json` is always added |
| CSRF key | header `X-Splunk-Form-Key`: `Splunk.util.getFormKey()`, else the cookie `splunkweb_csrf_token_<port>`. Also `X-Requested-With: XMLHttpRequest` |
| Command | `POST search/jobs` with `exec_mode=oneshot`; the first result row holds `ok` and `error` |
| Long command | `exec_mode=normal`, then look at the job (Optimizer check: after 3 s, when it should be over, then every 30 s) |
| KV read | `GET .../<collection>?query=&sort=&limit=&skip=&fields=`, in pages (500 alerts, 1,000 of the rest) |
| KV write | `GET` the record, change it, drop keys that begin with `_`, `POST .../<collection>/<key>` with the whole record. 404: `POST` with `_key` in the body |
| Secret | `POST storage/passwords`; a page writes a secret and never reads one back |
| Static file | `/<locale>/static/app/aeternae_threat_hunting/<file>?t=<now>`, so the browser cannot answer from an old cache |


### 6.3 Life cycle of a console page

```text
  ready! event
     |--> loadScope(): gate op=whoami, else own roles + registry --> SCOPE {known, all, ids}
     |--> loadClientList(): registry, 1000 records a page
     v
  pagedList.reload(): first page(s), only after SCOPE is known
     v
  render() <------------------------------------------------------------+
     |                                                                  |
     +-- user acts --> read the record again, check mayWork(), write ---+
     +-- timer: 60 s Triage (nothing selected, up to 2000 loaded),  ----+
     |          20 s Job board (tab visible), 60 s counters in the bar
     +-- "Load all": reads on by _key until the last page is short
```

| Shared name | Where | Use |
|---|---|---|
| `window.AETH_SELECTED` | set by `aeth_triage.js` | the alert the AI box may send along |
| `window.AETH_reload()` | set by `aeth_triage.js` | the AI box refreshes the queue after a change |
| `window.__aethGate`, `window.__aethGated` | `dashboard.js` and the shared block | one `whoami` per page view, asked again while the gate does not answer; routes addresses through the gate |
| `window.aethReadAgain()` | `setup_token.js` | reads what a form shows and puts it in (`again.fill`): fields shut until both worked, looks again for about three minutes, then the button Read again (`aethReadButton()`). It sets no time limit for a read; only `askDeployment()`, the read of the Data settings, has one: 30 seconds |
| `window.aethReadSettings()`, `aethRecord()`, `aethEntries()`, `aethKeys()`, `aethResults()` | `setup_token.js` | take an answer only for what was asked: a record with its key (404: none), a list whose entries all have a name and content, a list of saved keys that all name their user, a list of results |
| `window.aethPlain()`, `window.aethHold()` | `setup_token.js` | refuse a record that holds an object where the form shows text; shut the Save buttons of a form |
| events `aeth-keys-changed`, `aeth-clients-saved`, `aeth-clients-read`, `aeth-access-asked` | `setup_token.js` | one part of Setup tells the others |
| event `aeth-detections-changed` | `aeth_packs.js` | the detections were installed: the table of built-in packs counts again |


### 6.4 Rules a page script keeps

1. **Text only.** Values from logs go into the page with `textContent` or as attributes set by `setAttribute`, through the helper `el()`. Never `innerHTML`.
2. **Unknown is not everything.** When the scope cannot be found out, the page shows nothing. `clientPasses()` returns the reads a page may make; use it for
   every collection with a `client_id`.
3. **Read, then write.** Never write a record from the copy on screen: somebody may have changed it. `saveChecked()` in `aeth_triage.js` is the pattern.
4. **Order of writes.** Policy first, then the note, then the alert. A note must not claim a mute that was refused.
5. **A failed page is not the end of a list.** `pagedList()` says "could not read the rest" and offers Retry.
6. **Settings.** The fields and Save are shut until the record was read. Only a 404 means "not there yet". A refusal, no answer, or an answer that is not the record with its key means "not known": say so, write nothing,
   offer to read again. A read may be repeated; a write is not sent a second time on a guess.
7. **Ids and values that go into SPL** are checked against a pattern or escaped (backslash and quote), cut first and escaped after.
8. **The shared block.** The lines between `/*clients:start*/` and `/*clients:end*/` are the same in `aeth_triage.js`, `aeth_jobs.js` and `aeth_tuning.js`.
   `tests/test_discover.js` compares the copies.
9. **Testable parts** stand between `/*name:start*/` and `/*name:end*/` and use neither the page nor the network. The tests cut them out and run them in Node.
10. **The notice** at the top of a file and the brand bar stay.

---

[Contents](README.md) | [Back: 5. The gate](09-the-gate.md) | [Next: 7. Extending](11-extending.md)

Aeternae SOC Community Edition, version 0.11.0 build 189. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
