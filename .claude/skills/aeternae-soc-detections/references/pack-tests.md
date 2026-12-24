# Tests inside a pack

From the Aeternae SOC manual, version 0.11.0 build 175. Section numbers are the book's.

### A.5 Tests inside a pack

A test is a made-up event and the answer you expect. The tests run at every installation, on the Splunk the pack is installed on. They protect you
from three things: a typing mistake in the search, a change that breaks an old case, and a Splunk that reads the search differently.

```json
"tests": [
  { "name": "root with a password", "expect": true,
    "event": { "message": "Accepted password for root from 203.0.113.7 port 50222 ssh2" } },
  { "name": "root with a key", "expect": false,
    "event": { "message": "Accepted publickey for root from 192.0.2.20 port 50310 ssh2" } }
]
```

| Key | Required | Rule |
|---|---|---|
| `event` | yes | the event as a JSON object with at least one field |
| `expect` | yes | `true`: the search must find it. `false`: it must not. Without quotes. |
| `name` | no | shown when the test fails. Without it: "test 1", "test 2", and so on. |

A detection has 1 to 12 tests. A search that begins with `|` cannot have any.

#### How they run

The app makes events out of the test texts, lets Splunk read the fields out of the JSON, and runs the first part of the search over them:

```text
 | makeresults count=2          two empty rows
 | eval _raw=...                each gets one test event as its text
 | spath                        JSON fields become Splunk fields
 | search <first part of your search>
 | stats values(aeth_n) as hit  which of them came through?
```

"First part" means everything up to the first command that counts, groups, sorts or cuts. These commands end it: `stats`, `eventstats`, `streamstats`,
`timechart`, `chart`, `top`, `rare`, `dedup`, `transaction`, `bucket`, `bin`, `sort`, `head`, `tail`, `table`, `fields`, `tstats`, `join`, `append`.

```text
 EventCode=4625 | `aeth_client` | stats count as failures by ... | where failures >= 30
 \____________________________/   \_________________________________________________/
        this part is tested                     this part is not
```

So a test says whether *one event* is taken into the count. Whether 30 is the right number is a question for your real logs.

Three things a test does **not** see:

* **Your source.** The macro in front of the search is left out. A wrong source type stays unnoticed.
* **How Splunk reads your logs.** The test event is JSON, so its fields are called what you call them. If the real log says `Client_Address` and your
  test says `src`, the test passes and the detection never fires. Compare the names with real events (A.4).
* **Long events.** Splunk reads fields only out of about the first 5,000 characters. Keep test events shorter.

#### When one fails

Every test has to come out as marked. If one does not, the detection is parked, and the reason names up to two of them:

`Fails its own test: "root with a key" should not match and does.`

The rest of the pack is installed. Correct the search or the test, raise the version, and install the file again.

#### How to write good ones

1. **Start from a real event.** Search for one, copy the fields the detection looks at, and replace names and addresses with made-up ones.
2. **Write at least two that must match**, one of them an evasive variant: another order of the options, capital letters, a renamed program.
3. **Write at least two that must not match**, and make them hard: the harmless thing that looks most like the attack. An event that has nothing to do
   with it proves nothing.
4. **One test per exception.** Every `NOT ...` in the search deserves an event that shows what it lets through.
5. **Only the fields that matter**, with the names real events have.
6. **When a false alarm teaches you something**, add that event as a new test with `"expect": false` before you change the search.
