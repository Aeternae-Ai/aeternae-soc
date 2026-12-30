[Contents](README.md) | [Back: Tools and Sysmon scripts](31-tools-and-sysmon-scripts.md) | [Next: Settings encyclopedia](33-settings-encyclopedia.md)

## Tests

What the tests define: checks, and stand-ins for Splunk and outside services. 1,651 entries in 40 files.


### tests/test_0106.py

*Static checks that hold on to page code and configuration fixes made in 0.10.6.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 18 | `rd` | function | `rd = lambda *p` | Reads one file of the app, given as path parts under the app folder, and returns its UTF-8 text. |


### tests/test_0113.py

*Regression tests for the hand fixes of 0.10.13.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 28 | `Store` | class | `Store(object)` | Stands in for the KV store of the queue engine: keeps alerts and other rows in memory, records every find, and fails on the operations listed in `fail`. |
| 29 | `Store.__init__` | method | `__init__(self, alerts=(), fail=())` | Takes starting alerts and a set of (operation, collection) pairs that must fail, and starts empty rule rows and a record of queries. |
| 31 | `Store.find` | method | `find(self, coll, query=None, limit=None, **kw)` | Records the query, then returns matching rows of `aeth_alerts` up to `limit`; other collections give an empty list. Raises RuntimeError for a failing collection. |
| 37 | `Store.find.ok` | function | `ok(a, c)` | Checks whether one alert meets a KV query with `$and`, `$or`, `$gte` and plain equality. |
| 47 | `Store.insert` | method | `insert(self, coll, doc)` | Appends a copy of the row to the alerts or to that collection's list, or raises RuntimeError when the fake is told to fail the insert. |
| 51 | `Store.update` | method | `update(self, coll, key, doc)` | Does nothing: the fake KV store of the queue test accepts an update and keeps no change. |
| 68 | `Cut` | class | `Cut(Store)` | Variant of the fake `Store` whose bounded governor scan comes back full of another client's alerts, so the scan is cut off. |
| 69 | `Cut.find` | method | `find(self, coll, query=None, limit=None, **kw)` | Returns three rows of another client when `limit` is the governor's scan size, and four rows of the site otherwise. |


### tests/test_0114.py

*Regression tests for the decisions of 0.10.14 and the command side of the gate.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 32 | `http` | function | `http = lambda *a, **k` | Stands in for the ticket system's HTTP call: records the arguments in `sent` and answers 201 with the ticket key SOC-1. |
| 56 | `Resp` | class | `Resp(object)` | Stands in for a splunklib response: its body is itself and `read` gives the object as JSON bytes. |
| 57 | `Resp.__init__` | method | `__init__(self, obj)` | Sets the response's body to itself; the object to serve is attached afterwards by the fake service. |
| 58 | `Resp.read` | method | `read(self)` | Returns the attached object of the fake response as UTF-8 JSON bytes. |
| 59 | `NoGate` | class | `NoGate(Exception)` | Stands for the error of a Splunk without the gate: status 404. |
| 61 | `Svc` | class | `Svc(object)` | Stands in for the service a search command holds: an own KV store plus get, post and delete calls that would reach the gate, all recorded. |
| 63 | `Svc.__init__` | method | `__init__(self, whoami, kv=None)` | Takes the answer to give for `whoami` and an optional KV store, and starts an empty list of recorded calls. |
| 65 | `Svc._r` | method | `_r(self, obj)` | Wraps an object in a fake response so that `body.read()` returns it as JSON. |
| 67 | `Svc.get` | method | `get(self, path, **q)` | Records the GET. Raises `NoGate` (404) if the fake has no gate; answers `whoami`, else one alert of client acme or a list of one. |
| 72 | `Svc.post` | method | `post(self, path, **q)` | Records the POST made to the fake gate and answers with a new row key. |
| 74 | `Svc.delete` | method | `delete(self, path, **q)` | Records the DELETE made to the fake gate and answers with an empty object. |
| 102 | `Data` | class | `Data(object)` | Stands in for a large KV collection: n rows with alternating clients acme and beta, read in pages. |
| 103 | `Data.__init__` | method | `__init__(self, n)` | Builds n rows with ordered keys, a client of acme or beta by turns and one tag each. |
| 104 | `Data.query` | method | `query(self, sort='', limit=0, skip=0)` | Returns the slice of the fake collection from `skip` for `limit` rows; sorting is ignored. |
| 109 | `Down` | class | `Down(Exception)` | Stands for the error of a store that does not answer: status 503. |
| 111 | `Starting` | class | `Starting(Svc)` | A fake service whose gate and store answer 503 for the first questions and then as they should. |
| 113 | `Starting.__init__` | method | `__init__(self, whoami, down, kv=None)` | Sets the answer of `whoami`, the number of failing questions and the fake store. |
| 114 | `Starting.get` | method | `get(self, path, **q)` | Raises `Down` for the gate while failures are left; answers the user's context as an admin, and everything else like `Svc`. |
| 118 | `Col` | class | `Col(object)` | Stands in for a KV collection with fixed rows whose single records cannot be read. |
| 119 | `Col.__init__` | method | `__init__(self, svc, rows)` | Keeps the service and the rows, and serves as its own `data`. |
| 120 | `Col.query` | method | `query(self, **q)` | Returns the rows on the first page and nothing after it. |
| 121 | `Col.query_by_id` | method | `query_by_id(self, key)` | Raises `Down` (503) for every key. |
| 132 | `command` | function | `command(module, args, service, body='')` | Runs a search command through Splunk's command protocol with a fake service and returns its exit code and everything it wrote. |
| 135 | `command.chunk` | function | `chunk = lambda meta, text` | Packs a header and a body into one message of the command protocol. |
| 138 | `command.SC.dispatch` | function | `SC.dispatch = lambda cls, *a, **k` | Takes the place of `dispatch` and only keeps the command class, so that the test can run it itself. |
| 152 | `Counted` | class | `Counted(Svc)` | A fake Splunk without a gate that notes every request, those to its store included. |
| 154 | `Counted.__init__` | method | `__init__(self, whoami, roles)` | Sets the caller's roles and a counting collection for settings, clients and alerts. |
| 155 | `Counted.get` | method | `get(self, path, **q)` | Passes gate questions on to `Svc`; notes any other GET and answers with a user who has the chosen roles. |
| 158 | `Count` | class | `Count(object)` | A fake KV collection that notes each read in the service's list of calls. |
| 159 | `Count.__init__` | method | `__init__(self, svc, name)` | Keeps the service and the collection's name, and serves as its own `data`. |
| 160 | `Count.query` | method | `query(self, **q)` | Notes the query and returns one record of client acme. |
| 161 | `Count.query_by_id` | method | `query_by_id(self, key)` | Notes the read and returns a record with the asked key. |
| 162 | `asked` | function | `asked = lambda s` | Reads the alerts through `load` and returns the number of rows and the names of what was asked for; fails when `load` would wait. |
| 166 | `Refused` | class | `Refused(Exception)` | Stands for a refusal by Splunk: status 403. |
| 168 | `no` | function | `no(*a, **k)` | Raises `Refused` whatever it is called with. |
| 173 | `Junk` | class | `Junk(object)` | Stands in for a collection whose answers are not lists of records. |
| 174 | `Junk.query` | method | `query(self, **q)` | Returns an empty object in place of a list. |
| 181 | `NoIndex` | class | `NoIndex(Svc)` | Variant of the fake `Svc` that has no indexes, so writing an audit event into an index cannot work. |
| 198 | `rows` | function | `rows = lambda` | Returns three fresh audit rows: one for a known alert, one for a missing alert and one with no alert id. |


### tests/test_access.py

*Tests aeth_access.py: a caller's clients, admin keys for analysts, the audit outbox and aethai's use of them.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 25 | `ids` | function | `ids = lambda s` | Turns a caller scope into a short text: ALL for every client, else the sorted client ids joined by commas. |
| 46 | `Data` | class |  | Stands in for the data handle of one Splunk KV collection, holding rows in memory with query, insert, update and delete. |
| 47 | `Data.__init__` | method | `__init__(self, rows=())` | Copies the given rows into the fake collection and starts the counter for new keys. |
| 48 | `Data.query` | method | `query(self, query=None, sort=None, limit=0, skip=0, **kw)` | Returns copies of rows that match the JSON query by equality, with the requested sort, skip and limit. |
| 54 | `Data.query_by_id` | method | `query_by_id(self, key)` | Returns a copy of the row with that `_key` from the fake collection, or raises KeyError. |
| 58 | `Data.insert` | method | `insert(self, doc)` | Parses the JSON document, gives it a key such as k1 if it has none, and appends it to the fake collection. |
| 60 | `Data.delete_by_id` | method | `delete_by_id(self, key)` | Drops the row with that `_key` from the fake collection of the access test. |
| 61 | `Data.update` | method | `update(self, key, doc)` | Replaces the row with that `_key` by the parsed JSON document in the fake collection. |
| 65 | `NoGate` | class | `NoGate(Exception)` | Stands for the error of a Splunk without the gate: status 404. |
| 68 | `Kv` | class | `Kv(dict)` | Stands in for `service.kvstore`: a dictionary of collections that raises KeyError for one that was not set up. |
| 69 | `Kv.__missing__` | method | `__missing__(self, name)` | Raises KeyError with the collection name when the fake KV store lacks it. |
| 72 | `session` | function | `session(roles, caps=(), creds=None, clients=(), soc=None, can_index=True, store_fails=False, alerts=(), no_context=False, username='u')` | Builds a fake Splunk session with chosen roles, capabilities, stored passwords, clients and alerts, which can refuse the password store or index writes and has no gate. Events sent are kept in `written`. |
| 77 | `session.get` | function | `get(path, **kw)` | Raises a 404 for the gate and answers the current-context request with the fake user's name, roles and capabilities, or raises when the session has no context. |
| 83 | `session.creds_list` | function | `creds_list(count=-1)` | Returns the fake stored passwords, or raises an HTTP 403 error when the password store is set to refuse. |
| 86 | `session.Index` | class |  | Stands in for a Splunk index: `submit` records the event with index, source type and source, or refuses with HTTP 403. |
| 87 | `session.Index.__init__` | method | `__init__(self, name)` | Keeps the name of the fake index. |
| 88 | `session.Index.submit` | method | `submit(self, text, sourcetype=None, source=None)` | Raises HTTP 403 if this session may not write to the index, else appends the event to `written`. |
| 91 | `session.Indexes` | class | `Indexes(dict)` | Stands in for `service.indexes`: hands out a fake index for any name asked. |
| 92 | `session.Indexes.__missing__` | method | `__missing__(self, name)` | Creates the fake index for a name on first access. |
| 112 | `Http` | class | `Http(Exception)` | An error with an HTTP status, as the Splunk library raises it. |
| 113 | `Http.__init__` | method | `__init__(self, status)` | Sets the text and the status of the error. |
| 114 | `gated` | function | `gated(svc, answer)` | Gives a fake session a gate that answers in a given way or raises, and notes every path asked for in `svc.asked`. |
| 117 | `gated.get` | function | `get(path, **kw)` | Notes the path; answers the gate with the given object or bytes, raises when an error was given, and passes other paths on. |
| 123 | `failing` | function | `failing(svc, name, exc=None, answer=None)` | Replaces one collection of a fake session by one whose reads raise an error or give a fixed answer. |
| 124 | `failing.bad` | function | `bad(*a, **k)` | Raises the given error, or returns the given answer. |
| 136 | `strict` | function | `strict = lambda roles` | Makes a session with the test clients in which only `admin` is a SOC role. |
| 156 | `member` | function | `member = lambda answer` | Makes a session of a user of client acme with a gate that gives the chosen answer. |
| 190 | `_swap` | function | `_swap(fails, system)` | Saves the sealed keys while the swap of the file fails the first times, as on Windows or Linux, and returns the result and the number of tries. |
| 192 | `_swap.replace` | function | `replace(a, b)` | Refuses the first swaps with `PermissionError` and then does the real one. |
| 199 | `_left` | function | `_left = lambda` | Lists the temporary files left beside the sealed file. |
| 211 | `analyst` | function | `analyst = lambda **kw` | Builds a fake session for an assigned analyst of one client who cannot read the password store. |
| 297 | `R302` | class |  | Empty stand-in for a redirect response with no headers; the test defines it but does not use it. |
| 298 | `R302.__init__` | method | `__init__(self)` | Sets an empty header dictionary on the unused redirect stand-in. |
| 304 | `Option` | class |  | Stands in for splunklib's search command `Option`, so `aeth_ai` can be imported without the SDK. |
| 305 | `Option.__init__` | method | `__init__(self, **kw)` | Keeps the option's default value from the keyword arguments. |
| 306 | `Option.__set_name__` | method | `__set_name__(self, owner, name)` | Remembers the attribute name the fake option was assigned to. |
| 307 | `Option.__get__` | method | `__get__(self, obj, cls)` | Returns the value set on the command object for this option, or the default; on the class returns the option itself. |
| 308 | `Option.__set__` | method | `__set__(self, obj, value)` | Stores the option value on the command object. |
| 309 | `sc.Configuration` | function | `sc.Configuration = lambda **kw` | Stands in for splunklib's `Configuration` decorator and returns the command class unchanged. |
| 310 | `sc.dispatch` | function | `sc.dispatch = lambda cls, *a` | Stands in for splunklib's `dispatch`: records the command class by name in `built` instead of running it. |
| 324 | `cmd` | function | `cmd(sess)` | Creates an `AethAi` command object wired to a fake session with a silent logger. |
| 346 | `X.sealed_path` | function | `X.sealed_path = lambda` | Redirects the sealed key file of `aeth_access` to a temporary path for the test. |
| 346 | `X._server_secret` | function | `X._server_secret = lambda` | Replaces the server secret lookup of `aeth_access` with a fixed test value. |
| 348 | `kv_ai` | function | `kv_ai = lambda sess` | Adds AI settings for one provider and model to the fake session's `aeth_settings` collection. |
| 373 | `NoExpansion` | class |  | Stands in for a session whose search parser returns no commands, to show the AI search tool then refuses to run. |
| 374 | `NoExpansion.__init__` | method | `__init__(self, sess)` | Takes over every attribute of the fake session it wraps. |
| 375 | `NoExpansion.parse` | method | `parse(self, q, **kw)` | Answers any parse request with an empty command list. |
| 394 | `Q` | class | `Q(Data)` | Variant of the fake `Data` collection that understands `$and` queries, used for the AI job list. |
| 395 | `Q.query` | method | `query(self, query=None, sort=None, limit=0, skip=0, **kw)` | Returns copies of rows that satisfy every condition of the query; sort and limit are ignored. |
| 401 | `w._souls` | function | `w._souls = lambda kv` | Replaces the AI command's loading of souls with two empty results. |
| 417 | `conf` | function | `conf = lambda f` | Reads one shipped file of the app and returns its text. |
| 438 | `_t` | function | `_t(spl, allowed=('acme_*',), expanded=None)` | Runs `task_search` for a client's AI task with the allowed indexes and returns the limited search, or None if it raises AiError. |
| 454 | `_Recs` | class | `_Recs(dict)` | Stands in for the client list: gives the prepared record for any collection. |
| 455 | `_Recs.__getitem__` | method | `__getitem__(s, k)` | Returns a collection whose records are looked up in the prepared ones. |
| 456 | `_scope` | function | `_scope = lambda **rec` | Returns what a job-board task of a client with the given record may search. |
| 486 | `_Q.read_all` | function | `_Q.read_all = lambda sd, coll, q=None` | Stands in for the KV read of tuning rows: returns three exclusions, one with an empty field, one sound and one not a list. |


### tests/test_ai.py

*Offline tests of the aethai command and the burnout-mode limits.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 22 | `fake` | function | `fake(method, url, headers, body=None, timeout=90)` | Stands in for the HTTP call to an AI provider: records the request and returns a model list, a Claude answer, an OpenAI-style answer or 404. |
| 57 | `V` | function | `V = lambda verdict, conf, sev='low'` | Builds a model verdict with the given verdict, confidence and severity and empty texts. |
| 84 | `test_souls_and_tools` | function | `test_souls_and_tools()` | Tests soul loading and picking, the SPL checks and the tool loop and web lookup of each provider against fake HTTP calls. |
| 114 | `test_souls_and_tools.http` | function | `http(method, url, headers, body=None, timeout=90)` | Fake Kimi endpoint: first asks for one `splunk_search` call, then checks the tool result came back and answers 'done'. |
| 128 | `test_souls_and_tools.http_o` | function | `http_o(method, url, headers, body=None, timeout=90)` | Fake OpenAI Responses endpoint: returns reasoning and a function call first, a text answer next, and keeps each request body. |
| 140 | `test_souls_and_tools.http2` | function | `http2(method, url, headers, body=None, timeout=90)` | Fake Anthropic endpoint: asks for a search until `tool_choice` is set, then answers 'final'. It keeps every request body. |
| 152 | `test_souls_and_tools.http3` | function | `http3(method, url, headers, body=None, timeout=90)` | Fake custom gateway that answers 400 when tools are sent and 'plain' when they are not. |
| 157 | `test_souls_and_tools.http4` | function | `http4(method, url, headers, body=None, timeout=90)` | Fake Anthropic endpoint for a web lookup: checks the web search tool and returns text with one cited URL. |
| 161 | `test_souls_and_tools.http5` | function | `http5(method, url, headers, body=None, timeout=90)` | Fake OpenAI endpoint for a web lookup: checks the web search tool and returns text with a URL citation. |
| 177 | `_fixes_0106` | function | `_fixes_0106()` | Tests that only offered tools run, the tool budget, output limits, the second try after an answer that was all thinking, Claude refusals, Daybreak access levels, odd answers and verdict parsing. |
| 182 | `_fixes_0106.run` | function | `run(n, a)` | Stands in for the tool runner: records the tool name and returns the text ROWS. |
| 183 | `_fixes_0106.kimi` | function | `kimi(method, url, headers, body=None, timeout=90)` | Fake Kimi endpoint that asks for a forbidden tool and a search, then checks one was refused and one answered. |
| 192 | `_fixes_0106.oai` | function | `oai(method, url, headers, body=None, timeout=90)` | Fake OpenAI endpoint that asks for a tool never offered, then checks the refusal was sent back. |
| 202 | `_fixes_0106.claude` | function | `claude(method, url, headers, body=None, timeout=90)` | Fake Anthropic endpoint that asks for a tool never offered, then checks the refusal text came back as its result. |
| 213 | `_fixes_0106.mk` | function | `mk = lambda h` | Builds an Anthropic client with a test key around the given fake HTTP call. |
| 215 | `_fixes_0106.no` | function | `no = lambda *a, **k` | Fake Anthropic answer in which the model refuses, with the category cyber. |
| 223 | `_fixes_0106.think` | function | `think = lambda m, u, h, body=None, timeout=90` | Fake Claude that always stops at the limit while thinking and notes how many tokens were allowed. |
| 229 | `_fixes_0106.low` | function | `low(method, url, headers, body=None, timeout=90)` | Fake model with a lower output ceiling: records `max_tokens` and answers 400 above 4096, else ok. |
| 236 | `_fixes_0106.day` | function | `day(method, url, headers, body=None, timeout=90)` | Fake OpenAI endpoint for Daybreak tests: records path and body, and echoes the requested access program. |
| 240 | `_fixes_0106.mko` | function | `mko = lambda http, on='on', model='gpt-6.3-astra'` | Builds an OpenAI client with a test key, a chosen model and the Daybreak setting on or off. |
| 252 | `_fixes_0106.greedy` | function | `greedy(method, url, headers, body=None, timeout=90)` | Fake model that asks for five searches every turn while tools are offered, and collects the tool results it was sent. |
| 264 | `_fixes_0106.plain` | function | `plain(method, url, headers, body=None, timeout=90)` | Fake chat endpoint that keeps the request body by URL and answers 'hi'. |
| 294 | `_limit_retry` | function | `_limit_retry()` | Tests that a too-large output limit is sent once more without it, and that other 400 errors are not retried. |
| 297 | `_limit_retry.small` | function | `small(method, url, headers, body=None, timeout=90)` | Fake model that rejects a request carrying an output limit as too large, and answers when the limit is absent. |
| 316 | `_hand_0109` | function | `_hand_0109()` | Tests quote masking in the SPL check, the lookups and commands that ask outside, what may go into a web question, tool argument parsing and a few lines that must be in the source of `aeth_ai`. |
| 358 | `_scope_not_read` | function | `_scope_not_read()` | Tests that a question asked while Splunk's store starts ends with "wait a minute", not with "not assigned to a client", that no key is asked for, and that the settings are read again. |
| 364 | `_scope_not_read.sc.Configuration` | function | `sc.Configuration = lambda **k` | Stand-in for the decorator that configures a search command: returns the class unchanged. |
| 364 | `_scope_not_read.sc.Option` | function | `sc.Option = lambda require=False, default='', validate=None` | Stand-in for a command option: returns its default value. |
| 365 | `_scope_not_read.sc.dispatch` | function | `sc.dispatch = lambda cls, *a` | Keeps the command class by its name in place of running it. |
| 373 | `_scope_not_read.Starting` | class | `Starting(Exception)` | Stands for the error of a store that is starting: status 503. |
| 374 | `_scope_not_read.NoGate` | class | `NoGate(Exception)` | Stands for the error of a Splunk without the gate: status 404. |
| 375 | `_scope_not_read.no_gate` | function | `no_gate(path, **k)` | Raises `NoGate` for every path. |
| 376 | `_scope_not_read.run` | function | `run(roles, failures)` | Runs the `models` action for a user with these roles while the first reads of the store fail. Returns the row, the reads made and how often the key was asked for. |
| 379 | `_scope_not_read.run.answer` | function | `answer(name, give)` | Notes a read; raises `Starting` while failures are left, then gives the record. |
| 383 | `_scope_not_read.run.data` | function | `data = lambda c` | Makes the fake data object of one collection, whose reads go through `answer`. |


### tests/test_backup.py

*Tests the aethbackup command: what is written, kept, restored and purged.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 22 | `Data` | class |  | Stands in for one KV collection in the backup test: paged query by `_key`, `batch_save` and delete, noting saved keys. |
| 23 | `Data.__init__` | method | `__init__(self, rows)` | Copies the rows into the fake backup collection and starts an empty list of saved keys. |
| 24 | `Data.query` | method | `query(self, query=None, sort=None, limit=0, skip=0, **kw)` | Returns rows of the fake collection sorted by key, either those after a `$gt` key or those equal to the query, up to the limit. |
| 30 | `Data.batch_save` | method | `batch_save(self, *docs)` | Replaces or adds each document by `_key` in the fake collection and records the key. |
| 33 | `Data.delete_by_id` | method | `delete_by_id(self, key)` | Removes the row with that key from the fake collection used by backup and purge. |
| 36 | `Kv` | class | `Kv(dict)` | Stands in for `service.kvstore` as a dictionary that, when iterated, lists collection objects with name and data. |
| 37 | `Kv.__iter__` | method | `__iter__(self)` | Yields one object with name and data handle for each fake collection, as splunklib does. |
| 40 | `service` | function | `service(**colls)` | Builds a fake service whose KV store holds the given collections and rows. |
| 85 | `many` | function | `many = lambda` | Makes a fake store with one alert closed long ago that has seven notes, and one note of another alert, for the purge that goes page by page. |
| 88 | `p.kvstore['aeth_notes'].data.delete_by_id` | function | `p.kvstore['aeth_notes'].data.delete_by_id = lambda key` | Pretends to delete a note and does nothing, so that the purge finds the same notes again. |
| 94 | `and_a_new_one` | function | `and_a_new_one(key)` | Deletes a note and, when it was the last one of the alert, adds a new note to that alert, as if somebody wrote it meanwhile. |
| 102 | `Http` | class | `Http(Exception)` | An error that carries an HTTP status. |
| 103 | `Http.__init__` | method | `__init__(self, status)` | Keeps the status. |
| 104 | `three` | function | `three()` | Makes a fake store with three alerts closed long ago and one note for each. |
| 105 | `fault` | function | `fault(data, name, when, how)` | Makes one method of a fake collection fail, or answer with a given value, when its arguments contain a text. |
| 107 | `fault.method` | function | `method(*args, **kw)` | Raises or returns the fault when the text is among the arguments; otherwise calls the real method. |
| 113 | `left` | function | `left = lambda p` | Returns the keys of the alerts and of the notes that are still in the fake store. |
| 123 | `p.kvstore['aeth_alerts'].data.query` | function | `p.kvstore['aeth_alerts'].data.query = lambda **kw` | Answers the query for alerts with something that is not a list of records. |
| 132 | `sc.Configuration` | function | `sc.Configuration = lambda **k` | Stand-in for the decorator that configures a search command: returns the class unchanged. |
| 132 | `sc.Option` | function | `sc.Option = lambda require=False, default='', validate=None` | Stand-in for a command option: returns its default value. |
| 133 | `sc.dispatch` | function | `sc.dispatch = lambda cls, *a` | Keeps the command class by its name in place of running it. |
| 154 | `conf` | function | `conf = lambda f` | Returns the text of one shipped configuration file for the backup checks. |


### tests/test_check_app.py

*Tests the app checker: stanzas and keys that stand twice, Python versions, the lists of roles in the permissions, REST names in savedsearches.conf and the file that names the detections.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 29 | `found` | function | `found(conf)` | Runs the app checker over a folder that holds only the given `props.conf` and returns its findings about that file. |
| 63 | `errors` | function | `errors(changed=None)` | Runs the app checker over the app with some files replaced and returns the errors about `python.required`. |
| 64 | `errors.C.read_app` | function | `C.read_app = lambda path` | Gives the checker the app's files with the replaced ones among them. |
| 89 | `roles_wrong` | function | `roles_wrong(text)` | Runs the app checker over the app with another permissions file and returns the errors about lists of roles. |
| 90 | `roles_wrong.C.read_app` | function | `C.read_app = lambda path` | Gives the checker the app's files with the changed permissions file among them. |
| 112 | `updates_wrong` | function | `updates_wrong(text)` | Runs the app checker over the app with another `app.conf` and returns the errors about `check_for_updates`. |
| 113 | `updates_wrong.C.read_app` | function | `C.read_app = lambda path` | Gives the checker the app's files with the changed `app.conf` among them. |
| 122 | `said` | function | `said(change, word)` | Runs the app checker over the app with some files changed, added or taken out and returns the errors that hold a given word. |
| 125 | `said.C.read_app` | function | `C.read_app = lambda path` | Gives the checker the app's files with the changes among them. |
| 156 | `C.read_app` | function | `C.read_app = lambda path` | Gives the checker the app's files as they are again, after the tests that changed them. |
| 171 | `rest_names` | function | `rest_names(changed=None)` | Runs the app checker over the app with some files replaced and returns the errors about setting names of the REST API. |
| 172 | `rest_names.C.read_app` | function | `C.read_app = lambda path` | Gives the checker the app's files with the replaced ones among them. |
| 192 | `source` | function | `source(doc, gone=False)` | Runs the app checker over the app with another file that names the detections, or without that file, and returns all errors. |
| 193 | `source.C.read_app` | function | `C.read_app = lambda path` | Gives the checker the app's files with this file replaced or left out. |


### tests/test_data.py

*Tests the attack_data test bed installer: its limits, the notes beside the files, and one batch at a time.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 41 | `take` | function | `take = lambda *a, **k` | Returns the row numbers one batch would take from the small manifest, and the reason it stops. |
| 51 | `Sp` | class |  | Stands in for Splunk in the test data installer: saved state, licence use, index creation, file hand-over and a file that stays 'being read' for some checks. |
| 52 | `Sp.__init__` | method | `__init__(self, used=0, quota=10 * GB, slow=0, state=None)` | Sets used and daily licence bytes, how many times a file is reported as still read, and the starting installer state. |
| 55 | `Sp.state` | method | `state(self, key)` | Returns a copy of the stored installer state for a key. |
| 56 | `Sp.save` | method | `save(self, key, doc)` | Stores a copy of the installer state and counts the save. |
| 57 | `Sp.licence` | method | `licence(self)` | Returns the fake licence use and daily quota. |
| 58 | `Sp.ensure_index` | method | `ensure_index(self, name)` | Records the index name the installer asks to have. |
| 59 | `Sp.oneshot` | method | `oneshot(self, path, index, st, so)` | Records a file handed to Splunk with index, source type and source, and adds its size to the licence use. |
| 60 | `Sp.reading` | method | `reading(self, path)` | Says a file is still being read for the first `slow` questions about its path, counting each question. |
| 63 | `Clock` | class |  | Stands in for wall time: `sleep` only moves the clock forward. |
| 64 | `Clock.__init__` | method | `__init__(self)` | Starts the fake clock at a fixed time. |
| 65 | `Clock.now` | method | `now(self)` | Returns the fake time. |
| 66 | `Clock.sleep` | method | `sleep(self, s)` | Advances the fake time by the given seconds without waiting. |
| 69 | `world` | function | `world(**kw)` | Builds a test setting with a temporary spool folder, fake clock, downloader and disk, and returns a batch runner plus the lists of fetched and removed files. |
| 71 | `world.fetcher` | function | `fetcher(row, dest)` | Stands in for the download: writes a file of the manifest size and records it, or raises DataError for a row marked broken. |
| 74 | `world.remove` | function | `remove(path)` | Records the file name and then deletes the spooled file. |
| 75 | `world.Du` | class |  | Stands in for the disk usage answer, with a chosen number of free bytes. |
| 76 | `world.run` | function | `run = lambda sp, **k` | Runs one installer batch over the small manifest with the fake downloader, disk, clock and remover. |
| 98 | `sp.reading` | function | `sp.reading = lambda p` | Wraps the fake `reading` so that each question about a file is recorded in `order`. |
| 134 | `D.plan` | function | `D.plan = lambda todo, *a, **kw` | Plans a batch as the real function does and notes which files each batch took. |
| 161 | `dying` | function | `dying(path, index, st_, so)` | Hands a file to the fake Splunk and then, on the third file, raises KeyboardInterrupt as if the search process was killed. |
| 177 | `save_and_pause` | function | `save_and_pause(key, doc)` | Saves the state and, once after two downloads, switches the installer off as the Pause button would. |
| 188 | `flaky` | function | `flaky(row, dest)` | Fake download that fails once with a connection reset for file 2 and succeeds after that. |
| 197 | `sp.oneshot` | function | `sp.oneshot = lambda path, index, st_, so` | Records the hand-over without raising licence use, to imitate a licence figure that lags. |
| 203 | `shaky` | function | `shaky(path, index, st_, so)` | Fake hand-over to Splunk that refuses the connection on the first call and records every later one. |
| 211 | `Boom` | class | `Boom(Exception)` | Exception with status 503 that stands for a KV store that cannot be read. |
| 212 | `KvDown` | class |  | Stands in for a KV store whose state read fails with a 503 error. |
| 213 | `KvDown.__getitem__` | method | `__getitem__(self, k)` | Returns a collection whose `query_by_id` raises the 503 error. |
| 216 | `Gone404` | class | `Gone404(Exception)` | Exception with status 404 that stands for a missing state record. |
| 217 | `KvEmpty` | class |  | Stands in for a KV store that holds no installer state yet. |
| 218 | `KvEmpty.__getitem__` | method | `__getitem__(self, k)` | Returns a collection whose `query_by_id` raises the 404 error. |
| 220 | `IdxDown` | class | `IdxDown(dict)` | Stands in for an index list that cannot be read. |
| 221 | `IdxDown.__getitem__` | method | `__getitem__(self, k)` | Raises a 503 RuntimeError for any index asked. |
| 225 | `Store` | class |  | Stands in for `aeth_settings`: each write gets the next answer of a list, a status to fail with or None for done. |
| 227 | `Store.__init__` | method | `__init__(self, *answers)` | Keeps the list of answers and an empty record of what was done. |
| 228 | `Store.__getitem__` | method | `__getitem__(self, name)` | Returns itself for any collection name. |
| 229 | `Store._do` | method | `_do(self, what)` | Notes the kind of write and raises an error with the next status in the list, if there is one. |
| 232 | `Store.update` | method | `update(self, key, doc)` | Counts as an update. |
| 233 | `Store.insert` | method | `insert(self, doc)` | Counts as an insert. |
| 235 | `saving` | function | `saving(*answers)` | Saves an install state against the fake store and returns the writes made and the error text, if any. |
| 243 | `reads` | function | `reads(*answers)` | Reads the install state while the store gives these answers one after another. Returns the state, or "unread", and how often it was asked. |
| 245 | `reads.one` | function | `one(key)` | Notes the key and gives the next answer; the last one is given again and again. |
| 250 | `refused` | function | `refused()` | Raises an error with status 403. |
| 255 | `listing` | function | `listing(doc)` | Asks `reading` about a file while Splunk's list of oneshot inputs is the given document. |
| 260 | `third` | function | `third()` | Fails twice with a timeout and answers the third time. |
| 273 | `lost` | function | `lost(key, doc)` | Fails to save the state once two files were handed over. |
| 285 | `one` | function | `one(path, index, st_, so)` | Refuses the connection for the third file, once, and marks the store as down from then on. |
| 288 | `save_or_not` | function | `save_or_not(key, doc)` | Saves the state unless the store is marked as down. |
| 300 | `pressing` | function | `pressing(path, index, st_, so)` | Hands a file over and presses Pause while the last file of the batch is on its way. |
| 307 | `pause_then_blind` | function | `pause_then_blind(path, index, st_, so)` | Hands a file over; with the second one Pause is pressed and the state can no longer be read. |
| 310 | `state_or_not` | function | `state_or_not(key)` | Reads the state unless it is marked as unreadable. |
| 320 | `handing` | function | `handing(status, looks, **state)` | Runs a batch in which handing over the second file fails with the given status, and Splunk's list then gives the chosen answers. Returns the state, how often that file was handed over, and the files left. |
| 322 | `handing.one` | function | `one(path, index, st_, so)` | Notes the file and fails for the second one with the given status; hands the others over. |
| 326 | `handing.sp.reading` | function | `sp.reading = lambda p` | Gives the next prepared answer for the second file and False for every other. |
| 340 | `cut` | function | `cut(path, index, st_, so)` | Hands the first file over, but the answer is lost and the store is gone from then on. |
| 343 | `no_answer` | function | `no_answer(*a)` | Fails to reach the store once it is gone; calls the real method before that. |
| 350 | `sp.reading` | function | `sp.reading = lambda p` | Says that Splunk's list does not hold the file. |
| 353 | `sp.reading` | function | `sp.reading = lambda p` | Says that Splunk is through with every file. |
| 356 | `once` | function | `once(key, doc)` | Fails to save the state once, after a file was handed over. |
| 362 | `no_note` | function | `no_note(path, text='')` | Cannot write the note beside the second file. |
| 371 | `half_note` | function | `half_note(path, text='')` | Writes the note beside the second file and then fails once, as on a full disk. |
| 379 | `Killed` | class | `Killed(BaseException)` | Stands for the end of a run that is killed while it writes; no `except Exception` catches it. |
| 380 | `killed_writing` | function | `killed_writing(word)` | Runs a batch that is killed while it writes a given word into the note of one file, then runs the next batch. Returns what the note held and what was handed over, and checks that no file is handed over twice. |
| 381 | `killed_writing.Dies` | class |  | Is a file that raises `Killed` when the given word is written into the note of file 1. |
| 382 | `killed_writing.Dies.__init__` | method | `__init__(self, path, *a, **kw)` | Opens the real file. |
| 383 | `killed_writing.Dies.__enter__` | method | `__enter__(self)` | Returns itself for a `with` block. |
| 384 | `killed_writing.Dies.__exit__` | method | `__exit__(self, *a)` | Closes the real file at the end of the `with` block. |
| 385 | `killed_writing.Dies.write` | method | `write(self, text)` | Writes to the real file, or raises `Killed` for the given word in the note of file 1. |
| 388 | `killed_writing.Dies.read` | method | `read(self)` | Reads the real file. |
| 408 | `together` | function | `together(key)` | Reads the state and, at a thread's first read, waits until the other batch has read it too. |
| 413 | `meanwhile` | function | `meanwhile(path)` | Stands in for the look at Splunk's list: waits until the other batch has given up, then says that the file is read. |
| 414 | `one_of_two` | function | `one_of_two()` | Runs one of two batches that start together, keeps its result and signals that it has ended. |
| 424 | `and_another` | function | `and_another(path, index, st_, so)` | Starts a second batch while the first one hands over a file, keeps its note, and then hands the file over. |
| 428 | `late_lock` | function | `late_lock(where)` | Runs a whole other batch just before the first one takes its lock. |
| 444 | `sp.save` | function | `sp.save = lambda key, doc` | Fails every save of the state with a `DataError`. |
| 453 | `no_lock` | function | `no_lock(sp)` | Runs a batch that must fail because the lock cannot be made, and returns the text of the error. |
| 462 | `changed` | function | `changed(where)` | Changes the state between the first look and the lock, as a Pause or another search head would. |
| 470 | `second` | function | `second(key)` | Reads the state, but at the second read fails or finds nothing, as the case asks. |
| 474 | `unsaved` | function | `unsaved(key, doc)` | Notes what was to be saved and fails with a `DataError`. |
| 484 | `sc.Configuration` | function | `sc.Configuration = lambda **k` | Stand-in for the decorator that configures a search command: returns the class unchanged. |
| 484 | `sc.Option` | function | `sc.Option = lambda require=False, default='', validate=None` | Stand-in for a command option: returns its default value. |
| 485 | `sc.dispatch` | function | `sc.dispatch = lambda cls, *a` | Keeps the command class by its name in place of running it. |
| 493 | `D.aeth_access.caller` | function | `D.aeth_access.caller = lambda service` | Says that the caller is an admin. |
| 494 | `press_start` | function | `press_start(state, events, index='aeth_attackdata_test')` | Runs `aethdata action=start` on a given state and number of events in the index. Returns `ok`, the error text and the state after it. |
| 495 | `press_start.sp.events` | function | `sp.events = lambda name` | Gives the number of events that the index holds. |
| 495 | `press_start.D.Splunk` | function | `D.Splunk = lambda service` | Gives the command the prepared fake Splunk. |
| 502 | `lay` | function | `lay()` | Lays out spool folders with notes, a folder and a link whose names look like notes, to see that only the right ones are removed. |
| 514 | `stuck` | function | `stuck(path)` | Cannot delete the file: permission denied. |
| 520 | `sp.events` | function | `sp.events = lambda name` | Says that the index holds seven events. |
| 520 | `D.Splunk` | function | `D.Splunk = lambda service` | Gives the command the fake Splunk with a half-done install. |
| 530 | `broken_open` | function | `broken_open(req, timeout=0)` | Stands in for opening a URL and fails with a connection reset at once. |
| 534 | `Half` | class |  | Stands in for a download that sends two bytes and then breaks. |
| 535 | `Half.__init__` | method | `__init__(self)` | Starts the read counter of the breaking download. |
| 536 | `Half.read` | method | `read(self, k)` | Returns two bytes on the first read and raises a connection reset on the next. |
| 540 | `Half.__enter__` | method | `__enter__(self)` | Returns the breaking download itself for use in a with block. |
| 541 | `Half.__exit__` | method | `__exit__(self, *a)` | Lets any error from the breaking download pass on. |
| 547 | `Resp` | class |  | Stands in for a successful download: serves the given bytes in chunks. |
| 548 | `Resp.__init__` | method | `__init__(self, data)` | Keeps the bytes the fake download will serve. |
| 549 | `Resp.read` | method | `read(self, n)` | Returns the next n bytes of the fake download and drops them from the remainder. |
| 550 | `Resp.__enter__` | method | `__enter__(self)` | Returns the fake download response itself for a with block. |
| 551 | `Resp.__exit__` | method | `__exit__(self, *a)` | Lets errors raised inside the with block of the fake download pass on. |
| 553 | `opener` | function | `opener(data)` | Returns a fake URL opener that records the address asked and serves the given bytes. |
| 570 | `conf` | function | `conf = lambda f` | Returns the text of one shipped configuration file for the installer checks. |
| 582 | `_Sp` | class |  | Minimal fake Splunk for `clear_pending`: no file is still being read. |
| 583 | `_Sp.reading` | method | `reading(self, f)` | Answers False for every file. |


### tests/test_detections.py

*Tests aethdetections: download, checks against damaged and hostile files, writing all or nothing, the lock and the leftovers of a killed install.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 25 | `link_to` | function | `link_to(target, name)` | Makes a symbolic link and returns True, or False where this account may not make one; the case that needs it is then left out. |
| 31 | `starts` | function | `starts(python)` | Tells whether a Python interpreter can be started at all. |
| 40 | `D.aeth_access.caller` | function | `D.aeth_access.caller = lambda service` | Gives the user the test has chosen as the caller. |
| 41 | `D.aeth_access.audit` | function | `D.aeth_access.audit = lambda service, event, **kw` | Keeps the audit event in a list in place of writing it. |
| 46 | `tree` | function | `tree(root)` | Returns the names and contents of an app folder without `local/`, to compare before and after. |
| 56 | `local` | function | `local(root)` | Lists the names in the folder `local` of an app folder. |
| 60 | `unpacked` | function | `unpacked(path, name)` | Unpacks a package into a new folder and returns the app folder in it. |
| 70 | `Answer` | class | `Answer(io.BytesIO)` | Stands in for the answer of a web server, with status and headers. |
| 71 | `Answer.__init__` | method | `__init__(self, data=b'', status=200, to=None)` | Sets the body, the status and, for a redirect, the new address. |
| 74 | `net` | function | `net(*answers)` | Replaces the installer's network by a list of prepared answers and returns the list of addresses that are asked for. |
| 77 | `net.ask` | function | `ask(url, timeout)` | Notes the address and gives, or raises, the next prepared answer. |
| 84 | `install` | function | `install(root, force=False)` | Runs the install on an app folder and returns the answer row. |
| 85 | `status` | function | `status(root)` | Asks for the state of the detections in an app folder and returns the answer row. |
| 125 | `fresh` | function | `fresh = lambda name='run'` | Unpacks the package without detections into a new folder. |
| 174 | `refused` | function | `refused(code, words, root=None, before=None, **kw)` | Runs an install that has to end with a given code and words, and checks that every file is as before and no lock, record, temporary file or audit event stays. |
| 184 | `big.close` | function | `big.close = lambda` | Does nothing, so that the test can still see how far the answer was read. |
| 196 | `slow.read1` | function | `slow.read1 = lambda n` | Gives one byte and moves the clock on by 50 seconds, as a very slow sender would. |
| 202 | `sent_on` | function | `sent_on(url, timeout)` | Sends every request on to another address and moves the clock on by 55 seconds. |
| 209 | `opener` | function | `opener(*handlers)` | Notes the handlers, the address and the time limit, and raises the redirect that a handler without redirects lets through. |
| 218 | `packed` | function | `packed(files, *more)` | Makes a detections archive out of given files and raw members, for hostile and damaged packages. |
| 226 | `pinned` | function | `pinned(blob, name='run')` | Makes an app without detections that names a given archive as its own, and lets the network deliver it. |
| 230 | `member` | function | `member(name, kind=tarfile.REGTYPE, link='', pax=None)` | Makes a member of an archive with a chosen name, kind and link target. |
| 256 | `block` | function | `block = lambda b, own=OWN, after=AFTER` | Makes a searches file with a given block between the two marks and the app's own parts around it. |
| 271 | `os.replace` | function | `os.replace = lambda a, b` | Notes the order in which files are put in place and does the real swap. |
| 274 | `fail` | function | `fail(a, b, count=[0], n=n)` | Refuses one chosen swap with a permission error and does the others; on Windows it refuses all four tries of that swap. |
| 280 | `full` | function | `full(fd)` | Fails the third flush to the disk with "No space left on device". |
| 296 | `Killed` | class | `Killed(BaseException)` | Stands for the end of the process in the middle of an install; no `except Exception` catches it. |
| 298 | `killed` | function | `killed(a, b)` | Ends the process at the third swap and does the ones before. |
| 306 | `tmp` | function | `tmp = lambda` | Lists the temporary files left in the app folder. |
| 335 | `D.aeth_access.caller` | function | `D.aeth_access.caller = lambda s` | Raises an error whose text must not reach the user. |
| 335 | `D.aeth_access.caller` | function | `D.aeth_access.caller = lambda s` | Gives the chosen user again. |
| 354 | `conf` | function | `conf = lambda f` | Reads a file of the app as text. |
| 357 | `chunk` | function | `chunk = lambda meta` | Packs one message of Splunk's command protocol without a body. |


### tests/test_discover.js

*Tests with Node the data discovery matching of the Setup page script.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 162 | `one` | function | `one = function (o)` | Runs `checkClients` on one local client record changed by the given fields, and returns the result. |
| 209 | `seq` | function | `seq = function (p, n)` | Returns n names made of a prefix and a counter, joined by commas. |
| 255 | `acme` | function | `acme = function (o)` | Returns a sample enabled local client ACME with indexes `acme_*`, changed by the given fields. |
| 256 | `errs` | function | `errs = function (o)` | Returns the error list that `checkClients` gives for one variant of the ACME client. |
| 325 | `page` | function | `page = function (f)` | Reads one static page script of the app and returns its text. |
| 326 | `region` | function | `region = function (text, name)` | Returns the part of a script between a named start marker and end marker, and fails the test if the markers are missing. |
| 333 | `fakeEl` | function | `fakeEl = function (tag, attrs, kids)` | Stands in for a page's `el()` builder: returns a plain object with tag, attributes, children, event handlers and text. |
| 333 | `fakeEl.appendChild` | method | `appendChild(c)` | Adds a child to the list of the fake page element. |
| 333 | `fakeEl.addEventListener` | method | `addEventListener(e, fn)` | Keeps the handler under its event name so the test can fire it. |
| 334 | `fakeEl.set` | method | `set(v)` | Sets the text of the fake element; setting empty text removes its children. |
| 334 | `fakeEl.get` | method | `get()` | Returns the fake element's text, or an empty string. |
| 337 | `ret` | function | `ret = function (list)` | Builds the closing `return {...}` text that exposes the named functions of an extracted script region. |
| 466 | `pager` | function | `pager = function (p)` | Stands in for the KV read of the client list: records the path and returns the slice of 2500 rows that `limit` and `skip` ask for. |
| 487 | `mac` | function | `mac = function (o)` | Returns the search macro definition built for the ACME client record changed by the given fields. |
| 534 | `balanced` | function | `balanced = function (d)` | Checks that a macro definition is one outer pair of parentheses with balanced brackets and paired quotes. |
| 537 | `pickN` | function | `pickN = function ()` | Returns up to three pseudo-random hostile values joined by commas, from a fixed seed so that runs repeat. |
| 580 | `cc` | function | `cc = function (list)` | Runs `checkClients` on a list of client records from the release 3 script. |
| 581 | `A` | function | `A = function (o)` | Returns a sample client record ACME with its own index, changed by the given fields. |
| 582 | `B` | function | `B = function (o)` | Returns a second sample client record Beta with its own index, changed by the given fields. |
| 681 | `fakeEl2` | function | `fakeEl2 = function (tag, attrs, kids)` | Stands in for `el()` with tick boxes and a `<details>` box: adds checked, open and `removeAttribute` to the simple fake element. |
| 681 | `fakeEl2.n.removeAttribute` | function | `n.removeAttribute = function (k)` | Deletes the attribute from the fake element and closes it when the attribute is `open`. |
| 715 | `kvExact` | function | `kvExact = function (rec, cond)` | Stands in for the KV server's matching of a client condition: a record with no `client_id` matches no client term. |
| 718 | `readWith` | function | `readWith = function (picks, kv)` | Runs every read pass for the ticked clients against the fake store and returns the keys listed once each, counting what the server sent. |
| 729 | `kvNever` | function | `kvNever = function (rec, cond)` | Variant of the fake KV matching in which a condition on an empty `client_id` never matches. |
| 730 | `kvLoose` | function | `kvLoose = function (rec, cond)` | Variant of the fake KV matching in which a condition on an empty `client_id` also matches records without the field. |
| 756 | `mParts` | function | `mParts = function (box)` | Takes the multi-client picker apart into its summary button, links, find box and rows. |
| 756 | `mParts.boxes` | function | `boxes = function ()` | Returns the tick boxes of the picker's labelled rows. |
| 761 | `tick` | function | `tick = function (b, on)` | Sets a tick box and fires its change handler, as a click would. |
| 767 | `preventDefault` | method | `preventDefault()` | Does nothing: stands in for the click event's method when the test presses the None link. |
| 769 | `preventDefault` | method | `preventDefault()` | Does nothing: stands in for the click event's method when the test presses the All link. |
| 803 | `run` | function | `run = function (fail)` | Runs the page's `savePolicy` with fake requests, one of which can be made to fail, and returns what was written and shown. |
| 805 | `run.req` | function | `req = function (m, url)` | Stands in for the page's REST call: records writes, returns a new alert for reads and rejects the address chosen to fail. |
| 822 | `mk` | function | `mk = function (o)` | Returns a sample client record with an index of `*`, changed by the given fields. |
| 836 | `mk` | function | `mk = function (id, o)` | Returns a client record with the given id and empty data fields, changed by the given fields, for the macro overlap checks. |
| 864 | `mk` | function | `mk = function (id, o)` | Returns a client record with the given id for the evidence index checks, changed by the given fields. |
| 875 | `mk` | function | `mk = function (id, o)` | Makes a client record with an id, empty patterns and the given values. |
| 877 | `tables` | function | `tables = function recs` | Builds the two client tables, map and exact index names, from the rule groups of the page, as the saved search "AETH Clients - Rebuild map" would. |
| 886 | `fits` | function | `fits = function (p, v)` | Tells whether a value matches a pattern with `*`, in capital or small letters. |
| 887 | `label` | function | `label = function (t, ev)` | Works out the client of an event from the two tables in the order of the search macro. |
| 906 | `said` | function | `said = function (recs, was)` | Returns the ids of the clients whose search macro would be written again, given the macros as they were. |
| 926 | `pad` | function | `pad = function (n)` | Pads a number with zeros to four digits so that row keys sort in order. |
| 930 | `get` | function | `get = function (path)` | Stands in for the KV REST read with sort by key, skip or `$gt`; it changes the queue after early pages and can fail on a chosen call. |
| 941 | `mkList` | function | `mkList = function (withSweep)` | Builds a paged list over the fake store, with or without the read by key for Load all. |
| 941 | `mkList.passes` | function | `passes = function ()` | Gives the single read pass of the test list: a path by skip and, when asked, a path that continues after a key. |
| 941 | `mkList.order` | function | `order = function (a, b)` | Orders two rows of the fake queue by `_key`. |
| 941 | `mkList.passes.path` | function | `path = function (skip, size)` | Builds the request path for a page by position in the queue-change test. |
| 942 | `mkList.passes.sweep` | function | `sweep = function (after, size)` | Builds the request path for the next rows after a given key in the queue-change test. |
| 1004 | `make` | function | `make = function ()` | Loads a fresh copy of the shared client helpers from the Triage script, so each has its own scope. |
| 1020 | `ids` | function | `ids = function (s)` | Turns a client scope from the page script into ALL or its comma-separated ids. |
| 1147 | `get` | function | `get = function (path)` | Stands in for the KV read of the queue: records the path and returns rows whose client matches the query. |
| 1148 | `mk` | function | `mk = function ()` | Builds a paged list that reads the fake queue through the passes for all clients. |
| 1148 | `mk.passes` | function | `passes = function ()` | Turns the client read passes into list passes with their request paths. |
| 1148 | `mk.passes.path` | function | `path = function (skip, size)` | Builds a request path carrying the client condition of one pass. |
| 1383 | `own` | function | `own = function more` | Makes the smallest valid description of a ticket system, with changes on top, for `systemProblem`. |
| 1418 | `good` | function | `good = function ()` | Returns a valid sample detection pack with three detections, one per kind of source. |
| 1426 | `breakIt` | function | `breakIt = function (f)` | Applies one change to a good sample pack and returns what the pack check says. |
| 1436 | `one` | function | `one = function (f)` | Applies one change to the first detection of a good pack, expects no pack problem and returns that rule's problem. |
| 1484 | `withTests` | function | `withTests = function (f)` | Gives the first detection a test event, applies one change and returns that rule's problem. |
| 1500 | `ph` | function | `ph = function q` | Returns what the pack check says about one search, to test the rule for blanks. |
| 1540 | `st` | function | `st = function (o)` | Returns the health page's state per check for a changed set of facts. |
| 1561 | `said` | function | `said = function (v)` | Returns the Splunk row of the first-run report for a given Splunk version. |
| 1575 | `stc` | function | `stc = function (o)` | Returns the health page's rows by check name for a manifest that has data-model detections. |
| 1648 | `vals` | function | `vals = function r` | Returns the option values of the model list rows. |
| 1658 | `name` | function | `name = function p` | Returns the provider's name in capitals, as a stand-in for the names Setup shows. |
| 1670 | `provs` | function | `provs = function t` | Returns the provider ids of a `<select>`, to compare the two provider lists in Setup. |
| 1689 | `part` | function | `part = function (src, a, b)` | Cuts the text between two named markers out of a script. |
| 1747 | `no` | function | `no = function (code, error)` | Makes the answer row of a failed detections install with a code and an error text. |
| 1765 | `packFile` | function | `packFile = function id` | Makes a small valid pack file with one detection. |
| 1769 | `page` | function | `page(w)` | Loads the real packs script into a fake page with a small DOM, a Splunk of prepared answers and a clock of its own. Returns handles to press buttons, let time pass and read texts. |
| 1770 | `page.job` | function | `job = function ()` | Answers nothing special for a look at a job, unless a test gives its own. |
| 1772 | `page.Node` | class |  | A small stand-in for a page element. |
| 1772 | `page.Node.constructor` | method | `constructor(t)` | Sets the tag and empty children, attributes, styles and handlers. |
| 1773 | `page.Node.className` | method | `className()` | Returns the class of the element. |
| 1773 | `page.Node.className` | method | `className(v)` | Sets the class of the element. |
| 1773 | `page.Node.firstChild` | method | `firstChild()` | Returns the first child, or null. |
| 1773 | `page.Node.nextSibling` | method | `nextSibling()` | Returns the element after this one in its parent, or null. |
| 1774 | `page.Node.textContent` | method | `textContent(v)` | Replaces the children by a text. |
| 1774 | `page.Node.textContent` | method | `textContent()` | Returns the text of the element and all its children. |
| 1775 | `page.Node.setAttribute` | method | `setAttribute(k, v)` | Sets an attribute as text. |
| 1775 | `page.Node.getAttribute` | method | `getAttribute(k)` | Returns an attribute, or null. |
| 1775 | `page.Node.take` | method | `take(c)` | Takes a child away from its old parent and makes this element its parent. |
| 1776 | `page.Node.appendChild` | method | `appendChild(c)` | Adds a child at the end. |
| 1776 | `page.Node.insertBefore` | method | `insertBefore(c, b)` | Puts a child before another one, or at the end when that one is not there. |
| 1777 | `page.Node.addEventListener` | method | `addEventListener(e, fn)` | Keeps one handler for each event. |
| 1777 | `page.Node.click` | method | `click()` | Runs the click handler unless the element is disabled. |
| 1777 | `page.Node.click.preventDefault` | method | `preventDefault()` | Does nothing in place of stopping the browser's default action. |
| 1777 | `page.Node.all` | method | `all()` | Returns all elements below this one. |
| 1778 | `page.Node.querySelector` | method | `querySelector(q)` | Finds the first element below with a class. |
| 1780 | `page.by` | function | `by = function id` | Finds an element of the fake page by its id. |
| 1781 | `page.createElement` | function | `createElement = function t` | Makes a fake element. |
| 1781 | `page.createTextNode` | function | `createTextNode = function t` | Makes a fake text node. |
| 1781 | `page.querySelectorAll` | function | `querySelectorAll = function ()` | Finds nothing. |
| 1781 | `page.dispatchEvent` | function | `dispatchEvent = function e` | Notes the name of an event sent to the page. |
| 1782 | `page.answer` | function | `answer = function (u, method, b)` | Plays Splunk for the packs script: manifest, shelf, pack files, search jobs, installed packs, saved searches and server facts, with what the test wants to fail. |
| 1803 | `page.fetch` | function | `fetch = function (u, o)` | Fake `fetch`: checks that no address carries `output_mode` twice or a search in a GET, and gives the answer of `answer`. |
| 1807 | `page.fetch.text` | function | `text = function ()` | Gives the answer as text. |
| 1807 | `page.fetch.json` | function | `json = function ()` | Gives the answer as parsed JSON. |
| 1809 | `page.later` | function | `later = function (fn, ms)` | Fake `setTimeout`: notes when the function is due on the test's clock. |
| 1809 | `page.now` | method | `now()` | Gives the time of the test's clock. |
| 1810 | `page.aethSetupScan` | function | `aethSetupScan = function ()` | Stands in for what `setup_token.js` offers the guided run: a scan that went well. |
| 1810 | `page.constructor` | method | `constructor(t)` | Stand-in for `CustomEvent`: keeps the name. |
| 1811 | `page.quiet` | function | `quiet = function ()` | Lets all promises that are ready run. |
| 1813 | `page.run` | function | `run = function (ms, until)` | Moves the test's clock on, runs each timer when it is due, and stops early when a condition holds. |
| 1814 | `page.button` | function | `button = function t` | Finds a visible button by its text. |
| 1814 | `page.text` | function | `text = function id` | Returns the text of the element with an id. |
| 1815 | `page.now` | function | `now = function ()` | Returns the time of the test's clock. |
| 1815 | `page.press` | function | `press = function t` | Presses a button by its text; fails when it is missing or switched off. |
| 1816 | `page.p.idle` | function | `p.idle = function ()` | Lets time pass until the button of the first run can be pressed again. |
| 1817 | `page.p.report` | function | `p.report = function ()` | Returns the table of the first-run report as an object, state and text by the name of the check. |
| 1839 | `job` | function | `job = function (q, n)` | Loses the first looks at the install job, then answers 503, then "not done", and in the end lets it finish. |
| 1840 | `job` | function | `job = function q` | Loses every look at the install job, so that the page has to say that it may still be running. |
| 1841 | `job` | function | `job = function q` | Says for ever that the install job is not done, so that the page gives up after four minutes. |
| 1842 | `job` | function | `job = function q` | Says that the install job failed for want of memory. |
| 1850 | `job` | function | `job = function q` | Loses every look at the install job during "Install all packs". |
| 1854 | `rec` | function | `rec = function (id, version)` | Makes the record of an installed pack with a given version. |


### tests/test_first_install.js

*Tests with Node the first minutes of a first install in Setup: a pack whose replacement is cut off by closing the page, a log source that could not be switched on, "Finish setup" pressed while Setup is at work, writes for the CIM add-on that Splunk refuses, and an answer that is not JSON. Runs the whole of `aeth_packs.js` and `setup_token.js` in the stand-ins of `test_packs_failures.js` and `test_setup_failures.js`.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 53 | `q` | function | `q = function b` | The search in the body of a request. |
| 56 | `both` | function | `both = function (change, more)` | A page with both scripts of Setup in it, on a small Splunk with the answers the scripts need for the guided run; a check adds its own. |
| 58 | `both.w.fail` | function | `w.fail = function (m, u, b)` | The answer in place of the real one: the check's own first, then those of the guided run. |
| 63 | `slowly` | function | `slowly = function (w, ms, when)` | Lets the small Splunk do what it is asked and answer the chosen requests only after a while. |
| 63 | `slowly.w.fail` | function | `w.fail = function (m, u, b)` | The real answer, late, for a chosen request. |
| 64 | `looks` | function | `looks = function (m, u, b)` | Whether a request is the search that looks at what has arrived. |
| 64 | `fw` | function | `fw = function (i, after)` | The answer of that search with one firewall log in the given index. |
| 65 | `macro` | function | `macro = function p` | The definitions written to the firewall's macro since the last mark. |
| 65 | `line` | function | `line = function p` | The status line under Scan again. |
| 66 | `report` | function | `report = function p` | The rows of the guided run's report, by their name. |
| 67 | `said` | function | `said = function (p, box)` | The first status line of a block. |
| 67 | `hold` | function | `hold = function p` | The choice between Hold and Run. |
| 67 | `notes` | function | `notes = function p` | All notes of the Access block in one text. |
| 68 | `configured` | function | `configured = function p` | How often the app was marked as set up since the last mark. |
| 68 | `HELD` | function | `HELD = function ()` | One detection held by Setup. |
| 68 | `NOBODY` | function | `NOBODY = function w` | Takes the client out of the small Splunk. |
| 69 | `addClient` | function | `addClient = function p` | Types a new client into the list, without saving it. |
| 70 | `check` | function | `check = function (name, test)` | Pairs the name of a check with the function that runs it. |
| 76 | `on` | function | `on = function (u, m)` | Plays Splunk for the pack check: lists one search of the pack, and at the first search that is deleted keeps a copy of the installed packs and never answers, like a page that is closed there. |
| 90 | `on` | function | `on = function (u, m)` | Plays Splunk for the pack check: refuses with 503 the write that marks the pack's record as incomplete. |
| 105 | `on` | function | `on = function u` | Plays Splunk for the Finish check: answers the request for the first pack file 30 seconds late, so that Setup stays at work. |
| 114 | `p.window.aethSetupBusy` | function | `p.window.aethSetupBusy = function ()` | Stands in for the packs script and says that Setup is at work. |
| 121 | `p.window.aethSetupBusy` | function | `p.window.aethSetupBusy = function ()` | Stands in for the packs script and says that Setup is not at work. |
| 130 | `on` | function | `on = function (u, m)` | Plays Splunk for the CIM check: the add-on is there or not, two pack searches of which one reads a data model, and a 503 for the write that switches that search off or that sets an empty index setting. |
| 146 | `on` | function | `on = function (u, m)` | Plays Splunk for the CIM check: the add-on is there, and its index settings answer 200 with a body that has no definition. |
| 159 | `on` | function | `on = function (u, m)` | Answers the requests of the overlap check: it holds the read of the CIM add-on for 30 seconds, so that the guided run stays at work, answers every deletion, and hands back one scheduled search for the pack that is being removed. |
| 213 | `admin/macros` | function | `admin/macros = function ()` | The answer that lists the two macros as they are in the small Splunk now. |
| 218 | `one` | function | `one = function (w, late)` | Prepares the stand-in Splunk for a first run with one log source, the firewall, that is not switched on; `late` says from the body of a write how long its answer takes. |
| 218 | `one.admin/macros` | function | `admin/macros = function ()` | What the search for the macros answers: the firewall's definition as it is at that moment. |
| 219 | `one.w.fail` | function | `w.fail = function (m, u, b)` | Answers a write of the firewall's macro late; the write itself is done at once. |
| 219 | `now` | function | `now = function p` | The definition of the firewall source's search macro as Splunk holds it now. |
| 236 | `seen` | function | `seen = function ()` | How many sources show their needed field as seen. |
| 245 | `start` | function | `start = function ()` | Opens the page and saves the clients while the access lists cannot be written. |
| 254 | `unheld` | function | `unheld = function ()` | Opens the page and saves a first client while no detection can be held. |
| 287 | `lock` | function | `lock = function v` | Ticks or unticks "Locked to the SOC roles" under Access. |
| 288 | `w.fail` | function | `w.fail = function (m, u, b)` | Takes the first write of the access list of the alerts, does it only after 90 seconds and answers then. |
| 349 | `packsSay` | function | `packsSay = function t` | The text of the pack section. |
| 349 | `writes` | function | `writes = function t` | The requests that change something, without the searches. |
| 351 | `on` | function | `on = function (u, m)` | Plays Splunk for the check of a switch that stops half way: refuses the list of a pack's searches. |
| 355 | `on` | function | `on = function (u, m, b)` | Plays Splunk for that check: lists the pack's searches, takes the pack's record and loses the answer. |
| 359 | `on` | function | `on = function (u, m)` | Plays Splunk for the check of a switch that stops half way: refuses the write of a pack's search and, when asked to, the list of packs after it. |
| 364 | `source` | function | `source = function (x, on)` | One Windows source as Splunk lists it, selecting by source type only or by the name of the log as well. |
| 367 | `on` | function | `on = function (u, m, b)` | Plays Splunk for that check: keeps the mode of "Work alongside" and loses the answer to its write. |
| 371 | `on` | function | `on = function (u, m, b)` | Plays Splunk for that check: two Windows sources, of which one may be refused, and the mode, which may not be readable afterwards. |
| 381 | `mac` | function | `mac = function n` | The answer that lists the app's macros, with the given number of Windows sources that still select by source type only. |
| 382 | `on` | function | `on = function (u, m)` | Plays Splunk for that check: "Work alongside" is on, and none, one or two Windows sources are still to be rewritten. |
| 388 | `name` | function | `name = function ()` | The name in the first row of the client list. |
| 395 | `w.fail` | function | `w.fail = function (m, u)` | Makes every read of a record in `aeth_settings` answer 503 with a page of HTML while the test says the store is down. |


### tests/test_fixpass.py

*Regression tests for defects fixed in the queue action, AI and Hudson Rock commands.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 43 | `logged` | function | `logged()` | Captures standard error while a queue helper is called directly and yields the buffer, then restores it. |
| 50 | `volume` | function | `volume(**cols)` | Points the queue action at the fake REST-level Splunk of the volume test and resets its collections to those given. |
| 61 | `test_q1_one_clients_entity_cannot_take_another_clients_key` | function | `test_q1_one_clients_entity_cannot_take_another_clients_key()` | Tests that a bar in a site entity name cannot make the same dedupe key as another client's entity. |
| 79 | `test_q1_a_bar_in_the_rule_id_cannot_pass_for_a_client` | function | `test_q1_a_bar_in_the_rule_id_cannot_pass_for_a_client()` | Tests that a bar in a rule id cannot make a site alert's dedupe key equal a client's. |
| 86 | `test_q1_keys_without_a_bar_and_engine_keys_are_as_before` | function | `test_q1_keys_without_a_bar_and_engine_keys_are_as_before()` | Tests that older dedupe keys and the keys of governor and flood notices keep their form. |
| 101 | `test_q2_two_detections_with_one_title_are_two_alerts` | function | `test_q2_two_detections_with_one_title_are_two_alerts()` | Tests that two rules sharing a title make separate alerts, and later hits update the right one. |
| 102 | `test_q2_two_detections_with_one_title_are_two_alerts.same` | function | `same = lambda host, rid, cl='a'` | Builds a result row for one host and rule id under the shared title, for client a by default. |
| 113 | `test_q2_policy_is_applied_per_detection_not_per_title` | function | `test_q2_policy_is_applied_per_detection_not_per_title()` | Tests that a mute and a tuning exclusion apply to their own rule, not to another rule with the same title. |
| 115 | `test_q2_policy_is_applied_per_detection_not_per_title.same` | function | `same = lambda host, rid, **more` | Builds a row of client a under the shared title with extra fields for the policy test. |
| 124 | `test_q2_max_alerts_lump_and_flood_count_by_detection` | function | `test_q2_max_alerts_lump_and_flood_count_by_detection()` | Tests that the `max_alerts` lump counts each client's groups and that the flood notice counts each rule's. |
| 125 | `test_q2_max_alerts_lump_and_flood_count_by_detection.same` | function | `same = lambda host, rid, cl='a'` | Builds a result row under the shared title for the lump and flood test. |
| 142 | `Sink` | class | `Sink(object)` | Stands in for Splunkd where only `events` matters: records requests and stored events and refuses the calls a rule chooses. |
| 144 | `Sink.__init__` | method | `__init__(s, refuse=lambda index, n: False)` | Takes a rule saying which index and call number fails, and starts empty lists of calls and stored events. |
| 145 | `Sink.events` | method | `events(s, st, rows, host, index='')` | Records index and size of the request, raises IOError if the rule refuses it, else keeps the events. |
| 151 | `test_q3_every_index_is_batched_and_a_failed_batch_costs_only_itself` | function | `test_q3_every_index_is_batched_and_a_failed_batch_costs_only_itself()` | Tests that events go to each index in batches of 500 and that a refused batch loses only its own events. |
| 163 | `test_q3_one_index_failing_never_stops_another` | function | `test_q3_one_index_failing_never_stops_another()` | Tests that a failing index, or any raised error, never stops events going to the other indexes. |
| 170 | `test_q3_one_index_failing_never_stops_another.Odd` | class | `Odd(Sink)` | Variant of the fake `Sink` whose event writes raise an unexpected RuntimeError. |
| 171 | `test_q3_one_index_failing_never_stops_another.Odd.events` | method | `events(s, *a)` | Raises RuntimeError for every request to the event sink. |
| 176 | `test_q3_the_run_survives_and_its_summary_counts_the_events` | function | `test_q3_the_run_survives_and_its_summary_counts_the_events()` | Tests that a queue run with failing indexes still saves alerts and reports how many events were not stored. |
| 190 | `test_q3_real_helper_never_sent_one_unbounded_request` | function | `test_q3_real_helper_never_sent_one_unbounded_request()` | Tests that the queue action never sends more than 500 events in one request. |
| 198 | `test_q4a_giving_up_is_per_client` | function | `test_q4a_giving_up_is_per_client()` | Tests that when the store refuses one client's alerts, saving gives up on that client only. |
| 215 | `test_q4b_a_document_that_is_not_json_is_skipped_and_counted` | function | `test_q4b_a_document_that_is_not_json_is_skipped_and_counted()` | Tests that an alert that cannot be written as JSON is left out and logged while the others are saved in one batch. |
| 217 | `test_q4b_a_document_that_is_not_json_is_skipped_and_counted.doc` | function | `doc = lambda k, **more` | Builds a minimal alert document with a key and any extra fields. |
| 227 | `test_q4c_a_document_over_the_byte_bound_goes_alone` | function | `test_q4c_a_document_over_the_byte_bound_goes_alone()` | Tests that an alert larger than the byte limit of a batch is sent by itself and nothing is dropped. |
| 229 | `test_q4c_a_document_over_the_byte_bound_goes_alone.doc` | function | `doc = lambda k, pad=0` | Builds an alert document whose summary is padded to a chosen size. |
| 241 | `test_q5_a_strange_time_never_stops_the_run` | function | `test_q5_a_strange_time_never_stops_the_run()` | Tests that odd or missing `_time` values never stop a run and fall back to other rows or to now. |
| 256 | `test_q5_dedupe_window_falls_back_to_a_day` | function | `test_q5_dedupe_window_falls_back_to_a_day()` | Tests that a blank or bad `dedupe_window` means one day. |
| 270 | `test_q5_the_flood_notice_counts_only_saved_alerts` | function | `test_q5_the_flood_notice_counts_only_saved_alerts()` | Tests that the flood notice counts the alerts that were saved and states how many could not be. |
| 271 | `test_q5_the_flood_notice_counts_only_saved_alerts.flood` | function | `flood = lambda n, start=0` | Builds n result rows on different hosts for client a under one rule. |
| 272 | `test_q5_the_flood_notice_counts_only_saved_alerts.every` | function | `every = lambda k` | Builds a rule for the fake store that refuses every k-th flood alert. |
| 290 | `test_q6_a_missing_host_sourcetype_or_server_is_a_dash` | function | `test_q6_a_missing_host_sourcetype_or_server_is_a_dash()` | Tests that a row with no host, source type or server is matched to clients as if the value were a dash. |
| 296 | `test_q6_a_missing_host_sourcetype_or_server_is_a_dash.who` | function | `who = lambda **row` | Returns the client id that `client_of` picks for a row with the given fields. |
| 308 | `no_registry` | function | `no_registry()` | Returns two fake KV stores whose client list cannot be read: one without the collection, one whose query fails. |
| 312 | `no_registry.boom` | function | `boom(*a, **k)` | Raises IOError to stand for a client collection that does not answer. |
| 317 | `test_a1_an_unreadable_registry_keeps_a_policy_change_narrow` | function | `test_a1_an_unreadable_registry_keeps_a_policy_change_narrow()` | Tests that with an unreadable client list, an AI policy change stays limited to the alert's own client. |
| 334 | `free` | function | `free = lambda a` | Says whether an alert is untouched: no AI mark and no owner. |
| 337 | `gather` | function | `gather(kv, page, want, keep=free)` | Runs `_open_alerts` and `fair_pick` on a fake queue and returns the picked ids, the queries asked and the warnings logged. |
| 346 | `test_a2_a_client_seen_on_the_first_page_can_still_give_more` | function | `test_a2_a_client_seen_on_the_first_page_can_still_give_more()` | Tests that the AI's pick reads more of a client's alerts beyond the first page, so shares stay fair. |
| 363 | `test_a2_a_page_of_turned_down_alerts_is_not_the_end_of_a_client` | function | `test_a2_a_page_of_turned_down_alerts_is_not_the_end_of_a_client()` | Tests that a page of already owned alerts does not stop the search for a client's free ones. |
| 374 | `test_a2_no_question_is_asked_that_cannot_change_the_pick` | function | `test_a2_no_question_is_asked_that_cannot_change_the_pick()` | Tests that the AI's pick asks no further KV queries when they could not change the result. |
| 387 | `test_a2_the_number_of_questions_is_bounded_and_said` | function | `test_a2_the_number_of_questions_is_bounded_and_said()` | Tests that the pick stops after 25 queries and logs which clients may have more alerts. |
| 402 | `test_a2_a_failed_follow_up_keeps_what_was_read_and_says_so` | function | `test_a2_a_failed_follow_up_keeps_what_was_read_and_says_so()` | Tests that a failed follow-up query keeps the alerts already read and logs it, while a failed first query raises. |
| 404 | `test_a2_a_failed_follow_up_keeps_what_was_read_and_says_so.NoNe` | class | `NoNe(S.Data)` | Variant of the fake collection that refuses queries with `$ne`. |
| 405 | `test_a2_a_failed_follow_up_keeps_what_was_read_and_says_so.NoNe.query` | method | `query(s, query=None, sort='', limit=10 ** 6, skip=0)` | Records and rejects a `$ne` query with IOError; answers other queries as usual. |
| 411 | `test_a2_a_failed_follow_up_keeps_what_was_read_and_says_so.NoTop` | class | `NoTop(S.Data)` | Variant of the fake collection whose top-up query for client b fails. |
| 412 | `test_a2_a_failed_follow_up_keeps_what_was_read_and_says_so.NoTop.query` | method | `query(s, query=None, sort='', limit=10 ** 6, skip=0)` | Raises IOError for a query about client b and answers every other one. |
| 419 | `test_a2_a_failed_follow_up_keeps_what_was_read_and_says_so.down` | function | `down(*a, **k)` | Raises IOError to make the first alert query fail. |
| 424 | `test_a3_rule_on_that_cannot_remove_the_switch_is_an_error` | function | `test_a3_rule_on_that_cannot_remove_the_switch_is_an_error()` | Tests that switching a rule back on raises when the off switch cannot be deleted, but not when none exists. |
| 425 | `test_a3_rule_on_that_cannot_remove_the_switch_is_an_error.boom` | function | `boom(key)` | Stands in for a KV delete that fails with a 503 error. |
| 426 | `test_a3_rule_on_that_cannot_remove_the_switch_is_an_error.NotFound` | class | `NotFound(Exception)` | Exception with status 404 for a switch row that does not exist. |
| 427 | `test_a3_rule_on_that_cannot_remove_the_switch_is_an_error.gone` | function | `gone(key)` | Stands in for a KV delete that finds nothing and raises the 404 error. |
| 444 | `test_h1_the_address_host_is_what_the_url_parser_says` | function | `test_h1_the_address_host_is_what_the_url_parser_says()` | Tests that a stolen login is given to a client by the real host of its address, not by text in the query or path. |
| 446 | `test_h1_the_address_host_is_what_the_url_parser_says.who` | function | `who = lambda url, user='bob', dom='salesforce.com'` | Returns the client that Hudson Rock attribution gives a login with this address and user. |
| 458 | `iso` | function | `iso = lambda t` | Formats epoch seconds as a UTC ISO time. |
| 462 | `cred` | function | `cred(n, t, dom, user=None)` | Builds one fake Hudson Rock record with a stealer family, dates and one employee login on the given domain. |
| 467 | `hudson_site` | function | `hudson_site(data, domains=SITES, clients=(), stored=(), before=None, fail=None, **settings)` | Sets up a fake site and Hudson Rock service that pages 20 records oldest first, and returns a function that pulls plus the request bodies sent. |
| 472 | `hudson_site.api` | function | `api(method, url, headers, body=None, timeout=25)` | Stands in for the Hudson Rock API: records the body, runs hooks, can fail, and returns records from `start_date` on, 20 per page with a cursor. |
| 488 | `conf` | function | `conf = lambda` | Returns the stored Hudson Rock settings row of the fake site. |
| 489 | `held` | function | `held = lambda` | Returns the sorted Hudson Rock record ids stored in the fake collection. |
| 492 | `test_h2_every_record_carries_its_account_and_client_key` | function | `test_h2_every_record_carries_its_account_and_client_key()` | Tests that stored credential records carry account and client, a combined `acct_client` key and no password. |
| 505 | `test_h2_records_stored_before_the_field_are_given_it_once` | function | `test_h2_records_stored_before_the_field_are_given_it_once()` | Tests that older credential records get `acct_client` once, over several runs if large, without stopping the pull. |
| 513 | `test_h2_records_stored_before_the_field_are_given_it_once.data.update` | function | `data.update = lambda key, doc` | Wraps the fake collection's update to note which keys were written. |
| 529 | `test_h2_records_stored_before_the_field_are_given_it_once.boom` | function | `boom(*a, **k)` | Stands in for an update on a busy KV store and raises IOError. |
| 534 | `test_h3_reading_again_is_safe_records_are_known_by_their_key` | function | `test_h3_reading_again_is_safe_records_are_known_by_their_key()` | Tests that reading the same records again stores and alerts nothing twice. |
| 550 | `test_h3a_the_start_time_never_passes_what_another_batch_has_not_read` | function | `test_h3a_the_start_time_never_passes_what_another_batch_has_not_read()` | Tests that the next pull's start time never moves past records one domain batch has not yet seen. |
| 554 | `test_h3a_the_start_time_never_passes_what_another_batch_has_not_read.late` | function | `late(body, n)` | Adds a new record for the first batch while the second batch is being requested. |
| 567 | `test_h3b_pages_read_before_a_rate_limit_are_kept` | function | `test_h3b_pages_read_before_a_rate_limit_are_kept()` | Tests that pages read before a rate limit are stored and each run moves on. |
| 571 | `test_h3b_pages_read_before_a_rate_limit_are_kept.limited` | function | `limited = lambda body, n` | Makes the fake service answer 429 for the second page. |
| 578 | `test_h3b_a_batch_that_always_ends_the_run_cannot_starve_the_rest` | function | `test_h3b_a_batch_that_always_ends_the_run_cannot_starve_the_rest()` | Tests that a domain batch that always fails does not stop the other batches from being read. |
| 582 | `test_h3b_a_batch_that_always_ends_the_run_cannot_starve_the_rest.broken` | function | `broken = lambda body, n` | Makes the fake service answer 503 for the second batch of domains. |
| 596 | `test_h3b_an_unread_batch_holds_the_start_time_by_hold_at_most` | function | `test_h3b_an_unread_batch_holds_the_start_time_by_hold_at_most()` | Tests that an unread batch holds the start time back by no more than `HOLD`. |
| 603 | `test_h3c_a_batch_with_no_records_has_not_read_up_to_now` | function | `test_h3c_a_batch_with_no_records_has_not_read_up_to_now()` | Tests that a batch with no records does not move the start time up to now. |
| 606 | `test_h3c_a_batch_with_no_records_has_not_read_up_to_now.late` | function | `late(body, n)` | Creates a record for the first domain while the second batch is read. |
| 620 | `test_h3d_a_failure_without_a_message_is_still_a_failure` | function | `test_h3d_a_failure_without_a_message_is_still_a_failure()` | Tests that a batch failing with an empty exception counts as failed and is retried first next run. |
| 621 | `test_h3d_a_failure_without_a_message_is_still_a_failure.Quiet` | class | `Quiet(Exception)` | Exception with no message, used as a silent failure. |
| 622 | `test_h3d_a_failure_without_a_message_is_still_a_failure.http` | function | `http(method, url, headers, body=None, timeout=25)` | Fake Hudson Rock call that fails silently for the second batch and returns one record otherwise. |
| 629 | `test_h3d_a_failure_without_a_message_is_still_a_failure.never` | function | `never(method, url, headers, body=None, timeout=25)` | Fake Hudson Rock call that always fails silently. |
| 672 | `_rec` | function | `_rec = lambda t` | Builds a minimal record with only an upload date for the start time checks. |


### tests/test_gate.py

*Tests who gets which records from the gate, against a stand-in Splunk.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 29 | `fresh` | function | `fresh()` | Builds the starting KV data of the gate test: settings, clients acme, beta and a removed one, and alerts, notes, jobs and policy rows. |
| 47 | `match` | function | `match(doc, q)` | Checks a row against a KV query with `$and`, `$or` and equality. |
| 57 | `Splunk` | class | `Splunk(object)` | Stands in for Splunk behind the gate: an in-memory KV store, a role table and tokens of test users, with a log of every request. |
| 58 | `Splunk.__init__` | method | `__init__(self)` | Starts fresh data, an empty request log and an empty set of (token, collection) pairs that Splunk itself denies. |
| 62 | `Splunk.http` | method | `http(self, method, url, token, body=None)` | Fakes Splunk REST: answers the user context, role list and KV reads, writes, deletes and batch saves, with 401, 403, 404 or 409 as Splunk would. |
| 99 | `ask` | function | `ask(token, method='GET', c='', k='', body=None, cache=None, **q)` | Sends one request through the gate's `answer` with a user token and returns the status and decoded payload. |
| 105 | `keys` | function | `keys = lambda rows` | Returns the sorted `_key` values of the rows. |
| 180 | `sent` | function | `sent(ev)` | Returns the audit event as the gate passed it on. |
| 218 | `broken` | function | `broken(what)` | Returns a fake HTTP call that answers 500 for any address containing the given text. |
| 219 | `broken.http` | function | `http(method, url, token, body=None)` | Answers 500 for the chosen address and passes every other call to the fake Splunk. |
| 228 | `failing` | function | `failing(what, how)` | Makes a fake Splunk in which one address fails in a given way: a status, a text that is not JSON, or no answer. |
| 230 | `failing.http` | function | `http(method, url, token, body=None)` | Gives the fault for that address and passes every other request on. |
| 235 | `through` | function | `through(token, http, method='GET', body=None, **q)` | Sends one request through the gate with a user's token and returns the status and the parsed answer. |
| 239 | `say` | function | `say = lambda got` | Returns the text of the first message in an answer of the gate. |
| 282 | `G.time.time` | function | `G.time.time = lambda` | Moves the gate's clock past its cache lifetime so that cached access is read again. |
| 318 | `G.aeth_access._server_secret` | function | `G.aeth_access._server_secret = lambda` | Gives the gate a made-up server secret, so that ticket proofs can be made. |
| 334 | `mark` | function | `mark = lambda who, **new` | Sends the alert with a few changed fields as one user and returns the status. |


### tests/test_governor.py

*Tests the noise governor and mutes of the queue action.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 20 | `Sd` | class |  | Stands in for the queue's KV access in the governor test: alerts, rule switches and mutes in memory. |
| 21 | `Sd.__init__` | method | `__init__(s)` | Starts with no alerts, switches or mutes. |
| 22 | `Sd.find` | method | `find(s, c, query, limit=1)` | Returns mutes, alerts matching a dedupe key (open ones only for the notice query) or a rule's alerts since a time. |
| 31 | `Sd.insert` | method | `insert(s, c, doc)` | Stores a rule switch by key, or appends a row to the fake governor collections. |
| 34 | `Sd.update` | method | `update(s, c, k, doc)` | Replaces the stored row under a key in the fake governor store. |
| 37 | `gov` | function | `gov = lambda rid, rule` | Runs the queue's governor for one rule on the fake store with the standard alert limit. |


### tests/test_hudson.py

*Tests the Hudson Rock command's handling of records.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 32 | `http` | function | `http(method, url, headers, body=None, timeout=25)` | Stands in for the Hudson Rock API: checks address and key and returns two pages of the same record with a cursor. |


### tests/test_jobboard.py

*Runs job board tasks from the board to the result against stand-ins for each AI provider and for Splunk: done, waiting, declined, stopped, another model.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 20 | `Option` | class | `Option(object)` | Stands in for Splunk's command option: a value that can be set on the command and has a default. |
| 21 | `Option.__init__` | method | `__init__(self, require=False, default='', validate=None, **kw)` | Stores the option's default value. |
| 22 | `Option.__set_name__` | method | `__set_name__(self, owner, name)` | Remembers the name the option has in its class. |
| 23 | `Option.__get__` | method | `__get__(self, obj, cls)` | Returns the value set on the command, or the default. |
| 24 | `Option.__set__` | method | `__set__(self, obj, value)` | Stores the value on the command object. |
| 25 | `sc.Configuration` | function | `sc.Configuration = lambda **kw` | Stands in for the class decorator of Splunk's command library; it changes nothing. |
| 26 | `sc.dispatch` | function | `sc.dispatch = lambda cls, *a` | Catches the command class that `main()` hands over, so that the test can run it itself. |
| 33 | `Data` | class | `Data(object)` | Stands in for one KV store collection, kept in a list. |
| 34 | `Data.__init__` | method | `__init__(self, rows=())` | Starts the collection with copies of the given records. |
| 35 | `Data.query` | method | `query(self, query=None, sort=None, limit=0, skip=0, **kw)` | Returns the records that match a KV store query with `$and`, `$or` and equal values, with `skip` and `limit`. |
| 36 | `Data.query.hit` | function | `hit(r, q)` | Tells whether one record matches a condition. |
| 38 | `Data.query_by_id` | method | `query_by_id(self, key)` | Returns the record with that key or raises `KeyError`. |
| 42 | `Data.update` | method | `update(self, key, doc)` | Replaces the record with that key, as the KV store does. |
| 43 | `Data.insert` | method | `insert(self, doc)` | Adds a record under a new key. |
| 46 | `Splunk` | class | `Splunk(object)` | Stands in for Splunk: its KV store, its search parser as recorded from 9.0.0, and searches that return one row. |
| 48 | `Splunk.__init__` | method | `__init__(self, ai, jobs)` | Fills the collections with the AI settings and the tasks of the test. |
| 51 | `Splunk.parse` | method | `parse(self, q, **kw)` | Returns what the search parser of Splunk 9.0.0 answered for that search. |
| 53 | `Splunk.oneshot` | method | `oneshot(self, spl, **kw)` | Notes the search it was asked to run and returns one row. |
| 57 | `board` | function | `board(ai, jobs=(JOB,), http=None, action='work', **opts)` | Runs the command once with the given AI settings and tasks. Returns its rows, the tasks, the conversation and the stand-in for Splunk. |
| 64 | `board.c._audit` | function | `c._audit = lambda *a` | Does nothing, in place of the audit trail. |
| 70 | `Provider` | class | `Provider(object)` | Stands in for OpenAI, Claude and Kimi: asks for a search first, then reports, and fails where the test says so. |
| 72 | `Provider.__init__` | method | `__init__(self, spl='index=wineventlog EventCode=1 \| head 5', fail=None)` | Takes the search to ask for and the answers that shall be failures. |
| 73 | `Provider.__call__` | method | `__call__(self, method, url, headers, body=None, timeout=90)` | Notes one request and answers it in the shape of the provider it was sent to. |
| 116 | `gone` | function | `gone(url, body)` | Fails like a provider that cannot be reached. |
| 125 | `time.time` | function | `time.time = lambda` | Sets the clock past the first waiting time. |
| 126 | `time.time` | function | `time.time = lambda` | Sets the clock past the second waiting time. |
| 148 | `Meanwhile` | class | `Meanwhile(Provider)` | Stand-in for an AI provider that finishes another task while the first one is being answered, as a second run would. |
| 149 | `Meanwhile.__call__` | method | `__call__(self, *a, **k)` | Marks JOB-2 as done by the other run and then answers like the ordinary stand-in. |


### tests/test_licence.py

*Checks the licence guard: the original licence text, the notice and the rules in every file, a second stamping changes nothing, and what the installed app says when the licence or a notice is missing.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 61 | `look` | function | `look = lambda` | Runs the brand check on the copied app and returns `{file: ok}`. |
| 74 | `inside` | function | `inside = lambda path` | Returns content, mode and time of every file in a package, by name. |


### tests/test_okta.py

*Tests the Okta collector's address check, paging and handling of Okta's answers.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 38 | `ev` | function | `ev = lambda n` | Builds a minimal Okta log event published at second n. |
| 40 | `pages` | function | `pages(answers)` | Returns a fake Okta getter that serves the prepared answers in order. |
| 42 | `pages.get` | function | `get(url, token)` | Records the address and token asked and returns the next prepared answer. |
| 77 | `_Sp` | class | `_Sp(o.Splunk)` | A fake splunkd for the Okta collector that gives prepared answers. |
| 78 | `_Sp.__init__` | method | `__init__(self, answers)` | Sets the answers and empty lists of what was asked and saved. |
| 79 | `_Sp.call` | method | `call(self, method, path, body=None)` | Notes the request and gives the prepared answer for the last part of its path, or a 404. |
| 81 | `_Sp.token` | method | `token(self)` | Gives a fixed token. |
| 82 | `_Sp.save` | method | `save(self, key, doc)` | Notes which record was saved. |
| 83 | `_stderr` | function | `_stderr(fn)` | Runs a function and returns its result and what it wrote to stderr. |
| 97 | `o.collect` | function | `o.collect = lambda *a, **k` | Fake collection run that notes its call and finds no events. |
| 101 | `o.Splunk` | function | `o.Splunk = lambda key, sp=sp` | Gives the collector the prepared fake splunkd. |
| 108 | `_Out` | class | `_Out(object)` | Stands in for a stdout with the Windows code page, to see that events are written as UTF-8. |
| 109 | `_Out.__init__` | method | `__init__(self)` | Sets a raw buffer and a text side in cp1252. |
| 110 | `_Out.write` | method | `write(self, s)` | Writes through the text side, which fails for characters that the code page lacks. |
| 111 | `_Out.flush` | method | `flush(self)` | Flushes the text side. |
| 115 | `sp.save` | function | `sp.save = lambda key, doc` | Notes the key and the record that was saved. |
| 115 | `o.Splunk` | function | `o.Splunk = lambda key` | Gives the collector this one fake splunkd. |
| 116 | `o.collect` | function | `o.collect = lambda *a, **k` | Fake collection run that finds one event with unusual characters. |
| 125 | `_Tok` | class | `_Tok(_Sp)` | A fake splunkd that reads the token with the real method. |


### tests/test_optimize.py

*Tests the Optimizer command's measurements, filters and undo against a made-up day of logs.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 29 | `e4688` | function | `e4688(new, parent, cmd, pid='0x16c', ppid='0x6fac', rec=1, label='S-1-16-16384')` | Builds the text of a classic Windows Security 4688 process creation event with the given programs and command line. |
| 37 | `esec` | function | `esec(code, rec=1)` | Builds a short classic Security event with another event code. |
| 41 | `xml` | function | `xml(channel, eid, data, rec=1)` | Builds a Windows event in XML form for a channel, event id and data fields. |
| 42 | `xml.esc` | function | `esc = lambda s` | Escapes the XML special characters of a value. |
| 48 | `sysmon` | function | `sysmon = lambda eid, data, rec=1` | Builds a Sysmon XML event with a rule name field added. |
| 49 | `load` | function | `load = lambda image, lib=SYS + 'dbghelp.dll', signed='true', status='Valid', rec=1` | Builds a Sysmon image-load event (id 7) with chosen library and signature state. |
| 51 | `wrote` | function | `wrote = lambda image, target, rec=1` | Builds a Sysmon file-create event (id 11). |
| 52 | `born` | function | `born = lambda image, cmd, parent, pcmd, rec=1` | Builds a Sysmon process-creation event (id 1) with image, command line and parent. |
| 54 | `xml4688` | function | `xml4688 = lambda new, cmd, parent` | Builds a Security 4688 event in XML form. |
| 62 | `F` | function | `F = lambda t, log, x` | Returns the Optimizer's self-noise filter for one topic and log. |
| 63 | `hit` | function | `hit = lambda t, log, raw` | Says whether that filter matches a raw event, choosing the form from the event text. |
| 109 | `ev` | function | `ev = lambda image, cmd, parent=SYS + 'cmd.exe'` | Parses a Sysmon process event built from image and command line with the Optimizer's parser. |
| 110 | `ok` | function | `ok = lambda e, n=1` | Returns whether the Optimizer would accept a filter for n copies of an event. |
| 152 | `Err` | class | `Err(Exception)` | Fake splunkd error that carries an HTTP status. |
| 153 | `Err.__init__` | method | `__init__(self, status)` | Takes the status and sets the message to HTTP and that number. |
| 162 | `World` | class | `World(object)` | Stands in for a whole Splunk server for the Optimizer: inputs, indexes, licence, saved state and searches answered from one made-up day. |
| 165 | `World.__init__` | method | `__init__(self, clean=False, uf=False)` | Sets up the inputs, licence, disk and empty state of the made-up server, optionally a clean one or one with a forwarder. |
| 179 | `World.server` | method | `server(self)` | Returns the made-up server's name, hosts, system, cores, folders and minimum free disk. |
| 180 | `World.licence` | method | `licence(self)` | Returns the made-up licence use and quota. |
| 181 | `World.warnings` | method | `warnings(self)` | Reports no licence warnings. |
| 182 | `World.slots` | method | `slots(self, cores)` | Returns nine search slots. |
| 183 | `World.inputs` | method | `inputs(self)` | Lists the made-up input stanzas with their app and settings. |
| 184 | `World.read_input` | method | `read_input(self, app, stanza)` | Returns a copy of one input's settings in the made-up server. |
| 185 | `World.write_input` | method | `write_input(self, app, stanza, key, value)` | Changes one input setting, or raises a 403 error if the key or stanza is set to fail. |
| 188 | `World.reload` | method | `reload(self, kind)` | Records the reload and makes the current settings apply from the present fake time. |
| 189 | `World.indexes` | method | `indexes(self)` | Returns two made-up indexes with size and limit, one nearly full. |
| 190 | `World.disk` | method | `disk(self, path)` | Returns the made-up disk's free and total space. |
| 191 | `World.app_records` | method | `app_records(self, app, coll)` | Says that no app holds records in any collection. |
| 192 | `World.readers` | method | `readers(self)` | Returns the reader table loaded by the test. |
| 193 | `World.renames` | method | `renames(self)` | Maps one renamed source type back to the standard one. |
| 194 | `World.alerts` | method | `alerts(self, at)` | Returns the made-up and opened alerts created since a time. |
| 195 | `World.open_alert` | method | `open_alert(self, doc)` | Keeps an alert the Optimizer opens. |
| 196 | `World.audit` | method | `audit(self, event)` | Keeps an audit event the Optimizer writes. |
| 197 | `World.load` | method | `load(self, key)` | Returns a saved Optimizer state document by key, or None. |
| 198 | `World.save` | method | `save(self, key, kind, value, at=None)` | Stores a state document with its kind as JSON text. |
| 199 | `World.take` | method | `take(self, key, value)` | Saves a lease only if the key is free and says whether it did. |
| 202 | `World.drop` | method | `drop(self, key)` | Removes a stored document from the made-up server. |
| 203 | `World.changes` | method | `changes(self)` | Returns the stored change records in key order. |
| 205 | `World.settings_at` | method | `settings_at(self, t)` | Returns the input settings that were in force at a given time. |
| 208 | `World.logged` | method | `logged(self, raw, host, t, conf)` | Says whether an event would still be indexed under the blacklist filters in force. |
| 214 | `World.day` | method | `day(self, sec, a, b)` | Makes the events of the Security or Sysmon log between two times, leaving out what the settings of that time switch off. |
| 217 | `World.day.every` | function | `every(kind, make)` | Adds events of one kind at its daily rate within the time span. |
| 222 | `World.day.pid` | function | `pid = lambda *p` | Makes a process id in hex from the given parts. |
| 232 | `World.day.assist` | function | `assist(i)` | Makes the process events of one Splunk Assist run, or nothing when its inputs are off. |
| 250 | `World.total` | method | `total(self, sec, start, end)` | Estimates events and bytes a day from 24 sample minutes. |
| 257 | `World.search` | method | `search(self, spl, earliest, latest, count=0, max_time=50)` | Stands in for running SPL: recognises each Optimizer search and returns made-up counts or events; an unknown search fails the test. |
| 265 | `World.search.hosts` | function | `hosts = lambda n` | Splits an event count between the server and, when set, a forwarder host. |
| 284 | `play` | function | `play()` | Returns a standard made-up server and an admin caller for the tests. |
| 291 | `by` | function | `by = lambda found` | Indexes a list of findings by their id. |
| 292 | `near` | function | `near = lambda a, b, off=0.12` | Says whether a number is within a share of an expected value. |
| 298 | `w.indexes` | function | `w.indexes = lambda` | Replaces the made-up index list with a test data index and a nearly full firewall index. |
| 301 | `w.clock` | function | `w.clock = lambda` | Gives the Optimizer the fake time of the made-up server. |
| 341 | `w.save` | function | `w.save = lambda key, kind, v, at=None` | Wraps saving so that the order of saves and input writes can be checked. |
| 341 | `w.write_input` | function | `w.write_input = lambda a, s, k, v` | Wraps the input write so that it is noted in the same order list as the saves. |
| 349 | `refused` | function | `refused(fn, *words)` | Runs a call, expects an `OptError` holding all the words, and returns its text. |
| 370 | `w.read_input` | function | `w.read_input = lambda a, s` | Makes every input read back with empty blacklists. |
| 400 | `w.search` | function | `w.search = lambda *a, **k` | Wraps the fake search so that each one takes 100 seconds on a fake clock. |
| 411 | `more` | function | `more = lambda facts` | Returns the made-up day with a changed hour for one source. |
| 416 | `al` | function | `al = lambda rid, n, e='h'` | Builds n alert rows of one rule and entity. |
| 438 | `call` | function | `call = lambda action, who=who, **k` | Runs one Optimizer action on the checked made-up server as the admin or another caller. |
| 455 | `flat` | function | `flat = lambda n, last=None` | Builds 72 hourly counts of n before the test hour, with a chosen value for that hour. |
| 485 | `Body` | class | `Body(object)` | Stands in for a splunklib response holding a JSON document. |
| 486 | `Body.__init__` | method | `__init__(self, doc)` | Keeps the document and sets the response body to itself. |
| 487 | `Body.read` | method | `read(self)` | Returns the document of the fake Optimizer response as JSON bytes. |
| 488 | `Data` | class | `Data(object)` | Stands in for the `aeth_optimizer` KV collection with 404 and 409 errors. |
| 489 | `Data.__init__` | method | `__init__(self)` | Starts the fake Optimizer collection empty. |
| 490 | `Data.query_by_id` | method | `query_by_id(self, k)` | Returns the document under a key in the fake Optimizer collection, or raises a 404 error. |
| 493 | `Data.update` | method | `update(self, k, doc)` | Replaces an existing Optimizer document, or raises a 404 error. |
| 496 | `Data.insert` | method | `insert(self, doc)` | Adds a document, or raises a 409 error if its key exists. |
| 500 | `Data.delete_by_id` | method | `delete_by_id(self, k)` | Removes the document with that key from the Optimizer stand-in. |
| 501 | `Data.query` | method | `query(self, query='{}', sort='', limit=0, skip=0, fields=None)` | Returns the stored documents of the queried kind, in key order, with skip and limit. |
| 502 | `Service` | class | `Service(object)` | Stands in for the splunklib service used by the real Optimizer adapter: records GET and POST calls. |
| 503 | `Service.__init__` | method | `__init__(self)` | Starts an empty call list and the fake Optimizer collection. |
| 504 | `Service.get` | method | `get(self, path, **kw)` | Records the call; answers 404 for the gate and one event log input otherwise. |
| 508 | `Service.post` | method | `post(self, path, **kw)` | Records the POST and returns one result row. |
| 510 | `UrlEncoded` | class | `UrlEncoded(str)` | Stands in for splunklib's pre-encoded path text, to catch a path that would be encoded twice. |
| 511 | `UrlEncoded.__new__` | method | `__new__(cls, val='', skip_encode=False)` | Fails unless `skip_encode` is set, then returns the text unchanged. |
| 520 | `says` | function | `says(doc)` | Runs a search of the Optimizer against a given answer and returns its rows or the error text. |
| 521 | `says.sv.post` | function | `sv.post = lambda path, **kw` | Gives the prepared document as the answer to the search. |
| 529 | `sv.post` | function | `sv.post = lambda path, **kw` | Gives an empty body as the answer to a search. |
| 530 | `w2.search` | function | `w2.search = lambda *a, **k` | Gives the Optimizer an answer that holds only an error, to see that nothing is stored from it. |
| 539 | `sv.get` | function | `sv.get = lambda path, **kw` | Gives a useless answer to every read except those of the gate. |
| 542 | `store_.query_by_id` | function | `store_.query_by_id = lambda *a, **k` | Gives a useless answer for records and lists of the Optimizer's store. |
| 544 | `closed` | function | `closed(status)` | Makes a `get` that always fails with a given status. |
| 545 | `closed.get` | function | `get(path, **kw)` | Raises the error with that status. |
| 548 | `sv.get` | function | `sv.get = lambda path, **kw` | Gives an empty list: the collection holds no record. |
| 549 | `sv.get` | function | `sv.get = lambda path, **kw` | Gives a list with one record. |
| 552 | `gateway` | function | `gateway(held=False, views=0, rows=None, broken=False)` | Runs a check with the Splunk Secure Gateway app busy and chosen signs of its use. Returns the finding about it. |
| 554 | `gateway.search` | function | `search(spl, *a, **k)` | Gives the prepared rows, or an error, for the search about opened pages, and the usual rows for others. |
| 564 | `Shut` | class | `Shut(object)` | Stands in for a collection whose query gives a fixed answer or an error. |
| 565 | `Shut.__init__` | method | `__init__(self, how)` | Keeps the answer or the error. |
| 566 | `Shut.query` | method | `query(self, **k)` | Raises the error or returns the answer. |
| 569 | `only` | function | `only = lambda how` | Makes the two collections `readers` asks for: no rule switched off, and pack rules that answer in a given way. |
| 578 | `w3.readers` | function | `w3.readers = lambda` | Fails to say what the app reads, so that the check has to stop without storing. |
| 587 | `Option` | class | `Option(object)` | Stands in for splunklib's `Option` so the Optimizer command can be imported without the SDK. |
| 588 | `Option.__init__` | method | `__init__(self, **kw)` | Keeps the default of a fake command option. |
| 589 | `Option.__set_name__` | method | `__set_name__(self, owner, name)` | Notes the attribute name of the option in the Optimizer test. |
| 590 | `Option.__get__` | method | `__get__(self, obj, cls)` | Returns the option value stored on the command, else its default. |
| 591 | `Option.__set__` | method | `__set__(self, obj, value)` | Stores a value for the option on the Optimizer command object. |
| 592 | `sc.Configuration` | function | `sc.Configuration = lambda **kw` | Fake `Configuration` decorator that leaves the Optimizer command class as it is. |
| 592 | `sc.dispatch` | function | `sc.dispatch = lambda cls, *a` | Records the Optimizer command class instead of running it. |
| 594 | `O.Splunk` | function | `O.Splunk = lambda service` | Makes the Optimizer command use the made-up server in place of the real Splunk adapter. |
| 595 | `ask` | function | `ask(caller, scope=None, **opts)` | Runs the `aethoptimize` command as a given caller with options and returns its single row. |
| 596 | `ask.O.aeth_access.caller` | function | `O.aeth_access.caller = lambda s` | Replaces the caller lookup with the given caller. |
| 596 | `ask.O.aeth_access.caller_scope` | function | `O.aeth_access.caller_scope = lambda s, who=None` | Replaces the client scope lookup with all clients or none. |
| 605 | `unread_scope` | function | `unread_scope(caller, scope)` | Asks the Optimizer's page for its state as a user whose scope is given by a function, and returns the row. |
| 606 | `unread_scope.O.aeth_access.caller` | function | `O.aeth_access.caller = lambda s` | Gives the prepared caller. |
| 612 | `world.load` | function | `world.load = lambda key` | Makes loading state raise ValueError with a path in it, to check that the error shown hides the text. |
| 615 | `conf` | function | `conf = lambda f` | Reads a shipped file of the app for the Optimizer checks. |


### tests/test_optimize_ui.js

*Tests the Optimizer page script with Node.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 17 | `read` | function | `read = function f` | Reads a file of the app by relative path as UTF-8 text. |
| 58 | `F` | function | `F = function o` | Returns what the page script makes of one finding with the given fields. |
| 84 | `ids` | function | `ids = function s` | Turns grouped findings into one line of group names and finding ids. |
| 88 | `page` | function | `page(answers)` | Runs the Optimize page script with a fake browser and fake answers, and returns helpers to press buttons and read the page, plus the searches sent. |
| 90 | `page.Node` | class |  | Stands in for a DOM element in the fake browser: tag, children, attributes, style and event handlers. |
| 90 | `page.Node.constructor` | method | `constructor(t)` | Creates an empty fake element of the given tag. |
| 91 | `page.Node.className` | method | `className()` | Returns the fake element's class attribute or an empty string. |
| 91 | `page.Node.firstChild` | method | `firstChild()` | Returns the first child of the fake element or null. |
| 91 | `page.Node.lastChild` | method | `lastChild()` | Returns the last child of the fake element or null. |
| 92 | `page.Node.textContent` | method | `textContent(v)` | Sets the fake element's own text and removes its children. |
| 92 | `page.Node.textContent` | method | `textContent()` | Returns the own text of the fake element followed by that of all its children. |
| 93 | `page.Node.setAttribute` | method | `setAttribute(k, v)` | Stores an attribute on the fake element as text. |
| 93 | `page.Node.getAttribute` | method | `getAttribute(k)` | Returns an attribute of the fake element, or null. |
| 93 | `page.Node.appendChild` | method | `appendChild(c)` | Appends a child, sets its parent and returns it, in the fake DOM. |
| 94 | `page.Node.insertBefore` | method | `insertBefore(c, b)` | Inserts a child before another one in the fake element, or at the end. |
| 94 | `page.Node.addEventListener` | method | `addEventListener(e, fn)` | Keeps the event handler of the fake element so that a test can fire it. |
| 94 | `page.Node.focus` | method | `focus()` | Makes this fake element the document's active element. |
| 95 | `page.Node.all` | method | `all()` | Returns every element below this fake element. |
| 97 | `page.every` | function | `every = function ()` | Returns every element inside the fake dashboard panels. |
| 98 | `page.createElement` | function | `createElement = function t` | Stands in for `document.createElement` and returns a new fake element. |
| 98 | `page.createTextNode` | function | `createTextNode = function t` | Stands in for `document.createTextNode` with an object holding only the text. |
| 98 | `page.getElementById` | function | `getElementById = function i` | Stands in for `document.getElementById`: returns the panel with that id, else any element of the fake page with it, else null. |
| 99 | `page.querySelectorAll` | function | `querySelectorAll = function q` | Returns the fake elements that carry the attribute named in a `[name]` selector. |
| 100 | `page.setTimeout` | function | `setTimeout = function (fn, ms)` | Records the callback and delay without running it. |
| 100 | `page.clearTimeout` | method | `clearTimeout()` | Does nothing: stands in for the browser's `clearTimeout`. |
| 100 | `page.setInterval` | function | `setInterval = function ()` | Stands in for the browser's `setInterval`: returns a fixed id and never runs the callback. |
| 100 | `page.clearInterval` | method | `clearInterval()` | Does nothing: stands in for the browser's `clearInterval` in the fake window. |
| 101 | `page.fetch` | function | `fetch = function (u, o)` | Stands in for `fetch`: records the search or address and answers from the test's answer function, with an HTTP error when asked. |
| 101 | `page.fetch.text` | function | `text = function ()` | Returns the fake answer as JSON text. |
| 103 | `page.press` | function | `press = function k` | Finds the button with a given `data-k`, checks it exists and clicks it unless disabled. |
| 103 | `page.has` | function | `has = function k` | Says whether the fake page has an element with that `data-k`. |
| 103 | `page.text` | function | `text = function x` | Returns the text of one fake dashboard panel. |
| 103 | `page.shown` | function | `shown = function x` | Says whether a panel of the fake page is visible. |
| 105 | `rest` | function | `rest = function ()` | Waits a few milliseconds so that the page's pending promises finish. |
| 105 | `row` | function | `row = function (o, ok)` | Wraps a value as the single result row the `aethoptimize` command returns. |
| 108 | `having` | function | `having = function o` | Returns a deep copy of the base check report with the given fields changed. |


### tests/test_osint.py

*Tests the threat-list input: its three lookup files are made when they are missing, also when no list can be reached, and a table with rows is never replaced by an empty one. And the wait after a first install: the status of a list is written only when a stand-in for Splunk says that its index is open, the list is fetched and written once, a refusal or no answer ends the wait, and an answer that never ends does not hold the input.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 36 | `read` | function | `read = lambda name` | Returns the bytes of one file in the test's lookups folder. |
| 44 | `IndexReply` | class |  | Stand-in for splunkd's answer to the question for an index: status 200 and a body. |
| 45 | `IndexReply.__init__` | method | `__init__(self, body)` | Keeps the body the answer will give. |
| 46 | `IndexReply.__enter__` | method | `__enter__(self)` | Lets the answer be used in a `with` block. |
| 47 | `IndexReply.__exit__` | method | `__exit__(self, *args)` | Ends the `with` block; there is nothing to close. |
| 48 | `IndexReply.getcode` | method | `getcode(self)` | Returns the status 200. |
| 49 | `IndexReply.read` | method | `read(self, limit)` | Returns the body, cut at the number of bytes asked for. |
| 52 | `ready_body` | function | `ready_body(index='aeternae', disabled=False)` | Makes the JSON splunkd gives for one index, with its name and whether it is disabled. |
| 56 | `FakeIndex` | class |  | Stand-in for the opener that would ask splunkd: records every request and answers what the test set. |
| 57 | `FakeIndex.open` | method | `open(self, req, timeout)` | Records the request and its timeout and returns the answer of the test, or "open" when none is set. |
| 62 | `fake_opener` | function | `fake_opener(*args)` | Takes the place of `build_opener` in the input: remembers the handlers it was given and returns the stand-in, so that the test opens no socket. |
| 69 | `O.settle` | function | `O.settle = lambda` | Takes the place of the pause after an index that opened late and counts it instead of waiting. |
| 72 | `run_input` | function | `run_input(lists, metadata=True, index='aeternae')` | Runs the input's `main()` the way Splunk starts it for the given lists and returns what it wrote to Splunk. The stanzas name their index, and the address and session of Splunk are handed over unless the test leaves them out. |
| 107 | `no_route` | function | `no_route(url, limit=0)` | Stands in for the download and fails like a server that cannot reach the list. |
| 116 | `O.fetch` | function | `O.fetch = lambda url, limit=0` | Stands in for the download and answers with a list of two addresses. |
| 129 | `broken` | function | `broken()` | Stands in for `ensure_tables` and fails like a folder that cannot be written. |
| 142 | `downloaded` | function | `downloaded(url, limit=0)` | Stands in for the download and counts it: a packed ASN table of a thousand rows for `iptoasn`, two addresses for every other list. |
| 147 | `written` | function | `written(path, header, rows)` | Records the name of every lookup file the input writes, then writes it. |
| 151 | `late_index` | function | `late_index(req)` | Answers as Splunk does after a first install: seven times "not there", seven times "there, disabled", then open. Fails the test when a status was written before, or when the list was not written yet. |
| 175 | `O.fetch` | function | `O.fetch = lambda url, limit=0` | Stands in for the download and answers with the Feodo list as it is when it is rightly empty. |
| 185 | `denied` | function | `denied(req)` | Answers the question for the index with a refusal (401 or 403). |
| 203 | `answer` | function | `answer = lambda req` | Answers that the index `custom` is open. |
| 213 | `answer` | function | `answer = lambda req, raw=raw` | Answers with the body under test, as it is. |
| 220 | `answer` | function | `answer = lambda req, code=code` | Answers every question for the index with 404 or 503. |
| 229 | `stalled` | function | `stalled(req)` | Answers only when the test lets it, three seconds at most: an answer that does not end. |


### tests/test_packs.py

*Tests the offline pack checker and the converters in packs.py.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 120 | `P` | function | `P = lambda *c` | Makes the answer of Splunk's parser from pairs of command and arguments. |
| 129 | `Asked` | class | `Asked(splunk.Splunk)` | A Splunk client whose parser gives prepared answers and notes every question. |
| 130 | `Asked.__init__` | method | `__init__(self, status, body, more=None, no_post=False)` | Takes the answer, more answers for single searches, and whether this Splunk refuses the POST. |
| 131 | `Asked._req` | method | `_req(self, method, path, params=None, body=None, **k)` | Notes the question and gives the prepared answer, or 405 for the method that this Splunk refuses. |
| 139 | `W` | function | `W = lambda inner` | Makes the parser's answer for a `map` that runs the given search. |
| 145 | `L` | function | `L = lambda out` | Makes a search that reads one list and writes another, and the parser's answer for it. |


### tests/test_packs_failures.js

*Tests with Node the pack section of Setup while Splunk is starting, refuses, does not answer or gives something else than asked.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 34 | `packFile` | function | `packFile = function id` | Makes a small valid pack file with one detection. |
| 39 | `page` | function | `page(w)` | Loads the real packs script into a fake page as in `test_discover.js`, and lets a test answer any request itself through `on`; with `finish` it also gives the page a "Finish setup" button, so that the Okta checks can see it switched off. Also keeps every request that was sent, and hands the fake window back for `window.aethSetupBusy`. |
| 40 | `page.job` | function | `job = function ()` | Answers nothing special for a look at a job, unless a test gives its own. |
| 42 | `page.Node` | class |  | A small stand-in for a page element. |
| 42 | `page.Node.constructor` | method | `constructor(t)` | Sets the tag and empty children, attributes, styles and handlers. |
| 43 | `page.Node.className` | method | `className()` | Returns the class of the element. |
| 43 | `page.Node.className` | method | `className(v)` | Sets the class of the element. |
| 43 | `page.Node.firstChild` | method | `firstChild()` | Returns the first child, or null. |
| 43 | `page.Node.nextSibling` | method | `nextSibling()` | Returns the element after this one in its parent, or null. |
| 44 | `page.Node.textContent` | method | `textContent(v)` | Replaces the children by a text. |
| 44 | `page.Node.textContent` | method | `textContent()` | Returns the text of the element and all its children. |
| 45 | `page.Node.setAttribute` | method | `setAttribute(k, v)` | Sets an attribute as text. |
| 45 | `page.Node.getAttribute` | method | `getAttribute(k)` | Returns an attribute, or null. |
| 45 | `page.Node.take` | method | `take(c)` | Takes a child away from its old parent and makes this element its parent. |
| 46 | `page.Node.appendChild` | method | `appendChild(c)` | Adds a child at the end. |
| 46 | `page.Node.insertBefore` | method | `insertBefore(c, b)` | Puts a child before another one, or at the end when that one is not there. |
| 47 | `page.Node.removeChild` | method | `removeChild(c)` | Takes a child out. |
| 48 | `page.Node.addEventListener` | method | `addEventListener(e, fn)` | Keeps one handler for each event. |
| 48 | `page.Node.click` | method | `click()` | Runs the click handler unless the element is disabled. |
| 48 | `page.Node.click.preventDefault` | method | `preventDefault()` | Does nothing in place of stopping the browser's default action. |
| 48 | `page.Node.all` | method | `all()` | Returns all elements below this one. |
| 49 | `page.Node.querySelector` | method | `querySelector(q)` | Finds the first element below with a class. |
| 51 | `page.by` | function | `by = function id` | Finds an element of the fake page by its id. |
| 52 | `page.createElement` | function | `createElement = function t` | Makes a fake element. |
| 52 | `page.createTextNode` | function | `createTextNode = function t` | Makes a fake text node. |
| 52 | `page.querySelectorAll` | function | `querySelectorAll = function ()` | Finds nothing. |
| 52 | `page.dispatchEvent` | function | `dispatchEvent = function e` | Notes the name of an event sent to the page. |
| 53 | `page.answer` | function | `answer = function (u, method, b)` | Plays Splunk for the packs script, after the test's own `on` was asked: manifest, shelf, pack files, search jobs, installed packs, saved searches, macros and server facts. |
| 76 | `page.fetch` | function | `fetch = function (u, o)` | Fake `fetch`: checks the address, notes the request in `sent` and gives the answer, after a delay when the answer asks for one. |
| 82 | `page.reply` | function | `reply = function j` | Turns a prepared answer into a response: lost, an HTTP status, a web page in place of JSON, a bare list or an object. |
| 84 | `page.reply.text` | function | `text = function ()` | Gives the answer as text. |
| 84 | `page.reply.json` | function | `json = function ()` | Gives the answer as parsed JSON. |
| 86 | `page.later` | function | `later = function (fn, ms)` | Fake `setTimeout`: notes when the function is due on the test's clock. |
| 86 | `page.now` | method | `now()` | Gives the time of the test's clock. |
| 88 | `page.win.aethSetupScan` | function | `win.aethSetupScan = function ()` | Stands in for what `setup_token.js` offers the guided run: the result the check asks for, or a scan that went well. |
| 89 | `page.constructor` | method | `constructor(t)` | Stand-in for `CustomEvent`: keeps the name. |
| 90 | `page.quiet` | function | `quiet = function ()` | Lets all promises that are ready run. |
| 92 | `page.run` | function | `run = function (ms, until)` | Moves the test's clock on, runs each timer when it is due, and stops early when a condition holds. |
| 93 | `page.button` | function | `button = function t` | Finds a visible button by its text. |
| 93 | `page.text` | function | `text = function id` | Returns the text of the element with an id. |
| 94 | `page.now` | function | `now = function ()` | Returns the time of the test's clock. |
| 94 | `page.press` | function | `press = function t` | Presses a button by its text; fails when it is missing or switched off. |
| 95 | `page.p.idle` | function | `p.idle = function ()` | Lets time pass until the button of the first run can be pressed again. |
| 96 | `page.p.report` | function | `p.report = function ()` | Returns the table of the first-run report as an object, state and text by the name of the check. |
| 101 | `rec` | function | `rec = function (id, version, more)` | Makes the record of an installed pack with a given version and other fields on top. |
| 102 | `packsUrl` | function | `packsUrl = function u` | Tells whether an address is that of the installed packs. |
| 102 | `writes` | function | `writes = function t` | Returns the requests that change something: no reads, and no searches or parser questions. |
| 103 | `text` | function | `text = function t` | Returns the text of the packs section. |
| 103 | `rules` | function | `rules = function t` | Returns all detection records that were sent to be stored. |
| 104 | `ready` | function | `ready = function w` | Opens the page with the detections installed, lets it settle, and forgets the requests made until then. |
| 110 | `oktaParts` | function | `oktaParts = function x` | Finds the parts of the Okta box in the fake page: the address field, the token field, the Save button and its status line. |
| 111 | `oktaPost` | function | `oktaPost = function (u, m)` | True for the request that writes the Okta settings, so that a check can hold it or let it fail. |
| 113 | `on` | function | `on = function (u, m)` | Answers the requests of the Okta lock checks: it holds the read of the saved searches for 30 seconds, so that something else in Setup is still at work when Save is pressed. |
| 120 | `on` | function | `on = function (u, m)` | Answers the requests of the Okta waiting checks: it holds either the settings write or the token write for 30 seconds, so that the check can see the lock held and then released. |
| 130 | `on` | function | `on = function (u, m)` | Answers the requests of the Okta failure checks: it refuses either the settings write or the token write with status 503, so that the check can see the lock released, the token kept and "Not saved" said. |
| 143 | `on` | function | `on = function u` | Answers 503 for the installed packs while `down` is set: the page must look again by itself. |
| 147 | `on` | function | `on = function u` | Refuses the list of installed packs with 403: the page must ask once and say so. |
| 149 | `on` | function | `on = function u` | Keeps the list of installed packs at 503 through a first run. |
| 152 | `on` | function | `on = function u` | Answers 503 for the first four reads of the installed packs, so that the first run succeeds in the end. |
| 154 | `on` | function | `on = function u` | Answers 503 for the installed packs while the shelf can be read. |
| 156 | `on` | function | `on = function u` | Gives an object where the list of installed packs should be. |
| 159 | `parser 503` | function | `parser 503 = function u` | Fault: the search parser answers 503. |
| 159 | `parser gone` | function | `parser gone = function u` | Fault: the search parser does not answer. |
| 159 | `parser 403` | function | `parser 403 = function u` | Fault: the search parser refuses with 403. |
| 159 | `parser 500 with a text` | function | `parser 500 with a text = function u` | Fault: the search parser answers 500 with a message. |
| 159 | `parser 405` | function | `parser 405 = function u` | Fault: the search parser refuses both ways of asking with 405. |
| 160 | `jobs 500` | function | `jobs 500 = function (u, m, b)` | Fault: starting a try of a detection answers 500. |
| 160 | `no room` | function | `no room = function (u, m, b)` | Fault: Splunk has no room for another search. |
| 161 | `odd answer` | function | `odd answer = function (u, m, b)` | Fault: the answer to a try holds nothing. |
| 161 | `a page` | function | `a page = function (u, m, b)` | Fault: a web page comes back in place of the answer to a try. |
| 165 | `on` | function | `on = function u` | Fails the first two questions to the parser, so that the third decides. |
| 171 | `on` | function | `on = function u` | Answers the parser with the commands of this case. |
| 175 | `on` | function | `on = function (u, m, b)` | Answers the parser with a writing command when it is asked about the search of a test event. |
| 179 | `at` | function | `at = function r` | Returns the place of the first request that matches, to check the order of the steps. |
| 183 | `gone` | function | `gone = function (u, m)` | Lists one old search of the pack, so that something has to be taken out. |
| 184 | `on` | function | `on = function (u, m)` | Lets the storing of the detections fail after the old version was taken out. |
| 187 | `on` | function | `on = function u` | Gives an object without entries where the pack's searches should be listed. |
| 192 | `on` | function | `on = function (u, m)` | Lets one deletion after another fail in the way the test chooses. |
| 196 | `one` | function | `one = function (u, m)` | Lists one search of the pack and lets every deletion succeed. |
| 198 | `go` | function | `go = function ()` | Presses the button under test, with the second press for Remove, and waits three seconds. |
| 199 | `on` | function | `on = function (u, m)` | Breaks the list of installed packs after the page has settled, before a button is pressed. |
| 200 | `on` | function | `on = function (u, m)` | Answers 503 for exactly one read of the installed packs. |
| 207 | `on` | function | `on = function u` | Gives an empty list of searches with an error beside it. |
| 211 | `on` | function | `on = function (u, m, b)` | Gives a try of a detection an answer without a count. |
| 212 | `on` | function | `on = function (u, m, b)` | Gives the first try over 24 hours no count and the second one the usual answer. |
| 213 | `on` | function | `on = function (u, m, b)` | Gives the count as a number and not as a text. |
| 217 | `cimAt` | function | `cimAt = function (add, off)` | Answers for an install with or without the CIM add-on, with a data-model search that is on or off. Where the add-on is there its index settings answer as Splunk answers, with a definition. |
| 218 | `cimRun` | function | `cimRun = function (add, off)` | Does a first run with that answer and returns the row about data-model detections and the switches that were sent. |
| 225 | `on` | function | `on = function u` | Lets the reads that match an address fail during the first run, to see which rows become "Could not be checked". |
| 228 | `on` | function | `on = function (u, m, b)` | Lets the searches that match a text fail during the first run. |
| 230 | `on` | function | `on = function u` | Lets the parser fail during the first run. |
| 237 | `store` | function | `store = function on` | Does a first run with two KV collections in the manifest and returns the row about storage. |
| 250 | `day` | function | `day = function (u, b, id)` | Tells whether a request is the 24 hour try of a given detection. |
| 251 | `on` | function | `on = function (u, m, b)` | Lets the try of the second detection end with 504 after 30 seconds: only that one is parked. |
| 259 | `many` | function | `many = function k` | Makes a pack with a given number of detections. |
| 259 | `slowFor` | function | `slowFor = function k` | Lets the 24 hour tries of the first so many detections fail after 26 seconds. |
| 265 | `on` | function | `on = function (u, m, b)` | Lets a changing number of tries be too slow, to see from which number on the pack stops. |
| 270 | `overtaken` | function | `overtaken = function v` | Makes a page where another version of the pack is installed while its detections are being tried. |
| 270 | `overtaken.s.on` | function | `s.on = function (u, m, b)` | Installs the other version at the moment of the 24 hour try. |
| 270 | `packWrites` | function | `packWrites = function t` | Returns the changes that were sent, without the saved report of the first run. |
| 270 | `isAt` | function | `isAt = function v` | Checks which version of the pack is installed at the end. |
| 278 | `on` | function | `on = function (u, m, b)` | Lets the store go away before or during the tries of a pack. |
| 281 | `on` | function | `on = function u` | Answers the creation of a source macro with a given status: after 409 it is updated, after 503 the install stops. |
| 284 | `on` | function | `on = function u` | Answers 503 for the installed packs while `down` is set, after a pack was switched off. |
| 284 | `off` | function | `off = function ()` | Presses "Switch off" and waits a second. |
| 288 | `okta` | function | `okta = function (key, f)` | Answers reads of one record of `aeth_settings` with what a function gives. |
| 288 | `parts` | function | `parts = function t` | Finds the fields and the Save button of the Okta form. |
| 288 | `saves` | function | `saves = function t` | Returns the writes to `aeth_settings` that were sent. |
| 295 | `on` | function | `on = function (u, m)` | Answers the saving of the Okta form with a given status, to see when the record is created and when the page says "Not saved". |
| 297 | `on` | function | `on = function (u, m)` | Answers 503 when the Okta token is saved: it must be sent once only. |
| 299 | `on` | function | `on = function u` | Keeps the store unreadable until `down` is cleared, with the saved Okta settings behind it. |
| 299 | `again` | function | `again = function ()` | Finds the buttons "Read again" near the Okta form. |
| 303 | `on` | function | `on = function u` | Answers 503 for the last run of the Okta collector while `down` is set. |
| 307 | `on` | function | `on = function (u, m)` | Answers 503 for an add-on or for the saved mode, first of all. |
| 310 | `on` | function | `on = function u` | Gives a list of macros that is no list or comes with an error. |
| 313 | `on` | function | `on = function (u, m)` | Gives the pack one saved search and refuses the write of it with 503, so that the switch fails after its first step has begun. |
| 317 | `on` | function | `on = function (u, m)` | Lists one Windows source that "Work alongside" would rewrite and refuses the write of it with 503, so that the rewrite fails after it has begun. |
| 321 | `on` | function | `on = function u` | Answers 503 for the report of the last first run while `down` is set. |
| 323 | `on` | function | `on = function (u, m)` | Gives the old report of the first run so late that a new run has ended meanwhile. |
| 326 | `on` | function | `on = function (u, m)` | Answers 503 for every write to `aeth_settings`: each must be sent once only. |
| 329 | `on` | function | `on = function u` | Lets the list of saved searches fail while the CIM add-on is installed. |


### tests/test_pages_failures.js

*Tests with Node the triage, job board, Tuning and Optimizer pages and the AI box while Splunk cannot answer.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 19 | `read` | function | `read = function (f)` | Reads one of the app's page scripts as text. |
| 21 | `Node` | class |  | A small stand-in for a page element. |
| 22 | `Node.constructor` | method | `constructor(tag, text)` | Sets the tag, the text, an empty value and empty children, attributes, styles and handlers. |
| 23 | `Node.className` | method | `className()` | Returns the class of the element. |
| 23 | `Node.className` | method | `className(v)` | Sets the class of the element. |
| 24 | `Node.childNodes` | method | `childNodes()` | Returns the children. |
| 24 | `Node.firstChild` | method | `firstChild()` | Returns the first child, or null. |
| 24 | `Node.lastChild` | method | `lastChild()` | Returns the last child, or null. |
| 25 | `Node.options` | method | `options()` | Returns the children as the options of a list. |
| 25 | `Node.nextSibling` | method | `nextSibling()` | Returns the element after this one in its parent, or null. |
| 26 | `Node.classList` | method | `classList()` | Returns an object that adds, removes and toggles classes of the element. |
| 26 | `Node.classList.set` | function | `set = function ()` | Splits the class text into single classes. |
| 26 | `Node.classList.add` | function | `add = function c` | Adds a class once. |
| 26 | `Node.classList.remove` | function | `remove = function c` | Takes a class away. |
| 26 | `Node.classList.toggle` | function | `toggle = function (c, on)` | Switches a class on or off and returns whether it is on now. |
| 27 | `Node.textContent` | method | `textContent(v)` | Replaces the children by a text. |
| 27 | `Node.textContent` | method | `textContent()` | Returns the text of the element and all its children. |
| 28 | `Node.setAttribute` | method | `setAttribute(k, v)` | Sets an attribute, and with it the value or the hidden state. |
| 28 | `Node.getAttribute` | method | `getAttribute(k)` | Returns an attribute, or null. |
| 28 | `Node.removeAttribute` | method | `removeAttribute(k)` | Takes an attribute away. |
| 29 | `Node.insertBefore` | method | `insertBefore(c, b)` | Takes the child from its old parent and puts it before another one, or at the end. |
| 30 | `Node.appendChild` | method | `appendChild(c)` | Adds a child at the end. |
| 30 | `Node.removeChild` | method | `removeChild(c)` | Takes a child out. |
| 31 | `Node.contains` | method | `contains(n)` | Tells whether an element lies in this one. |
| 32 | `Node.addEventListener` | method | `addEventListener(e, fn)` | Keeps one handler for each event. |
| 32 | `Node.focus` | method | `focus()` | Does nothing. |
| 32 | `Node.scrollIntoView` | method | `scrollIntoView()` | Does nothing. |
| 32 | `Node.getBoundingClientRect` | method | `getBoundingClientRect()` | Says that the element is at the top left corner. |
| 33 | `Node.all` | method | `all()` | Returns all elements below this one. |
| 34 | `Node.querySelectorAll` | method | `querySelectorAll(q)` | Finds the elements below that have the classes of the last part of the selector. |
| 34 | `Node.querySelector` | method | `querySelector(q)` | Finds the first element for a selector that is a single class; null for any other. |
| 38 | `soon` | function | `soon = function ()` | Waits until the promises that are ready have run. |
| 39 | `PageDate` | class |  | A Date that goes by the test's clock. |
| 39 | `PageDate.constructor` | method | `constructor(...a)` | Makes a date from the given values, or from the test's clock when there are none. |
| 39 | `PageDate.now` | method | `now()` | Returns the time of the test's clock. |
| 40 | `rest` | function | `rest = function ()` | Waits 15 milliseconds of real time, so that chains of promises come to an end. |
| 42 | `open` | function | `open(file, ids, answers)` | Loads one of the app's page scripts into a fake page whose requests a function answers. Returns handles to read texts, press buttons and let time pass. |
| 45 | `open.createElement` | function | `createElement = function t` | Makes a fake element. |
| 45 | `open.createElementNS` | function | `createElementNS = function (ns, t)` | Makes a fake element in a namespace. |
| 45 | `open.createTextNode` | function | `createTextNode = function t` | Makes a fake text node. |
| 45 | `open.addEventListener` | method | `addEventListener()` | Does nothing: page events are not needed. |
| 46 | `open.getElementById` | function | `getElementById = function i` | Finds an element of the fake page by its id. |
| 46 | `open.querySelector` | function | `querySelector = function q` | Finds the first element of the page for a selector. |
| 46 | `open.querySelectorAll` | function | `querySelectorAll = function q` | Finds all elements of the page for a selector. |
| 48 | `open.replaceState` | method | `replaceState()` | Does nothing in place of changing the address. |
| 48 | `open.setTimeout` | function | `setTimeout = function (fn, ms)` | Fake `setTimeout`: notes when the function is due on the test's clock. |
| 48 | `open.clearTimeout` | function | `clearTimeout = function n` | Marks a timer as switched off. |
| 48 | `open.setInterval` | function | `setInterval = function (fn, ms)` | Notes a function that is due again and again on the test's clock. |
| 48 | `open.clearInterval` | method | `clearInterval()` | Does nothing. |
| 49 | `open.fetch` | function | `fetch = function (u, o)` | Fake `fetch`: notes the request and turns the test's answer into a response: lost, an HTTP status, a web page or JSON. |
| 53 | `open.fetch.json` | function | `json = function ()` | Gives the answer as parsed JSON; fails for a 204 and for a web page. |
| 53 | `open.fetch.text` | function | `text = function ()` | Gives the answer as text. |
| 55 | `open.getInstance` | function | `getInstance = function ()` | Gives the fake token model of the dashboard. |
| 55 | `open.getInstance.on` | function | `on = function (e, fn)` | Keeps the handler for a change of a token. |
| 55 | `open.getInstance.unset` | method | `unset()` | Does nothing. |
| 57 | `open.all` | function | `all = function ()` | Returns all elements of the page. |
| 57 | `open.text` | function | `text = function ()` | Returns the text of the dashboard. |
| 57 | `open.has` | function | `has = function c` | Returns the first element with a class. |
| 59 | `open.tick` | function | `tick = function ()` | Runs every waiting timer once and returns how many there were. |
| 61 | `open.pass` | function | `pass = function s` | Lets so many seconds pass and runs every timer and repeated function when it is due. |
| 64 | `open.button` | function | `button = function s` | Finds a button by the start of its text and fails when there is none. |
| 64 | `open.press` | function | `press = function s` | Presses a button by the start of its text. |
| 64 | `open.press.preventDefault` | method | `preventDefault()` | Does nothing in place of stopping the browser's default action. |
| 67 | `who` | function | `who = function (roles, name)` | Makes Splunk's answer about the signed-in user, with these roles and a name. |
| 68 | `isGate` | function | `isGate = function u` | Tells whether an address is the question "who am I" to the gate. |
| 68 | `coll` | function | `coll = function u` | Returns the collection, with the key when there is one, that an address reads or writes, directly or through the gate. |
| 69 | `alert` | function | `alert = function (n, o)` | Makes a new alert of high severity with a number in its id, rule and host, and other fields on top. |
| 74 | `splunk` | function | `splunk = function (s)` | Makes a Splunk for the pages: roles, clients, rows, an optional gate, and `up`, which says whether the store and the gate answer yet. |
| 144 | `dashSplunk` | function | `dashSplunk = function (o)` | Makes a Splunk for the AI box in which a function answers first; without its answer there is no gate, no record, and an answer from the model. |
| 156 | `fallback` | function | `fallback = function (rows, what)` | Makes a Splunk whose gate answers 503, so that the page works out the scope itself, with chosen answers for the access setting, the user or the clients. |
| 164 | `offered` | function | `offered = function q` | Tells whether the Tuning page offers a button "Restore". |
| 184 | `bar` | function | `bar = function what` | Makes that Splunk with two alerts of two clients, for the counters in the top bar. |
| 184 | `high` | function | `high = function ()` | Reads the number of high alerts, or the dash, from the top bar. |
| 193 | `chatPosts` | function | `chatPosts = function q` | Returns the writes to the stored conversation that were sent. |
| 194 | `chatAt` | function | `chatAt = function (m, u)` | Answers reads of the stored conversation with what `chat` holds and takes every write. |
| 195 | `ask` | function | `ask = function (q, t)` | Types a question into the AI box and presses "Ask". |
| 209 | `logOf` | function | `logOf = function ()` | Returns the text of the conversation in the AI box. |
| 214 | `reads` | function | `reads = function ()` | Counts the reads of the stored conversation. |
| 225 | `work` | function | `work = function x` | Makes a stored conversation with one question and one entry of searches with the given content. |
| 225 | `looked` | function | `looked = function l` | Makes a stored conversation whose entry of searches holds the given list. |
| 235 | `told` | function | `told = function at` | Answers a question to the AI with an empty text and a list of searches, and leaves every other request to the given function. |
| 245 | `siteAt` | function | `siteAt = function a` | Answers the reading of the site's own name with a chosen answer. |
| 248 | `settingAt` | function | `settingAt = function (key, a, rows)` | Answers every request about one settings record with a chosen answer, and everything else as a healthy Splunk. |
| 255 | `cfgAt` | function | `cfgAt = function (m, u)` | Answers reads of the AI settings with what `cfg` holds and writes with what `saved` holds. |
| 255 | `title` | function | `title = function ()` | Returns the title of the AI box. |
| 263 | `hunt` | function | `hunt = function (job, sid)` | Sends a hunt to the queue while its search job ends in a given way, and returns what the page says. |
| 266 | `job` | function | `job = function o` | Makes the state of a search job that is done, with other values on top. |
| 274 | `seen` | function | `seen = function ()` | Returns the text of the open alert. |
| 275 | `pick` | function | `pick = function ()` | Opens the triage page with one alert and selects it, while its switch and the alert itself answer with what the test has set. |
| 292 | `res` | function | `res = function o` | Makes the result row of `aethoptimize` with a small report and other values on top. |
| 294 | `opt` | function | `opt = function (m, u, b)` | Plays the check of the Optimizer: starts the job, gives the prepared looks at it one by one and then its result, which fails once when the test asks for it. |


### tests/test_pipeline.py

*Offline tests of the pipeline's conversion and gating code.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 105 | `_props` | function | `_props(text, *runs)` | Writes a `props.conf`, runs `write_props` over it for each set of mappings, and returns the text and its stanzas. Fails when a stanza or a key stands twice. |


### tests/test_python_versions.py

*Checks that the app's commands run on the Python versions supported Splunk releases bring.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 26 | `chunk` | function | `chunk(meta)` | Encodes one message of the chunked search command protocol. |
| 31 | `command` | function | `command(python, script)` | Starts a search command script with a given Python the way Splunk does and returns its output and end of errors. |
| 39 | `Splunkd` | class | `Splunkd(http.server.BaseHTTPRequestHandler)` | A small web server that plays splunkd for the scripts: the caller is an admin, collections are empty, and all that is sent is kept. |
| 43 | `Splunkd.do_GET` | method | `do_GET(self)` | Answers the user's context, the list of roles, a settings record with its key, and an empty list for everything else. |
| 48 | `Splunkd.do_POST` | method | `do_POST(self)` | Keeps the path and the body and answers with the keys of the records that were sent. |
| 54 | `Splunkd.reply` | method | `reply(self, doc)` | Sends a document as JSON with status 200. |
| 58 | `Splunkd.log_message` | method | `log_message(self, *a)` | Keeps the web server from writing a log. |
| 61 | `start` | function | `start(python, args, text)` | Runs a script with a given Python version and input, and returns what it wrote. Fails when it does not end well or shows a traceback. |
| 68 | `others` | function | `others(python, version, url, results)` | Runs the scripts that are not search commands with one Python version: the threat lists, the Okta input, the alert action, which has to file one alert, and the gate. |


### tests/test_queue.py

*Tests the queue alert action against a fake splunkd.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 18 | `Fake` | class | `Fake(q.Splunkd)` | Stands in for the queue action's Splunkd client: alerts and notes in memory, events collected and one canned enrichment answer. |
| 19 | `Fake.__init__` | method | `__init__(s, *a)` | Takes any arguments and connects to nothing. |
| 20 | `Fake.find` | method | `find(s, c, query, limit=1, skip=0, sort='')` | Returns stored open alerts whose dedupe key is in the bulk query and were seen since its time limit; an empty list for every other collection. |
| 27 | `Fake.insert` | method | `insert(s, c, doc)` | Appends a copy of the document with a key to the in-memory queue store. |
| 28 | `Fake.update` | method | `update(s, c, k, doc)` | Replaces the document with that key in the in-memory queue store. |
| 29 | `Fake.batch_save` | method | `batch_save(s, c, docs)` | Inserts or replaces each alert by `_key` and returns the keys. |
| 35 | `Fake.events` | method | `events(s, st, rows, host)` | Collects the events sent by the queue action with their source type. |
| 36 | `Fake.oneshot` | method | `oneshot(s, spl, max_time=10)` | Returns a Tor exit node enrichment row if the search holds the test address, else nothing. |
| 38 | `run` | function | `run(rows, **cfg)` | Writes rows to a gzipped results file and runs the queue alert action on it with the given settings. |
| 70 | `line` | function | `line = lambda t` | Makes a row that carries every column of the queue and the given text as its event. |


### tests/test_queue_hold.py

*Tests the alert action's holding of rows: a store that is away, comes back, loses an answer or dies half way, clients that were changed, damaged results, two runs at once, the locks and the limits.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 37 | `refuse` | function | `refuse(code)` | Raises an HTTP error with the given status, as splunkd's answer would. |
| 40 | `match` | function | `match(d, q)` | Tells whether a record matches a KV store query with `$and`, `$or`, `$gte` and plain values. |
| 52 | `Http` | class | `Http(Q.Splunkd)` | The alert action's client for splunkd over a store in memory, which can fail in many ways. |
| 54 | `Http.__init__` | method | `__init__(s, *a)` | Takes no address and no key. |
| 55 | `Http.call` | method | `call(s, method, path, body=None, ctype='application/json', query=None)` | Says that the run works, answers the request under a lock, and calls `after` when the open alerts were read. |
| 60 | `Http.answer` | method | `answer(s, method, path, body, query)` | Plays splunkd: the user's context, the event receiver, searches, and reads and writes of the collections, with the failures the test has set in `down`. |
| 91 | `Q.log` | function | `Q.log = lambda msg, level='INFO'` | Keeps the log lines of the action in a list for each thread. |
| 94 | `Quick` | class | `Quick(object)` | Stands in for the time module of the action: sleeping costs nothing and moves its clock on. |
| 96 | `Quick.__init__` | method | `__init__(s)` | Starts with a clock that has not moved. |
| 97 | `Quick.monotonic` | method | `monotonic(s)` | Returns the real clock plus what was slept. |
| 98 | `Quick.sleep` | method | `sleep(s, n)` | Moves the clock on by that many seconds. |
| 99 | `Quick.__getattr__` | method | `__getattr__(s, name)` | Passes everything else on to the real time module. |
| 102 | `saved_at` | function | `saved_at(when=None)` | Sets the time at which Setup saved the clients, by making the map file with that time; None removes the file. |
| 109 | `reset` | function | `reset(keep=False, **cols)` | Sets the collections, clears events, requests and failures, makes the caller the system user, gives the map file yesterday's time, and empties the holding folder unless it is to be kept. |
| 117 | `run` | function | `run(rows=None, code=0, search='AETH Alert - Test', sid='sid1', **cfg)` | Runs the alert action once over the given rows, checks its exit code and returns its log. In a thread it goes one level below `main`, because a process has one stdin. |
| 137 | `replay` | function | `replay(code=0)` | Runs the action as the search that only files held rows, and returns its log. |
| 138 | `here` | function | `here = lambda *b` | Lists the names in the holding folder or a folder below it, without the file `guard`. |
| 139 | `note` | function | `note = lambda name` | Reads a held file. |
| 140 | `change` | function | `change(name, new=None, **more)` | Rewrites a held file with changed values, under another name when one is given. |
| 144 | `alerts` | function | `alerts = lambda` | Returns the stored alerts in the order of their entities. |
| 145 | `events` | function | `events = lambda st` | Returns the events of one source type that were sent. |
| 147 | `row` | function | `row = lambda host, rid='sigma:t', ago=600, **more` | Makes a result row of a detection for a host, with quotes, umlauts and a line break in it. |
| 150 | `held` | function | `held(rows=ROWS, away='*', **k)` | Holds one run by a store that does not answer, gives its file a fixed name and time, and returns that name. |
| 159 | `H.names` | function | `H.names = lambda *b` | Counts the looks at the holding folder. |
| 184 | `held_for` | function | `held_for(who)` | Runs the action with the store away as a given user, and returns whether the rows were held. Checks that the log line ends with the reason when they were not. |
| 189 | `person` | function | `person = lambda roles, can=()` | Makes the context of the user alice with roles and capabilities. |
| 207 | `crowd` | function | `crowd(n)` | Lets a number of runs hold at the same moment and returns how many found the folder full. |
| 210 | `crowd.together` | function | `together(x)` | Packs a run and waits until all the others have done so too. |
| 211 | `crowd.one` | function | `one()` | Holds one run and notes its file name, or that the folder is full. |
| 232 | `plain` | function | `plain()` | Runs the action with the store away and returns its log without the seconds. |
| 234 | `none` | function | `none()` | Fails as on a machine without a Splunk home. |
| 237 | `no_disk` | function | `no_disk(*a)` | Fails as on a full disk. |
| 248 | `filed` | function | `filed()` | Returns the alerts, events and tuning counts in the store without what differs from run to run, to compare a held run with a fresh one. |
| 251 | `filed.clean` | function | `clean = lambda d, *drop` | Writes a record as text without its keys, times and other named fields, and with the dedupe key in place of the alert id. |
| 253 | `time.time` | function | `time.time = lambda` | Gives a fixed time, so that two runs can be compared. |
| 288 | `poison` | function | `poison = lambda q` | Answers 500 to every request that names the host BAD. |
| 303 | `gone` | function | `gone = lambda at` | Makes the record of client A as removed at a given time. |
| 303 | `clients` | function | `clients = lambda *cs` | Puts these client records into the store. |
| 304 | `who` | function | `who = lambda` | Returns whose the alerts are and into which indexes the events went. |
| 311 | `nobody` | function | `nobody(out, name)` | Checks that no alert and no event was written, that the held file is in `bad` with its rows, and that the log says so. |
| 322 | `no_time` | function | `no_time(p, *a, **k)` | Refuses to say the time of the map file and passes every other question on. |
| 333 | `split` | function | `split(out, name)` | Checks that the two rows without a known client are in `bad` in a file of their own and named in the log, and returns what is left in the folder. |
| 344 | `killed` | function | `killed(*a)` | Raises `KeyboardInterrupt`, as if the run were killed there. |
| 353 | `H.set_aside` | function | `H.set_aside = lambda *a` | Fails by opening a file in a folder that does not exist. |
| 385 | `at_once` | function | `at_once(*jobs)` | Runs several jobs in threads that start together and returns their logs; fails when one raises. |
| 387 | `at_once.work` | function | `work(job)` | Waits for the others, runs one job and keeps its log and its error. |
| 397 | `H.claim` | function | `H.claim = lambda name` | Notes every claim a run got, to see that no file is taken twice. |
| 422 | `Other` | class | `Other(object)` | Is another process that uses the same holding folder, to test locks between processes. |
| 424 | `Other.__init__` | method | `__init__(s)` | Starts the process with pipes for questions and answers. |
| 425 | `Other.ask` | method | `ask(s, *what)` | Sends the process one order as a line of JSON. |
| 426 | `Other.answer` | method | `answer(s)` | Reads the process's next answer. |
| 427 | `Other.kill` | method | `kill(s)` | Kills the process, waits for its end and closes the pipes. |
| 438 | `state` | function | `state = lambda` | Returns name, time and content of every file in the holding folder but `bad`, to compare before and after. |
| 447 | `H.Guard.take` | function | `H.Guard.take = lambda s, w` | Counts the tries to take the guard and then does the real one. |
| 453 | `no_locks` | function | `no_locks(s)` | Fails as a file system without locks does. |
| 458 | `not_ours` | function | `not_ours(p, *r, **k)` | Refuses to open the file `guard`, as if it belonged to another user, and opens every other file. |
| 474 | `beside` | function | `beside(job, wait=0.4)` | Runs a job in another thread as a second run, waits a moment for it and returns the thread. |
| 476 | `beside.work` | function | `work()` | Gives the thread a log of its own and does the job. |
| 479 | `look_then` | function | `look_then(s, path)` | Reads the lock and, the first time the second run does so, lets the holder renew it at that moment. |
| 487 | `remove_then` | function | `remove_then(path)` | Lets another run take the lock at the moment its old holder deletes it, once. |
| 495 | `publish_then` | function | `publish_then(temp, path)` | Lets another run release the claimed file at the moment it gets its new content. |
| 500 | `windows` | function | `windows(x, y)` | Plays a rename on Windows, where two runs that rename one held file at the same moment are both told that it worked. |
| 514 | `robbed` | function | `robbed(x, y)` | Renames a file and then moves it on, so that it is not there under the name that was asked for. |
| 520 | `then_gone` | function | `then_gone(name)` | Claims a held file and, for one of them, deletes it at once, as if another run had taken it. |
| 533 | `Http.after` | function | `Http.after = lambda` | Gives the claimed file its old name back while it is being filed, as if another run had taken it for left over. |
| 535 | `Died` | class | `Died(BaseException)` | Stands for a run that is killed: no `except Exception` catches it. |
| 536 | `dies` | function | `dies(*a, **k)` | Ends the run at this point. |
| 546 | `slowly` | function | `slowly(body)` | Notes the claims there are, lets half of the claim's time pass, and refuses writes in batches with 503. |
| 549 | `taken_away` | function | `taken_away(body)` | Gives the claimed file its old name back and answers 503. |
| 552 | `os.replace` | function | `os.replace = lambda *x` | Fails to rename as on a full disk. |
| 556 | `scanned` | function | `scanned(x, y)` | Fails the first two renames, as when a virus scanner has the file open on Windows. |
| 563 | `counted` | function | `counted = lambda` | Returns the number of evidence events and audit events and the hits of the alerts. |
| 565 | `stuck` | function | `stuck(path)` | Refuses to delete a claimed file, as when another program has it open. |
| 582 | `taken_then` | function | `taken_then(body)` | Gives claimed files their old name back while the alerts are being saved, as a run would that takes the claim for left over. |
| 589 | `only_once` | function | `only_once(x, y)` | Does the first rename and lets the later ones fail as on a full disk. |
| 606 | `Endless` | class | `Endless(object)` | Is a file without an end, to check that reading stops at the limit. |
| 608 | `Endless.read` | method | `read(s, n)` | Returns as many bytes as were asked for and counts them. |
| 614 | `odd` | function | `odd(r, clients)` | Raises an error for the row of the host ODD, as a fault in the code would. |
| 627 | `picky` | function | `picky(how, bad=('PC2', 'PC3'))` | Makes a store that takes no alert of certain hosts and answers in a given way. |
| 643 | `both_ways` | function | `both_ways(body)` | Refuses the alert of one computer (403) and answers for another that the store is away (503). |
| 655 | `silent` | function | `silent(body)` | Takes the alerts and then gives no answer, so that the action does not know that they were saved. |
| 664 | `closed` | function | `closed()` | Closes every alert in the store, as an analyst would meanwhile. |
| 679 | `one_silent` | function | `one_silent(body)` | Saves the alert of PC1 without an answer and refuses all others with 503. |
| 695 | `odd_run` | function | `odd_run(raw=None, rows=ROWS, code=2, gone=False, text=None, **payload)` | Runs the real `main` with a given results file and payload, checks the exit code and returns the log. |
| 709 | `named` | function | `named(out, *has)` | Checks that the log has exactly one line `NOTHING FILED:` with the given texts, and that nothing is held. |
| 724 | `captured` | function | `captured(name, lines, result, **more)` | Runs the real `main` with a payload as Splunk 10.9.0.3 gave it and, when there was one, its results file. Checks that it ends with 0 and returns the log. |
| 730 | `first_is` | function | `first_is = lambda host` | Makes the first result of a payload for the given host. |
| 741 | `without` | function | `without(how, result)` | Returns a function that does a run without rows whose payload has the given `result`, or no such key at all. |
| 745 | `without.dumps` | function | `dumps(doc, *a, **k)` | Writes JSON as usual, but leaves the key `result` out of the payload. |
| 746 | `without.go` | function | `go(code)` | Does the run with the changed JSON writer, checks its exit code and puts the real writer back. |
| 765 | `no_look` | function | `no_look(p, *a, **k)` | Refuses to look at a `.zst` file and notes that somebody tried; looks at every other file. |
| 774 | `shut` | function | `shut(p, *a, **k)` | Refuses to look at the results file, as for a file without the right to it, and looks at every other one. |
| 796 | `no_tls` | function | `no_tls(*a, **k)` | Fails with an error about certificates. |
| 799 | `broken` | function | `broken(*a, **k)` | Fails with an error that nobody foresaw. |
| 809 | `halfway` | function | `halfway(sd, docs, fresh, later=None)` | Saves the first two alerts and then fails with an error that nobody foresaw. |
| 821 | `damaged` | function | `damaged(s, *a)` | Reads the open alerts and puts a damaged value into one field of the old one. |
| 829 | `hangs` | function | `hangs(self, method, path, body=None, ctype='', query=None, real=Http.call)` | Plays a store that hangs while alerts are saved: every such request uses up 30 seconds of the test's clock and fails. |
| 837 | `H.put` | function | `H.put = lambda x` | Notes how long after the start the rows are held, and holds them. |
| 844 | `H.Lock.take` | function | `H.Lock.take = lambda s` | Counts how often the lock is taken. |
| 847 | `waits_once` | function | `waits_once(what)` | Makes one collection answer 503 for its first read. |
| 849 | `waits_once.how` | function | `how(body)` | Answers 503 once and then as usual. |
| 856 | `both` | function | `both()` | Lets two runs that both had to wait for the store file the same rows at the same time, and returns their logs. |
| 858 | `both.once` | function | `once(q)` | Answers 503 once to each of the two threads. |
| 860 | `both.Http.after` | function | `Http.after = lambda` | Holds each run up between reading the open alerts and saving, so that the two overlap. |
| 869 | `no_lock` | function | `no_lock(path, data)` | Cannot make the lock file, as on a full disk; makes other files. |
| 874 | `LOCK_AT` | function | `LOCK_AT = lambda` | Returns the age of the lock file in seconds. |
| 875 | `Http.after` | function | `Http.after = lambda` | Makes the lock look older than the time after which it counts as left over. |
| 876 | `look` | function | `look(body)` | Notes the age of the lock at the time of a request. |
| 878 | `Http.after` | function | `Http.after = lambda` | Puts the mark of another run into the lock file. |
| 882 | `swapped` | function | `swapped(x, y)` | Puts a new lock in place just before the old one is moved aside. |
| 887 | `Answers` | class | `Answers(http.server.BaseHTTPRequestHandler)` | A web server that answers every GET with an empty list. |
| 888 | `Answers.do_GET` | method | `do_GET(s)` | Answers with status 200 and an empty JSON list. |
| 889 | `Answers.log_message` | method | `log_message(s, *a)` | Keeps the web server from writing a log. |
| 893 | `sd.alive` | function | `sd.alive = lambda` | Counts how often the client says that the run works. |
| 899 | `Trickle` | class | `Trickle(http.server.BaseHTTPRequestHandler)` | Is a web server that sends its answers one byte at a time. |
| 900 | `Trickle.do_GET` | method | `do_GET(s)` | Answers with a list sent byte by byte: without a length, with one, in chunks, or cut short. |
| 908 | `Trickle.log_message` | method | `log_message(s, *a)` | Writes no log. |
| 921 | `slow` | function | `slow(self, method, path, body=None, ctype='', query=None, real=Http.call)` | Makes every read of the store take a given time on the test's clock and fail when the reading time is used up. |
| 947 | `found` | function | `found = lambda text` | Returns the names of rules in log lines by the pattern that the app's own search uses. |


### tests/test_replay.py

*Tests the replay plan and the aethreplay command.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 23 | `app` | function | `app(searches, macros, props='')` | Creates a temporary app folder with the given searches, macros and props and a three-rule detection lookup. |
| 62 | `Job` | class | `Job(object)` | Stands in for a splunklib search job with result rows, failed and finalized flags and cancel. |
| 63 | `Job.__init__` | method | `__init__(self, rows, failed=False, finalized=False)` | Sets the rows and job state, with a fatal message when failed. |
| 66 | `Job.refresh` | method | `refresh(self)` | Marks the fake search job done. |
| 67 | `Job.results` | method | `results(self, **kw)` | Returns up to `count` rows of the fake job as a JSON byte stream. |
| 68 | `Job.cancel` | method | `cancel(self)` | Notes that the fake search job was cancelled. |
| 69 | `Jobs` | class | `Jobs(object)` | Stands in for `service.jobs`: hands out prepared jobs by query text and records each request. |
| 70 | `Jobs.__init__` | method | `__init__(self, answers)` | Takes the prepared answer for each query and starts empty records. |
| 71 | `Jobs.create` | method | `create(self, query, **kw)` | Records the query and its arguments and returns the prepared job, calling it first if it is a factory. |
| 73 | `Svc` | class | `Svc(object)` | Fake service for the replay test that holds only the job list. |
| 74 | `Svc.__init__` | method | `__init__(self, answers)` | Wraps the prepared answers in the fake job list. |
| 88 | `j.results` | function | `j.results = lambda junk=junk, **kw` | Gives an answer without a list of results for a finished search. |


### tests/test_setup_failures.js

*Tests with Node the forms of Setup while Splunk cannot answer: fields stay shut, nothing is written, Read again works.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 27 | `matches` | function | `matches(n, one)` | Tells whether an element matches one simple selector with tag, classes, id and attributes. |
| 37 | `Node` | class |  | A small stand-in for a page element, with form values and selectors. |
| 38 | `Node.constructor` | method | `constructor(tag)` | Sets the tag and empty children, attributes, styles, handlers and form state. |
| 39 | `Node.className` | method | `className()` | Returns the class of the element. |
| 39 | `Node.className` | method | `className(v)` | Sets the class of the element. |
| 39 | `Node.id` | method | `id()` | Returns the id of the element. |
| 39 | `Node.type` | method | `type()` | Returns the type of the element. |
| 39 | `Node.type` | method | `type(v)` | Sets the type of the element. |
| 40 | `Node.placeholder` | method | `placeholder(v)` | Sets the placeholder of the field. |
| 40 | `Node.placeholder` | method | `placeholder()` | Returns the placeholder of the field. |
| 40 | `Node.href` | method | `href(v)` | Sets the address of the link. |
| 41 | `Node.textContent` | method | `textContent()` | Returns the text of the element and all its children. |
| 41 | `Node.textContent` | method | `textContent(v)` | Replaces the children by a text. |
| 42 | `Node.setAttribute` | method | `setAttribute(k, v)` | Sets an attribute as text, and with it the value of an input field. |
| 42 | `Node.getAttribute` | method | `getAttribute(k)` | Returns an attribute, or null. |
| 42 | `Node.removeAttribute` | method | `removeAttribute(k)` | Takes an attribute away. |
| 43 | `Node.put` | method | `put(c, i)` | Takes a child from its old parent and puts it at a place among the children, or at the end. |
| 44 | `Node.appendChild` | method | `appendChild(c)` | Adds a child at the end. |
| 44 | `Node.insertBefore` | method | `insertBefore(c, b)` | Puts a child before another one, or at the end when that one is not there. |
| 44 | `Node.removeChild` | method | `removeChild(c)` | Takes a child out. |
| 45 | `Node.replaceChild` | method | `replaceChild(n, o)` | Puts one child in the place of another. |
| 46 | `Node.remove` | method | `remove(i)` | Removes an option of a list by its number. |
| 46 | `Node.children` | method | `children()` | Returns the children that are elements. |
| 46 | `Node.nextSibling` | method | `nextSibling()` | Returns the element after this one in its parent, or null. |
| 46 | `Node.tagName` | method | `tagName()` | Returns the tag in capitals. |
| 46 | `Node.firstChild` | method | `firstChild()` | The first child of a stand-in element, or null. |
| 46 | `Node.lastChild` | method | `lastChild()` | Returns the last child. |
| 46 | `Node.options` | method | `options()` | Returns the options below this element. |
| 47 | `Node.value` | method | `value()` | Returns the value as a browser would: of an option its value or text, of a list only what it offers, of a field what was typed. |
| 52 | `Node.value` | method | `value(v)` | Sets the value; a list that does not offer it becomes empty. |
| 53 | `Node.all` | method | `all()` | Returns all elements below this one. |
| 54 | `Node.contains` | method | `contains(n)` | Tells whether an element is this one or lies in it. |
| 55 | `Node.querySelectorAll` | method | `querySelectorAll(q)` | Finds the elements below that match a selector whose parts may be nested. |
| 56 | `Node.querySelector` | method | `querySelector(q)` | Finds the first element below that matches a selector. |
| 56 | `Node.closest` | method | `closest(q)` | Goes up from this element to the first one that matches a selector. |
| 57 | `Node.addEventListener` | method | `addEventListener(e, fn)` | Adds a handler for an event; several may stand side by side. |
| 57 | `Node.fire` | method | `fire(e)` | Runs the handlers of an event with this element as the target. |
| 57 | `Node.fire.preventDefault` | method | `preventDefault()` | Does nothing in place of stopping the browser's default action. |
| 58 | `Node.click` | method | `click()` | Fires a click unless the element is disabled. |
| 58 | `Node.focus` | method | `focus()` | Does nothing. |
| 58 | `Node.select` | method | `select()` | Does nothing. |
| 60 | `markup` | function | `markup(text)` | Reads the markup of the Setup page into the fake elements and checks that every tag is closed. |
| 61 | `markup.plain` | function | `plain = function t` | Turns the four entities of the markup back into characters. |
| 73 | `splunk` | function | `splunk(w)` | Plays Splunk for the Setup page: KV store, password store, permissions, conf files, searches, roles, users and the gate, all in memory. |
| 74 | `splunk.form` | function | `form = function b` | Reads the body of a form into an object. |
| 74 | `splunk.list` | function | `list = function e` | Makes a REST answer out of a list of entries. |
| 74 | `splunk.key` | function | `key = function (realm, user)` | Makes an entry of the password store as Splunk sends it. |
| 103 | `splunk.rows` | function | `rows = function r` | Makes the answer to a search out of result rows. |
| 122 | `FULL` | function | `FULL = function ()` | Makes a site with everything saved: settings, the mark of the client map, clients, a group, keys, macros and roles. |
| 127 | `FULL.fail` | function | `fail = function ()` | Lets nothing fail, unless a test puts its own function here. |
| 129 | `page` | function | `page(change)` | Loads the real Setup script into the real markup with a fake Splunk and a clock of its own. Returns handles to press buttons, fill in fields, let time pass, read what was sent, and (build 191) the fake document itself, so that a check can listen for the page's own events. |
| 133 | `page.by` | function | `by = function id` | Finds an element of the fake page by its id. |
| 134 | `page.createElement` | function | `createElement = function t` | Makes a fake element. |
| 134 | `page.createTextNode` | function | `createTextNode = function t` | Makes a fake text node. |
| 134 | `page.querySelectorAll` | function | `querySelectorAll = function q` | Finds all elements of the page for a selector. |
| 134 | `page.querySelector` | function | `querySelector = function q` | Finds the first element of the page for a selector. |
| 135 | `page.addEventListener` | function | `addEventListener = function (e, fn)` | Adds a handler for an event of the page. |
| 135 | `page.dispatchEvent` | function | `dispatchEvent = function e` | Runs the handlers of an event of the page. |
| 136 | `page.setT` | function | `setT = function (fn, ms)` | Fake `setTimeout`: notes when the function is due on the test's clock. |
| 136 | `page.clearT` | function | `clearT = function id` | Takes a timer off the list. |
| 137 | `page.setInterval` | function | `setInterval = function ()` | Does nothing: repeated functions are not run here. |
| 138 | `page.getItem` | function | `getItem = function ()` | Finds nothing stored in the browser. |
| 138 | `page.setItem` | method | `setItem()` | Stores nothing. |
| 138 | `page.removeItem` | method | `removeItem()` | Removes nothing. |
| 138 | `page.replaceState` | method | `replaceState()` | Does nothing in place of changing the address. |
| 138 | `page.addEventListener` | method | `addEventListener()` | Does nothing: window events are not needed. |
| 138 | `page.dispatchEvent` | method | `dispatchEvent()` | Does nothing. |
| 139 | `page.fetch` | function | `fetch = function (u, o)` | Fake `fetch`: asks the test's `fail` first and then the fake Splunk, notes every request, and can lose, delay or garble an answer, or never give one. |
| 144 | `page.fetch.text` | function | `text = function ()` | Returns the body of a fake answer as text, or fails as a broken connection does. |
| 144 | `page.fetch.json` | function | `json = function ()` | Gives the answer as parsed JSON; fails for a web page, and never ends for an answer that stops half way. |
| 147 | `page.FakeDate` | class |  | A Date that goes by the test's clock. |
| 147 | `page.FakeDate.now` | method | `now()` | Returns the time of the test's clock. |
| 148 | `page.constructor` | method | `constructor(t)` | Stand-in for `CustomEvent`: keeps the name. |
| 148 | `page.constructor` | method | `constructor(t)` | Stand-in for `Event`: keeps the name. |
| 149 | `page.quiet` | function | `quiet = function ()` | Lets all promises that are ready run, twelve rounds deep. |
| 150 | `page.run` | function | `run = function ms` | Moves the test's clock on by so many milliseconds and runs each timer when it is due. |
| 151 | `page.text` | function | `text = function id` | Returns the text of the element with an id. |
| 151 | `page.buttons` | function | `buttons = function (t, inside)` | Finds all buttons with a text, on the page or in one section. |
| 151 | `page.button` | function | `button = function (t, inside)` | Finds the first button with a text and fails when there is none. |
| 152 | `page.field` | function | `field = function (box, k)` | Finds the field of a form by its section and its name. |
| 154 | `page.writes` | function | `writes = function re` | Returns the requests that change something, without searches, by address when a pattern is given. |
| 155 | `page.forget` | function | `forget = function ()` | Forgets the requests made until now. |
| 155 | `page.set` | function | `set = function (box, k, v)` | Fills in a field and fires its change event. |
| 157 | `rec` | function | `rec = function (p, k)` | Returns a stored settings record. |
| 157 | `is503` | function | `is503 = function re` | Makes a function that answers 503 to reads of the addresses that match. |
| 168 | `allOn` | function | `allOn = function (q, say)` | Checks that every Save button is on and that nothing on the page is still marked as shut. |
| 169 | `allOff` | function | `allOff = function (q, say)` | Checks that every Save button is off. |
| 176 | `w.fail` | function | `w.fail = function (m, u)` | Answers 503 for the whole KV store while `down` is set. |
| 188 | `w.fail` | function | `w.fail = function (m, u)` | Refuses the AI settings with 403: the page must ask once and keep Save off. |
| 191 | `FIELDS` | function | `FIELDS = function q` | Lists the fields of all forms that show what is saved. |
| 192 | `again` | function | `again = function q` | Finds all buttons "Read again". |
| 194 | `w.fail` | function | `w.fail = function (m, u)` | Makes the store and the password store unreadable in one way after another until `bad` is cleared. |
| 207 | `w.fail` | function | `w.fail = function (m, u)` | Keeps the client registry away while an old client list, already moved, can be read: its rows are shown once, not twice. |
| 211 | `w.fail` | function | `w.fail = function (m, u, b)` | Gives the settings 20 seconds late, so that all fields have to be shut from the start. |
| 214 | `w.fail` | function | `w.fail = function (m, u, b)` | Gives the ticketing settings to two reads at different speeds: the first answer must not open the form. |
| 217 | `w.fail` | function | `w.fail = function (m, u)` | Keeps the site's own ticket systems away until something was typed into the form. |
| 220 | `w.fail` | function | `w.fail = function (m, u)` | Makes the moving of an old webhook URL into the password store take five seconds; the form stays shut until then. |
| 224 | `w.fail` | function | `w.fail = function (m, u)` | Gives an empty list of saved keys with an error beside it, which is a failed read. |
| 227 | `w.fail` | function | `w.fail = function (m, u)` | Gives an empty list of saved keys with a mere note beside it, which means that none is saved. |
| 228 | `w.fail` | function | `w.fail = function (m, u, b)` | Gives the saved keys with a message beside them, which does not spoil them. |
| 232 | `w.fail` | function | `w.fail = function (m, u)` | Makes the Data settings unreadable during the first run. |
| 239 | `w.fail` | function | `w.fail = function (m, u)` | Answers 503 when the Data settings are saved. |
| 245 | `w.fail` | function | `w.fail = function (m, u)` | Makes the list of saved ticket tokens unreadable. |
| 250 | `HOOK` | function | `HOOK = function w` | Sets up a site with an old webhook URL in the settings and a newer one in the password store. |
| 252 | `w.fail` | function | `w.fail = function (m, u)` | Gives a list of keys that lacks the webhook URL, so that the attempt to create it finds the newer one. |
| 259 | `w.fail` | function | `w.fail = function (m, u)` | Says that the app's list of ticket systems is missing (404). |
| 262 | `w.fail` | function | `w.fail = function (m, u)` | Makes all settings unreadable in one way after another, presses every Save, and checks that nothing changed. |
| 265 | `w.fail` | function | `w.fail = function (m, u)` | Refuses the password store with 403. |
| 270 | `OLD` | function | `OLD = function w` | Sets up a site from before the client registry, with the old client list only. |
| 271 | `w.fail` | function | `w.fail = function (m, u)` | Answers 503 twice for the old client list, which is moved once it can be read. |
| 272 | `w.fail` | function | `w.fail = function (m, u)` | Gives an object where the client registry should be a list. |
| 286 | `w.fail` | function | `w.fail = function (m, u)` | Refuses the list of search peers, or says that an evidence index is not there, to see when the client may be saved. |
| 299 | `w.fail` | function | `w.fail = function (m, u)` | Gives permissions or indexes without their content while access is saved. |
| 306 | `w.fail` | function | `w.fail = function (m, u)` | Lets the gate answer in a given way, to see what Setup says about it. |
| 313 | `wizard` | function | `wizard = function (fail, more)` | Goes through the "add a source" form up to Apply, with a given fault, and returns the page with what it said. |
| 319 | `macro` | function | `macro = function q` | Returns the definition of the firewall macro. |
| 325 | `HAD` | function | `HAD = function w` | Sets up a site that already has a field mapping for the source type. |
| 328 | `HIST` | function | `HIST = function w` | Sets up a site with one earlier entry in the history of added sources. |
| 333 | `scanSays` | function | `scanSays = function s` | Opens Setup for the first time with prepared answers to its searches. |
| 338 | `tryIt` | function | `tryIt = function a` | Writes an own alert with a prepared answer to its search, presses "Try it" and returns what the page says. |
| 345 | `w.fail` | function | `w.fail = function (m, u)` | Makes the Data settings unreadable while "switch all on" is pressed. |
| 352 | `w.fail` | function | `w.fail = function (m, u)` | Refuses the settings and the client registry with 403. |
| 355 | `w.fail` | function | `w.fail = function (m, u)` | Answers for the password store with a given status. |
| 362 | `w.fail` | function | `w.fail = function (m, u)` | Keeps the store and the app's own list of ticket systems away, for a site that uses a described ticket system. |
| 363 | `lists` | function | `lists = function ()` | Counts the reads of the lists of ticket systems. |
| 373 | `w.fail` | function | `w.fail = function (m, u)` | Keeps one of the things the scan waits for away until `off` is cleared. |
| 380 | `aiShut` | function | `aiShut = function q` | Returns, as a row of 0 and 1, which model fields of the AI form are shut. |
| 382 | `set` | function | `set = function w` | Sets the saved AI settings, or none, and lets their read fail later. |
| 382 | `set.w.fail` | function | `w.fail = function (m, u)` | Answers 503 for the AI settings while `off` is set. |
| 389 | `w.fail` | function | `w.fail = function (m, u)` | Answers 503 for the AI settings after the first read, while they are being saved. |
| 391 | `w.fail` | function | `w.fail = function (m, u)` | Refuses the AI settings with 403 after the first read, while a key is being saved. |
| 397 | `w.fail` | function | `w.fail = function (m, u)` | Answers 503 for the first three reads of the client registry, while a client is being typed in. |
| 401 | `w.fail` | function | `w.fail = function (m, u)` | Keeps the client registry away on a site that has only the old client list. |
| 407 | `aNote` | function | `aNote = function q` | Returns the status line of the Access section. |
| 407 | `mNote` | function | `mNote = function q` | Returns the note about the held detections. |
| 407 | `HOLD` | function | `HOLD = function q` | Finds the choice "hold or run" for detections that cannot be split. |
| 410 | `w.fail` | function | `w.fail = function (m, u, b)` | Refuses the access settings, and keeps the held detections away or gives them late. |
| 417 | `w.fail` | function | `w.fail = function (m, u)` | Refuses the access settings with 403, so that two buttons "Read again" have to appear. |
| 419 | `w.fail` | function | `w.fail = function (m, u)` | Refuses the access settings with 403 and gives one user with a SOC role of the site's own. |
| 420 | `bob` | function | `bob = function ()` | Returns the text of the list of users. |
| 422 | `w.fail` | function | `w.fail = function (m, u)` | Refuses the client registry with 403 until `locked` is cleared, to see that the role check runs again after it. |
| 424 | `w.fail` | function | `w.fail = function (m, u)` | Gives an empty list of roles or users with an error beside it. |
| 430 | `notes` | function | `notes = function q` | Returns every short note of the Access section as one text. |
| 439 | `w.fail` | function | `w.fail = function (m, u)` | Gives something that is not the record when one switched-off detection is read. |
| 443 | `w.fail` | function | `w.fail = function (m, u)` | Gives client records without keys on a site with an old client list, which must not be moved over them. |
| 447 | `w.fail` | function | `w.fail = function (m, u)` | Answers the list of saved keys with a damaged entry until `torn` is cleared. |
| 459 | `w.fail` | function | `w.fail = function (m, u)` | Answers the list of saved keys as Splunk does for a key without a realm. |
| 463 | `w.fail` | function | `w.fail = function (m, u)` | Answers the list of roles or users with a damaged entry until `torn` is cleared. |
| 471 | `w.fail` | function | `w.fail = function (m, u, b)` | Puts an object in place of one value of a settings record until `odd` is cleared. |
| 472 | `press` | function | `press = function ()` | Presses every button of the form that writes. |
| 473 | `shut` | function | `shut = function say` | Checks that the Save buttons and the fields of a form are shut. |
| 480 | `w.fail` | function | `w.fail = function (m, u)` | Gives a user whose roles are text and not a list, until `odd` is cleared. |
| 481 | `w.fail` | function | `w.fail = function (m, u)` | Gives a client whose name is not text, until `odd` is cleared. |
| 494 | `OWN` | function | `OWN = function list` | Makes a change for a site that uses a ticket system of its own, with the given saved list. |
| 495 | `line` | function | `line = function q` | Returns the line under the list of own ticket systems. |
| 495 | `tbox` | function | `tbox = function q` | Returns the box with the list of own ticket systems. |
| 495 | `mend` | function | `mend = function q` | Returns the button that saves the list of own ticket systems. |
| 495 | `lists` | function | `lists = function q` | Counts how often the saved list of ticket systems was read. |
| 514 | `clientLine` | function | `clientLine = function q` | Returns the line under the client list. |
| 514 | `marks` | function | `marks = function q` | Returns the requests for the mark of the client map. |
| 516 | `site` | function | `site = function more` | Makes a change for a site whose clients, map and macros are written, plus the given one. |
| 517 | `rebuilds` | function | `rebuilds = function q` | Counts how often the client map was rebuilt. |
| 529 | `w.fail` | function | `w.fail = function (m, u)` | Makes the read of the mark of the client map fail. |
| 536 | `w.fail` | function | `w.fail = function (m, u)` | Makes the write of the mark of the client map fail until `off` is cleared. |
| 544 | `w.fail` | function | `w.fail = function (m, u)` | Says only after five seconds that there is no mark of the client map. |
| 549 | `looks` | function | `looks = function q` | Returns the requests for the page of the Command center. |
| 550 | `finish` | function | `finish = function answer` | Loads Setup with the given answers for the Command center and presses Finish. |
| 550 | `finish.w.fail` | function | `w.fail = function (m, u)` | Gives the next answer for the Command center and leaves every other request alone. |
| 570 | `w.fail` | function | `w.fail = function (m, u)` | Refuses to mark the app as configured (403) until `refuse` is cleared. |
| 574 | `data` | function | `data = function q` | Returns the fields of the Data form. |
| 574 | `shown` | function | `shown = function q` | Returns what the fields of the Data form show. |
| 578 | `closed` | function | `closed = function how` | Checks that the Data form is shut and shows nothing of the damaged record, that nothing was written, that Setup was not left, and that there is one button "Read again". |
| 587 | `w.fail` | function | `w.fail = function (m, u, b)` | Lets the answers to the Data settings and to the scan's search take 20 seconds each. |
| 591 | `asks` | function | `asks = function q` | Counts how often the Data settings were asked for. |
| 592 | `saved` | function | `saved = function (q, id, at)` | Presses Scan again or Finish and checks that the settings were written once and that only Finish leaves Setup. |
| 595 | `w.fail` | function | `w.fail = function (m, u)` | Gives no answer to the Data settings, or one that stops half way, until `well` is set; a case can begin with a 403 or a 503. |
| 598 | `stopped` | function | `stopped = function how` | Checks how the Data form stands after the last look: fields shut, Scan again and Finish open, one button "Read again", and nothing written. |
| 609 | `w.fail` | function | `w.fail = function (m, u)` | Answers the first read of the Data settings only after 60 seconds, well, damaged or with a failure. |
| 613 | `w.fail` | function | `w.fail = function (m, u)` | Answers the first read of the Data settings after 32 seconds and never answers the later ones. |
| 617 | `w.fail` | function | `w.fail = function (m, u)` | Gives the answer the case has set for the Data settings, or leaves the read alone when there is none. |
| 621 | `all` | function | `all = function ()` | Returns the requests, the store, the texts and the state of the Data form as one text, to compare before and after. |


### tests/test_tenancy.py

*Tests the client-preserving rewrite of detection searches and the pack builder.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 91 | `ac` | function | `ac(spl)` | Runs `add_client` on one search with the test's macro table. |
| 95 | `same` | function | `same(spl, status)` | Expects a search to come back unchanged with the given status. |
| 101 | `rw` | function | `rw(spl, want)` | Expects a search to be rewritten to exactly the wanted text, and left alone on a second pass. |


### tests/test_tenancy_policy.py

*Tests per-client tuning, mutes, switched-off detections and client lifecycle in the queue action.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 27 | `reset` | function | `reset(**cols)` | Empties the policy test's fake KV store, fills the given collections and clears events, forced failures and the call log. |
| 32 | `match` | function | `match(d, q)` | Tests a row against the queue's KV query forms (equality, `$and`, `$or`, `$gte`); a missing field equals nothing. |
| 49 | `Fake` | class | `Fake(Real)` | Stands in for the queue action's Splunkd client in the policy test, backed by an in-memory store whose collections can be made to fail. |
| 50 | `Fake.__init__` | method | `__init__(s, *a)` | Ignores the arguments of the real client, so the policy fake needs no server. |
| 51 | `Fake.find` | method | `find(s, c, query, limit=1, skip=0, sort='')` | Records the paged lookup, raises IOError for a failing collection, else returns matching rows sorted, skipped and limited. |
| 57 | `Fake.insert` | method | `insert(s, c, doc)` | Adds a row to the policy fake with a key of its own, raising a 409 error if the key exists. |
| 61 | `Fake.update` | method | `update(s, c, k, doc)` | Replaces the row under a key in the policy fake's collection. |
| 64 | `Fake.batch_save` | method | `batch_save(s, c, docs)` | Saves a batch of documents by `_key` in the policy fake and returns their keys. |
| 70 | `Fake.events` | method | `events(s, st, rows, host, index='')` | Collects each event with its source type for the policy test, without sending it. |
| 71 | `Fake.oneshot` | method | `oneshot(s, spl, max_time=10)` | Returns no rows for any enrichment search in the policy test. |
| 78 | `run` | function | `run(rows, **cfg)` | Runs the queue alert action once over the result rows and returns what it wrote to the log; keeps the log also when the run fails. |
| 98 | `refused_run` | function | `refused_run(rows, **cfg)` | Runs the action without any waiting while something it needs cannot be read, and returns its log. Fails when the run goes on. |
| 107 | `client` | function | `client(key, name, indexes, **more)` | Builds an enabled local client record with the given key, name and indexes plus extra fields. |
| 115 | `row` | function | `row = lambda host, cl, rid='sigma:t', **more` | Builds one detection result row for a host, client and rule id. |
| 117 | `alerts` | function | `alerts = lambda` | Returns client and entity of every stored alert except governor notices. |
| 118 | `notices` | function | `notices = lambda` | Returns the governor's 'silenced' notices in the fake queue. |
| 129 | `tune` | function | `tune = lambda key, **more` | Builds an active exclusion tuning for the test rule that excludes `backup.exe`. |
| 134 | `pick` | function | `pick = lambda keys, cid` | Returns what `tuned_out` decides for the sample hit when only the named tunings exist, for one client. |
| 163 | `sev` | function | `sev = lambda key, to, **more` | Builds an active severity tuning for the test rule. |
| 164 | `by_client` | function | `by_client = lambda` | Maps each client id to the severity of its alert. |
| 182 | `mute` | function | `mute = lambda entity='H1', **more` | Builds a mute record for the test rule and an entity. |
| 216 | `switch` | function | `switch = lambda cl, rid='sigma:t', **more` | Builds the record that switches a rule off for one client, `-` meaning the site itself. |
| 253 | `old` | function | `old = lambda cid, i, rid='sigma:n'` | Builds an earlier closed alert of a rule, used to make a rule look noisy to the governor. |
| 255 | `n` | function | `n = lambda host, cl` | Builds a result row of the noisy rule for a host and client. |
| 306 | `no_write` | function | `no_write(*a, **k)` | Fails every write, as when the store is down. |
| 325 | `per` | function | `per = lambda cid` | Returns the evidence events of one client. |
| 326 | `by_alert` | function | `by_alert = lambda rows` | Returns the sorted number of evidence events per alert. |
| 335 | `count` | function | `count = lambda cid` | Counts the stored alerts of one client. |
| 356 | `real.call` | function | `real.call = lambda method, path, body=None, ctype='', query=None` | Stands in for the REST call of the real client: records path, number of event lines, source type and host. |
| 370 | `who` | function | `who = lambda **r` | Returns client id and name that `client_of` picks for a row with these fields. |
| 376 | `plain` | function | `plain = lambda host, index, **more` | Builds a result row that carries only host, index and source type, so the client is resolved by the queue action. |


### tests/test_tenancy_queue.py

*Tests client resolution and per-client alert splitting in the queue action.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 25 | `reset` | function | `reset(**cols)` | Resets the fake KV store of the tenancy queue test to empty policy collections plus the given ones. |
| 30 | `match` | function | `match(d, q)` | Evaluates a queue query against one record for the tenancy queue test; a field that is absent never matches. |
| 44 | `Fake` | class | `Fake(Q.Splunkd)` | Stands in for Splunkd in the tenancy queue test: a KV store in memory with duplicate key errors and collected events. |
| 45 | `Fake.__init__` | method | `__init__(s, *a)` | Accepts and drops the real client's arguments in the tenancy queue fake. |
| 46 | `Fake.find` | method | `find(s, c, query, limit=1, skip=0, sort='')` | Returns matching rows of the tenancy queue store, sorted and paged, or raises IOError if the collection is down. |
| 52 | `Fake.insert` | method | `insert(s, c, doc)` | Appends a new row to the tenancy queue store; an existing key raises IOError 409. |
| 56 | `Fake.update` | method | `update(s, c, k, doc)` | Overwrites the row with that key in the tenancy queue store. |
| 59 | `Fake.batch_save` | method | `batch_save(s, c, docs)` | Inserts or replaces documents by key in the tenancy queue store and returns the keys. |
| 65 | `Fake.events` | method | `events(s, st, rows, host, index='')` | Keeps the events of the tenancy queue run in a list. |
| 66 | `Fake.oneshot` | method | `oneshot(s, spl, max_time=10)` | Answers every search of the tenancy queue test with an empty list. |
| 73 | `run` | function | `run(rows, **cfg)` | Writes the rows to a gzipped results file and runs the queue action with that payload, returning its exit code. |
| 83 | `client` | function | `client(key, name, indexes, mode='local', **more)` | Builds a client record for the tenancy tests, local or federated, with indexes and extra fields. |
| 117 | `who` | function | `who = lambda **row` | Resolves one row against the loaded client rules and returns the client. |
| 179 | `lookup` | function | `lookup(records, idx, host, st, sv='')` | Reimplements in Python the search macros' client lookup, as an independent answer to compare `client_of` with. |
| 184 | `lookup.strip` | function | `strip = lambda v` | Removes all white space from a value and lowercases it. |
| 193 | `lookup.lit` | function | `lit = lambda p` | Escapes `[` and `?` so that only `*` works as a wildcard. |
| 201 | `pick` | function | `pick = lambda pool` | Returns one to three random values of a pool joined by commas. |
| 242 | `pack` | function | `pack = lambda host, cl, **more` | Builds a pack rule result row for a host and client. |
| 284 | `mk` | function | `mk = lambda cid, i, **more` | Builds an alert record of the noisy rule for a client, created i times ten seconds ago. |
| 291 | `govern` | function | `govern = lambda *a` | Calls the queue's governor with the standard alert limit. |
| 318 | `noisy` | function | `noisy = lambda host, cl` | Builds a result row of the noisy rule. |
| 369 | `NoSkip` | class | `NoSkip(Fake)` | Variant of the fake client whose store ignores `skip`, as some KV reads may. |
| 370 | `NoSkip.find` | method | `find(s, c, query, limit=1, skip=0, sort='')` | Returns the first page whatever `skip` asks for. |
| 377 | `sc.Configuration` | function | `sc.Configuration = lambda **k` | Fake `Configuration` decorator used to import `aeth_ai` in the tenancy queue test. |
| 377 | `sc.Option` | function | `sc.Option = lambda require=False, default='', validate=None` | Fake command option that simply returns its default value. |
| 378 | `sc.dispatch` | function | `sc.dispatch = lambda cls, *a` | Keeps the first command class dispatched instead of running it. |
| 393 | `Data` | class |  | Stands in for the data handle of a KV collection behind the AI command: query, insert and a failing lookup by id. |
| 394 | `Data.__init__` | method | `__init__(s, rows)` | Keeps the list of rows the fake AI collection serves. |
| 395 | `Data.query` | method | `query(s, query=None, **kw)` | Returns copies of rows matching the query, up to the limit, for the AI command test. |
| 398 | `Data.insert` | method | `insert(s, doc)` | Appends the parsed document to the AI test's collection. |
| 399 | `Data.query_by_id` | method | `query_by_id(s, key)` | Raises KeyError for any key. |
| 411 | `cmd._audit` | function | `cmd._audit = lambda *a` | Drops audit events of the AI command in this test. |
| 428 | `kv['aeth_jobs'].data.query` | function | `kv['aeth_jobs'].data.query = lambda query=None, **kw` | Returns no job for a lookup query and all jobs otherwise. |
| 432 | `hist` | function | `hist = lambda aid` | Returns the rule history the AI command would give the model for one alert. |
| 436 | `_Jobs` | class |  | Stands in for `service.jobs` and records the searches asked for rule text. |
| 437 | `_Jobs.oneshot` | method | `oneshot(s, spl, **kw)` | Records the search and returns a rule title and description for a lookup search, else no rows. |
| 451 | `mk` | function | `mk = lambda k, cid` | Makes an open alert with a dedupe key and a client. |


### tests/test_tenancy_services.py

*Tests per-client tickets, Hudson Rock records and AI shares.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 25 | `fails` | function | `fails(fn, err, word='')` | Runs a call, expects the given error containing a word, and returns the message. |
| 33 | `jira` | function | `jira(method, url, headers, body=None, timeout=25)` | Stands in for the Jira HTTP call: records it and answers 201 with key number 7 of the asked project. |
| 35 | `Store` | class |  | Minimal ticket store that keeps inserted tickets by key. |
| 36 | `Store.__init__` | method | `__init__(s)` | Starts the fake ticket store empty. |
| 37 | `Store.insert` | method | `insert(s, doc)` | Keeps a copy of the ticket under its `_key`. |
| 41 | `clients` | function | `clients(cid)` | Records which client record the ticket code asked for and returns it from the test registry, with its key. |
| 42 | `make` | function | `make = lambda a, c=clients, conf=cfg` | Runs the ticket create action with the fake Jira, store and client lookup. |
| 56 | `Reg` | class |  | Client registry given as a KV data object instead of a function. |
| 57 | `Reg.query_by_id` | method | `query_by_id(s, key)` | Returns the registry record for a client key. |
| 77 | `down` | function | `down(cid)` | Client lookup that raises IOError as if the KV store were down. |
| 83 | `Gone` | class | `Gone(Exception)` | Exception with status 404 for a client that does not exist. |
| 84 | `gone` | function | `gone(cid)` | Client lookup that raises the 404 error. |
| 101 | `who` | function | `who = lambda d, user='x', url=''` | Returns the client Hudson Rock attribution gives a domain, user and address. |
| 118 | `rec` | function | `rec = lambda n, day=3, dom='example.com'` | Builds one fake Hudson Rock record uploaded on a chosen day of February 2025 with one login. |
| 128 | `http` | function | `http(method, url, headers, body=None, timeout=25)` | Fake Hudson Rock call that checks key and domain count and gives the second batch a next page the first time it is asked. |
| 138 | `one` | function | `one = lambda method, url, headers, body=None, timeout=25` | Fake Hudson Rock call that notes the number of domains asked and returns one record. |
| 144 | `limited` | function | `limited(fail_at, status, boom=None)` | Builds a fake Hudson Rock call that fails chosen domain batches with a status or an exception, and the list of batches asked. |
| 146 | `limited.http` | function | `http(method, url, headers, body=None, timeout=25)` | Records the batch's first domain, then raises, returns the failing status or returns one record. |
| 151 | `shape` | function | `shape = lambda parts` | Reduces fetched batches to number, record count, failed and stop flags. |
| 174 | `ok` | function | `ok = lambda n, days, complete=True` | Builds the result of a batch that was read, with records on the given days. |
| 175 | `bad` | function | `bad = lambda n, stop` | Builds the result of a batch that failed, by rate limit or HTTP 400. |
| 176 | `E` | function | `E = lambda d` | Returns the epoch time of a day of February 2025 as the fake records carry it. |
| 193 | `match` | function | `match(d, q)` | Matches a row to a KV query with equality, `$and`, `$or` and `$ne`, as the store would. |
| 207 | `Data` | class |  | Stands in for a KV collection's data handle in the services test, with keys, sorting, paging and a log of queries. |
| 208 | `Data.__init__` | method | `__init__(s, rows=())` | Gives each starting row a key and starts an empty query log. |
| 209 | `Data.at` | method | `at(s, key)` | Returns the position of the row with a key, or raises KeyError. |
| 213 | `Data.query` | method | `query(s, query=None, sort='', limit=10 ** 6, skip=0)` | Logs the query and returns matching rows, sorted and paged. |
| 220 | `Data.query_by_id` | method | `query_by_id(s, key)` | Returns a copy of the row under that key in the services fake. |
| 221 | `Data.insert` | method | `insert(s, doc)` | Adds a parsed document with a key and fails the test on a duplicate key. |
| 225 | `Data.update` | method | `update(s, key, doc)` | Replaces the row under the key in the services fake collection. |
| 226 | `Data.delete_by_id` | method | `delete_by_id(s, key)` | Removes the keyed row from the services fake, raising KeyError if there is none. |
| 229 | `store` | function | `store(**cols)` | Builds a fake KV store with every collection the services use, filled as given. |
| 237 | `NoSkip` | class | `NoSkip(Data)` | Variant of the fake collection that ignores `skip`. |
| 238 | `NoSkip.query` | method | `query(s, query=None, sort='', limit=10 ** 6, skip=0)` | Runs the fake query from the start whatever `skip` asks for. |
| 242 | `sc.Configuration` | function | `sc.Configuration = lambda **k` | Fake `Configuration` decorator so the Hudson and AI commands import without the SDK. |
| 242 | `sc.Option` | function | `sc.Option = lambda require=False, default='', validate=None` | Stands in for a search command option in the services test by returning the default. |
| 243 | `sc.dispatch` | function | `sc.dispatch = lambda cls, *a` | Records each command class of the services test by name instead of running it. |
| 261 | `hudson` | function | `hudson(action)` | Runs the `aethhudson` command with an action against the fake store and returns its rows. |
| 266 | `api` | function | `api(method, url, headers, body=None, timeout=25)` | Fake Hudson Rock API that serves prepared answers by first domain and rate-limits chosen batches. |
| 282 | `day_ago` | function | `day_ago = lambda t` | Says whether a time is the lag before now, within five seconds. |
| 308 | `Fails` | class | `Fails(Exception)` | An error with an HTTP status. |
| 309 | `Fails.__init__` | method | `__init__(s, status)` | Keeps the status. |
| 310 | `failing` | function | `failing(data, name, *statuses)` | Makes a method of a fake collection raise errors with these statuses first and then work as before. Returns the list of its calls. |
| 313 | `failing.method` | function | `method(*a, **k)` | Notes the call, raises the next error if one is left, and otherwise calls the real method. |
| 320 | `marks_` | function | `marks_ = lambda` | Returns the saved reading marks of the Hudson Rock pull as text. |
| 333 | `half` | function | `half(doc)` | Stores a credential and then fails without an answer; the next one is stored as usual. |
| 333 | `half.creds_.insert` | function | `creds_.insert = lambda d` | Stores the credential as usual. |
| 336 | `second` | function | `second(doc)` | Stores the credential as if another run had done it before, and answers 409. |
| 343 | `clients.query` | function | `clients.query = lambda **k` | Gives something that is not a list of clients. |
| 350 | `settings_.query_by_id` | function | `settings_.query_by_id = lambda key` | Gives something that is not a record for the site's own name. |
| 354 | `tickets` | function | `tickets(alerts, answer)` | Runs `aethhudson action=tickets` over given alerts while the ticket command gives a chosen answer. Returns the rows. |
| 370 | `al` | function | `al = lambda cid, n, **more` | Builds a sample alert of a client with an alert id, rule, entity and status. |
| 372 | `ids` | function | `ids = lambda alerts` | Turns alerts into short tags of client and creation number. |
| 391 | `Model` | class |  | Stands in for the AI provider: proposes the scripted actions, or answers with a set verdict text. |
| 394 | `Model.__init__` | method | `__init__(s, script=(), answer='done')` | Takes the scripted tool calls and the final answer. |
| 395 | `Model.can_search` | method | `can_search(s)` | Says the fake model cannot search. |
| 396 | `Model.converse` | method | `converse(s, system, user, tools, run_tool, max_tokens=1500, max_turns=6)` | Notes the system prompt and tool names, runs each scripted `propose_action` and returns the answer. |
| 402 | `ai` | function | `ai(kv, model=None, cfg=None, **opts)` | Creates an `AethAi` command wired to the fake store and a fake model, with a SOC session and audit kept in a list. |
| 405 | `ai.cmd._audit` | function | `cmd._audit = lambda who, action, alert_id, extra` | Keeps the AI command's audit event in a list. |
| 406 | `ai.cmd._setup` | function | `cmd._setup = lambda` | Returns the fake store, the default settings with changes and the fake model. |
| 414 | `shift` | function | `shift = lambda kv, **opts` | Runs one burnout triage with a stubbed triage step and returns the alert tags picked. |
| 428 | `Plain` | class | `Plain(Data)` | Variant of the fake collection that refuses queries with `$ne`. |
| 429 | `Plain.query` | method | `query(s, query=None, sort='', limit=10 ** 6, skip=0)` | Raises IOError for a `$ne` query and answers any other. |
| 436 | `post` | function | `post(kv)` | Runs burnout mode with nothing to work on and returns which alerts were put on the job board. |
| 438 | `post.jobs.query` | function | `jobs.query = lambda query=None, **kw` | Answers only the question whether an alert has a task, so that no model is called. |
| 448 | `job` | function | `job(n, alert, owner='ai-failed', by='burnout mode', updated=100, client='')` | Builds a job board row for an alert with owner and creator. |
| 465 | `apply` | function | `apply(kv, do, **opts)` | Runs the AI command's `_apply` for one action with default reason, rule and target. |
| 470 | `rows_of` | function | `rows_of = lambda kv, c` | Returns the rows of one fake collection. |
| 471 | `whose` | function | `whose = lambda r` | Returns scope, client id and client name of a policy row. |
| 547 | `propose` | function | `propose(kv, looking_at='', **args)` | Runs the AI command's `_propose` and returns the proposal card it made. |
| 551 | `card` | function | `card = lambda p` | Returns scope, client and alert id of a proposal card. |
| 572 | `tune` | function | `tune = lambda **more` | Builds the arguments of a tune proposal for the first client alert. |
| 573 | `takeover` | function | `takeover(kv, script, looking_at=A1)` | Runs an AI take-over request with a scripted model and returns the actions it proposed. |
| 595 | `Resp` | class |  | Stands in for the HTTP response of a ticket system. |
| 596 | `Resp.__init__` | method | `__init__(s, body)` | Keeps the JSON body of the fake ticket response. |
| 597 | `Resp.__enter__` | method | `__enter__(s)` | Returns the fake ticket response for a with block. |
| 598 | `Resp.__exit__` | method | `__exit__(s, *a)` | Does not swallow errors raised while the fake ticket response is open. |
| 599 | `Resp.read` | method | `read(s)` | Returns the ticket response body as JSON bytes. |
| 600 | `Resp.getcode` | method | `getcode(s)` | Returns status 201 for the fake ticket response. |
| 602 | `urlopen` | function | `urlopen(req, timeout=0)` | Stands in for `urlopen` in ticketing: records address and body and answers with issue 9 of the asked project. |
| 619 | `A.aeth_access.external_may` | function | `A.aeth_access.external_may = lambda service, what, sc=None` | Says yes to the ticks of this case only. |
| 631 | `cmd._audit` | function | `cmd._audit = lambda *a` | Keeps the audit events instead of sending them. |
| 633 | `A.aeth_access.external_may` | function | `A.aeth_access.external_may = lambda service, what, sc=None` | Says yes to the ticks of this case only. |
| 642 | `refused` | function | `refused(req, timeout=0)` | Stands in for a ticket system that refuses the connection. |
| 660 | `kv['aeth_settings'].data.query_by_id` | function | `kv['aeth_settings'].data.query_by_id = lambda key` | Gives something that is not a record for every setting. |
| 665 | `kv['aeth_alerts'].data.query_by_id` | function | `kv['aeth_alerts'].data.query_by_id = lambda key` | Gives something that is not a record when an alert is read again. |
| 666 | `kv['aeth_rule_state'].data.query_by_id` | function | `kv['aeth_rule_state'].data.query_by_id = lambda key` | Gives something that is not a record for the switch of a detection. |
| 667 | `kv['aeth_client_rules'].data.delete_by_id` | function | `kv['aeth_client_rules'].data.delete_by_id = lambda key` | Pretends to delete the switch of a detection for one client and does nothing. |
| 669 | `kv['aeth_jobs'].data.query` | function | `kv['aeth_jobs'].data.query = lambda **k` | Gives something that is not a list for the tasks of the job board. |
| 672 | `odd` | function | `odd(data, nth=1)` | Makes one query of a fake collection, the first unless another is named, answer with an empty object. |
| 674 | `odd.data.query` | function | `data.query = lambda *a, **k` | Counts the queries and gives the empty object for the chosen one. |
| 683 | `applied` | function | `applied(name, **opts)` | Applies a confirmed change while a query of one collection gives an empty object. Returns what was said, or "failed". |
| 696 | `setup_says` | function | `setup_says(**opts)` | Calls the AI command's `_setup` and returns the provider or the error text. |
| 708 | `kv['aeth_settings'].data.query_by_id` | function | `kv['aeth_settings'].data.query_by_id = lambda key` | Gives something that is not a record for the AI settings. |
| 711 | `kv['aeth_clients'].data.query` | function | `kv['aeth_clients'].data.query = lambda **k` | Gives something that is not a list, or an empty one, for the clients. |
| 713 | `kv['aeth_alerts'].data.query` | function | `kv['aeth_alerts'].data.query = lambda **k` | Gives something that is not a list for the alerts. |
| 718 | `asks` | function | `asks(change=lambda d: None, soul='')` | Asks the AI a question on a site with a profile of its own, after a change to the fake settings. Returns `ok`, the profile's name or the error, and the system prompt. |
| 722 | `bad_soul` | function | `bad_soul(junk)` | Makes a change that turns every settings record into something that is not one. |
| 730 | `tools_of` | function | `tools_of(**own)` | Returns the tools a profile gets. |
| 739 | `d.query_by_id` | function | `d.query_by_id = lambda key` | Gives something that is not a record for one task and the real record for the others. |
| 740 | `m.chat` | function | `m.chat = lambda *a, **k` | Fake model that always answers "done". |
| 752 | `shift_says` | function | `shift_says(change, action='triage')` | Runs a triage or swarm shift in burnout mode while the client registry answers in a chosen way. Returns how much was worked, the error and how often the clients were read. |
| 756 | `gives` | function | `gives(answer)` | Makes a change that gives a fixed answer to every query for the clients. |
| 757 | `gives.change` | function | `change(data)` | Applies it to a fake collection and returns the list that counts the reads. |
| 757 | `gives.change.data.query` | function | `data.query = lambda **k` | Counts the query and gives the fixed answer. |
| 768 | `looked` | function | `looked(doc)` | Lets the AI's search tool get a given document as Splunk's answer and returns what the model would see, or the refusal. |
| 769 | `looked.body` | function | `body = lambda d` | Makes a body that gives a document as JSON. |
| 781 | `switch_off` | function | `switch_off(status, scope)` | Switches a detection off through the AI while the store fails with a given status. Returns `ok`, the error and how many records were inserted. |
| 807 | `Cache` | class | `Cache(Data)` | A fake enrichment cache that takes records in batches. |
| 808 | `Cache.batch_save` | method | `batch_save(s, *docs)` | Adds copies of the records. |
| 809 | `enrich` | function | `enrich(cache, values=('8.8.8.8',), keys=None)` | Runs the enrichment command over some addresses with a given cache and keys, and returns the rows. |
| 824 | `cache.query` | function | `cache.query = lambda **k` | Gives something that is not a list for the cache. |
| 827 | `late` | function | `late(service, realm)` | Gives no key at the first question and the key at the second, as when the store has just come up. |
| 832 | `never` | function | `never(service, realm)` | Never gives a key, because the user works no client. |
| 836 | `keyless` | function | `keyless(cache, keys)` | Runs the enrichment command with a provider that needs no key and one that does, and returns the row. |
| 844 | `junk_first` | function | `junk_first(**k)` | Gives an empty object for the first query of the cache and the real records after it. |
| 845 | `once_up` | function | `once_up(service, realm)` | Gives the key only once the cache has answered. |


### tests/test_tenancy_volume.py

*Tests the queue action at high volume: no caps, batched saves and fallbacks.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 35 | `reset` | function | `reset(**cols)` | Empties the volume test's fake KV store, events and fault switches, then fills the given collections. |
| 43 | `clear` | function | `clear()` | Zeroes the request counters and the request list of the volume test. |
| 47 | `put` | function | `put(c, doc)` | Stores a document by key in the volume fake and indexes new alerts by dedupe key. |
| 53 | `match` | function | `match(d, q)` | Applies a KV query with equality, `$and`, `$or` and `$gte` to one record in the volume test. |
| 67 | `refuse` | function | `refuse(code, why)` | Raises an HTTPError with the status and reason, as splunkd would answer. |
| 74 | `Http` | class | `Http(Real)` | Stands in for splunkd at the REST level: event posts, searches and KV calls, with switches for downed collections, long URLs, refused batches and bad documents. |
| 79 | `Http.__init__` | method | `__init__(s, *a)` | Ignores the real client's arguments so the REST-level fake needs no connection. |
| 81 | `Http.call` | method | `call(s, method, path, body=None, ctype='application/json', query=None)` | Fakes one REST request: counts it, enforces Splunk's limits, applies the chosen faults and reads or writes the in-memory store and events. |
| 144 | `run` | function | `run(rows, expect=0, **cfg)` | Runs the queue action over result rows, checks the exit code and returns its log; request counters start at zero. Keeps the log also when the run fails. |
| 166 | `client` | function | `client(key, name, indexes, **more)` | Builds an enabled local client record for the volume test. |
| 172 | `row` | function | `row = lambda host, cl, rid='sigma:t', **more` | Builds one detection result row of the volume test. |
| 174 | `alerts` | function | `alerts = lambda` | Returns every stored alert of the volume fake. |
| 175 | `real` | function | `real = lambda` | Returns the alerts that come from detections, not engine notices. |
| 176 | `engine` | function | `engine = lambda rid` | Returns the engine notices of one rule id. |
| 177 | `ev` | function | `ev = lambda st, index=None` | Returns the collected events of a source type, optionally of one index. |
| 178 | `total` | function | `total = lambda` | Sums all counted requests. |
| 179 | `lookups` | function | `lookups = lambda` | Returns the bulk lookups of open alerts that the run made. |
| 180 | `summary` | function | `summary = lambda out` | Returns the run's summary lines from the log. |
| 181 | `gov` | function | `gov = lambda n` | Returns the deployment settings plus a queue setting with a governor limit. |
| 248 | `governor_asked` | function | `governor_asked = lambda` | Returns the alert queries made by the noise governor. |
| 277 | `fresh` | function | `fresh(**knobs)` | Resets to one client and sets fault switches for a save test. |
| 279 | `exact` | function | `exact = lambda` | Checks that 1,200 alerts and the matching audit and evidence events exist exactly once. |
| 322 | `size` | function | `size = lambda part` | Returns the URL-encoded length of the open-alert query for some keys. |
| 348 | `Clock` | class | `Clock(object)` | Stands in for the time module of the action, with a wall clock that can be set back and one that only runs forward. Sleeping costs nothing. |
| 351 | `Clock.__init__` | method | `__init__(s)` | Sets both clocks and empty lists. |
| 352 | `Clock.time` | method | `time(s)` | Returns the wall clock. |
| 353 | `Clock.monotonic` | method | `monotonic(s)` | Returns the clock that only runs forward. |
| 354 | `Clock.sleep` | method | `sleep(s, n)` | Notes the sleep, moves both clocks on and calls `on_sleep`. |
| 355 | `Clock.__getattr__` | method | `__getattr__(s, name)` | Passes everything else on to the real time module. |
| 362 | `answers` | function | `answers(collections, how)` | Makes the store answer some collections with a status, an error or a value while the clock is marked as down. |
| 364 | `answers.call` | function | `call(s, method, path, body=None, ctype='application/json', query=None)` | Counts and fails the request for those collections, and passes every other request on. |
| 373 | `begin` | function | `begin(collections, how)` | Sets a fresh clock and the usual rules, and makes these collections fail in a given way. |
| 378 | `failed` | function | `failed()` | Runs the action, which has to fail, and returns its log. |
| 385 | `clock.on_sleep` | function | `clock.on_sleep = lambda` | Brings the store back after twelve sleeps, about a minute. |
| 400 | `clock.on_sleep` | function | `clock.on_sleep = lambda` | Brings the store back after the first sleep. |
| 406 | `queue_setting` | function | `queue_setting(until)` | Lets only the read of the governor's setting fail with 503 until so many sleeps were taken. |
| 410 | `queue_setting.call` | function | `call(s, method, path, body=None, ctype='application/json', query=None)` | Answers 503 for that read while sleeps are missing. |
| 423 | `clock.on_sleep` | function | `clock.on_sleep = lambda` | Sets the wall clock back an hour at every sleep, to see that the wait still ends. |
| 425 | `tries` | function | `tries(read_takes=0, sleep_adds=0)` | Returns when each try of one `patient` read begins, for a read that takes a given time and always fails. |
| 428 | `tries.clock.on_sleep` | function | `clock.on_sleep = lambda` | Makes each sleep last longer than asked for. |
| 429 | `tries.read` | function | `read()` | Notes the time, lets the read take its time and fails. |
| 437 | `policy_reads` | function | `policy_reads(rows, how=None)` | Runs the action once and counts how often the switches per client and the governor's setting are read; both can be made to fail. |
| 441 | `policy_reads.call` | function | `call(s, method, path, body=None, ctype='application/json', query=None)` | Counts these two reads, fails them when asked to, and passes others on. |
| 456 | `count_run` | function | `count_run(how, limit=1, rows=None)` | Runs the action with a governor's limit while the counting of a rule's alerts gets a chosen answer. Returns the log and the counting queries. |
| 460 | `count_run.call` | function | `call(s, method, path, body=None, ctype='application/json', query=None)` | Notes the counting query and gives it the chosen answer. |
| 484 | `again` | function | `again(**cfg)` | Runs rows sent by hand into a refusal and takes the `sendalert` command out of the log line. Returns its options and its text. |
| 506 | `kind` | function | `kind = lambda text` | Returns the kind that the search "SOC engine problem" gives a log line. |
| 530 | `flood` | function | `flood = lambda n, cl, start=0, rid='sigma:f'` | Builds n result rows on different hosts for one client and rule. |
| 600 | `where` | function | `where = lambda st` | Returns the index and client pairs that events of a source type went to. |
| 618 | `plain.call` | function | `plain.call = lambda method, path, body=None, ctype='', query=None` | Records the method, path, content type, index, source and line count of the real client's event request. |
| 640 | `plain` | function | `plain = lambda host, server=None, index='win_events'` | Builds a row with host, index, source type and optional server, without a client mark. |
| 649 | `lookup` | function | `lookup(records, idx, host, st, sv)` | Computes the client of a row the slow way, by sorting every client rule, to check `client_of`. |
| 651 | `lookup.strip` | function | `strip = lambda v` | Strips white space and lowercases a value for the slow client lookup. |
| 652 | `lookup.items` | function | `items = lambda c, f` | Splits a client field into its patterns, or `*` when empty. |
| 667 | `pick` | function | `pick = lambda pool` | Picks one or two random pool values joined by commas. |


### tests/test_ticket.py

*Offline tests of the ticket escalation command.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 20 | `Store` | class |  | Stands in for the ticket KV store: insert, get and update by key. |
| 21 | `Store.__init__` | method | `__init__(s)` | Starts the ticket stand-in with no documents. |
| 22 | `Store.insert` | method | `insert(s, doc)` | Saves a copy of a ticket document under its key. |
| 23 | `Store.get` | method | `get(s, key)` | Returns a copy of the ticket with that key. |
| 24 | `Store.update` | method | `update(s, key, doc)` | Overwrites the ticket stored under the key. |
| 47 | `fake` | function | `fake(method, url, headers, body=None, timeout=25)` | Stands in for Jira: records the request and answers issue creation, comment and status calls. |
| 78 | `T.aeth_access._server_secret` | function | `T.aeth_access._server_secret = lambda` | Gives the ticket command a made-up server secret. |
| 81 | `T.aeth_access._server_secret` | function | `T.aeth_access._server_secret = lambda` | Plays a server whose secret cannot be read. |
| 87 | `step` | function | `step(i, name, to, cat='done', **fields)` | Builds one Jira workflow transition with target status, category and fields. |
| 88 | `jira` | function | `jira(steps, now=('Open', 'new'), refuse=None)` | Returns a fake Jira with given transitions, current status and an optional refused call, plus its request log. |
| 90 | `jira.http` | function | `http(method, url, headers, body=None, timeout=25)` | Logs the Jira request and answers comments, transitions and status, or 403 for the refused call. |
| 115 | `refused` | function | `refused(steps, said, alert_=closed, **kw)` | Expects closing a ticket to fail with a message that holds no token, and returns the requests made. |
| 141 | `mailer` | function | `mailer = lambda to, subject, intro, rows` | Stands in for sending mail and records recipient, subject, text and fields. |
| 142 | `st2.delete` | function | `st2.delete = lambda key` | Gives the fake ticket store a delete by key. |
| 146 | `boom` | function | `boom(*a)` | Mail stand-in that raises a TicketError as if SMTP refused. |
| 162 | `jira` | function | `jira(method, url, headers, body=None, timeout=25)` | Fake Jira for project setup: answers the user, project types and project lookup, and creates the project unless the template is refused. |
| 180 | `noprio` | function | `noprio(method, url, headers, body=None, timeout=25)` | Fake Jira that rejects the priority field and creates the issue without it. |
| 207 | `_D` | class |  | Stands in for the settings collection, returning a record or raising a given error. |
| 208 | `_D.__init__` | method | `__init__(s, exc=None, rec=None)` | Takes the error to raise or the record to return. |
| 209 | `_D.query_by_id` | method | `query_by_id(s, key)` | Raises the set error, else returns the settings record. |
| 212 | `_E404` | class | `_E404(Exception)` | Exception with status 404 for a missing settings record. |
| 213 | `_E500` | class | `_E500(Exception)` | Exception with status 500 for a KV store that fails. |
| 214 | `kvs` | function | `kvs = lambda d` | Wraps a settings stand-in as a KV store with `aeth_settings`. |
| 234 | `_sc.Configuration` | function | `_sc.Configuration = lambda **k` | Stand-in for the decorator that configures a search command: returns the class unchanged. |
| 234 | `_sc.Option` | function | `_sc.Option = lambda require=False, default='', validate=None` | Stand-in for a command option: returns its default value. |
| 235 | `_sc.dispatch` | function | `_sc.dispatch = lambda cls, *a` | Keeps the command class by its name in place of running it. |
| 242 | `_ticket` | function | `_ticket(scope)` | Asks for a ticket as a caller with a given scope and returns the row and the rights that were asked about. |
| 253 | `_Store` | class | `_Store(object)` | A fake KV collection with rows, a list of writes, and odd answers for chosen keys. |
| 254 | `_Store.__init__` | method | `__init__(s, *rows)` | Keeps the rows by key. |
| 255 | `_Store.query_by_id` | method | `query_by_id(s, key)` | Gives the odd answer for a key that has one, raises a 404 for a missing key, and otherwise returns the record. |
| 259 | `_Store.query` | method | `query(s, **k)` | Returns all rows, or the odd answer set for queries. |
| 260 | `_Store.update` | method | `update(s, key, doc)` | Notes the write and replaces the record. |
| 261 | `_Store.insert` | method | `insert(s, doc)` | Notes the write and adds the record. |
| 263 | `_create` | function | `_create(**junk)` | Asks for a Jira ticket while some collections give odd answers. Returns the row, the projects that a request was sent for, and the collections. |
| 268 | `_create.urlopen` | function | `urlopen(req, timeout=0)` | Notes the Jira project of the request and fails, so that nothing goes out. |
| 286 | `_local` | function | `_local(may, action='create', text='', cols=None)` | Runs the ticket command for a client login with the given ticks, with the app's own tickets, and returns its row and the store. |


### tests/test_ticket_systems.py

*Checks the shipped ticket system descriptions and the generic provider that carries them out.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 30 | `Web` | class | `Web(object)` | Stands in for any ticket system's web API: serves prepared answers in order and records each request. |
| 31 | `Web.__init__` | method | `__init__(self, answers)` | Takes the answers to serve and starts an empty call list. |
| 34 | `Web.__call__` | method | `__call__(self, method, url, headers, body=None)` | Records the request and returns the next prepared answer. |
| 39 | `cfg_for` | function | `cfg_for(sid, **fields)` | Builds ticketing settings for one system with its fields and the destination the token belongs to. |
| 66 | `echo` | function | `echo(method, url, headers, body=None)` | Plays a ticket system that refuses and repeats the request, key included, in its error. |


### tests/test_tuning.py

*Tests that tuning exclusions apply as intended in the queue action.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 20 | `SD` | class |  | Stands in for the KV store with a fixed set of tuning rows: exclusions, a severity change and an expired one. |
| 21 | `SD.find` | method | `find(self, c, query, limit=1)` | Returns those four tuning rows for any query. |


### tests/test_views.py

*Checks the dashboards' promises to readers, such as column names, time format and captions.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 19 | `rd` | function | `rd = lambda *p` | Reads one app file, given by path parts, as text. |
| 35 | `last_columns` | function | `last_columns(q)` | Returns the column names of the last `table` command in a search. |
| 60 | `pipes` | function | `pipes(q)` | The commands of a search, one by one; a pipe in quotes, brackets or a subsearch does not count. |
| 69 | `blank` | function | `blank(q)` | Why a tile with this search would show nothing on empty input, or nothing at all when it would not: follows the search from its last stats to the field that is shown. |


### tests/test_worker.py

*Tests the pipeline's model job queue with a fake Splunk.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 19 | `FakeSplunk` | class |  | Stands in for the Splunk access of the detection worker: parses, lists fields, counts and samples with canned answers. |
| 20 | `FakeSplunk.__init__` | method | `__init__(s)` | Starts an empty call list in the worker's Splunk stand-in. |
| 21 | `FakeSplunk.parse` | method | `parse(s, spl)` | Accepts a search unless it holds a double opening parenthesis. |
| 22 | `FakeSplunk.fields` | method | `fields(s, macro, earliest='-30d')` | Returns four fixed field names for any macro. |
| 23 | `FakeSplunk.count` | method | `count(s, spl, earliest, cap=1000, max_time=30)` | Returns 999 for a search marked noisy, else 3 over all time and 1 otherwise. |
| 25 | `FakeSplunk.rows_without_data` | method | `rows_without_data(s, spl)` | Returns 1 for a `stats count` search with no grouping, else 0. |
| 26 | `FakeSplunk.sample` | method | `sample(s, spl, earliest='-7d', fields=None, n=20)` | Returns one sample event. |
| 28 | `FakeProvider` | class |  | Stands in for the AI model of the worker: serves prepared answers. |
| 30 | `FakeProvider.__init__` | method | `__init__(s, answers)` | Takes the answers the fake model will give. |
| 31 | `FakeProvider.chat` | method | `chat(s, system, user)` | Checks the prompt forbids invented field names and returns the next answer with empty usage. |
| 70 | `Sampled` | class | `Sampled(FakeSplunk)` | A Splunk that refuses a search with a command of the app and notes what is sampled. |
| 72 | `Sampled.parse` | method | `parse(s, spl)` | Refuses a search that holds `aethai`. |
| 73 | `Sampled.sample` | method | `sample(s, spl, **k)` | Notes the search and returns one row. |
| 74 | `job` | function | `job = lambda spl` | Makes the input of a job that tunes a noisy rule. |

---

[Contents](README.md) | [Back: Tools and Sysmon scripts](31-tools-and-sysmon-scripts.md) | [Next: Settings encyclopedia](33-settings-encyclopedia.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
