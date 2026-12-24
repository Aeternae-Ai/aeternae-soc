[Contents](README.md) | [Back: Tools and Sysmon scripts](31-tools-and-sysmon-scripts.md) | [Next: Settings encyclopedia](33-settings-encyclopedia.md)

## Tests

What the tests define: checks, and stand-ins for Splunk and outside services. 689 entries in 30 files.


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
| 59 | `Svc` | class | `Svc(object)` | Stands in for the service a search command holds: an own KV store plus get, post and delete calls that would reach the gate, all recorded. |
| 61 | `Svc.__init__` | method | `__init__(self, whoami, kv=None)` | Takes the answer to give for `whoami` and an optional KV store, and starts an empty list of recorded calls. |
| 63 | `Svc._r` | method | `_r(self, obj)` | Wraps an object in a fake response so that `body.read()` returns it as JSON. |
| 65 | `Svc.get` | method | `get(self, path, **q)` | Records the GET. Raises RuntimeError (HTTP 404) if the fake has no gate; answers `whoami`, else one alert of client acme or a list of one. |
| 70 | `Svc.post` | method | `post(self, path, **q)` | Records the POST made to the fake gate and answers with a new row key. |
| 72 | `Svc.delete` | method | `delete(self, path, **q)` | Records the DELETE made to the fake gate and answers with an empty object. |
| 100 | `Data` | class | `Data(object)` | Stands in for a large KV collection: n rows with alternating clients acme and beta, read in pages. |
| 101 | `Data.__init__` | method | `__init__(self, n)` | Builds n rows with ordered keys, a client of acme or beta by turns and one tag each. |
| 102 | `Data.query` | method | `query(self, sort='', limit=0, skip=0)` | Returns the slice of the fake collection from `skip` for `limit` rows; sorting is ignored. |
| 107 | `NoIndex` | class | `NoIndex(Svc)` | Variant of the fake `Svc` that has no indexes, so writing an audit event into an index cannot work. |
| 124 | `rows` | function | `rows = lambda` | Returns three fresh audit rows: one for a known alert, one for a missing alert and one with no alert id. |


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
| 65 | `Kv` | class | `Kv(dict)` | Stands in for `service.kvstore`: a dictionary of collections that raises KeyError for one that was not set up. |
| 66 | `Kv.__missing__` | method | `__missing__(self, name)` | Raises KeyError with the collection name when the fake KV store lacks it. |
| 69 | `session` | function | `session(roles, caps=(), creds=None, clients=(), soc=None, can_index=True, store_fails=False, alerts=(), no_context=False, username='u')` | Builds a fake Splunk session with chosen roles, capabilities, stored passwords, clients and alerts, which can refuse the password store or index writes. Events sent are kept in `written`. |
| 74 | `session.get` | function | `get(path, **kw)` | Answers the current-context request with the fake user's name, roles and capabilities, or raises when the session has no context. |
| 79 | `session.creds_list` | function | `creds_list(count=-1)` | Returns the fake stored passwords, or raises an HTTP 403 error when the password store is set to refuse. |
| 82 | `session.Index` | class |  | Stands in for a Splunk index: `submit` records the event with index, source type and source, or refuses with HTTP 403. |
| 83 | `session.Index.__init__` | method | `__init__(self, name)` | Keeps the name of the fake index. |
| 84 | `session.Index.submit` | method | `submit(self, text, sourcetype=None, source=None)` | Raises HTTP 403 if this session may not write to the index, else appends the event to `written`. |
| 87 | `session.Indexes` | class | `Indexes(dict)` | Stands in for `service.indexes`: hands out a fake index for any name asked. |
| 88 | `session.Indexes.__missing__` | method | `__missing__(self, name)` | Creates the fake index for a name on first access. |
| 131 | `analyst` | function | `analyst = lambda **kw` | Builds a fake session for an assigned analyst of one client who cannot read the password store. |
| 217 | `R302` | class |  | Empty stand-in for a redirect response with no headers; the test defines it but does not use it. |
| 218 | `R302.__init__` | method | `__init__(self)` | Sets an empty header dictionary on the unused redirect stand-in. |
| 224 | `Option` | class |  | Stands in for splunklib's search command `Option`, so `aeth_ai` can be imported without the SDK. |
| 225 | `Option.__init__` | method | `__init__(self, **kw)` | Keeps the option's default value from the keyword arguments. |
| 226 | `Option.__set_name__` | method | `__set_name__(self, owner, name)` | Remembers the attribute name the fake option was assigned to. |
| 227 | `Option.__get__` | method | `__get__(self, obj, cls)` | Returns the value set on the command object for this option, or the default; on the class returns the option itself. |
| 228 | `Option.__set__` | method | `__set__(self, obj, value)` | Stores the option value on the command object. |
| 229 | `sc.Configuration` | function | `sc.Configuration = lambda **kw` | Stands in for splunklib's `Configuration` decorator and returns the command class unchanged. |
| 230 | `sc.dispatch` | function | `sc.dispatch = lambda cls, *a` | Stands in for splunklib's `dispatch`: records the command class by name in `built` instead of running it. |
| 244 | `cmd` | function | `cmd(sess)` | Creates an `AethAi` command object wired to a fake session with a silent logger. |
| 266 | `X.sealed_path` | function | `X.sealed_path = lambda` | Redirects the sealed key file of `aeth_access` to a temporary path for the test. |
| 266 | `X._server_secret` | function | `X._server_secret = lambda` | Replaces the server secret lookup of `aeth_access` with a fixed test value. |
| 268 | `kv_ai` | function | `kv_ai = lambda sess` | Adds AI settings for one provider and model to the fake session's `aeth_settings` collection. |
| 293 | `NoExpansion` | class |  | Stands in for a session whose search parser returns no commands, to show the AI search tool then refuses to run. |
| 294 | `NoExpansion.__init__` | method | `__init__(self, sess)` | Takes over every attribute of the fake session it wraps. |
| 295 | `NoExpansion.parse` | method | `parse(self, q, **kw)` | Answers any parse request with an empty command list. |
| 314 | `Q` | class | `Q(Data)` | Variant of the fake `Data` collection that understands `$and` queries, used for the AI job list. |
| 315 | `Q.query` | method | `query(self, query=None, sort=None, limit=0, skip=0, **kw)` | Returns copies of rows that satisfy every condition of the query; sort and limit are ignored. |
| 321 | `w._souls` | function | `w._souls = lambda kv` | Replaces the AI command's loading of souls with two empty results. |
| 337 | `conf` | function | `conf = lambda f` | Reads one shipped file of the app and returns its text. |
| 354 | `_t` | function | `_t(spl, allowed=('acme_*',), expanded=None)` | Runs `task_search` for a client's AI task with the allowed indexes and returns the limited search, or None if it raises AiError. |
| 382 | `_Q.read_all` | function | `_Q.read_all = lambda sd, coll, q=None` | Stands in for the KV read of tuning rows: returns three exclusions, one with an empty field, one sound and one not a list. |


### tests/test_ai.py

*Offline tests of the aethai command and the burnout-mode limits.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 22 | `fake` | function | `fake(method, url, headers, body=None, timeout=90)` | Stands in for the HTTP call to an AI provider: records the request and returns a model list, a Claude answer, an OpenAI-style answer or 404. |
| 57 | `V` | function | `V = lambda verdict, conf, sev='low'` | Builds a model verdict with the given verdict, confidence and severity and empty texts. |
| 84 | `test_souls_and_tools` | function | `test_souls_and_tools()` | Tests soul loading and picking, the SPL checks and the tool loop and web lookup of each provider against fake HTTP calls. |
| 111 | `test_souls_and_tools.http` | function | `http(method, url, headers, body=None, timeout=90)` | Fake Kimi endpoint: first asks for one `splunk_search` call, then checks the tool result came back and answers 'done'. |
| 125 | `test_souls_and_tools.http_o` | function | `http_o(method, url, headers, body=None, timeout=90)` | Fake OpenAI Responses endpoint: returns reasoning and a function call first, a text answer next, and keeps each request body. |
| 137 | `test_souls_and_tools.http2` | function | `http2(method, url, headers, body=None, timeout=90)` | Fake Anthropic endpoint: asks for a search until `tool_choice` is set, then answers 'final'. It keeps every request body. |
| 149 | `test_souls_and_tools.http3` | function | `http3(method, url, headers, body=None, timeout=90)` | Fake custom gateway that answers 400 when tools are sent and 'plain' when they are not. |
| 154 | `test_souls_and_tools.http4` | function | `http4(method, url, headers, body=None, timeout=90)` | Fake Anthropic endpoint for a web lookup: checks the web search tool and returns text with one cited URL. |
| 158 | `test_souls_and_tools.http5` | function | `http5(method, url, headers, body=None, timeout=90)` | Fake OpenAI endpoint for a web lookup: checks the web search tool and returns text with a URL citation. |
| 174 | `_fixes_0106` | function | `_fixes_0106()` | Tests that only offered tools run, the tool budget, output limits, Claude refusals, Daybreak access levels, odd answers and verdict parsing. |
| 179 | `_fixes_0106.run` | function | `run(n, a)` | Stands in for the tool runner: records the tool name and returns the text ROWS. |
| 180 | `_fixes_0106.kimi` | function | `kimi(method, url, headers, body=None, timeout=90)` | Fake Kimi endpoint that asks for a forbidden tool and a search, then checks one was refused and one answered. |
| 189 | `_fixes_0106.oai` | function | `oai(method, url, headers, body=None, timeout=90)` | Fake OpenAI endpoint that asks for a tool never offered, then checks the refusal was sent back. |
| 199 | `_fixes_0106.claude` | function | `claude(method, url, headers, body=None, timeout=90)` | Fake Anthropic endpoint that asks for a tool never offered, then checks the refusal text came back as its result. |
| 210 | `_fixes_0106.mk` | function | `mk = lambda h` | Builds an Anthropic client with a test key around the given fake HTTP call. |
| 212 | `_fixes_0106.no` | function | `no = lambda *a, **k` | Fake Anthropic answer in which the model refuses, with the category cyber. |
| 221 | `_fixes_0106.low` | function | `low(method, url, headers, body=None, timeout=90)` | Fake model with a lower output ceiling: records `max_tokens` and answers 400 above 4096, else ok. |
| 228 | `_fixes_0106.day` | function | `day(method, url, headers, body=None, timeout=90)` | Fake OpenAI endpoint for Daybreak tests: records path and body, and echoes the requested access program. |
| 232 | `_fixes_0106.mko` | function | `mko = lambda http, on='on', model='gpt-6.3-astra'` | Builds an OpenAI client with a test key, a chosen model and the Daybreak setting on or off. |
| 244 | `_fixes_0106.greedy` | function | `greedy(method, url, headers, body=None, timeout=90)` | Fake model that asks for five searches every turn while tools are offered, and collects the tool results it was sent. |
| 256 | `_fixes_0106.plain` | function | `plain(method, url, headers, body=None, timeout=90)` | Fake chat endpoint that keeps the request body by URL and answers 'hi'. |
| 286 | `_limit_retry` | function | `_limit_retry()` | Tests that a too-large output limit is sent once more without it, and that other 400 errors are not retried. |
| 289 | `_limit_retry.small` | function | `small(method, url, headers, body=None, timeout=90)` | Fake model that rejects a request carrying an output limit as too large, and answers when the limit is absent. |
| 308 | `_hand_0109` | function | `_hand_0109()` | Tests quote masking in the SPL check, tool argument parsing and a few lines that must be in the source of `aeth_ai`. |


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
| 89 | `conf` | function | `conf = lambda f` | Returns the text of one shipped configuration file for the backup checks. |


### tests/test_data.py

*Tests the attack_data test bed installer and its limits.*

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
| 203 | `shaky` | function | `shaky(path, index, st_, so)` | Fake hand-over to Splunk that raises a timeout on the first call and records every later one. |
| 211 | `Boom` | class | `Boom(Exception)` | Exception with status 503 that stands for a KV store that cannot be read. |
| 212 | `KvDown` | class |  | Stands in for a KV store whose state read fails with a 503 error. |
| 213 | `KvDown.__getitem__` | method | `__getitem__(self, k)` | Returns a collection whose `query_by_id` raises the 503 error. |
| 216 | `Gone404` | class | `Gone404(Exception)` | Exception with status 404 that stands for a missing state record. |
| 217 | `KvEmpty` | class |  | Stands in for a KV store that holds no installer state yet. |
| 218 | `KvEmpty.__getitem__` | method | `__getitem__(self, k)` | Returns a collection whose `query_by_id` raises the 404 error. |
| 220 | `IdxDown` | class | `IdxDown(dict)` | Stands in for an index list that cannot be read. |
| 221 | `IdxDown.__getitem__` | method | `__getitem__(self, k)` | Raises a 503 RuntimeError for any index asked. |
| 227 | `broken_open` | function | `broken_open(req, timeout=0)` | Stands in for opening a URL and fails with a connection reset at once. |
| 231 | `Half` | class |  | Stands in for a download that sends two bytes and then breaks. |
| 232 | `Half.__init__` | method | `__init__(self)` | Starts the read counter of the breaking download. |
| 233 | `Half.read` | method | `read(self, k)` | Returns two bytes on the first read and raises a connection reset on the next. |
| 237 | `Half.__enter__` | method | `__enter__(self)` | Returns the breaking download itself for use in a with block. |
| 238 | `Half.__exit__` | method | `__exit__(self, *a)` | Lets any error from the breaking download pass on. |
| 244 | `Resp` | class |  | Stands in for a successful download: serves the given bytes in chunks. |
| 245 | `Resp.__init__` | method | `__init__(self, data)` | Keeps the bytes the fake download will serve. |
| 246 | `Resp.read` | method | `read(self, n)` | Returns the next n bytes of the fake download and drops them from the remainder. |
| 247 | `Resp.__enter__` | method | `__enter__(self)` | Returns the fake download response itself for a with block. |
| 248 | `Resp.__exit__` | method | `__exit__(self, *a)` | Lets errors raised inside the with block of the fake download pass on. |
| 250 | `opener` | function | `opener(data)` | Returns a fake URL opener that records the address asked and serves the given bytes. |
| 267 | `conf` | function | `conf = lambda f` | Returns the text of one shipped configuration file for the installer checks. |
| 279 | `_Sp` | class |  | Minimal fake Splunk for `clear_pending`: no file is still being read. |
| 280 | `_Sp.reading` | method | `reading(self, f)` | Answers False for every file. |


### tests/test_discover.js

*Tests with Node the data discovery matching of the Setup page script.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 158 | `one` | function | `one = function (o)` | Runs `checkClients` on one local client record changed by the given fields, and returns the result. |
| 205 | `seq` | function | `seq = function (p, n)` | Returns n names made of a prefix and a counter, joined by commas. |
| 251 | `acme` | function | `acme = function (o)` | Returns a sample enabled local client ACME with indexes `acme_*`, changed by the given fields. |
| 252 | `errs` | function | `errs = function (o)` | Returns the error list that `checkClients` gives for one variant of the ACME client. |
| 321 | `page` | function | `page = function (f)` | Reads one static page script of the app and returns its text. |
| 322 | `region` | function | `region = function (text, name)` | Returns the part of a script between a named start marker and end marker, and fails the test if the markers are missing. |
| 329 | `fakeEl` | function | `fakeEl = function (tag, attrs, kids)` | Stands in for a page's `el()` builder: returns a plain object with tag, attributes, children, event handlers and text. |
| 329 | `fakeEl.appendChild` | method | `appendChild(c)` | Adds a child to the list of the fake page element. |
| 329 | `fakeEl.addEventListener` | method | `addEventListener(e, fn)` | Keeps the handler under its event name so the test can fire it. |
| 330 | `fakeEl.set` | method | `set(v)` | Sets the text of the fake element; setting empty text removes its children. |
| 330 | `fakeEl.get` | method | `get()` | Returns the fake element's text, or an empty string. |
| 333 | `ret` | function | `ret = function (list)` | Builds the closing `return {...}` text that exposes the named functions of an extracted script region. |
| 462 | `pager` | function | `pager = function (p)` | Stands in for the KV read of the client list: records the path and returns the slice of 2500 rows that `limit` and `skip` ask for. |
| 483 | `mac` | function | `mac = function (o)` | Returns the search macro definition built for the ACME client record changed by the given fields. |
| 530 | `balanced` | function | `balanced = function (d)` | Checks that a macro definition is one outer pair of parentheses with balanced brackets and paired quotes. |
| 533 | `pickN` | function | `pickN = function ()` | Returns up to three pseudo-random hostile values joined by commas, from a fixed seed so that runs repeat. |
| 576 | `cc` | function | `cc = function (list)` | Runs `checkClients` on a list of client records from the release 3 script. |
| 577 | `A` | function | `A = function (o)` | Returns a sample client record ACME with its own index, changed by the given fields. |
| 578 | `B` | function | `B = function (o)` | Returns a second sample client record Beta with its own index, changed by the given fields. |
| 677 | `fakeEl2` | function | `fakeEl2 = function (tag, attrs, kids)` | Stands in for `el()` with tick boxes and a `<details>` box: adds checked, open and `removeAttribute` to the simple fake element. |
| 677 | `fakeEl2.n.removeAttribute` | function | `n.removeAttribute = function (k)` | Deletes the attribute from the fake element and closes it when the attribute is `open`. |
| 711 | `kvExact` | function | `kvExact = function (rec, cond)` | Stands in for the KV server's matching of a client condition: a record with no `client_id` matches no client term. |
| 714 | `readWith` | function | `readWith = function (picks, kv)` | Runs every read pass for the ticked clients against the fake store and returns the keys listed once each, counting what the server sent. |
| 725 | `kvNever` | function | `kvNever = function (rec, cond)` | Variant of the fake KV matching in which a condition on an empty `client_id` never matches. |
| 726 | `kvLoose` | function | `kvLoose = function (rec, cond)` | Variant of the fake KV matching in which a condition on an empty `client_id` also matches records without the field. |
| 752 | `mParts` | function | `mParts = function (box)` | Takes the multi-client picker apart into its summary button, links, find box and rows. |
| 752 | `mParts.boxes` | function | `boxes = function ()` | Returns the tick boxes of the picker's labelled rows. |
| 757 | `tick` | function | `tick = function (b, on)` | Sets a tick box and fires its change handler, as a click would. |
| 763 | `preventDefault` | method | `preventDefault()` | Does nothing: stands in for the click event's method when the test presses the None link. |
| 765 | `preventDefault` | method | `preventDefault()` | Does nothing: stands in for the click event's method when the test presses the All link. |
| 799 | `run` | function | `run = function (fail)` | Runs the page's `savePolicy` with fake requests, one of which can be made to fail, and returns what was written and shown. |
| 801 | `run.req` | function | `req = function (m, url)` | Stands in for the page's REST call: records writes, returns a new alert for reads and rejects the address chosen to fail. |
| 818 | `mk` | function | `mk = function (o)` | Returns a sample client record with an index of `*`, changed by the given fields. |
| 832 | `mk` | function | `mk = function (id, o)` | Returns a client record with the given id and empty data fields, changed by the given fields, for the macro overlap checks. |
| 860 | `mk` | function | `mk = function (id, o)` | Returns a client record with the given id for the evidence index checks, changed by the given fields. |
| 870 | `pad` | function | `pad = function (n)` | Pads a number with zeros to four digits so that row keys sort in order. |
| 874 | `get` | function | `get = function (path)` | Stands in for the KV REST read with sort by key, skip or `$gt`; it changes the queue after early pages and can fail on a chosen call. |
| 885 | `mkList` | function | `mkList = function (withSweep)` | Builds a paged list over the fake store, with or without the read by key for Load all. |
| 885 | `mkList.passes` | function | `passes = function ()` | Gives the single read pass of the test list: a path by skip and, when asked, a path that continues after a key. |
| 885 | `mkList.order` | function | `order = function (a, b)` | Orders two rows of the fake queue by `_key`. |
| 885 | `mkList.passes.path` | function | `path = function (skip, size)` | Builds the request path for a page by position in the queue-change test. |
| 886 | `mkList.passes.sweep` | function | `sweep = function (after, size)` | Builds the request path for the next rows after a given key in the queue-change test. |
| 948 | `make` | function | `make = function ()` | Loads a fresh copy of the shared client helpers from the Triage script, so each has its own scope. |
| 964 | `ids` | function | `ids = function (s)` | Turns a client scope from the page script into ALL or its comma-separated ids. |
| 1091 | `get` | function | `get = function (path)` | Stands in for the KV read of the queue: records the path and returns rows whose client matches the query. |
| 1092 | `mk` | function | `mk = function ()` | Builds a paged list that reads the fake queue through the passes for all clients. |
| 1092 | `mk.passes` | function | `passes = function ()` | Turns the client read passes into list passes with their request paths. |
| 1092 | `mk.passes.path` | function | `path = function (skip, size)` | Builds a request path carrying the client condition of one pass. |
| 1349 | `good` | function | `good = function ()` | Returns a valid sample detection pack with three detections, one per kind of source. |
| 1357 | `breakIt` | function | `breakIt = function (f)` | Applies one change to a good sample pack and returns what the pack check says. |
| 1367 | `one` | function | `one = function (f)` | Applies one change to the first detection of a good pack, expects no pack problem and returns that rule's problem. |
| 1409 | `withTests` | function | `withTests = function (f)` | Gives the first detection a test event, applies one change and returns that rule's problem. |
| 1425 | `ph` | function | `ph = function q` | Returns what the pack check says about one search, to test the rule for blanks. |
| 1465 | `st` | function | `st = function (o)` | Returns the health page's state per check for a changed set of facts. |
| 1478 | `stc` | function | `stc = function (o)` | Returns the health page's rows by check name for a manifest that has data-model detections. |
| 1551 | `vals` | function | `vals = function r` | Returns the option values of the model list rows. |
| 1561 | `name` | function | `name = function p` | Returns the provider's name in capitals, as a stand-in for the names Setup shows. |
| 1573 | `provs` | function | `provs = function t` | Returns the provider ids of a `<select>`, to compare the two provider lists in Setup. |
| 1592 | `part` | function | `part = function (src, a, b)` | Cuts the text between two named markers out of a script. |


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
| 98 | `ask` | function | `ask(token, method='GET', c='', k='', body=None, cache=None, **q)` | Sends one request through the gate's `answer` with a user token and returns the status and decoded payload. |
| 104 | `keys` | function | `keys = lambda rows` | Returns the sorted `_key` values of the rows. |
| 201 | `broken` | function | `broken(what)` | Returns a fake HTTP call that answers 500 for any address containing the given text. |
| 202 | `broken.http` | function | `http(method, url, token, body=None)` | Answers 500 for the chosen address and passes every other call to the fake Splunk. |
| 216 | `G.time.time` | function | `G.time.time = lambda` | Moves the gate's clock past its cache lifetime so that cached access is read again. |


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


### tests/test_okta.py

*Tests the Okta collector's address check, paging and handling of Okta's answers.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 38 | `ev` | function | `ev = lambda n` | Builds a minimal Okta log event published at second n. |
| 40 | `pages` | function | `pages(answers)` | Returns a fake Okta getter that serves the prepared answers in order. |
| 42 | `pages.get` | function | `get(url, token)` | Records the address and token asked and returns the next prepared answer. |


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
| 529 | `Option` | class | `Option(object)` | Stands in for splunklib's `Option` so the Optimizer command can be imported without the SDK. |
| 530 | `Option.__init__` | method | `__init__(self, **kw)` | Keeps the default of a fake command option. |
| 531 | `Option.__set_name__` | method | `__set_name__(self, owner, name)` | Notes the attribute name of the option in the Optimizer test. |
| 532 | `Option.__get__` | method | `__get__(self, obj, cls)` | Returns the option value stored on the command, else its default. |
| 533 | `Option.__set__` | method | `__set__(self, obj, value)` | Stores a value for the option on the Optimizer command object. |
| 534 | `sc.Configuration` | function | `sc.Configuration = lambda **kw` | Fake `Configuration` decorator that leaves the Optimizer command class as it is. |
| 534 | `sc.dispatch` | function | `sc.dispatch = lambda cls, *a` | Records the Optimizer command class instead of running it. |
| 536 | `O.Splunk` | function | `O.Splunk = lambda service` | Makes the Optimizer command use the made-up server in place of the real Splunk adapter. |
| 537 | `ask` | function | `ask(caller, scope=None, **opts)` | Runs the `aethoptimize` command as a given caller with options and returns its single row. |
| 538 | `ask.O.aeth_access.caller` | function | `O.aeth_access.caller = lambda s` | Replaces the caller lookup with the given caller. |
| 538 | `ask.O.aeth_access.caller_scope` | function | `O.aeth_access.caller_scope = lambda s, who=None` | Replaces the client scope lookup with all clients or none. |
| 547 | `world.load` | function | `world.load = lambda key` | Makes loading state raise ValueError with a path in it, to check that the error shown hides the text. |
| 550 | `conf` | function | `conf = lambda f` | Reads a shipped file of the app for the Optimizer checks. |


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


### tests/test_python_versions.py

*Checks that the app's commands run on the Python versions supported Splunk releases bring.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 23 | `chunk` | function | `chunk(meta)` | Encodes one message of the chunked search command protocol. |
| 28 | `command` | function | `command(python, script)` | Starts a search command script with a given Python the way Splunk does and returns its output and end of errors. |


### tests/test_queue.py

*Tests the queue alert action against a fake splunkd.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 18 | `Fake` | class | `Fake(q.Splunkd)` | Stands in for the queue action's Splunkd client: alerts and notes in memory, events collected and one canned enrichment answer. |
| 19 | `Fake.__init__` | method | `__init__(s, *a)` | Takes any arguments and connects to nothing. |
| 20 | `Fake.find` | method | `find(s, c, query, limit=1)` | Returns stored open alerts whose dedupe key is in the bulk query and were seen since its time limit. |
| 26 | `Fake.insert` | method | `insert(s, c, doc)` | Appends a copy of the document with a key to the in-memory queue store. |
| 27 | `Fake.update` | method | `update(s, c, k, doc)` | Replaces the document with that key in the in-memory queue store. |
| 28 | `Fake.batch_save` | method | `batch_save(s, c, docs)` | Inserts or replaces each alert by `_key` and returns the keys. |
| 34 | `Fake.events` | method | `events(s, st, rows, host)` | Collects the events sent by the queue action with their source type. |
| 35 | `Fake.oneshot` | method | `oneshot(s, spl, max_time=10)` | Returns a Tor exit node enrichment row if the search holds the test address, else nothing. |
| 37 | `run` | function | `run(rows, **cfg)` | Writes rows to a gzipped results file and runs the queue alert action on it with the given settings. |


### tests/test_replay.py

*Tests the replay plan and the aethreplay command.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 23 | `app` | function | `app(searches, macros, props='')` | Creates a temporary app folder with the given searches, macros and props and a three-rule detection lookup. |
| 60 | `Job` | class | `Job(object)` | Stands in for a splunklib search job with result rows, failed and finalized flags and cancel. |
| 61 | `Job.__init__` | method | `__init__(self, rows, failed=False, finalized=False)` | Sets the rows and job state, with a fatal message when failed. |
| 64 | `Job.refresh` | method | `refresh(self)` | Marks the fake search job done. |
| 65 | `Job.results` | method | `results(self, **kw)` | Returns up to `count` rows of the fake job as a JSON byte stream. |
| 66 | `Job.cancel` | method | `cancel(self)` | Notes that the fake search job was cancelled. |
| 67 | `Jobs` | class | `Jobs(object)` | Stands in for `service.jobs`: hands out prepared jobs by query text and records each request. |
| 68 | `Jobs.__init__` | method | `__init__(self, answers)` | Takes the prepared answer for each query and starts empty records. |
| 69 | `Jobs.create` | method | `create(self, query, **kw)` | Records the query and its arguments and returns the prepared job, calling it first if it is a factory. |
| 71 | `Svc` | class | `Svc(object)` | Fake service for the replay test that holds only the job list. |
| 72 | `Svc.__init__` | method | `__init__(self, answers)` | Wraps the prepared answers in the fake job list. |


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
| 78 | `run` | function | `run(rows, **cfg)` | Runs the queue alert action once over the result rows and returns what it wrote to the log. |
| 97 | `client` | function | `client(key, name, indexes, **more)` | Builds an enabled local client record with the given key, name and indexes plus extra fields. |
| 105 | `row` | function | `row = lambda host, cl, rid='sigma:t', **more` | Builds one detection result row for a host, client and rule id. |
| 107 | `alerts` | function | `alerts = lambda` | Returns client and entity of every stored alert except governor notices. |
| 108 | `notices` | function | `notices = lambda` | Returns the governor's 'silenced' notices in the fake queue. |
| 119 | `tune` | function | `tune = lambda key, **more` | Builds an active exclusion tuning for the test rule that excludes `backup.exe`. |
| 124 | `pick` | function | `pick = lambda keys, cid` | Returns what `tuned_out` decides for the sample hit when only the named tunings exist, for one client. |
| 153 | `sev` | function | `sev = lambda key, to, **more` | Builds an active severity tuning for the test rule. |
| 154 | `by_client` | function | `by_client = lambda` | Maps each client id to the severity of its alert. |
| 172 | `mute` | function | `mute = lambda entity='H1', **more` | Builds a mute record for the test rule and an entity. |
| 206 | `switch` | function | `switch = lambda cl, rid='sigma:t', **more` | Builds the record that switches a rule off for one client, `-` meaning the site itself. |
| 240 | `old` | function | `old = lambda cid, i, rid='sigma:n'` | Builds an earlier closed alert of a rule, used to make a rule look noisy to the governor. |
| 242 | `n` | function | `n = lambda host, cl` | Builds a result row of the noisy rule for a host and client. |
| 306 | `per` | function | `per = lambda cid` | Returns the evidence events of one client. |
| 307 | `by_alert` | function | `by_alert = lambda rows` | Returns the sorted number of evidence events per alert. |
| 316 | `count` | function | `count = lambda cid` | Counts the stored alerts of one client. |
| 337 | `real.call` | function | `real.call = lambda method, path, body=None, ctype='', query=None` | Stands in for the REST call of the real client: records path, number of event lines, source type and host. |
| 351 | `who` | function | `who = lambda **r` | Returns client id and name that `client_of` picks for a row with these fields. |
| 357 | `plain` | function | `plain = lambda host, index, **more` | Builds a result row that carries only host, index and source type, so the client is resolved by the queue action. |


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
| 363 | `NoSkip` | class | `NoSkip(Fake)` | Variant of the fake client whose store ignores `skip`, as some KV reads may. |
| 364 | `NoSkip.find` | method | `find(s, c, query, limit=1, skip=0, sort='')` | Returns the first page whatever `skip` asks for. |
| 371 | `sc.Configuration` | function | `sc.Configuration = lambda **k` | Fake `Configuration` decorator used to import `aeth_ai` in the tenancy queue test. |
| 371 | `sc.Option` | function | `sc.Option = lambda require=False, default='', validate=None` | Fake command option that simply returns its default value. |
| 372 | `sc.dispatch` | function | `sc.dispatch = lambda cls, *a` | Keeps the first command class dispatched instead of running it. |
| 387 | `Data` | class |  | Stands in for the data handle of a KV collection behind the AI command: query, insert and a failing lookup by id. |
| 388 | `Data.__init__` | method | `__init__(s, rows)` | Keeps the list of rows the fake AI collection serves. |
| 389 | `Data.query` | method | `query(s, query=None, **kw)` | Returns copies of rows matching the query, up to the limit, for the AI command test. |
| 392 | `Data.insert` | method | `insert(s, doc)` | Appends the parsed document to the AI test's collection. |
| 393 | `Data.query_by_id` | method | `query_by_id(s, key)` | Raises KeyError for any key. |
| 405 | `cmd._audit` | function | `cmd._audit = lambda *a` | Drops audit events of the AI command in this test. |
| 422 | `kv['aeth_jobs'].data.query` | function | `kv['aeth_jobs'].data.query = lambda query=None, **kw` | Returns no job for a lookup query and all jobs otherwise. |
| 426 | `hist` | function | `hist = lambda aid` | Returns the rule history the AI command would give the model for one alert. |
| 430 | `_Jobs` | class |  | Stands in for `service.jobs` and records the searches asked for rule text. |
| 431 | `_Jobs.oneshot` | method | `oneshot(s, spl, **kw)` | Records the search and returns a rule title and description for a lookup search, else no rows. |


### tests/test_tenancy_services.py

*Tests per-client tickets, Hudson Rock records and AI shares.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 25 | `fails` | function | `fails(fn, err, word='')` | Runs a call, expects the given error containing a word, and returns the message. |
| 33 | `jira` | function | `jira(method, url, headers, body=None, timeout=25)` | Stands in for the Jira HTTP call: records it and answers 201 with key number 7 of the asked project. |
| 35 | `Store` | class |  | Minimal ticket store that keeps inserted tickets by key. |
| 36 | `Store.__init__` | method | `__init__(s)` | Starts the fake ticket store empty. |
| 37 | `Store.insert` | method | `insert(s, doc)` | Keeps a copy of the ticket under its `_key`. |
| 41 | `clients` | function | `clients(cid)` | Records which client record the ticket code asked for and returns it from the test registry. |
| 42 | `make` | function | `make = lambda a, c=clients, conf=cfg` | Runs the ticket create action with the fake Jira, store and client lookup. |
| 56 | `Reg` | class |  | Client registry given as a KV data object instead of a function. |
| 57 | `Reg.query_by_id` | method | `query_by_id(s, key)` | Returns the registry record for a client key. |
| 76 | `down` | function | `down(cid)` | Client lookup that raises IOError as if the KV store were down. |
| 82 | `Gone` | class | `Gone(Exception)` | Exception with status 404 for a client that does not exist. |
| 83 | `gone` | function | `gone(cid)` | Client lookup that raises the 404 error. |
| 100 | `who` | function | `who = lambda d, user='x', url=''` | Returns the client Hudson Rock attribution gives a domain, user and address. |
| 117 | `rec` | function | `rec = lambda n, day=3, dom='example.com'` | Builds one fake Hudson Rock record uploaded on a chosen day of February 2025 with one login. |
| 127 | `http` | function | `http(method, url, headers, body=None, timeout=25)` | Fake Hudson Rock call that checks key and domain count and gives the second batch a next page the first time it is asked. |
| 137 | `one` | function | `one = lambda method, url, headers, body=None, timeout=25` | Fake Hudson Rock call that notes the number of domains asked and returns one record. |
| 143 | `limited` | function | `limited(fail_at, status, boom=None)` | Builds a fake Hudson Rock call that fails chosen domain batches with a status or an exception, and the list of batches asked. |
| 145 | `limited.http` | function | `http(method, url, headers, body=None, timeout=25)` | Records the batch's first domain, then raises, returns the failing status or returns one record. |
| 150 | `shape` | function | `shape = lambda parts` | Reduces fetched batches to number, record count, failed and stop flags. |
| 173 | `ok` | function | `ok = lambda n, days, complete=True` | Builds the result of a batch that was read, with records on the given days. |
| 174 | `bad` | function | `bad = lambda n, stop` | Builds the result of a batch that failed, by rate limit or HTTP 400. |
| 175 | `E` | function | `E = lambda d` | Returns the epoch time of a day of February 2025 as the fake records carry it. |
| 192 | `match` | function | `match(d, q)` | Matches a row to a KV query with equality, `$and`, `$or` and `$ne`, as the store would. |
| 206 | `Data` | class |  | Stands in for a KV collection's data handle in the services test, with keys, sorting, paging and a log of queries. |
| 207 | `Data.__init__` | method | `__init__(s, rows=())` | Gives each starting row a key and starts an empty query log. |
| 208 | `Data.at` | method | `at(s, key)` | Returns the position of the row with a key, or raises KeyError. |
| 212 | `Data.query` | method | `query(s, query=None, sort='', limit=10 ** 6, skip=0)` | Logs the query and returns matching rows, sorted and paged. |
| 219 | `Data.query_by_id` | method | `query_by_id(s, key)` | Returns a copy of the row under that key in the services fake. |
| 220 | `Data.insert` | method | `insert(s, doc)` | Adds a parsed document with a key and fails the test on a duplicate key. |
| 224 | `Data.update` | method | `update(s, key, doc)` | Replaces the row under the key in the services fake collection. |
| 225 | `Data.delete_by_id` | method | `delete_by_id(s, key)` | Removes the keyed row from the services fake, raising KeyError if there is none. |
| 228 | `store` | function | `store(**cols)` | Builds a fake KV store with every collection the services use, filled as given. |
| 236 | `NoSkip` | class | `NoSkip(Data)` | Variant of the fake collection that ignores `skip`. |
| 237 | `NoSkip.query` | method | `query(s, query=None, sort='', limit=10 ** 6, skip=0)` | Runs the fake query from the start whatever `skip` asks for. |
| 241 | `sc.Configuration` | function | `sc.Configuration = lambda **k` | Fake `Configuration` decorator so the Hudson and AI commands import without the SDK. |
| 241 | `sc.Option` | function | `sc.Option = lambda require=False, default='', validate=None` | Stands in for a search command option in the services test by returning the default. |
| 242 | `sc.dispatch` | function | `sc.dispatch = lambda cls, *a` | Records each command class of the services test by name instead of running it. |
| 260 | `hudson` | function | `hudson(action)` | Runs the `aethhudson` command with an action against the fake store and returns its rows. |
| 265 | `api` | function | `api(method, url, headers, body=None, timeout=25)` | Fake Hudson Rock API that serves prepared answers by first domain and rate-limits chosen batches. |
| 281 | `day_ago` | function | `day_ago = lambda t` | Says whether a time is the lag before now, within five seconds. |
| 305 | `broken` | function | `broken(*a, **k)` | Stands in for any KV call on a store that is down and raises IOError. |
| 317 | `al` | function | `al = lambda cid, n, **more` | Builds a sample alert of a client with an alert id, rule, entity and status. |
| 319 | `ids` | function | `ids = lambda alerts` | Turns alerts into short tags of client and creation number. |
| 338 | `Model` | class |  | Stands in for the AI provider: proposes the scripted actions, or answers with a set verdict text. |
| 341 | `Model.__init__` | method | `__init__(s, script=(), answer='done')` | Takes the scripted tool calls and the final answer. |
| 342 | `Model.can_search` | method | `can_search(s)` | Says the fake model cannot search. |
| 343 | `Model.converse` | method | `converse(s, system, user, tools, run_tool, max_tokens=1500, max_turns=6)` | Notes the system prompt and tool names, runs each scripted `propose_action` and returns the answer. |
| 349 | `ai` | function | `ai(kv, model=None, cfg=None, **opts)` | Creates an `AethAi` command wired to the fake store and a fake model, with a SOC session and audit kept in a list. |
| 352 | `ai.cmd._audit` | function | `cmd._audit = lambda who, action, alert_id, extra` | Keeps the AI command's audit event in a list. |
| 353 | `ai.cmd._setup` | function | `cmd._setup = lambda` | Returns the fake store, the default settings with changes and the fake model. |
| 361 | `shift` | function | `shift = lambda kv, **opts` | Runs one burnout triage with a stubbed triage step and returns the alert tags picked. |
| 375 | `Plain` | class | `Plain(Data)` | Variant of the fake collection that refuses queries with `$ne`. |
| 376 | `Plain.query` | method | `query(s, query=None, sort='', limit=10 ** 6, skip=0)` | Raises IOError for a `$ne` query and answers any other. |
| 383 | `post` | function | `post(kv)` | Runs burnout mode with nothing to work on and returns which alerts were put on the job board. |
| 385 | `post.jobs.query` | function | `jobs.query = lambda query=None, **kw` | Answers only the question whether an alert has a task, so that no model is called. |
| 395 | `job` | function | `job(n, alert, owner='ai-failed', by='burnout mode', updated=100, client='')` | Builds a job board row for an alert with owner and creator. |
| 412 | `apply` | function | `apply(kv, do, **opts)` | Runs the AI command's `_apply` for one action with default reason, rule and target. |
| 417 | `rows_of` | function | `rows_of = lambda kv, c` | Returns the rows of one fake collection. |
| 418 | `whose` | function | `whose = lambda r` | Returns scope, client id and client name of a policy row. |
| 494 | `propose` | function | `propose(kv, looking_at='', **args)` | Runs the AI command's `_propose` and returns the proposal card it made. |
| 498 | `card` | function | `card = lambda p` | Returns scope, client and alert id of a proposal card. |
| 519 | `tune` | function | `tune = lambda **more` | Builds the arguments of a tune proposal for the first client alert. |
| 520 | `takeover` | function | `takeover(kv, script, looking_at=A1)` | Runs an AI take-over request with a scripted model and returns the actions it proposed. |
| 542 | `Resp` | class |  | Stands in for the HTTP response of a ticket system. |
| 543 | `Resp.__init__` | method | `__init__(s, body)` | Keeps the JSON body of the fake ticket response. |
| 544 | `Resp.__enter__` | method | `__enter__(s)` | Returns the fake ticket response for a with block. |
| 545 | `Resp.__exit__` | method | `__exit__(s, *a)` | Does not swallow errors raised while the fake ticket response is open. |
| 546 | `Resp.read` | method | `read(s)` | Returns the ticket response body as JSON bytes. |
| 547 | `Resp.getcode` | method | `getcode(s)` | Returns status 201 for the fake ticket response. |
| 549 | `urlopen` | function | `urlopen(req, timeout=0)` | Stands in for `urlopen` in ticketing: records address and body and answers with issue 9 of the asked project. |
| 564 | `refused` | function | `refused(req, timeout=0)` | Stands in for a ticket system that refuses the connection. |


### tests/test_tenancy_volume.py

*Tests the queue action at high volume: no caps, batched saves and fallbacks.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 33 | `reset` | function | `reset(**cols)` | Empties the volume test's fake KV store, events and fault switches, then fills the given collections. |
| 41 | `clear` | function | `clear()` | Zeroes the request counters and the request list of the volume test. |
| 45 | `put` | function | `put(c, doc)` | Stores a document by key in the volume fake and indexes new alerts by dedupe key. |
| 51 | `match` | function | `match(d, q)` | Applies a KV query with equality, `$and`, `$or` and `$gte` to one record in the volume test. |
| 65 | `refuse` | function | `refuse(code, why)` | Raises an HTTPError with the status and reason, as splunkd would answer. |
| 72 | `Http` | class | `Http(Real)` | Stands in for splunkd at the REST level: event posts, searches and KV calls, with switches for downed collections, long URLs, refused batches and bad documents. |
| 77 | `Http.__init__` | method | `__init__(s, *a)` | Ignores the real client's arguments so the REST-level fake needs no connection. |
| 79 | `Http.call` | method | `call(s, method, path, body=None, ctype='application/json', query=None)` | Fakes one REST request: counts it, enforces Splunk's limits, applies the chosen faults and reads or writes the in-memory store and events. |
| 142 | `run` | function | `run(rows, expect=0, **cfg)` | Runs the queue action over result rows, checks the exit code and returns its log; request counters start at zero. |
| 163 | `client` | function | `client(key, name, indexes, **more)` | Builds an enabled local client record for the volume test. |
| 169 | `row` | function | `row = lambda host, cl, rid='sigma:t', **more` | Builds one detection result row of the volume test. |
| 171 | `alerts` | function | `alerts = lambda` | Returns every stored alert of the volume fake. |
| 172 | `real` | function | `real = lambda` | Returns the alerts that come from detections, not engine notices. |
| 173 | `engine` | function | `engine = lambda rid` | Returns the engine notices of one rule id. |
| 174 | `ev` | function | `ev = lambda st, index=None` | Returns the collected events of a source type, optionally of one index. |
| 175 | `total` | function | `total = lambda` | Sums all counted requests. |
| 176 | `lookups` | function | `lookups = lambda` | Returns the bulk lookups of open alerts that the run made. |
| 177 | `summary` | function | `summary = lambda out` | Returns the run's summary lines from the log. |
| 178 | `gov` | function | `gov = lambda n` | Returns the deployment settings plus a queue setting with a governor limit. |
| 245 | `governor_asked` | function | `governor_asked = lambda` | Returns the alert queries made by the noise governor. |
| 278 | `fresh` | function | `fresh(**knobs)` | Resets to one client and sets fault switches for a save test. |
| 280 | `exact` | function | `exact = lambda` | Checks that 1,200 alerts and the matching audit and evidence events exist exactly once. |
| 323 | `size` | function | `size = lambda part` | Returns the URL-encoded length of the open-alert query for some keys. |
| 363 | `flood` | function | `flood = lambda n, cl, start=0, rid='sigma:f'` | Builds n result rows on different hosts for one client and rule. |
| 433 | `where` | function | `where = lambda st` | Returns the index and client pairs that events of a source type went to. |
| 451 | `plain.call` | function | `plain.call = lambda method, path, body=None, ctype='', query=None` | Records the method, path, content type, index, source and line count of the real client's event request. |
| 473 | `plain` | function | `plain = lambda host, server=None, index='win_events'` | Builds a row with host, index, source type and optional server, without a client mark. |
| 482 | `lookup` | function | `lookup(records, idx, host, st, sv)` | Computes the client of a row the slow way, by sorting every client rule, to check `client_of`. |
| 484 | `lookup.strip` | function | `strip = lambda v` | Strips white space and lowercases a value for the slow client lookup. |
| 485 | `lookup.items` | function | `items = lambda c, f` | Splits a client field into its patterns, or `*` when empty. |
| 500 | `pick` | function | `pick = lambda pool` | Picks one or two random pool values joined by commas. |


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
| 77 | `step` | function | `step(i, name, to, cat='done', **fields)` | Builds one Jira workflow transition with target status, category and fields. |
| 78 | `jira` | function | `jira(steps, now=('Open', 'new'), refuse=None)` | Returns a fake Jira with given transitions, current status and an optional refused call, plus its request log. |
| 80 | `jira.http` | function | `http(method, url, headers, body=None, timeout=25)` | Logs the Jira request and answers comments, transitions and status, or 403 for the refused call. |
| 105 | `refused` | function | `refused(steps, said, alert_=closed, **kw)` | Expects closing a ticket to fail with a message that holds no token, and returns the requests made. |
| 131 | `mailer` | function | `mailer = lambda to, subject, intro, rows` | Stands in for sending mail and records recipient, subject, text and fields. |
| 132 | `st2.delete` | function | `st2.delete = lambda key` | Gives the fake ticket store a delete by key. |
| 136 | `boom` | function | `boom(*a)` | Mail stand-in that raises a TicketError as if SMTP refused. |
| 152 | `jira` | function | `jira(method, url, headers, body=None, timeout=25)` | Fake Jira for project setup: answers the user, project types and project lookup, and creates the project unless the template is refused. |
| 170 | `noprio` | function | `noprio(method, url, headers, body=None, timeout=25)` | Fake Jira that rejects the priority field and creates the issue without it. |
| 197 | `_D` | class |  | Stands in for the settings collection, returning a record or raising a given error. |
| 198 | `_D.__init__` | method | `__init__(s, exc=None, rec=None)` | Takes the error to raise or the record to return. |
| 199 | `_D.query_by_id` | method | `query_by_id(s, key)` | Raises the set error, else returns the settings record. |
| 202 | `_E404` | class | `_E404(Exception)` | Exception with status 404 for a missing settings record. |
| 203 | `_E500` | class | `_E500(Exception)` | Exception with status 500 for a KV store that fails. |
| 204 | `kvs` | function | `kvs = lambda d` | Wraps a settings stand-in as a KV store with `aeth_settings`. |


### tests/test_ticket_systems.py

*Checks the shipped ticket system descriptions and the generic provider that carries them out.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 30 | `Web` | class | `Web(object)` | Stands in for any ticket system's web API: serves prepared answers in order and records each request. |
| 31 | `Web.__init__` | method | `__init__(self, answers)` | Takes the answers to serve and starts an empty call list. |
| 34 | `Web.__call__` | method | `__call__(self, method, url, headers, body=None)` | Records the request and returns the next prepared answer. |
| 39 | `cfg_for` | function | `cfg_for(sid, **fields)` | Builds ticketing settings for one system with its fields and the destination the token belongs to. |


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

---

[Contents](README.md) | [Back: Tools and Sysmon scripts](31-tools-and-sysmon-scripts.md) | [Next: Settings encyclopedia](33-settings-encyclopedia.md)

Aeternae SOC Community Edition, version 0.11.0 build 176. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
