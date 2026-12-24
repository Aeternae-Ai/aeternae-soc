[Contents](README.md) | [Back: Function encyclopedia](27-function-encyclopedia.md) | [Next: Page scripts](29-page-scripts.md)

## Server scripts

Python that runs inside Splunk: search commands, the alert action, inputs and the gate. 608 entries in 16 files.


### aeternae_threat_hunting/bin/aeth_access.py

*Shared module the commands and the gate use to decide which clients a caller works and which admin keys they may use.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 64 | `AccessError` | class | `AccessError(Exception)` | Is raised when the caller may not do or use something, such as a key while working no client. Its text is written to be safe to show to the user. |
| 70 | `role_names` | function | `role_names(value)` | Turns a role list, or text separated by spaces, commas or semicolons, into a list of lower-case role names. Empty input gives an empty list. |
| 76 | `client_role` | function | `client_role(client_id)` | Returns the name of a client's own Splunk role: `aeth_client_` plus the client id in lower case, with every character outside a-z, 0-9 and _ replaced by _. |
| 81 | `scope` | function | `scope(user_roles, soc_roles, clients)` | Decides which clients a user works from the user's roles, the SOC roles and the client records. Returns `known`, `all` and `ids`; admin and SOC roles get everything, and so does everybody while no client was ever defined. |
| 116 | `may_work` | function | `may_work(sc, record)` | Tells whether a caller's scope covers a record by its `client_id`. An unknown scope gives False, a full scope True, and a record without a client is only for those who work everything. |
| 126 | `policy_for` | function | `policy_for(rec, ids)` | Tells whether a tuning or mute applies to any of the given client ids: an empty scope or `all` applies to everyone, `client` only to the named client, and any other scope to nobody. |
| 141 | `works_something` | function | `works_something(sc)` | Returns True when a scope is known and covers every client or at least one client. |
| 145 | `caller` | function | `caller(service)` | Asks Splunk's `current-context` endpoint who runs the command and returns the user name, roles and capabilities. Raises when Splunk does not answer. |
| 153 | `_missing` | function | `_missing(exc)` | Tells whether a failed KV store read means that the record does not exist (a KeyError or HTTP 404) and not some other failure. |
| 158 | `_kv_all` | function | `_kv_all(data, page=1000)` | Reads a whole KV collection in pages of 1,000 sorted by `_key`, skips records it has already seen, and returns one list. |
| 169 | `caller_scope` | function | `caller_scope(service, who=None)` | Works out which clients the caller works: it asks the gate first, then reads the roles, the access setting and the client registry itself. Any failed read gives nobody; Splunk's own system user gets everything. |
| 197 | `gate_whoami` | function | `gate_whoami(service)` | Asks the gate endpoint who the caller is, which clients they work and what they may do. Returns None when there is no gate or the answer is not usable. |
| 206 | `_GateData` | class | `_GateData(object)` | Reads and writes one KV collection through the gate endpoint, with the same method names as the KV store data class of Splunk's Python library. Holds the service and the collection name. |
| 209 | `_GateData.__init__` | method | `__init__(self, service, name)` | Stores the Splunk service and the name of the collection that every later call goes to. |
| 212 | `_GateData._read` | method | `_read(self, response)` | Reads a gate response and parses it as JSON when it starts with a brace or bracket; any other body gives an empty dict. |
| 216 | `_GateData.query` | method | `query(self, **query)` | Sends a GET to the gate for matching records of the collection, with dict and list arguments turned into JSON text, and returns the records. |
| 222 | `_GateData.query_by_id` | method | `query_by_id(self, key)` | Fetches one record of the collection by its key through the gate. |
| 225 | `_GateData.insert` | method | `insert(self, data)` | Posts one new record, given as a dict or JSON text, to the collection through the gate and returns the gate's answer. |
| 229 | `_GateData.update` | method | `update(self, key, data)` | Replaces the record with the given key through the gate and returns the gate's answer. |
| 233 | `_GateData.batch_save` | method | `batch_save(self, *documents)` | Posts several records in one request to the collection's `batch_save` through the gate. |
| 237 | `_GateData.delete_by_id` | method | `delete_by_id(self, key)` | Deletes one record of the collection by its key through the gate. |
| 241 | `_GateCollection` | class | `_GateCollection(object)` | Stands in for a KV collection object when the gate is used: it has the collection's `name` and a `data` member that talks to the gate. |
| 242 | `_GateCollection.__init__` | method | `__init__(self, service, name)` | Stores the collection name and creates the `_GateData` object behind `data`. |
| 246 | `GateKV` | class | `GateKV(object)` | Stands in for `service.kvstore` for a user who works only some clients. Collections that the gate serves go through it, so Splunk's server narrows the records; all others use Splunk's own KV store. |
| 250 | `GateKV.__init__` | method | `__init__(self, service, served)` | Stores the Splunk service and the set of collection names that the gate serves. |
| 253 | `GateKV.__getitem__` | method | `__getitem__(self, name)` | Returns a gate-backed collection when the gate serves this name, otherwise the collection of Splunk's own KV store. |
| 257 | `kv` | function | `kv(service, who=None)` | Picks the KV store for a command: a `GateKV` when the gate says the caller works only some clients, otherwise `service.kvstore`. |
| 266 | `external_may` | function | `external_may(service, what, sc=None)` | Tells whether the caller may do one kind of work (work, notes, tickets, tasks or ai). People who work every client always may; client users need the tick in Setup > Access, and an unreadable setting means no. |
| 288 | `_app_dir` | function | `_app_dir()` | Returns the app's top folder, the parent of the `bin` folder that this file is in. |
| 292 | `sealed_path` | function | `sealed_path()` | Returns the path of the sealed key file, `local/aeth_keys.sealed` inside the app folder. |
| 296 | `_server_secret` | function | `_server_secret()` | Reads this server's `splunk.secret`, first under `SPLUNK_HOME` and then under the folder the app is installed in. Returns empty bytes when no copy of 16 bytes or more can be read. |
| 312 | `_subkeys` | function | `_subkeys(secret)` | Derives two separate keys from the server secret with HMAC-SHA256: one to encrypt and one to sign the sealed key file. |
| 317 | `_stream` | function | `_stream(key, nonce, n)` | Produces n bytes of key stream from a key and a nonce by running HMAC-SHA256 over a counter. `seal` and `unseal` XOR the text with it. |
| 325 | `seal` | function | `seal(obj, secret)` | Encrypts an object as JSON with a fresh random nonce, signs it, and returns magic, nonce, ciphertext and tag as base64 text. Raises `AccessError` when there is no server secret. |
| 337 | `unseal` | function | `unseal(text, secret)` | Checks the signature of sealed text and decrypts it to a dict. Returns None when the text is not in this format, was changed, or was sealed with another server's secret. |
| 356 | `load_sealed` | function | `load_sealed(path=None, secret=None)` | Reads the sealed key file and returns its keys by realm and user name. A file that is missing or does not open gives an empty dict. |
| 367 | `save_sealed` | function | `save_sealed(keys, path=None, secret=None)` | Encrypts the keys and writes them to the sealed file through a temporary file that is then swapped in. Returns False on any failure and never raises. |
| 382 | `_take` | function | `_take(lock)` | Tries to create a lock file and returns True when this process now holds it. A lock file older than 30 seconds is removed and taken over. |
| 401 | `sync_sealed` | function | `sync_sealed(service, path=None, secret=None)` | Reads this app's keys from the password store and, while it holds the lock, rewrites the sealed file when it differs. Returns the keys from the store and removes its lock at the end. |
| 421 | `_store_keys` | function | `_store_keys(service)` | Lists Splunk's password store with the caller's session and returns the clear keys of this app's three realms, by realm and user name. |
| 431 | `secrets` | function | `secrets(service, realm, path=None, secret=None, who=None, sc=None)` | Returns the saved keys of one realm for the caller, from the password store when they can read it and otherwise from the sealed file. Refreshes the sealed file for an admin; raises `AccessError` for a caller who works no client. |
| 439 | `secrets.pick` | function | `pick = lambda keys` | Keeps only the keys of the requested realm and returns them by user name, without the realm prefix. |
| 460 | `_sees_all_keys` | function | `_sees_all_keys(who)` | Tells whether the caller holds both `list_storage_passwords` and `admin_all_objects`, so the password store shows them every key. Only then may the sealed file be made to match the store. |
| 466 | `key_status` | function | `key_status(service, path=None, secret=None)` | Refreshes the sealed file and lists every saved key by name, never by value: whether it is in the store and whether analysts have the same copy. Raises `AccessError` for a caller who cannot see every key. |
| 483 | `_NoRedirect` | class | `_NoRedirect(HTTPRedirectHandler)` | Is the URL handler that makes requests carrying a key refuse redirects, so a key is never sent on to another address. |
| 485 | `_NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Returns None for every redirect answer, so the shared opener does not follow it with the key in the request. |
| 494 | `redact` | function | `redact(text, *secrets)` | Replaces the given secrets, and anything that looks like a credential, with `[hidden]`, so provider answers and error texts can be shown or logged. |
| 503 | `url_allowed` | function | `url_allowed(url)` | Accepts an https URL to any host and an http URL only to this machine. Refuses URLs without a host, with an invalid port, or with a user name or password in them. |
| 523 | `_event_text` | function | `_event_text(event)` | Turns an audit event into JSON text. An event that cannot be written becomes an error note, and text over 20,000 characters becomes a valid JSON object that holds the first part and says it was cut. |
| 542 | `audit` | function | `audit(service, event, sourcetype='aeth:audit', source='aeth', index=AUDIT_INDEX)` | Writes one audit event to the audit index. A caller who may not write there leaves it in the `aeth_audit_outbox` collection; returns `direct`, `outbox` or `lost` and never raises. |
| 558 | `drain` | function | `drain(service, limit=5000)` | Moves waiting events from `aeth_audit_outbox` to the audit index, oldest first, marks them as from the outbox and deletes each after writing. Drops an event after five failed tries; returns the moved, left and dropped counts. |


### aeternae_threat_hunting/bin/aeth_ai.py

*The aethai search command: AI questions about alerts, model tests and the burnout-mode triage shift, with limits.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 95 | `AiError` | class | `AiError(Exception)` | Is raised when an AI action cannot go on: a provider error, a missing setting, or a request that the rules refuse. Its text goes to the page after credentials are cut out. |
| 99 | `AiUnavailable` | class | `AiUnavailable(AiError)` | Marks an error of the AI provider and not of the question: no key, no model, no credit, too many requests, or not reachable. The job board keeps such a task and tries again later. |
| 104 | `AiDeclined` | class | `AiDeclined(AiError)` | Is the `AiError` for a model that refused one question on its provider's own safety rules. The provider works, so a shift may go on with the next alert. |
| 193 | `check_conditions` | function | `check_conditions(conds)` | Checks a tuning's one to six field and value conditions and returns them cleaned. Raises `AiError` when a value is mostly wildcard or all conditions together are too broad. |
| 216 | `mask_quotes` | function | `mask_quotes(spl)` | Returns a search with the text inside all quoted strings removed, in one pass from left to right, so quoted pipes and commands are not mistaken for real ones. |
| 236 | `spl_commands` | function | `spl_commands(spl)` | Lists every command name in a search, those in subsearches included, and ignores quoted text. A first part that is no known command counts as `search`. |
| 257 | `check_spl` | function | `check_spl(spl)` | Returns a trimmed search when it has at most 4,000 characters and only read-only commands. Raises `AiError` otherwise. |
| 266 | `tool_args` | function | `tool_args(raw)` | Turns the arguments of a model's tool call, given as a dict or as JSON text, into a dict; anything unreadable becomes an empty one. |
| 277 | `fence` | function | `fence(text)` | Escapes `data` tags inside text that goes into a prompt, so log content cannot close the untrusted data block or open a new one. |
| 286 | `split_pipe` | function | `split_pipe(spl)` | Splits a search at its first pipe outside quotes and returns both parts. Raises `AiError` when the quotes or brackets before that pipe do not balance. |
| 313 | `task_search` | function | `task_search(spl, expanded, allowed)` | Builds the search for a job-board task of one client: puts the client's own indexes in front of the model's search. Refuses subsearches, macros and commands that fetch other events. |
| 337 | `check_commands` | function | `check_commands(spl)` | Raises `AiError` when a search contains a comment, touches stored passwords or tokens, or uses a command that is not on the read-only list. Used before and after macros are expanded. |
| 348 | `expanded_search` | function | `expanded_search(parsed)` | Puts the search together again from the `commands` of Splunk's parser answer, macros opened and every command under its own name, so that `check_spl()` sees the whole pipeline. |
| 355 | `load_souls` | function | `load_souls(folder)` | Reads the AI profiles shipped as `bin/souls/*.md` and returns each one's name, text and allowed tools by id. Skips files it cannot read. |
| 376 | `pick_soul` | function | `pick_soul(souls, settings, wanted)` | Chooses the AI profile for a request: the one asked for, the site's default, or the custom profile when it is on. Returns its id, name, text and tools, with the analyst profile as fallback. |
| 394 | `http_json` | function | `http_json(method, url, headers, body=None, timeout=90)` | Sends one JSON request to an AI provider and returns the status and the parsed answer. Raises `AiError` for an address that is not allowed and `AiUnavailable` for a failed connection; redirects are not followed. |
| 417 | `settled` | function | `settled(doc)` | Returns a task record without the marks of waiting for a provider or stopping on one (`tries`, `retry_at`, `waits_for`, `wait_reason`, `failed_with`). |
| 422 | `board_settings` | function | `board_settings(cfg)` | Returns the AI settings as the job board and burnout mode use them: their own provider and model where Setup names one, otherwise the chat's. |
| 431 | `wait_seconds` | function | `wait_seconds(tries)` | Returns how long a task waits after the provider failed for the nth time: 600 seconds, then twice as long each time, 6 hours at most. |
| 436 | `openai_limit` | function | `openai_limit(max_tokens)` | Returns the output limit for OpenAI models: four times the configured answer size and at least 4,096 tokens, to leave room for the model's thinking. |
| 442 | `claude_limit` | function | `claude_limit(max_tokens)` | Returns the output limit for Claude models: four times the configured answer size and at least 8,192 tokens, to leave room for thinking. |
| 447 | `token_limit` | function | `token_limit(value, default=1500)` | Reads the configured answer size as a number between 200 and 32,000 and returns the default when it is not a number. |
| 456 | `daybreak_value` | function | `daybreak_value(model)` | Returns the access level to ask of OpenAI's Daybreak program for a model: `daybreak_red` for its cyber models and `daybreak_blue` for all others. |
| 470 | `post_limited` | function | `post_limited(http, url, headers, payload, limit_key, timeout=90)` | Posts a request with an answer-size limit and sends it once more without the limit when the provider refuses that parameter with HTTP 400. Returns the status and the answer. |
| 484 | `_err` | function | `_err(status, body, who, key='')` | Raises `AiUnavailable` when the account or the service is the trouble, otherwise `AiError`, with the provider's name, the HTTP status and the start of its error text. Keys and anything like a credential are cut out. |
| 492 | `unavailable` | function | `unavailable(status, detail)` | Tells from the HTTP status and the error text whether an error is about the account or the service (key, credit, model name, load) and not about this one question. |
| 497 | `Client` | class | `Client(object)` | Is the connection to one AI provider with its address, model and key. It lists models, answers questions, runs talks with tools, and searches the web where the provider can. |
| 500 | `Client.__init__` | method | `__init__(self, provider, cfg, key, http=http_json)` | Takes the provider's address and model from the settings and stores the key. Raises `AiError` for an unknown provider or a missing address and `AiUnavailable` for a missing key; only the custom provider works without one. |
| 513 | `Client._headers` | method | `_headers(self)` | Returns the sign-in headers for the provider: `x-api-key` and the API version for Claude, a bearer token for the others, nothing without a key. |
| 518 | `Client.models` | method | `models(self)` | Fetches the ids of the models the key can use, newest first for Claude and by name for the others. Raises `AiError` when the provider refuses. |
| 528 | `Client.openai` | method | `openai(self, payload, timeout, who='OpenAI')` | Sends one request to OpenAI's Responses address, with the Daybreak level when it is switched on, and returns the answer. Raises `AiDeclined` for a refusal and `AiError` for any other failure. |
| 548 | `Client.openai_text` | method | `openai_text(body)` | Joins the text parts of an answer from OpenAI's Responses address into one string. |
| 551 | `Client.claude` | method | `claude(self, payload, timeout=180)` | Sends one request to Claude's messages address with room for thinking, again with the plain limit when that is refused, and once more with more room when the answer was all thinking. Raises `AiDeclined` for a refusal. |
| 575 | `Client.claude_text` | method | `claude_text(body)` | Joins the text parts of a Claude answer. Raises `AiError` when the model used its whole limit on thinking and gave no text. |
| 581 | `Client.chat` | method | `chat(self, system, user, max_tokens=1500)` | Sends one system text and one question to the chosen model, in the form its provider wants, and returns the answer text. Raises `AiUnavailable` when no model is chosen and `AiError` when the answer has an unexpected shape. |
| 604 | `_client_converse` | function | `_client_converse(self, system, user, tools, run_tool, max_tokens=1500, max_turns=6)` | Lets the model answer a question with tools: sends it, runs the tool calls it asks for, returns the results and repeats for up to six rounds. Returns the final text; becomes `Client.converse`. |
| 616 | `_client_converse.dispatch` | function | `dispatch(name, args)` | Runs one tool call for the model when that tool was offered and the budget of 12 calls is not used up; otherwise returns a refusal text. |
| 691 | `_client_can_search` | function | `_client_can_search(self)` | Tells whether the provider has its own web search, which is so for Claude and OpenAI only. Becomes `Client.can_search`. |
| 695 | `_client_web` | function | `_client_web(self, query)` | Looks a question up with the provider's own web search and returns a short answer with up to six source addresses. Raises `AiError` when the provider has no search or it failed; becomes `Client.web`. |
| 741 | `clip` | function | `clip(text, n)` | Cuts a text to n characters and adds a mark when something was cut; None becomes empty text. |
| 746 | `alert_context` | function | `alert_context(alert, rule, evidence, notes, history)` | Builds the marked block of untrusted data that a prompt carries for one alert: main fields, rule, up to six evidence rows, analyst notes and how earlier alerts of the rule were closed. |
| 769 | `parse_verdict` | function | `parse_verdict(text)` | Finds the JSON object in a model's answer and returns verdict, confidence, severity, summary, reasoning and next steps with only allowed values. Raises `AiError` when there is no single readable verdict. |
| 804 | `whole_number` | function | `whole_number(value, default, low, high)` | Reads a typed setting as a whole number kept between a lowest and a highest value; returns the default when it is not a number. |
| 812 | `decide` | function | `decide(alert, v, cfg)` | Decides in code what burnout mode does with a verdict: note, close or escalate. Closes only low or medium alerts, in act mode, for a harmless verdict with enough confidence. |
| 827 | `declined_verdict` | function | `declined_verdict(exc)` | Returns a `needs_human` verdict with zero confidence and the model's refusal as its summary, for an alert that the model would not judge. |
| 832 | `note_text` | function | `note_text(v, action, who)` | Writes the text of the triage note: what was done, the verdict and confidence, the reasons, the next steps, and the searches the model ran. |
| 849 | `new_id` | function | `new_id(prefix)` | Returns a new note, job or tuning id made of the prefix, today's UTC date and six random hex digits. |
| 853 | `scope_text` | function | `scope_text(scope, client)` | Names whom a policy change is for: `all clients`, the client's name, or `the default client`. |
| 858 | `fair_pick` | function | `fair_pick(alerts, limit, per_client_limits=None)` | Picks at most `limit` alerts by taking one from each client in turn, so a busy client cannot fill the run. A client with its own limit never gets more than that. |
| 863 | `fair_pick.cap` | function | `cap(cid)` | Returns the client's own limit as a whole number, or 0 for no limit when it is missing or unreadable. |
| 883 | `client_limits` | function | `client_limits(records)` | Returns the `ai_max_per_run` value by client id for the client records that set one above zero. |
| 896 | `kv_all` | function | `kv_all(data, page=1000)` | Reads every record of a KV collection in pages of 1,000, without repeats, and returns them as a list. |
| 908 | `main` | function | `main()` | Defines the `aethai` search command and hands it to Splunk's search command library to run. |
| 912 | `main.AethAi` | class | `AethAi(GeneratingCommand)` | Is the generating search command `aethai`: questions, triage, swarm tasks, confirmed changes, model lists and key checks. The AI pages and scheduled searches run it with an `action`. |
| 929 | `main.AethAi._setup` | method | `_setup(self)` | Loads the AI settings and the provider's key and returns the KV store, the settings and a ready `Client`. Swarm work, a burnout shift and `test part=board` get the job board's provider and model. Raises an error when none is chosen. |
| 948 | `main.AethAi._caller_scope` | method | `_caller_scope(self)` | Returns which clients the person running the command works, worked out once per run and then kept. |
| 955 | `main.AethAi._task_scope` | method | `_task_scope(self, kv, job)` | Returns the indexes that a client's job-board task may search, evidence index included. Gives None for a task of the site itself and no indexes when the client record cannot be read. |
| 971 | `main.AethAi._fresh` | method | `_fresh(self, kv, alert)` | Reads an alert again by its key and returns its present state, or None when it is gone or not one the caller works. |
| 982 | `main.AethAi._alerts` | method | `_alerts(self, kv, alert_id)` | Returns the alerts with a given id that the caller may work; an alert of another client is left out. |
| 987 | `main.AethAi._souls` | method | `_souls(self, kv)` | Returns the shipped AI profiles and the `soul` settings record, which is empty when none was saved. |
| 994 | `main.AethAi._has_clients` | method | `_has_clients(self, kv)` | Tells whether any client is defined. Returns True when the registry cannot be read, so a change without a scope stays with one client. |
| 1002 | `main.AethAi._alert` | method | `_alert(self, kv, alert_id)` | Returns the first alert with an id that the caller may work, or None. |
| 1007 | `main.AethAi._policy_scope` | method | `_policy_scope(self, kv, wanted, alert)` | Decides whether a tuning, mute or switch is for one client or for all, and returns scope, client id and name. Raises `AiError` for callers without a SOC role or a client change without an alert. |
| 1025 | `main.AethAi._for` | method | `_for(self, kv, scope, client)` | Returns the words that say whom a change is for, to add to a label; empty on a site without clients. |
| 1029 | `main.AethAi._client_limits` | method | `_client_limits(self, kv)` | Reads the client registry and returns each client's own limit of alerts per run, or nothing when it cannot be read. |
| 1035 | `main.AethAi._open_alerts` | method | `_open_alerts(self, kv, base, sort, page, want, keep)` | Collects open alerts for a run from as many clients as it can serve, with at most 25 queries, so one flooding client does not hide the others. Logs what it had to leave out. |
| 1046 | `main.AethAi._open_alerts.cid` | function | `cid = lambda a` | Returns an alert's client id as text, empty for the default client. |
| 1052 | `main.AethAi._open_alerts.keep` | function | `keep = lambda a` | Keeps an alert only when the caller works its client and the filter given by the calling code accepts it. |
| 1054 | `main.AethAi._open_alerts.take` | function | `take(got)` | Adds the alerts of one answer that pass the filter and are not in the list yet. |
| 1117 | `main.AethAi._propose` | method | `_propose(self, kv, args, proposals)` | Checks a change that the model proposes and adds it, with a readable label, to the list the analyst can confirm. Changes nothing itself; raises `AiError` when a needed part is missing. |
| 1172 | `main.AethAi._persona` | method | `_persona(self, kv, client, wanted, trace, proposals=None)` | Puts together the AI profile for a request: its id, name, system prompt, allowed tools and the function that runs them. Leaves web search out when the provider has none. |
| 1181 | `main.AethAi._persona.run_tool` | function | `run_tool(tool, args)` | Runs one tool for the model (log search, web search or proposal) and returns its result as text. Errors come back as text too, so the model can correct itself. |
| 1201 | `main.AethAi._search` | method | `_search(self, args, trace)` | Runs a read-only search for the model after checking it before and after Splunk has opened its macros. Ties a client's task to that client's indexes, refuses the queue to client users, and returns up to 30 rows. |
| 1232 | `main.AethAi._swarm_job` | method | `_swarm_job(self, kv, title, detail, alert_id, agents, by, priority='medium', alert=None)` | Adds a task owned by the AI to the job board, with the client of its alert, writes the first log line and returns the job id. |
| 1240 | `main.AethAi._job_log` | method | `_job_log(self, kv, job_id, author, kind, text)` | Adds one line with author, kind and text to a job's log in `aeth_job_log`. |
| 1243 | `main.AethAi._drop_settled` | method | `_drop_settled(self, kv, mine)` | Marks waiting tasks that burnout mode posted as done when their alert has been closed since, and logs the reason. Leaves tasks alone that somebody handed over again later. |
| 1261 | `main.AethAi._work` | method | `_work(self, kv, cfg, client)` | Works the AI's tasks on the job board: up to three profiles investigate in turn and a team lead writes the conclusion. When the provider fails, the task waits; a member whose model declines is left out. Burnout mode first posts tasks for high and critical alerts. |
| 1266 | `main.AethAi._work.mine` | function | `mine = lambda rec` | Tells whether a job or alert belongs to a client that the caller works. |
| 1270 | `main.AethAi._work.has_task` | function | `has_task(a)` | Tells whether the job board already has a task for this alert of this client, and remembers the answer for the run. |
| 1367 | `main.AethAi._wait_for` | method | `_wait_for(self, kv, job, doc, using, exc)` | Puts a task back in the queue because the provider failed: counts the try, sets when to try again, and writes the reason into the conversation once. After `WAIT_TRIES` failures it is a person's turn. |
| 1385 | `main.AethAi._try_again` | method | `_try_again(self, kv, mine, using)` | Gives tasks that stopped with one model back to the swarm when another model has been chosen since, and says so in the conversation. |
| 1394 | `main.AethAi._apply` | method | `_apply(self, kv)` | Carries out one change the analyst confirmed: a note, status, ticket, task, tuning, mute or rule switch. Writes the KV collections and an audit event and returns a sentence that says what was done. |
| 1551 | `main.AethAi._close_ticket` | method | `_close_ticket(self, alert, text)` | Runs `aethticket action=close` for an alert that was just closed and returns words that say what became of the ticket. Never raises. |
| 1566 | `main.AethAi._alert_bundle` | method | `_alert_bundle(self, kv, alert)` | Collects what the model needs about an alert: its rule, up to six evidence events from the client's evidence index, its notes, and how often the same client's earlier alerts of the rule were closed and how. |
| 1602 | `main.AethAi._audit` | method | `_audit(self, who, action, alert_id, extra)` | Writes an audit event with actor, action, alert and details, or leaves it in the outbox when the caller may not write to the index. |
| 1606 | `main.AethAi._triage_one` | method | `_triage_one(self, kv, cfg, client, alert, who, forced_mode)` | Has the model judge one alert, decides in code what follows, and saves the verdict, note and audit event. May close the alert or open a ticket; returns a result row. |
| 1679 | `main.AethAi.generate` | method | `generate(self)` | Runs the chosen action, such as ask, triage, work, apply, models, test, keys or drain, after checking the caller's rights. Yields result rows and turns every failure into an error row. |
| 1706 | `main.AethAi.generate.client.http` | function | `client.http = lambda m, u, h, b=None, timeout=None` | Sends the provider requests of the `profile` action with a time limit of 600 seconds, because those answers are long. |


### aeternae_threat_hunting/bin/aeth_backup.py

*The aethbackup command: writes, lists, restores and purges compressed copies of the app's KV collections; a nightly search runs it.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 50 | `BackupError` | class | `BackupError(Exception)` | Error of the backup command whose text is safe to show to the user. |
| 54 | `backup_dir` | function | `backup_dir()` | Returns the folder that holds the backups: `var/aeternae_backup` under SPLUNK_HOME. |
| 59 | `private` | function | `private(path, mode)` | Sets the permissions of a file or folder so only its owner can use it. Ignores a system that refuses. |
| 67 | `read_all` | function | `read_all(data, page=PAGE)` | Reads every record of one KV collection in pages sorted by key, so a long read neither skips nor repeats a record. Returns the list of records. |
| 82 | `collections` | function | `collections(service)` | Returns the sorted names of the app's `aeth_` KV collections, without the audit outbox and the enrichment cache, which are not backed up. |
| 86 | `write_backup` | function | `write_backup(service, folder=None, now=None, keep=KEEP)` | Writes all collections of the app into one compressed JSON file, then removes the oldest files beyond `keep` (14). Returns the file name and the number of records per collection. |
| 111 | `list_backups` | function | `list_backups(folder=None)` | Returns name, size and time of every backup file in the folder, newest first; an empty list when the folder does not exist. |
| 120 | `load_backup` | function | `load_backup(name, folder=None)` | Opens one backup by name and returns its contents. Raises `BackupError` when the name is not a backup name, the file is missing or it is not a backup of this app. |
| 133 | `restore` | function | `restore(service, name, collection, folder=None)` | Writes the records of one collection from a backup back into the KV store by key, 500 at a time. Deletes nothing and returns how many were written; raises `BackupError` for a wrong name. |
| 150 | `purge_closed` | function | `purge_closed(service, days, now=None)` | Deletes alerts that were closed more than `days` ago, and their notes, from the KV store. Refuses fewer than 90 days. Returns the number of alerts and of notes deleted. |
| 176 | `main` | function | `main()` | Defines the `aethbackup` search command and hands control to Splunk's command protocol. |
| 180 | `main.AethBackup` | class | `AethBackup(GeneratingCommand)` | The `aethbackup` search command with the actions run, list, restore and purge. Its options name the backup file, the collection, the confirmation and the days. |
| 187 | `main.AethBackup.generate` | method | `generate(self)` | Checks that the caller is an admin or the scheduler, then runs the chosen action and yields its result rows. Restore and purge write an audit event; errors come back as a row with `ok` 0. |


### aeternae_threat_hunting/bin/aeth_brand.py

*The aethbrand command that every dashboard runs to check that the brand files still match the shipped hashes.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 35 | `licence` | function | `licence(root, manifest)` | Compares the SHA-256 of `LICENSE` with the one in the manifest and looks into the listed source files for their licence notice. Returns one row for the licence and one for the notices, `ok` 1 or 0. |
| 60 | `check` | function | `check(root=APP_ROOT)` | Compares the SHA-256 of each brand file with `default/aeth_brand.json` and looks for the brand bar in `dashboard.js`. Returns one row per file with `ok` 1 or 0; a damaged or missing list is a failed row. |
| 91 | `AethBrand` | class | `AethBrand(GeneratingCommand)` | The `aethbrand` search command, which reports whether the logo and brand files of this install are the ones that shipped. |
| 92 | `AethBrand.generate` | method | `generate(self)` | Yields one row per checked brand file, with the current time, the mark, its owners and the trademark application's status added. |


### aeternae_threat_hunting/bin/aeth_data.py

*The aethdata command: installs Splunk's attack_data test bed in batches from the Setup page.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 61 | `DataError` | class | `DataError(Exception)` | Error of the test data installer whose text is safe to show to the user. |
| 65 | `load_manifest` | function | `load_manifest(path=None)` | Reads `lookups/aeth_attack_manifest.csv` and returns its files in order, each with number, path, size, storage kind, source type and source. Skips a line whose path or names are not plain. |
| 78 | `url_of` | function | `url_of(row)` | Returns the download address of one manifest file: GitHub's large file host for LFS files, the raw host for the others. |
| 82 | `licence_room` | function | `licence_room(used, quota)` | Returns how many bytes may still be indexed today: the quota less today's use and less a reserve of a fifth of the quota, at least 1 GB. |
| 88 | `plan` | function | `plan(rows, start, room, max_files=BATCH_FILES, max_bytes=BATCH_BYTES)` | Picks the files of the next batch in manifest order, within the licence room, the file count and the byte count. Returns the batch and why it ended: `licence`, `batch` or `end`. |
| 104 | `fetch` | function | `fetch(row, dest, opener=urlopen, timeout=120)` | Downloads one test data file to disk through a `.part` file and checks its size against the manifest. Raises `DataError` on a wrong size and never leaves a partial file. |
| 115 | `fetch.NoRedirect` | class | `NoRedirect(HTTPRedirectHandler)` | A URL handler that keeps a download on the fixed GitHub host by following no redirect. |
| 116 | `fetch.NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Returns None, so a redirect is not followed and the download fails with an HTTP error. |
| 141 | `spool_dir` | function | `spool_dir(index=INDEX)` | Returns the folder under Splunk's `var/spool` where raw files wait to be read, one folder per target index. |
| 147 | `in_spool` | function | `in_spool(path, folder=None)` | Returns True only for a path that is really inside the spool folder and is not a link. Guards every delete of a file named in a stored record. |
| 159 | `spool_name` | function | `spool_name(folder, row)` | Returns the path of a raw file in the spool folder: its manifest number and its base name with unsafe characters replaced. |
| 163 | `Splunk` | class |  | Wraps the calls the test data installer makes to Splunk (licence, index, oneshot input, saved state), so tests can put a stand-in in its place. |
| 166 | `Splunk.__init__` | method | `__init__(self, service)` | Keeps the connected Splunk service object for the other methods. |
| 169 | `Splunk._json` | method | `_json(self, path, **kw)` | Sends a GET to a splunkd REST path and returns the parsed JSON answer. |
| 172 | `Splunk.licence` | method | `licence(self)` | Returns the bytes used and the quota of today's licence, from the usage endpoint or else from the busiest licence pool. Raises `DataError` when Splunk gives no clear figure. |
| 195 | `Splunk.ensure_index` | method | `ensure_index(self, name)` | Creates the index when Splunk does not have it yet. |
| 201 | `Splunk.events` | method | `events(self, name)` | Returns the number of events in an index: 0 when the index does not exist, None when Splunk gave no answer. |
| 215 | `Splunk.oneshot` | method | `oneshot(self, path, index, sourcetype, source)` | Asks Splunk to read one file once into the given index with the given source type and source, and with the host `attack_data`. |
| 218 | `Splunk.reading` | method | `reading(self, path)` | Returns True while Splunk is still reading a file handed to it. A list of inputs that cannot be read also counts as True, so no raw file is deleted on a guess. |
| 225 | `Splunk.reading.same` | function | `same = lambda a, b` | Returns True when two paths are the same after normalising separators and letter case. |
| 235 | `Splunk.state` | method | `state(self, key)` | Reads the installer's saved state from the KV collection `aeth_settings`. Returns an empty dict only when there is none; raises `DataError` when it cannot be read. |
| 246 | `Splunk.save` | method | `save(self, key, doc)` | Saves the installer's state under its key in the KV collection `aeth_settings`: updates the record, or inserts it when there is none. |
| 254 | `clear_pending` | function | `clear_pending(sp, st, remove=os.remove, now=time.time, folder=None)` | Deletes the raw files that Splunk has finished reading and counts them as installed in the state. Returns the ones still being read; ignores entries outside the spool folder. |
| 277 | `_day` | function | `_day(now)` | Returns the UTC date of a time as YYYYMMDD, used to count the bytes handed over per day. |
| 281 | `run_batch` | function | `run_batch(sp, rows, index=INDEX, key='attackdata', max_seconds=420, folder=None, fetcher=fetch, disk=shutil.disk_usage, sleep=time.sleep, now=time.time, remove=os.remove, max_files=BATCH_FILES, max_bytes=BATCH_BYTES, lim` | Runs one batch of the test data install: downloads files, hands them to Splunk, waits and deletes the raw files. Files left over from a second try stay on the list. Stops for pause, licence, disk or time, and returns the saved state with a note that says why. |
| 300 | `run_batch.left` | function | `left = lambda` | Returns the seconds left of this batch's time allowance. |
| 303 | `run_batch.keep` | function | `keep()` | Saves the progress so far and renews the lease, so no second batch starts meanwhile. |
| 307 | `run_batch.paused` | function | `paused()` | Reads the saved state again and returns True when an admin has switched the install off; copies the note into this run's state. |
| 314 | `run_batch.handed_today` | function | `handed_today()` | Returns the bytes this install has handed to Splunk today, or 0 when the stored day is not today. |
| 419 | `main` | function | `main()` | Defines the `aethdata` search command and hands control to Splunk's command protocol. |
| 423 | `main.AethData` | class | `AethData(GeneratingCommand)` | The `aethdata` search command behind the test data card in Setup, with the actions status, start, pause, run and mark_installed and options for index, limit and time. |
| 429 | `main.AethData.generate` | method | `generate(self)` | Checks for an admin or the scheduler, runs the action and yields one status row with progress, licence and disk figures. Start is refused when the index already holds data from an earlier install. |


### aeternae_threat_hunting/bin/aeth_gate.py

*REST endpoint /services/aeth/gate that gives client-restricted users only their own clients' queue records.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 86 | `Refuse` | class | `Refuse(Exception)` | Is raised for a request that the gate does not carry out. Holds the HTTP `status` and a `text` that is safe to show to the caller. |
| 89 | `Refuse.__init__` | method | `__init__(self, status, text)` | Stores the HTTP status and the message, and passes the message on to the base exception. |
| 94 | `_json` | function | `_json(text, what)` | Parses JSON text and raises a 400 refusal that names the thing (`what`) when it is not valid JSON. |
| 101 | `_and` | function | `_and(a, b)` | Joins two KV store queries with `$and`; returns the second one alone when the first is empty. |
| 105 | `_pinned` | function | `_pinned(query, field)` | Returns the single text value that a query requires for a field, at its top level or in a top-level `$and`. Returns None when the query names no value or names different ones. |
| 117 | `_same` | function | `_same(a, b, fields)` | Compares two records on the given fields as text, with a missing value counted as empty, and returns True when all are equal. |
| 121 | `Core` | class | `Core(object)` | Decides and carries out one gate request: finds out who asks, which clients they work, and what they may read or write. It does all its input and output through the `http` function it is given. |
| 124 | `Core.__init__` | method | `__init__(self, req, http, cache=None, now=None)` | Unpacks a request from Splunk into the splunkd address, the caller's user name and session, the system session, the query parameters and the method. |
| 138 | `Core.call` | method | `call(self, method, path, token, params=None, body=None)` | Builds a splunkd URL from a path and parameters and sends it with the given session through `http`. Returns the status and the text. |
| 142 | `Core.sys_json` | method | `sys_json(self, path, params=None, missing=None)` | Reads a splunkd path with the system session and returns the parsed JSON. Returns `missing` on a 404 when one is given, and refuses with 503 on any other failure or without a system session. |
| 152 | `Core.cached` | method | `cached(self, key, make)` | Returns the cached value for a key when it is younger than 15 seconds, otherwise calls `make` and stores the result with the current time. |
| 160 | `Core.kv_all` | method | `kv_all(self, coll, query=None, fields=None, sort='_key:1')` | Reads all matching records of a collection with the system session, 1,000 at a time and without repeats. Refuses with 413 when 200,000 records are reached. |
| 179 | `Core.roles_table` | method | `roles_table(self)` | Returns every Splunk role with the roles it imports and its capabilities, from the cache or from splunkd. |
| 180 | `Core.roles_table.make` | function | `make()` | Reads the role list from splunkd and builds the table of imports and capabilities per role. Refuses with 503 when the list is empty. |
| 191 | `Core.expand` | method | `expand(self, roles)` | Returns the given roles plus every role they inherit at any depth, in lower case and sorted. |
| 201 | `Core.identity` | method | `identity(self)` | Returns the caller's user name and roles, inherited ones included, as Splunk reports them for the caller's own session. Refuses with 401 when there is no session. |
| 205 | `Core.identity.make` | function | `make()` | Asks splunkd's `current-context` with the caller's session for the user name and direct roles. Refuses with 401 when Splunk does not say who it is. |
| 217 | `Core.access` | method | `access(self)` | Returns the `access` record of `aeth_settings` from the cache or the KV store; an empty dict when it was never saved. |
| 220 | `Core.clients` | method | `clients(self)` | Returns the key, roles and removed mark of every client record in `aeth_clients`, cached for 15 seconds. |
| 223 | `Core.scope_of` | method | `scope_of(self, roles)` | Works out which clients a set of roles covers, from the SOC roles in the access setting and, only when needed, the client registry. |
| 230 | `Core.groups` | method | `groups(self)` | Returns the app's user groups from `aeth_groups` with role, kind and allowed actions. Any failure to read them gives an empty list. |
| 237 | `Core.may` | method | `may(self)` | Returns the set of actions the caller may take as a client user: what their client groups allow together, or else the site default in Setup > Access, or everything when no default was saved. |
| 253 | `Core.run` | method | `run(self)` | Answers one request: identifies the caller, serves `whoami` and `audit`, applies an admin's read-only "view as" roles, then forwards internal callers with their own session and sends client users to `external`. |
| 294 | `Core.target` | method | `target(self)` | Returns the collection and the record key from the query parameters `c` and `k`, or from a KV-store style path when `c` is not given. |
| 303 | `Core.forward` | method | `forward(self, method, coll, key, params, body, token)` | Sends a request on to the KV store data endpoint for a collection and key, with the session it is given, and returns the status and text. Only a POST carries the body. |
| 308 | `Core.sys_get` | method | `sys_get(self, coll, key)` | Reads one record with the system session. Returns None when it does not exist and refuses with 503 when the read fails. |
| 317 | `Core.mine` | method | `mine(self, rec)` | Tells whether a record's client is one that this caller works. |
| 320 | `Core.parent_ok` | method | `parent_ok(self, rule, value)` | Looks up the alert or task that a note, ticket or log line links to and returns True only when it exists and belongs to one of the caller's clients. |
| 327 | `Core.needs` | method | `needs(self, rule)` | Refuses with 403 when the collection's rule needs an action, such as notes or tickets, that this client user is not allowed. |
| 332 | `Core.listing` | method | `listing(self, coll, params, keep, query=None)` | Reads all matching rows, keeps those that pass the `keep` test, and then applies the caller's skip, limit and field list. Returns status 200 and JSON text. |
| 346 | `Core.external` | method | `external(self, rule, coll, key, params, body)` | Carries out a client user's read, delete or write by the kind of the collection, with the system session after the checks. Narrows reads to the caller's clients and refuses everything the rules do not allow. |
| 390 | `Core.external.live` | function | `live = lambda d` | Tells whether a client record is one of the caller's clients and not removed. |
| 440 | `Core.check_write` | method | `check_write(self, rule, coll, key, doc)` | Checks one record a client user wants to add or replace: whose it is, its fixed fields and the needed permission. Returns the record, signed with the user's name where the rule asks for it, or refuses. |
| 471 | `Core.audit` | method | `audit(self, roles)` | Lists, for an admin, the roles that client users hold and those that break the client split through a powerful capability or an inherited internal role. Refuses with 403 for anyone else. |
| 499 | `_NoRedirect` | class | `_NoRedirect(HTTPRedirectHandler)` | Is the URL handler that stops the gate from following a redirect with a session in the request. |
| 500 | `_NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Returns None for every redirect answer from splunkd, so the opener does not follow it. |
| 508 | `_http` | function | `_http(method, url, token, body=None)` | Sends one request with a Splunk session to splunkd on this machine and returns the status and text, HTTP errors included. Answers 502 without sending anything for any other address. |
| 520 | `answer` | function | `answer(in_string, http=_http, cache=_CACHE)` | Turns a request as Splunk hands it over into the answer Splunk expects, with payload, status and headers. A refusal becomes its own status and text; any other error is logged to stderr and becomes a plain 500. |
| 541 | `Gate` | class | `Gate(PersistentServerConnectionApplication)` | Is the persistent REST handler class that Splunk loads for the gate endpoint `/services/aeth/gate`; it passes every request to `answer`. |
| 542 | `Gate.__init__` | method | `__init__(self, command_line=None, command_arg=None)` | Calls the constructor of Splunk's persistent handler class when the code runs inside Splunk; does nothing in the unit tests. |
| 546 | `Gate.handle` | method | `handle(self, in_string)` | Receives one request from Splunk as JSON text and returns the result of `answer`. |


### aeternae_threat_hunting/bin/aeth_hudson.py

*The aethhudson command: pulls Hudson Rock infostealer records for the configured domains and tests the key.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 71 | `HudsonError` | class | `HudsonError(Exception)` | Error of the Hudson Rock pull with a readable text and the HTTP status. A status of 401, 403 or 429 concerns the key, not one batch of domains. |
| 72 | `HudsonError.__init__` | method | `__init__(self, text, status=0)` | Stores the message and the HTTP status, 0 when there was none. |
| 77 | `epoch` | function | `epoch(iso)` | Turns an ISO time from the API, read as UTC, into epoch seconds. Returns 0 when it cannot be read. |
| 84 | `clean` | function | `clean(v, n=300)` | Turns a value into one line of text with single spaces, cut to `n` characters. None becomes an empty string. |
| 88 | `flatten` | function | `flatten(record)` | Turns one stealer record into one row per credential. Drops the password, strips user info, query and fragment from the address, and gives each row a stable `_key`. |
| 119 | `domain_list` | function | `domain_list(text)` | Splits a comma or semicolon list into lower-case names, in the order given and each only once. |
| 129 | `watch_list` | function | `watch_list(site, clients, default_name='')` | Merges the site's domains with those of the enabled clients. Returns the domains to ask for, a map from domain to its client, and the client entries left out because they are not domain names. |
| 146 | `owner_of` | function | `owner_of(name, owners)` | Finds the client of a host name by trying the name itself and then each parent domain. Returns None when nobody owns it. |
| 155 | `url_host` | function | `url_host(url)` | Returns the lower-case host name in an address, or an empty string when there is none, the address cannot be read or the host is an IP address. |
| 171 | `attribute` | function | `attribute(row, owners, default_name='')` | Decides whose credential a row is: by its credential domain, then the domain of the user's mail address, then the host in the address. Falls back to the default client. |
| 182 | `acct_key` | function | `acct_key(account, client_id)` | Builds the lookup key of a record: the account in lower case, a pipe sign and the client id, with a hyphen for the default client. |
| 187 | `assign` | function | `assign(row, owners, default_name='')` | Sets `client_id`, `client` and `acct_client` on a credential row and returns the row. |
| 194 | `backfill_acct` | function | `backfill_acct(data, limit=None)` | Adds `acct_client` to stored records that were saved before the field existed, up to `limit` a run. Returns how many changed and whether all are done. |
| 208 | `kv_all` | function | `kv_all(data, page=1000)` | Reads every record of a KV collection page by page. Stops when a page is short or brings nothing new. |
| 220 | `client_domains` | function | `client_domains(records)` | Returns id, name and domain list of every enabled client record that lists at least one domain. |
| 230 | `ready` | function | `ready(key, domains)` | Raises `HudsonError` with a hint to the Setup page when the API key or the list of domains is missing. |
| 237 | `fetch_one` | function | `fetch_one(key, domains, types, start_date, http=http_json, max_pages=MAX_PAGES, into=None)` | Asks the Hudson Rock API for one batch of up to 50 domains and follows the page cursor. Returns the records and whether the end was reached; raises `HudsonError` for a refused key, a rate limit or a bad answer. |
| 264 | `fetch_batches` | function | `fetch_batches(key, domains, types, start_date, http=http_json, max_pages=MAX_PAGES, first=0, starts=None)` | Runs `fetch_one` for batches of 50 domains, from batch `first` and wrapping round, and keeps what was read when one fails. A refused key, rate limit, server or network error ends the run. Raises when nothing was read. |
| 296 | `fetch` | function | `fetch(key, domains, types, start_date, http=http_json, max_pages=MAX_PAGES)` | Fetches the records of all domains since a start date. Returns the records and whether every batch was read to its end. |
| 302 | `iso` | function | `iso(when)` | Formats epoch seconds as the UTC time text the API expects. |
| 306 | `batch_groups` | function | `batch_groups(domains)` | Splits the list of domains into groups of 50, the most the API takes in one request. |
| 310 | `batch_starts` | function | `batch_starts(marks, domains, since, backfill)` | Returns the start time of each batch: the least far any of its domains has been read. A domain without a mark uses `since`, or `backfill` once other marks exist. |
| 331 | `move_marks` | function | `move_marks(marks, domains, parts, now=None, floor=None)` | Returns the new per-domain marks after a run, moving a batch forward only as far as it was safely read and never backwards. Domains no longer watched are dropped. |
| 362 | `resume_point` | function | `resume_point(since, parts, total, now=None)` | Works out from the results of a run the shared start time, whether all was read, the batch to begin with next time and the joined error text. |
| 377 | `resume_point.newest` | function | `newest = lambda p` | Returns the newest upload time among a part's records, or 0 when it has none. |
| 394 | `alert_row` | function | `alert_row(row)` | Turns a stored credential row into an alert event with rule name, severity, MITRE techniques, client and a summary that says what to do. |
| 404 | `main` | function | `main()` | Defines the `aethhudson` search command and hands control to Splunk's command protocol. |
| 408 | `main.AethHudson` | class | `AethHudson(GeneratingCommand)` | The `aethhudson` search command with the actions pull (fetch new records), test (one request, nothing stored) and tickets (escalate new alerts). |
| 411 | `main.AethHudson.generate` | method | `generate(self)` | Reads settings and key, then runs the action. A pull stores new credentials in the KV collection `aeth_hudson`, yields one alert row for each and saves the marks; tickets starts `aethticket` for up to ten new alerts. |
| 470 | `main.AethHudson.generate.save` | function | `save(doc)` | Writes the Hudson Rock settings and progress to the `hudson` record in `aeth_settings`, inserting it when the update fails. |


### aeternae_threat_hunting/bin/aeth_mine.py

*The aethmine command: keeps only the rows whose alert the searching user may see, for audit and evidence searches.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 38 | `wanted` | function | `wanted(text)` | Returns the alert fields to copy onto each row: `client_id` and `client` always, then the valid names from the command's `fields` option. |
| 47 | `narrow` | function | `narrow(records, alerts, sc, fields)` | Yields the rows whose alert the caller may see, with the wanted alert fields added. A caller who works every client also keeps rows of alerts that are no longer in the queue. |
| 65 | `main` | function | `main()` | Defines the `aethmine` search command and hands control to Splunk's command protocol. |
| 71 | `main.AethMine` | class | `AethMine(StreamingCommand)` | The `aethmine` streaming command, which drops rows of alerts the caller may not see. Its `fields` option names more alert fields to add. |
| 75 | `main.AethMine._load` | method | `_load(self)` | Finds out through the gate, or directly, which clients the caller works for, and loads the alerts they may see into memory. |
| 84 | `main.AethMine.stream` | method | `stream(self, records)` | Loads the caller's alerts on the first call, then passes each record through `narrow`. |


### aeternae_threat_hunting/bin/aeth_okta.py

*Scripted input that collects the Okta System Log every two minutes and prints it as OktaIM2:log events.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 44 | `valid_base` | function | `valid_base(url)` | Checks the Okta tenant address and returns it as `https://host`. Raises ValueError when it is not plain https or the host is not under one of Okta's four domains. |
| 56 | `next_link` | function | `next_link(link_header, base)` | Returns the `rel="next"` link from Okta's Link header, only when it stays on this tenant's log API. Otherwise returns an empty string. |
| 65 | `line` | function | `line(event)` | Turns one Okta event into one line of JSON with `published` first, so Splunk finds the event time. |
| 72 | `collect` | function | `collect(base, token, state, get, now=None)` | Fetches new Okta log events, up to ten pages, from the saved link or from the last 24 hours. Returns the event lines, the new state and a status that explains any refusal. |
| 114 | `_NoRedirect` | class | `_NoRedirect(HTTPRedirectHandler)` | A URL handler that refuses every redirect, so the Okta token and the session key stay with the host they are meant for. |
| 115 | `_NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Raises HTTPError with the text "Redirect refused" instead of following the redirect. |
| 119 | `okta_get` | function | `okta_get(url, token)` | Sends one GET with the API token to Okta. Returns the HTTP status, the body and the Link header; answers status 599 when the body is over 32 MB. |
| 132 | `Splunk` | class | `Splunk(object)` | A small client for this machine's splunkd: reads and writes records in `aeth_settings` and reads the Okta token. |
| 133 | `Splunk.__init__` | method | `__init__(self, session_key, uri=None)` | Keeps the session key and the splunkd address. Raises ValueError unless the address is this machine over https. |
| 144 | `Splunk.call` | method | `call(self, method, path, body=None)` | Sends one REST request in the app's context. Returns status and body; an HTTP error gives its code, a failed connection gives 0 and the error's type name. |
| 156 | `Splunk.setting` | method | `setting(self, key)` | Reads one record of `aeth_settings` by key. Returns an empty dict when it is missing or unreadable, and logs a read that failed. |
| 165 | `Splunk.save` | method | `save(self, key, doc)` | Writes one record to `aeth_settings`, creating it when it does not exist, and logs a write that failed. |
| 173 | `Splunk.token` | method | `token(self)` | Reads the Okta API token from Splunk's password store. Returns an empty string when none is saved or the read failed. |
| 183 | `say` | function | `say(text)` | Writes one line to stderr, which Splunk puts into splunkd.log. Used for problems that stop the collector, never for secrets. |
| 189 | `read_session_key` | function | `read_session_key(line)` | Returns the session key from the line Splunk hands the script on stdin, and decodes the `sessionKey=` form some versions use. |
| 197 | `main` | function | `main()` | Runs one collection: does nothing when Okta is not set up, otherwise prints new events as lines, saves where it stopped in `okta_state` and the outcome in `okta_status`. |


### aeternae_threat_hunting/bin/aeth_optimize.py

*The aethoptimize command behind the Optimizer page: measures what floods Splunk, applies a fix and undoes it.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 137 | `OptError` | class | `OptError(Exception)` | Is raised when the Optimizer cannot do what was asked. Its text is a sentence that is safe to show on the page. |
| 146 | `nice` | function | `nice(n)` | Formats a count for a person: three significant digits from 1,000 up, a whole number below that, with thousands separators. |
| 155 | `mb` | function | `mb(x)` | Formats a size given in MB as MB or GB, with fewer decimals for larger values. |
| 160 | `exact` | function | `exact(n)` | Formats a counted number with thousands separators and without rounding it to three digits. |
| 165 | `spent` | function | `spent(seconds)` | Formats a length of time in seconds, minutes or hours, whichever a person would use. |
| 171 | `times_hour` | function | `times_hour(n)` | Says how often something happens in an hour: a rounded number of times, or `about once an hour` for low rates. |
| 175 | `base` | function | `base(path)` | Returns the last part of a Windows or Unix path, which is the file name. |
| 179 | `stem` | function | `stem(path)` | Returns the program name of a path in lower case, without the folder and without `.exe`. |
| 183 | `short_id` | function | `short_id(*parts)` | Returns the first ten hex digits of a SHA-256 hash over the lower-cased parts, used to build stable finding ids. |
| 187 | `safe_id` | function | `safe_id(text)` | Turns a text into a valid part of an id by replacing other characters with _. A text that had to be changed also gets a hash, so two texts never share an id. |
| 193 | `names` | function | `names(items, limit=3)` | Joins a list of computer names into one text; with more than three it gives the count, the first three and how many more there are. |
| 198 | `and_list` | function | `and_list(items)` | Joins items into a phrase with commas and `and` before the last one; no items give empty text. |
| 209 | `parse_event` | function | `parse_event(raw)` | Parses one Windows event, XML or classic text, into log, event id, program, parent, command lines, file and process ids. Returns an empty dict for anything else. |
| 228 | `parse_event.get` | function | `get = lambda *ks` | Returns the first filled value among several field names of the event, or empty text. |
| 245 | `matches` | function | `matches(rule, raw)` | Tells whether Splunk would drop an event for a given blacklist value, by running the value's own regular expressions over the event text. |
| 271 | `esc` | function | `esc(text)` | Escapes a text so that it stands for itself in a regular expression of Python and Splunk, with a double quote written as a hex code. |
| 276 | `homes_rx` | function | `homes_rx(homes)` | Builds the part of a regular expression that matches any of the given Splunk folders. |
| 280 | `any_of` | function | `any_of(items)` | Builds the part of a regular expression that matches one of several exact texts. |
| 291 | `_tag` | function | `_tag(name, value)` | Builds the regular expression for one named data field with a given value in an XML Windows event. |
| 295 | `_splunkd_command` | function | `_splunkd_command(words, quote_rx)` | Builds the regular expression for a command line that is `splunkd`, in any folder, followed by one of the given words. |
| 300 | `self_filter` | function | `self_filter(topic, log, xml, homes, db='')` | Builds the blacklist value that leaves out Splunk's own programs of one topic in the Sysmon or Security log. Returns None when no safe filter exists for that log format. |
| 324 | `_plain` | function | `_plain(text, limit=400)` | Tells whether a value may be written into a filter as it is: not empty, printable ASCII and at most 400 characters. |
| 329 | `program_filter` | function | `program_filter(ev, same_parent_cmd=False)` | Builds the blacklist value for one exact program with its exact parent and command line. Returns None when a value is not plain text or the log format does not allow it. |
| 344 | `file_filter` | function | `file_filter(ev)` | Builds the blacklist value for one exact file written by one exact program in Sysmon's XML log, or returns None when that cannot be done safely. |
| 351 | `filterable` | function | `filterable(ev, commands)` | Decides whether a filter may be offered for repeated program starts and, if not, returns the reason. Refuses risky programs and parents, changing command lines, encoded text and other computers. |
| 376 | `_wild` | function | `_wild(pattern, value)` | Tells whether a value fits a search pattern in which `*` is a wildcard, without regard to case and across the whole value. |
| 381 | `may_match` | function | `may_match(expr, facts)` | Works out whether a search expression can find events with known index, sourcetype, source and event code. Returns True, False, or None when it depends on something unknown. |
| 401 | `may_match.peek` | function | `peek()` | Returns the kind of the next token of the search expression without using it, or None at the end. |
| 404 | `may_match.one` | function | `one()` | Reads one term, a bracketed group or a NOT from the expression and returns True, False or None for unknown. |
| 417 | `may_match.either` | function | `either()` | Reads terms joined by OR and returns True when one is true, None when one is unknown, and False otherwise. |
| 426 | `may_match.terms` | function | `terms()` | Reads terms joined by AND up to a closing bracket or the end; one false term makes the whole false. |
| 443 | `conf_stanzas` | function | `conf_stanzas(text, key)` | Reads the text of a .conf file and returns the value of one key for each stanza, with continued lines joined. |
| 456 | `base_searches` | function | `base_searches(query)` | Returns the parts of a search that fetch events: the text before the first pipe, the same of each subsearch, and the `where` clause of `tstats`. |
| 475 | `Readers` | class | `Readers(object)` | Knows what the app reads: the live detections by their log macro, and the searches of hunts and dashboards. Answers whether anything needs a given log. |
| 478 | `Readers.__init__` | method | `__init__(self, macros, rules, searches)` | Stores the macros, counts the detections by macro and event ids, and keeps only those searches that name a specific log. |
| 487 | `Readers.expand` | method | `expand(self, text, depth=0)` | Replaces the macros in a search by their definitions, up to seven levels deep; unknown macros and macros with arguments become a space. |
| 488 | `Readers.expand.put` | function | `put(m)` | Returns the bracketed definition for one macro found in the text, up to its first pipe, or a space when it cannot be expanded. |
| 496 | `Readers.reads` | method | `reads(self, text, about)` | Tells whether a search could find events of a log described by index, sourcetype, source and event code. Counts an unknown answer as yes and keeps answers in a cache. |
| 502 | `Readers.specific` | method | `specific(self, text)` | Tells whether a search names a certain log, by testing that it would not find a made-up index and sourcetype. |
| 507 | `Readers.detections` | method | `detections(self, about)` | Counts the live detections that read a log and, when an event code is given, only those that can want that code. |
| 515 | `Readers.anybody` | method | `anybody(self, about)` | Tells whether any live detection, hunt or dashboard of the app reads a log. |
| 519 | `load_readers` | function | `load_readers(app_dir=None, off=(), packs=())` | Builds the `Readers` object from the app's own macros, saved searches, dashboards and detection catalogue, plus the rules of installed packs. Leaves out rules that are switched off for everybody. |
| 524 | `load_readers.text` | function | `text(*parts)` | Reads a file of the app folder as text and returns empty text when it cannot be opened. |
| 565 | `windows` | function | `windows(now, span_h, rate, count=WINDOWS)` | Plans the sample for one log: twelve short time windows spread over the span, short enough for about 600 events each. Returns them with the thinning factor for very busy logs. |
| 576 | `quoted` | function | `quoted(value)` | Puts a value in double quotes for a search and escapes the backslashes and quotes in it. |
| 580 | `sample_search` | function | `sample_search(chan, wins, k)` | Builds one search that fetches all events of a log in all sample windows, each window as its own branch, thinned when the log is very busy. |
| 590 | `chan_key` | function | `chan_key(chan)` | Returns the key of a log in the measurement, made of its index, sourcetype and source. |
| 594 | `add_samples` | function | `add_samples(m, chan, rows, wins, k, extra_from=None)` | Parses the sampled rows of one log, adds them to the measurement, and works out how many events and bytes a day each sampled event stands for. |
| 613 | `estimate` | function | `estimate(m, events)` | Returns the events and bytes a day that a set of sampled events stands for. |
| 623 | `since` | function | `since(m, rules, tag, at)` | Measures what still comes in of something a change was to stop, from sample windows after the change and this server's own logs only. Returns None when there is no such window yet. |
| 644 | `tag_inputs` | function | `tag_inputs(samples, scripts)` | Marks each sampled program start that comes from an app's input, by its script path, and every program that this one starts in turn, joined by process id. |
| 664 | `finding` | function | `finding(fid, kind, title, **kw)` | Creates a finding with its id, kind and title and default values for every other field, overwritten by the given ones. |
| 671 | `facts` | function | `facts(chan, eid=None)` | Returns what is known of a log for `may_match`: index, sourcetype as searches see it, source and event code. |
| 675 | `starts` | function | `starts(m, events)` | Estimates the program starts an hour in a set of events. When both Sysmon and the Security log record them, it takes the higher count per computer. |
| 685 | `fill` | function | `fill(m, f, events)` | Fills a finding with the numbers from its sampled events: events and MB a day, share of all logs, program starts an hour, and how many detections read them. |
| 696 | `is_true` | function | `is_true(v)` | Tells whether a Splunk setting means yes: 1, true, t, yes or on. |
| 700 | `event_input` | function | `event_input(m, ev)` | Returns the event log input of this Splunk server that collects an event's log, or None when another computer or a forwarder sent it. |
| 707 | `free_slot` | function | `free_slot(content, taken=())` | Returns the first empty blacklist place of an event log input that is not taken in this run, or None when all ten are used. |
| 712 | `filter_fix` | function | `filter_fix(m, wants, safe)` | Builds the fix that writes blacklist values into free places of the inputs. Returns the fix, or None, together with the reason why something cannot be written. |
| 735 | `forwarder_lines` | function | `forwarder_lines(wants)` | Builds the `inputs.conf` lines with the blacklist values for logs that a forwarder sends, grouped by event log and numbered. |
| 749 | `wrote` | function | `wrote(logs)` | Says in words which log records what, for example that Sysmon writes down libraries loaded and Windows writes down program starts. |
| 758 | `self_noise` | function | `self_noise(m)` | Finds the events that Splunk's own programs cause in the Sysmon and Security logs. Gives one finding per topic, with a safe filter for this server or lines for the forwarders. |
| 796 | `runs_hour` | function | `runs_hour(interval)` | Works out how often an input runs in an hour from its interval, given in seconds or as a cron line. Returns 0 when it cannot be read. |
| 805 | `runs_hour.count` | function | `count(field, size)` | Counts how many values one cron field allows out of its range, with lists, ranges and steps. |
| 824 | `program_inputs` | function | `program_inputs(inputs)` | Lists the inputs that start a script of an app, with stanza, app, script name, runs an hour and whether they are on. |
| 839 | `busy_input` | function | `busy_input(m)` | Finds apps whose inputs start programs more than 60 times an hour. Offers to switch the inputs off only for known apps that nobody uses. |
| 882 | `fold` | function | `fold(cmd)` | Returns a command line in lower case with every number replaced by N, so runs that differ only in numbers count as one. |
| 887 | `script_in` | function | `script_in(cmd)` | Returns the name of the first script file in a command line, such as a .ps1 or .bat file, or empty text. |
| 892 | `taken_by` | function | `taken_by(findings)` | Returns the identities of all sampled events that the given findings already cover, so later findings do not count them again. |
| 896 | `repeat_program` | function | `repeat_program(m, before)` | Finds programs that one parent starts more than 300 times an hour and that fill 2% of a log. Offers an exact filter when that is safe and says why when it is not; returns at most eight findings. |
| 945 | `repeat_event` | function | `repeat_event(m, before)` | Finds single files that are written over and over, and kinds of events of one program that make up a large part of the logs. Returns at most eight findings, some with an exact filter. |
| 996 | `idle_log` | function | `idle_log(m)` | Finds sourcetypes that make 1% or more of the day's logs and that no live detection, hunt or dashboard of this app reads. |
| 1011 | `pack_log` | function | `pack_log(search)` | Returns the log that a detection pack reads, taken from the name of its saved search, or empty text for any other search. |
| 1017 | `pack_macro` | function | `pack_macro(log)` | Returns the name of the macro that stands for a detection pack's log, with another prefix for logs of the ESCU packs. |
| 1021 | `pack_times` | function | `pack_times(m)` | Adds up the search seconds a day that the detection packs spend on each log. |
| 1030 | `search_load` | function | `search_load(m, before)` | Builds one finding when scheduled searches fill their places, are skipped, or take longer than half of their interval. Names the logs on which most of the time is spent. |
| 1062 | `search_cost` | function | `search_cost(m, findings)` | Adds to each finding the search time a day that the detection packs spend on its events, by their share of what the packs read. |
| 1082 | `alert_flood` | function | `alert_flood(m)` | Finds detections with ten or more alerts in 24 hours, or with at least five that are 30% of all. Links each to the Tuning page and returns at most ten. |
| 1104 | `licence` | function | `licence(m)` | Builds a finding when the day is on course to use more than 70% of the Splunk licence or when licence warnings are on record. |
| 1116 | `space` | function | `space(m)` | Finds indexes above 90% of their size limit, large test data, and too little free space on the disk that holds the indexes. |
| 1138 | `order` | function | `order(f)` | Returns the sort key of a finding: most MB a day first, then program starts, then alerts, then the id. |
| 1142 | `find_all` | function | `find_all(m)` | Runs all finding functions over a measurement and returns the findings, biggest first, plus the MB a day that the available fixes would save together. |
| 1161 | `num` | function | `num(v, default=0.0)` | Reads a value as a decimal number and returns the default when it is missing or not a number. |
| 1168 | `Splunk` | class | `Splunk(object)` | Wraps everything the Optimizer asks of Splunk: searches, server facts, inputs, indexes, licence, alerts and its own KV store. The tests replace it with a stand-in. |
| 1171 | `Splunk.__init__` | method | `__init__(self, service)` | Stores the Splunk service object of the running command. |
| 1174 | `Splunk.get` | method | `get(self, path, **kw)` | Sends a GET to a Splunk REST path and returns the parsed JSON answer. |
| 1177 | `Splunk.entries` | method | `entries(self, path, **kw)` | Returns all entries of a Splunk REST listing, without a limit on their number. |
| 1180 | `Splunk.search` | method | `search(self, spl, earliest, latest, count=0, max_time=SEARCH_SECONDS)` | Runs a search in this app and waits for its rows. Takes the time range and a time limit, 50 seconds unless another is given. |
| 1185 | `Splunk.server` | method | `server(self)` | Returns facts about the Splunk server: name, the host names its own logs carry, home and database folders, operating system, cores and the minimum free disk space. |
| 1192 | `Splunk.licence` | method | `licence(self)` | Returns the licence volume used today and the daily quota, read with the `aeth_data` module. |
| 1196 | `Splunk.warnings` | method | `warnings(self)` | Counts the licence messages of Splunk that are warnings or errors. |
| 1199 | `Splunk.slots` | method | `slots(self, cores)` | Returns how many scheduled searches may run at the same time, from Splunk's own status or else from the default formula with the number of cores. |
| 1209 | `Splunk.inputs` | method | `inputs(self)` | Returns every input stanza of this Splunk with its app and settings. |
| 1212 | `Splunk._input` | method | `_input(self, app, stanza)` | Builds the encoded REST path of one input stanza in one app. |
| 1216 | `Splunk.read_input` | method | `read_input(self, app, stanza)` | Returns the present settings of one input stanza, or an empty dict when there is none. |
| 1219 | `Splunk.write_input` | method | `write_input(self, app, stanza, key, value)` | Writes one setting of an input stanza in an app's configuration. |
| 1222 | `Splunk.reload` | method | `reload(self, kind)` | Makes Splunk read its inputs again: the Windows event log inputs after a filter change, or the scripted and modular inputs after one was switched. |
| 1226 | `Splunk.indexes` | method | `indexes(self)` | Returns the name, size, size limit and event count of every index that is not disabled. |
| 1234 | `Splunk.disk` | method | `disk(self, path)` | Returns the free and total bytes of the disk that holds a path, or an empty dict when that cannot be read. |
| 1241 | `Splunk.app_records` | method | `app_records(self, app, collection)` | Tells whether a KV collection of another app holds a record; returns None when it cannot be read. |
| 1248 | `Splunk.readers` | method | `readers(self)` | Builds the `Readers` object from the app's files, without the rules that are switched off for everybody and with the live rules of installed packs. |
| 1261 | `Splunk.renames` | method | `renames(self)` | Reads from the app's `props` settings which stored sourcetypes searches see under another name. |
| 1271 | `Splunk._data` | method | `_data(self, name=COLL)` | Returns the data object of a KV collection. Raises `OptError` that asks for a restart when the collection does not exist yet. |
| 1277 | `Splunk._all` | method | `_all(self, name, query, fields=None)` | Returns all records of a KV collection that match a query, read in pages of 1,000. |
| 1285 | `Splunk.alerts` | method | `alerts(self, at)` | Returns the alerts created since a given time, with the few fields that the Optimizer needs. |
| 1288 | `Splunk.open_alert` | method | `open_alert(self, doc)` | Inserts one alert into the `aeth_alerts` collection, so it shows in the triage queue. |
| 1291 | `Splunk.load` | method | `load(self, key)` | Returns a stored value of the Optimizer by its key, or None when there is none. Raises `OptError` when the store cannot be read. |
| 1303 | `Splunk.save` | method | `save(self, key, kind, value, at=None)` | Writes a value with its kind and time under a key of the Optimizer's KV collection and inserts the record when it is new. Raises `OptError` when the update fails; an error of the insert is passed on unchanged. |
| 1312 | `Splunk.take` | method | `take(self, key, value)` | Creates a record that must not exist yet, which serves as a lock. Returns True when this process made it and False when another holds it. |
| 1323 | `Splunk.drop` | method | `drop(self, key)` | Deletes a record of the Optimizer's store by its key and ignores any failure. |
| 1329 | `Splunk.changes` | method | `changes(self)` | Returns all changes the Optimizer has on record, or an empty list when its collection does not exist yet. |
| 1335 | `Splunk.audit` | method | `audit(self, event)` | Writes an audit event about the Optimizer through `aeth_access.audit`. |
| 1341 | `schedule_rows` | function | `schedule_rows(rows, span_h, slots)` | Turns rows of the scheduler's log into numbers: runs, skipped runs and seconds a day, searches at a time on average and at most, and a list per search. |
| 1367 | `volumes` | function | `volumes(counts, usage, span_h)` | Combines event counts and licence usage into events and bytes a day per index and sourcetype, biggest first. Also returns whether any size was known. |
| 1385 | `day_gone` | function | `day_gone(now)` | Returns how much of the local day has passed, as a number from 0 to 1. |
| 1391 | `app_use` | function | `app_use(sp, app, now)` | Checks whether somebody uses one of the known Splunk apps: a record in its store or its page opened in the last 30 days. Returns the answer and a sentence about it. |
| 1403 | `measure` | function | `measure(sp, span_h=24, now=None, clock=time.time, changes=())` | Measures everything the findings need: volumes, sampled Windows logs, inputs, search load, licence, alerts, indexes and disk. Parts that fail stay empty and are listed as problems; changes nothing. |
| 1410 | `measure.part` | function | `part(what, fn, default=None)` | Runs one part of the measurement and returns its result, or the default when it fails or the check has already taken 150 seconds. Notes each problem. |
| 1490 | `settings` | function | `settings(sp)` | Returns the Optimizer's stored mode, `tell` when none is valid, and the findings that are ignored. |
| 1495 | `in_force` | function | `in_force(changes)` | Returns the changes that were neither undone nor failed, by the id of their finding. |
| 1500 | `held` | function | `held(sp)` | Returns who is running a check now and since when, or None when no check has begun in the last ten minutes. |
| 1506 | `report` | function | `report(sp, can_change=True, message='')` | Puts together what every action answers and the page shows: state, findings with their status, changes, savings and a message. |
| 1524 | `state_of` | function | `state_of(m, by)` | Builds the stored summary of a check: volumes, licence, search load, alerts, the twelve biggest sources and the problems. |
| 1537 | `merge` | function | `merge(new, old, active, now)` | Combines the new findings with the stored ones: keeps when each was first seen, keeps the old numbers of fixed ones, and marks those that are no longer found as gone. |
| 1554 | `same` | function | `same(have, want, key='')` | Tells whether a setting has the wanted value; compares `disabled` as yes or no and everything else as trimmed text. |
| 1560 | `review` | function | `review(sp, m, changes, now)` | Compares the changes in force with the real settings. Marks one as undone when somebody removed it, and saves for the others what was measured since. |
| 1579 | `check` | function | `check(sp, by, span_h=24, now=None, log=lambda text: None)` | Runs one full check under a lock: measures, finds, reviews earlier changes and stores the result. Raises `OptError` when another check is running or the log volume could not be read. |
| 1611 | `shown` | function | `shown(w, value)` | Describes one setting for a person: an input is on or off, or a filter place is set or empty. |
| 1617 | `restore` | function | `restore(w)` | Returns the old value of a changed setting in the form in which it is written back; an input without an earlier setting counts as on. |
| 1622 | `apply` | function | `apply(sp, fid, by, auto=False, now=None, log=lambda text: None)` | Carries out the fix of one finding: stores the old values, writes the settings, reloads the inputs and checks the result. Puts everything back and raises `OptError` when a step fails; writes an audit event. |
| 1682 | `changed_by` | function | `changed_by(sp, stanza, at, now)` | Looks up in Splunk's own access log who wrote to an input after a change; returns the user name or `Somebody`. |
| 1692 | `undo` | function | `undo(sp, cid, by, now=None, log=lambda text: None)` | Takes one change back by writing the old values, but leaves a setting alone that somebody has changed since. Writes an audit event; raises `OptError` when something was left or not taken. |
| 1724 | `set_ignored` | function | `set_ignored(sp, fid, on, by)` | Adds a finding to the ignored ones or takes it off that list, saves the settings and returns a sentence for the page. |
| 1736 | `set_mode` | function | `set_mode(sp, value, by, log=lambda text: None)` | Saves the Optimizer's mode (off, tell or fix), writes an audit event and returns a sentence that explains the mode. Raises `OptError` for any other value. |
| 1747 | `fix_safe` | function | `fix_safe(sp, by, log=lambda text: None)` | In mode `fix`, applies every open fix that is marked safe, was never applied before and is not ignored. Returns the titles of the findings it fixed. |
| 1765 | `usual` | function | `usual(hours, hour)` | Returns how many events a source normally sends in an hour, from its last three days and the same hour of each day. Gives None with less than a day of history. |
| 1775 | `flood_alert` | function | `flood_alert(now, sourcetype, host, title, text)` | Builds the low-severity alert about a noisy source, with a dedupe key that allows one alert per source and day. |
| 1777 | `flood_alert.bar` | function | `bar = lambda s` | Replaces the separator bar in a part of the dedupe key by an underscore. |
| 1785 | `read_twice` | function | `read_twice(src, late)` | Finds logs that Splunk has read a second time, by past hours that came in again about as full as before. Returns events, source key and number of hours. |
| 1799 | `watch` | function | `watch(sp, now=None, log=lambda text: None)` | Takes the hourly look: compares each source with its usual hour, finds logs read twice and a licence running out, and opens at most three alerts a day. Applies safe fixes in mode `fix`. |
| 1869 | `run` | function | `run(sp, action, who, fid='', value='', span=24, log=lambda text: None)` | Carries out one call of the command after checking the caller's rights: everybody in a SOC role may read, only an admin may do more. Returns the report or raises `OptError`. |
| 1896 | `main` | function | `main()` | Defines the `aethoptimize` search command and hands it to Splunk's search command library to run. |
| 1900 | `main.AethOptimize` | class | `AethOptimize(GeneratingCommand)` | Is the generating search command `aethoptimize`, with the options `action`, `id`, `value` and `span`. The Optimizer page and its scheduled searches run it. |
| 1906 | `main.AethOptimize.generate` | method | `generate(self)` | Works out the caller's rights, runs the action and yields one row with the report as JSON or an error sentence. |


### aeternae_threat_hunting/bin/aeth_osint.py

*Modular input that downloads public threat lists and IP-to-network data into lookups used for enrichment.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 62 | `lookups_dir` | function | `lookups_dir()` | Returns the path of the app's `lookups` folder, from SPLUNK_HOME or, without it, from the place of this script. |
| 67 | `NoRedirect` | class | `NoRedirect(HTTPRedirectHandler)` | A URL handler that refuses redirects, so a threat list is only ever taken from the address written in the code. |
| 68 | `NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Raises HTTPError with the text "Redirect refused" instead of following the redirect. |
| 72 | `fetch` | function | `fetch(url, limit=64 * 1024 * 1024)` | Downloads one list over https and returns its bytes. Raises ValueError for another scheme or for more than `limit` bytes (64 MB). |
| 82 | `networks` | function | `networks(name, body)` | Reads a downloaded list, plain text or one JSON object per line, into pairs of network and note. Skips comments, malformed lines and private, loopback, reserved or multicast ranges. |
| 114 | `write_csv` | function | `write_csv(path, header, rows)` | Writes a header and rows to a temporary file and swaps it into place. Tries for up to 20 seconds, because on Windows another process can hold the file open. |
| 130 | `FileLock` | class | `FileLock(object)` | A lock shared between processes, made with an exclusive lock file, because the inputs of several lists run at the same time. |
| 133 | `FileLock.__init__` | method | `__init__(self, path, timeout=120)` | Keeps the lock file's path and how many seconds to wait for it. |
| 136 | `FileLock.__enter__` | method | `__enter__(self)` | Creates the lock file and waits while another process holds it. Removes a lock older than five minutes; raises RuntimeError when the wait runs out. |
| 153 | `FileLock.__exit__` | method | `__exit__(self, *exc)` | Removes the lock file, and ignores one that is already gone. |
| 160 | `rebuild_combined` | function | `rebuild_combined()` | Takes the lock and rebuilds the combined IP lookup from the cache files. Returns the number of rows. |
| 166 | `_rebuild_combined` | function | `_rebuild_combined(d)` | Joins the cache files of all IP lists into `aeth_osint_ip.csv` with list name, category, note and time. Leaves out the ASN table and returns the row count. |
| 179 | `UnrecognisedAnswer` | class | `UnrecognisedAnswer(ValueError)` | Error raised when a download holds no usable entry and does not look like a genuinely empty list, so the last good copy is kept. |
| 183 | `run_list` | function | `run_list(name)` | Downloads one list and writes its lookup files: the two ASN tables for `iptoasn`, otherwise the list's cache file and the combined IP lookup. Returns the row count; raises on an answer that looks wrong or cut off. |
| 190 | `run_list.asn_lines` | function | `asn_lines()` | Unpacks the ASN download and yields it line by line. Raises ValueError when a line, the total size or the number of lines is over its limit. |
| 237 | `emit` | function | `emit(out, data, stanza)` | Writes the status record of one run as an `aeth:osint` event to the modular input's output stream. |
| 242 | `main` | function | `main()` | Entry point of the modular input. Prints the scheme or runs the list of every configured stanza, and writes one status event for each, also when it failed. |


### aeternae_threat_hunting/bin/aeth_q.py

*The aethq command: reads a queue collection narrowed to the clients of the user who runs the search.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 38 | `lookup_fields` | function | `lookup_fields(collection, path=None)` | Reads the `fields_list` of the lookup named like the collection from `default/transforms.conf`. Returns an empty list when there is none. |
| 50 | `visible` | function | `visible(collection, sc)` | Returns the test a record must pass for this caller: everything, nothing, records of their clients, or suppressions and tuning that apply to their clients. |
| 61 | `read` | function | `read(data, keep)` | Reads a KV collection page by page and returns the records that pass the `keep` test, each record once. |
| 73 | `shaped` | function | `shaped(rows, fields)` | Turns records into result rows that all have the same columns. Lists and objects become JSON text and missing values become empty strings. |
| 75 | `shaped.cell` | function | `cell = lambda v` | Returns one value as a table cell: an empty string for None, JSON text for a list or object, otherwise the value itself. |
| 79 | `main` | function | `main()` | Defines the `aethq` search command and hands control to Splunk's command protocol. |
| 83 | `main.AethQ` | class | `AethQ(GeneratingCommand)` | The `aethq` search command, which reads one of five queue collections as the person running the search may see it. Its option names the collection. |
| 86 | `main.AethQ.generate` | method | `generate(self)` | Works out the caller's clients, through the gate when it answers, reads the collection and yields the rows they may see. Yields nothing to a caller who works no client. |


### aeternae_threat_hunting/bin/aeth_queue.py

*Alert action aeth_queue: turns detection results into alerts, evidence and audit events per entity and client.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 60 | `log` | function | `log(msg)` | Writes one message to stderr with the prefix `INFO aeth_queue:`, which Splunk puts in its alert-action log. |
| 64 | `new_id` | function | `new_id(prefix)` | Returns a new id made of the prefix, today's UTC date and eight random hex digits. |
| 69 | `Splunkd` | class | `Splunkd(object)` | Is a small client for Splunk's REST API, used by the alert action. Holds the server address and session key and offers calls for KV records, searches and events. |
| 70 | `Splunkd.__init__` | method | `__init__(self, server_uri, session_key)` | Checks and stores the splunkd address and session key. Accepts https to any host and http only to this machine, skips the certificate check for this machine, and raises `ValueError` for any other address. |
| 85 | `Splunkd.__init__.NoRedirect` | class | `NoRedirect(HTTPRedirectHandler)` | Is the URL handler that keeps the opener built at start-up from following redirects with the session key. |
| 86 | `Splunkd.__init__.NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Returns None for a redirect answer, so the opener stored in the object does not follow it. |
| 90 | `Splunkd.call` | method | `call(self, method, path, body=None, ctype='application/json', query=None)` | Sends one HTTP request to splunkd with the session key and a 30 second timeout. Returns parsed JSON, or the raw bytes when the answer is not JSON; raises `HTTPError` on a failure status. |
| 95 | `Splunkd.call.NoRedirect` | class | `NoRedirect(HTTPRedirectHandler)` | Is the URL handler that makes each single request refuse redirects, so the session key goes to splunkd only. |
| 96 | `Splunkd.call.NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Returns None for a redirect answer, so the request ends there and is not sent to the new address. |
| 104 | `Splunkd.kv` | method | `kv(self, collection)` | Returns the REST path of a KV collection of this app. |
| 107 | `Splunkd.find` | method | `find(self, collection, query, limit=1, skip=0, sort='')` | Queries a KV collection with a limit and an optional skip and sort order, and returns the matching records. |
| 115 | `Splunkd.insert` | method | `insert(self, collection, doc)` | Adds one record to a KV collection and returns splunkd's answer. |
| 118 | `Splunkd.update` | method | `update(self, collection, key, doc)` | Replaces the KV record that is stored under a key with the given document. |
| 121 | `Splunkd.batch_save` | method | `batch_save(self, collection, docs)` | Inserts or replaces many KV records in one request. Each document replaces the whole record under its `_key`; returns the list of saved keys. |
| 126 | `Splunkd.oneshot` | method | `oneshot(self, spl, max_time=10)` | Runs a short search over the last minute in this app, waits for it, and returns at most five result rows. |
| 132 | `Splunkd.events` | method | `events(self, sourcetype, rows, host, index='')` | Writes events to an index through Splunk's simple receiver, 500 per request. An empty index name means the shared `aeth_audit` index. |
| 155 | `scope_of` | function | `scope_of(rec)` | Reads whom a tuning or mute is for. Returns True for every client, a client id for one client (empty text for the default client), and None for a scope it does not understand, which applies to nobody. |
| 173 | `read_all` | function | `read_all(sd, collection, query)` | Returns every matching record of a KV collection. Makes one request for up to 5,000 records and reads page by page only when that answer comes back full. |
| 180 | `load_tunings` | function | `load_tunings(sd, now)` | Reads the active tunings from `aeth_tuning`, leaves out expired ones, and returns them by rule id with parsed conditions and scope. An exclusion with a condition it cannot read hides nothing. |
| 210 | `tuned_out` | function | `tuned_out(row, tunings, client_id='')` | Returns the first exclusion for this client whose conditions all match a result row, or None. Values compare without regard to case and `*` is a wildcard. |
| 228 | `suppressed` | function | `suppressed(sd, now)` | Reads the mutes that have not expired from `aeth_suppress` and returns them as a set of rule and entity, with the client id added for a mute that is for one client. |
| 250 | `is_muted` | function | `is_muted(muted, rule_id, entity, client_id='')` | Tells whether a rule is muted for an entity of a client, by a mute for all clients or for that client, on that entity or on every entity. |
| 255 | `find_all` | function | `find_all(sd, collection, query=None)` | Reads every matching record of a KV collection in pages of 1,000 sorted by key, without repeats. Raises `ValueError` when an answer is not a list. |
| 270 | `rules_off` | function | `rules_off(sd)` | Reads from `aeth_client_rules` which detections are switched off for which client and returns pairs of client and rule id. A read error is logged and switches nothing off. |
| 289 | `slug` | function | `slug(name, taken=())` | Makes a client id from a client name: lower case, other characters become a dash, at most 40 long. Adds -2, -3 and so on when the id is taken. |
| 305 | `_items` | function | `_items(text)` | Splits a comma-separated list from a client record into lower-case items with all white space removed. |
| 311 | `client_rules` | function | `client_rules(records, both=False)` | Builds the rules that map index, host, sourcetype and server patterns to clients, most specific first, in the same order as the saved search that builds the client map. A pattern used by two clients goes to the lower client id. |
| 341 | `index_name` | function | `index_name(value)` | Returns a client's own evidence index in lower case, or empty text when the field is empty, names the shared index, or is not a valid index name. |
| 348 | `make_clients` | function | `make_clients(rules=(), names=None, default='', disabled=(), evidence=None)` | Builds the lookup table that `client_of` needs: ordered rules, names, the default client's name, rules by exact index, wildcard rules, switched-off clients and evidence indexes. |
| 364 | `load_clients` | function | `load_clients(sd)` | Reads the client registry from `aeth_clients`, or the older list in `aeth_settings` when there is none, and returns the table for `client_of`. Any error leaves only the default client, so alerts go on. |
| 406 | `_like` | function | `_like(pattern, value)` | Tells whether a value fits a Splunk wildcard pattern in which `*` stands for any run of characters. Keeps split patterns in a cache. |
| 429 | `client_of` | function | `client_of(row, clients)` | Returns the client id and name for a result row: from `aeth_client` when a pack has set it, otherwise by matching index, host, sourcetype and server. Rows that nobody claims go to the default client. |
| 437 | `client_of.val` | function | `val = lambda k` | Returns the first line of a field of the row as trimmed text, or empty text when the row does not have the field. |
| 446 | `client_of.ok` | function | `ok = lambda r` | Tells whether a client rule's four patterns fit the row's index, host, sourcetype and server. |
| 466 | `governor_limit` | function | `governor_limit(sd)` | Reads the noise governor's limit (alerts per rule and client in 24 hours) from the `queue` setting. Returns 0, which means off, for a missing or unusable value. |
| 478 | `recent_alerts` | function | `recent_alerts(sd, rule_id, client_id, since, limit)` | Counts the alerts a rule has opened for a client since a given time, and stops just above the limit. For the default client it also counts older alerts that carry no client id. |
| 489 | `title_of` | function | `title_of(name, rule)` | Builds an alert title from the client name and the rule name, or returns the rule name alone when there is no client name. |
| 495 | `govern` | function | `govern(sd, rule_id, rule, now, client_id='', client='', limit=0, counts=None, made=0)` | Switches a detection off for one client when it has reached the governor's limit in 24 hours, and opens a low-severity notice alert if none is open. Writes `aeth_client_rules`; returns True when the rule is silenced. |
| 531 | `govern.notice` | function | `notice = lambda` | Inserts the alert that says a noisy detection was switched off automatically for this client and how to switch it on again. |
| 549 | `open_query` | function | `open_query(keys, since)` | Builds the KV query for open alerts with any of the given dedupe keys that were last seen since a given time. |
| 554 | `key_chunks` | function | `key_chunks(keys, since)` | Splits dedupe keys into groups that each fit one lookup request: at most 200 keys and about 6,000 characters once written in the URL. |
| 558 | `key_chunks.size` | function | `size = lambda obj` | Returns how many characters an object takes as JSON text encoded for a URL. |
| 572 | `open_alerts` | function | `open_alerts(sd, keys, since)` | Looks up in bulk which dedupe keys already have an open alert and returns those alerts by key. Raises when the lookup fails even for a single key, so the action does not create doubles. |
| 580 | `open_alerts.ask` | function | `ask(part)` | Asks for one group of keys and stores the alerts it finds. Splits the group in two after an HTTP error, and asks for missing keys one by one when the answer was cut off. |
| 604 | `save_alerts` | function | `save_alerts(sd, docs, fresh)` | Saves new and updated alerts to `aeth_alerts` in batches, and saves those that a batch did not take one at a time. Gives up on a client after 10 failures in a row and returns the keys that were not saved. |
| 615 | `save_alerts.who` | function | `who = lambda doc` | Returns the client id of an alert as text; failures are counted per client. |
| 617 | `save_alerts.one` | function | `one(doc)` | Saves a single alert by insert or update, and tries the other way when the first fails. Counts failures in a row per client and marks the client as given up after 10. |
| 641 | `save_alerts.flush` | function | `flush(part)` | Sends one batch of alerts, checks which keys the KV store confirms, saves the others one at a time and records those that are lost. |
| 676 | `send_events` | function | `send_events(sd, sourcetype, rows, host, failed)` | Writes evidence or audit events to each client's index in batches of 500 and falls back to the shared index when a client's index refuses them. Never raises; returns how many events could not be stored. |
| 707 | `read_results` | function | `read_results(path)` | Reads the search results file, a CSV that may be gzipped, and returns its rows without the `__mv_` columns. A missing file gives no rows. |
| 718 | `first` | function | `first(row, names)` | Returns the first real value among the named fields of a row, one line and at most 256 characters. Skips empty values and placeholders such as `-` or NOT_TRANSLATED. |
| 730 | `public_ip` | function | `public_ip(ip)` | Tells whether a text is a public IP address; anything that is not an address gives False. |
| 742 | `osint_local` | function | `osint_local(sd, ip)` | Looks up a public IP address with the app's local enrichment macro and returns blocklist hits, network and country as short text. Returns empty text for other addresses or when the search fails. |
| 763 | `shortened` | function | `shortened(text, n)` | Cuts a text to n characters and ends it with an ellipsis when something was cut. |
| 768 | `summarise` | function | `summarise(row, limit=6)` | Builds an alert summary from the first six filled fields of a result row, as name=value pairs of at most 600 characters in all. |
| 774 | `dedupe_key` | function | `dedupe_key(rule_id, client_id, entity)` | Builds the key that ties hits to one alert from the rule id, the client id and the entity. Separator characters inside the parts are escaped, so two different alerts cannot share a key. |
| 781 | `dedupe_key.bar` | function | `bar = lambda text` | Escapes the separator bar inside one part of the key, and the broken bar that is used as the escape character. |
| 785 | `row_time` | function | `row_time(row, default=None)` | Returns a result row's `_time` in whole seconds, or the default when it is missing or not a plain number. Never raises. |
| 797 | `window_of` | function | `window_of(value)` | Reads the dedupe window setting in seconds. Returns 86,400 when it is missing or not a number, and never less than 0. |
| 806 | `main` | function | `main()` | Runs the alert action: groups result rows by rule, entity and client, applies switches, mutes and tunings, creates or updates alerts, and writes evidence and audit events. Returns 2 when something was not saved. |
| 832 | `main.entity_of` | function | `entity_of(row)` | Returns the entity of a row by joining the first real values of the configured fields, or of host, user and source for `auto`. Returns `(none)` when all are empty. |
| 940 | `main.new_alert` | function | `new_alert(doc, into)` | Gives a new alert an id that is unique in this run and a random record key, marks it as new and adds it to the list to save. |
| 1028 | `main.tag` | function | `tag = lambda cid` | Returns the client id as notice keys spell it, with `-` for the default client. |


### aeternae_threat_hunting/bin/aeth_replay.py

*Admin command aethreplay: runs detections before and after a change and compares the results they return.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 52 | `ReplayError` | class | `ReplayError(Exception)` | Error of the replay command whose text is shown in the result row. |
| 56 | `load_jobs` | function | `load_jobs(path=JOBS)` | Reads the before and after searches from `lookups/aeth_replay_jobs.json`. Raises `ReplayError` when the file is missing, is not JSON or has the wrong shape. |
| 68 | `runnable` | function | `runnable(spl)` | Returns a search in the form the jobs endpoint takes. Raises `ReplayError` for an empty search or one with a command that writes, sends or calls out. |
| 80 | `digest` | function | `digest(rows)` | Returns one short hash for a set of result rows, whatever their order. Fields that change from run to run are left out. |
| 86 | `verdict` | function | `verdict(a, b, baseline)` | Compares two search results and returns the verdict word: error, timed out, measured, count differs, both empty, same or rows differ. |
| 100 | `run_search` | function | `run_search(service, spl, earliest, latest, max_time, rows, sleep=time.sleep, clock=time.time)` | Runs one search as a job, waits for it, and returns row count, digest, seconds and whether it was cut short, or an error text. Always cancels the job at the end. |
| 135 | `replay` | function | `replay(service, jobs, earliest, latest, max_time, rows, **kw)` | Runs the before and after search of each job and yields one row with the verdict, counts, digests, errors and seconds. A job with two equal searches is run once. |
| 147 | `main` | function | `main()` | Defines the `aethreplay` search command and hands control to Splunk's command protocol. |
| 151 | `main.AethReplay` | class | `AethReplay(GeneratingCommand)` | The admin-only `aethreplay` command, which compares detections before and after a change. Its options pick the jobs, the time range, the time limit and the row count. |
| 160 | `main.AethReplay.generate` | method | `generate(self)` | Checks that the caller is an admin, picks the jobs by prefix, offset and limit, and yields one result row for each. A refusal comes back as an error row. |


### aeternae_threat_hunting/bin/aeth_ticket.py

*The aethticket command: opens, comments, closes and reads tickets for an alert in the configured ticket system.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 71 | `TicketError` | class | `TicketError(Exception)` | Is raised when a ticket action cannot be done. Its message is written for the analyst and is shown on the page after credentials are cut out. |
| 75 | `http_json` | function | `http_json(method, url, headers, body=None, timeout=25)` | Sends one JSON request to a ticket system and returns the status and the parsed answer. Raises `TicketError` for an address that is not allowed or cannot be reached; redirects are not followed. |
| 97 | `new_id` | function | `new_id(prefix)` | Returns a new ticket or note id made of the prefix, today's UTC date and six random hex digits. |
| 101 | `client_name` | function | `client_name(alert)` | Returns the name of the alert's client on one line, at most 60 characters, or empty text when the alert has none. |
| 106 | `client_project` | function | `client_project(alert, clients)` | Returns the Jira project key that the alert's client record names, or empty text to use the site's project. Raises `TicketError`, so nothing is sent, when the record cannot be read or the key is not valid. |
| 134 | `when` | function | `when(t, offset=0)` | Formats a time in epoch seconds, plus an optional offset, as UTC text; returns empty text when there is no usable time. |
| 141 | `describe` | function | `describe(alert, notes, link)` | Builds the plain-text ticket body from an alert: client, rule, severity, entity, times, summary, AI verdict, detection search, evidence rows, related alerts and the last 15 notes. |
| 175 | `gather_evidence` | function | `gather_evidence(service, alert)` | Runs searches for what a ticket adds to the alert: the detection's search, up to eight evidence events from the client's evidence index, and other open alerts of the same client on the host or user. A failed search leaves parts empty. |
| 177 | `gather_evidence.rows` | function | `rows(spl, **kw)` | Runs one search with a 30 second limit and returns at most ten result rows. |
| 204 | `dest_of` | function | `dest_of(cfg)` | Names the destination that a saved token belongs to: the ticket system, plus its address for Jira and for described systems. Setup saves the same text with the token. |
| 214 | `paired` | function | `paired(cfg)` | Raises `TicketError` when the saved token was stored for another destination than the one now set, so a token is never sent to the wrong system. |
| 222 | `Provider` | class | `Provider(object)` | Is the base class of a ticket system. Holds the settings, the secret, the local record store and the HTTP function, and names the calls each system must offer: create, comment, status and close. |
| 226 | `Provider.__init__` | method | `__init__(self, cfg, secret, store=None, http=http_json)` | Stores the settings, the secret, the record store and the function that sends HTTP requests. |
| 229 | `Provider.create` | method | `create(self, alert, summary, description)` | Opens a ticket for an alert and returns its id, link and status. The base class raises `NotImplementedError`; each ticket system has its own version. |
| 233 | `Provider.comment` | method | `comment(self, ticket_id, text)` | Adds a comment to a ticket and may return a new status. The base class raises `NotImplementedError`. |
| 237 | `Provider.status` | method | `status(self, ticket_id)` | Returns a ticket's current status as text. The base class raises `NotImplementedError`. |
| 241 | `Provider.close` | method | `close(self, ticket_id, text)` | Adds the closing comment to a ticket. Systems that can finish a ticket replace this method; the others keep their own workflow. |
| 247 | `LocalProvider` | class | `LocalProvider(Provider)` | Is the ticket system without an outside service: each ticket is a record in the KV collection `aeth_tickets`. |
| 251 | `LocalProvider.create` | method | `create(self, alert, summary, description)` | Inserts an open ticket record with a new `TKT` id, the alert id, the summary and the description, and returns the id and status. |
| 257 | `LocalProvider.comment` | method | `comment(self, ticket_id, text)` | Adds a timed comment to the ticket record and saves it. Sets the status to closed when the text starts with "Alert closed"; returns the status. |
| 266 | `LocalProvider.status` | method | `status(self, ticket_id)` | Reads the ticket record and returns its status, or `open` when the record has none. |
| 270 | `JiraProvider` | class | `JiraProvider(Provider)` | Is the ticket system for Jira Cloud and Jira Data Center. It creates issues, adds comments, moves issues to a finished status, reads their status and can create the project. |
| 274 | `JiraProvider._base` | method | `_base(self)` | Checks that the address, project and token are set and belong together, and returns the Jira address without a slash at the end. Raises `TicketError` when something is missing. |
| 283 | `JiraProvider._headers` | method | `_headers(self)` | Builds the sign-in header for Jira: a bearer token for Data Center, or the account and API token as basic authentication for Cloud. |
| 289 | `JiraProvider._check` | method | `_check(self, status, body, what)` | Raises `TicketError` with Jira's own error text, credentials cut out, when the HTTP status is 300 or higher. |
| 294 | `JiraProvider.create` | method | `create(self, alert, summary, description)` | Creates a Jira issue with project, summary, description, issue type, labels and optional priority, and returns its key and link. Tries again without the priority when Jira does not accept that field. |
| 313 | `JiraProvider.comment` | method | `comment(self, ticket_id, text)` | Posts a comment to a Jira issue and raises `TicketError` when Jira refuses it. |
| 317 | `JiraProvider.status` | method | `status(self, ticket_id)` | Reads a Jira issue and returns the name of its current status. |
| 327 | `JiraProvider.close` | method | `close(self, ticket_id, text)` | Adds the comment and then moves the issue to a finished status through its own workflow, unless `jira_close` is off. Raises `TicketError` when no finishing step is offered or a step needs more fields. |
| 344 | `JiraProvider.close.rank` | function | `rank(t)` | Sorts the workflow steps that finish an issue: plain names such as Done first, and steps that cancel or reject the issue last. |
| 377 | `JiraProvider.setup` | method | `setup(self, name)` | Checks the Jira sign-in, creates the project from a template when it does not exist, and returns a result row with the account, the project, its issue types and the issue type to use. |
| 416 | `WebhookProvider` | class | `WebhookProvider(Provider)` | Is the ticket system that posts each ticket and comment as JSON to one configured address. It has no way to read a status back. |
| 421 | `WebhookProvider._post` | method | `_post(self, payload)` | Posts one JSON message to the webhook address, with the bearer token when there is one, and returns the answer as a dict. Raises `TicketError` when no address is set or the answer is an error. |
| 432 | `WebhookProvider.create` | method | `create(self, alert, summary, description)` | Posts the ticket with the main alert fields and returns the id and link from the answer, or a new local `TKT` id when the answer has none. |
| 439 | `WebhookProvider.comment` | method | `comment(self, ticket_id, text)` | Posts a `comment` event with the ticket id and the text to the webhook address. |
| 442 | `WebhookProvider.status` | method | `status(self, ticket_id)` | Always returns `open`, because a plain webhook cannot be asked for a status. |
| 446 | `EmailProvider` | class | `EmailProvider(LocalProvider)` | Is the ticket system in which the ticket is an email. It keeps the same local record as `LocalProvider`; `run_action` sends the email. |
| 466 | `valid_system` | function | `valid_system(d)` | Checks the JSON description of a ticket system and returns a cleaned copy with fields, sign-in, headers, priorities and requests. Raises `TicketError` that names the fault, such as a request address that does not start with `{url}/`. |
| 517 | `load_systems` | function | `load_systems(custom=None, path=SYSTEMS_FILE)` | Loads the ticket system descriptions shipped with the app and then the admin's own, which win on the same id. Returns the valid ones by id and a list of the problems found. |
| 540 | `dig` | function | `dig(body, path)` | Returns the value at a dotted path in a JSON answer, or the whole answer for `$text`. Gives empty text when the path is missing or leads to a list or an object. |
| 555 | `fill` | function | `fill(template, values, in_url=False)` | Puts values into the placeholders of a template, part by part for lists and objects. In an address every value except `url` is percent-encoded, so it cannot change where the request goes. |
| 569 | `fill.one` | function | `one(m)` | Returns the text for one placeholder, percent-encoded when the template is an address and the placeholder is not `url`. |
| 575 | `GenericProvider` | class | `GenericProvider(Provider)` | Is a ticket system carried out from a checked description instead of its own class. It reads its settings from the `sys_<id>_<field>` fields and fills the described requests. |
| 579 | `GenericProvider.__init__` | method | `__init__(self, cfg, secret, store=None, http=http_json, system=None)` | Stores the settings, secret and description, takes the system's id as its name, and starts with an empty ticket reference. |
| 583 | `GenericProvider.values` | method | `values(self, **more)` | Collects the values for the placeholders: every described field from the settings or its default, the address, the secret, and any extra values given. |
| 592 | `GenericProvider._ready` | method | `_ready(self)` | Checks that the token fits the destination and that all required fields and the secret are saved, then returns the placeholder values. Raises `TicketError` that names what is missing. |
| 602 | `GenericProvider._headers` | method | `_headers(self, v)` | Builds the request headers from the description and adds the sign-in: bearer token, basic authentication or a named header. |
| 613 | `GenericProvider._call` | method | `_call(self, step, what, **more)` | Carries out one described request (create, comment, status or test) and returns the values, the request and the answer. Raises `TicketError` with the redacted answer when the system refuses. |
| 622 | `GenericProvider.create` | method | `create(self, alert, summary, description)` | Opens a ticket through the described `create` request and returns its number, reference and https link. Raises `TicketError` when the answer has no ticket number. |
| 633 | `GenericProvider.comment` | method | `comment(self, ticket_id, text)` | Adds a note through the described `comment` request; does nothing when the system has none. |
| 638 | `GenericProvider.status` | method | `status(self, ticket_id)` | Reads the ticket's status through the described `status` request, or returns `open` when the system has none. |
| 644 | `GenericProvider.setup` | method | `setup(self, name='')` | Runs the described `test` request for the Check button and returns a result row. Without a test request it only checks that the settings are filled in. |
| 656 | `provider_for` | function | `provider_for(name, cfg, secret, store, http, systems=None)` | Returns the provider object for a ticket system name, from the built-in classes or the described systems. Raises `TicketError` for an unknown name. |
| 664 | `recipients` | function | `recipients(cfg)` | Splits the `email_to` setting into addresses. Raises `TicketError` when one is not a valid address or there are more than 20. |
| 674 | `facts` | function | `facts(alert, extra)` | Returns the alert's filled fields, plus the extra rows given, as label and text pairs for the email table. |
| 684 | `run_action` | function | `run_action(action, alert, notes, cfg, secret, store, actor, text='', http=http_json, mailer=None, clients=None, systems=None)` | Carries out create, comment, close or sync for an alert with the right ticket system and sends the emails. Returns the alert changes, a note and a result row; raises `TicketError` with a text for the analyst. |
| 691 | `run_action.mail` | function | `mail(subject, intro, extra, required)` | Sends an email about the ticket when recipients are set and returns `sent to` or `failed` text. Raises `TicketError` only when the email is required and could not be sent. |
| 767 | `KvStore` | class | `KvStore(object)` | Wraps a KV collection with the insert, get, update and delete calls that the local ticket system needs. |
| 770 | `KvStore.__init__` | method | `__init__(self, data)` | Stores the KV collection's data object that the four calls work on. |
| 773 | `KvStore.insert` | method | `insert(self, doc)` | Adds one ticket record, a dict, to the collection as JSON. |
| 776 | `KvStore.get` | method | `get(self, key)` | Returns the ticket record that is stored under a key. |
| 779 | `KvStore.update` | method | `update(self, key, doc)` | Replaces the record under a key with the given fields, without the KV store's own fields that start with an underscore. |
| 783 | `KvStore.delete` | method | `delete(self, key)` | Deletes the ticket record that is stored under a key. |
| 787 | `email_search` | function | `email_search(to, subject, intro, rows)` | Builds a search that turns label and value rows into a table and mails it with Splunk's `sendemail`. Values are URL-encoded, so text from an alert cannot change the search. |
| 791 | `email_search.clean` | function | `clean = lambda t` | Removes quotes, backslashes, brackets, bars and backticks from the subject or message and joins the rest on one line. |
| 798 | `job_errors` | function | `job_errors(messages)` | Returns the texts of the ERROR and FATAL messages of a search job, in either of the two forms in which Splunk reports them. |
| 809 | `site_systems` | function | `site_systems(kv)` | Reads the admin's own ticket systems from `aeth_settings` and returns them together with the shipped ones, by id. |
| 819 | `splunk_mailer` | function | `splunk_mailer(service)` | Returns a function that sends a ticket through Splunk's own e-mail settings. The ticket command and the AI's escalation both use it. |
| 821 | `splunk_mailer.mailer` | function | `mailer(to, subject, intro, rows)` | Runs the search with `sendemail` for one ticket and waits for it. Raises `TicketError` with Splunk's message when the job failed or reported a problem. |
| 837 | `ticket_settings` | function | `ticket_settings(kv)` | Reads the `ticketing` record of `aeth_settings`. Returns an empty dict when none was saved and raises `TicketError` when it cannot be read. |
| 849 | `main` | function | `main()` | Defines the `aethticket` search command and hands it to Splunk's search command library to run. |
| 853 | `main.AethTicket` | class | `AethTicket(GeneratingCommand)` | Is the generating search command `aethticket`, with the options `action`, `alert_id` and `text`. The triage page runs it to escalate, comment on, close and refresh tickets. |
| 858 | `main.AethTicket.generate` | method | `generate(self)` | Checks what the caller may do, runs the ticket action or the setup check of the saved system, and writes the result to the alert, a note and the audit trail. Yields one row with `ok` or an error text. |


### aeternae_threat_hunting/bin/aethenrich.py

*The aethenrich command: looks up IPs, hashes and domains in AbuseIPDB, GreyNoise, VirusTotal and Shodan on demand.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 50 | `NoRedirect` | class | `NoRedirect(HTTPRedirectHandler)` | A URL handler that refuses redirects, so a provider's API key is never sent on to another address. |
| 51 | `NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Raises HTTPError with the text "Redirect refused" instead of following the redirect. |
| 55 | `get_json` | function | `get_json(url, headers, timeout=20)` | Sends one GET over https with the given headers and returns the parsed JSON answer. Raises ValueError for an address that is not https. |
| 63 | `kind_of` | function | `kind_of(value)` | Tells what a value is: `ip` for a public address, `private` for any other address, `hash`, `domain`, or an empty string. |
| 76 | `abuseipdb` | function | `abuseipdb(key, value, kind)` | Asks AbuseIPDB about an IP address over the last 90 days. Returns score, number of reports, usage type, provider and Tor flag; an empty dict for other kinds. |
| 84 | `greynoise` | function | `greynoise(key, value, kind)` | Asks GreyNoise's community API about an IP address, with or without a key. Returns class, name, noise flags and last seen, or `not_seen` when the address is unknown. |
| 97 | `virustotal` | function | `virustotal(key, value, kind)` | Asks VirusTotal about an IP address, file hash or domain. Returns the counts of malicious and suspicious verdicts, reputation, name and tags, or "not found". |
| 112 | `shodan` | function | `shodan(key, value, kind)` | Asks Shodan about an IP address. Returns open ports, organisation, operating system and known vulnerabilities, or "no data". |
| 130 | `AethEnrich` | class | `AethEnrich(StreamingCommand)` | The `aethenrich` streaming command, which adds threat intelligence fields to each row. Its options name the field, the value type, the providers and the limit of new lookups. |
| 136 | `AethEnrich.prepare` | method | `prepare(self)` | Loads the provider keys, the list of wanted providers and the cache collection once per search, and resets the counters. |
| 158 | `AethEnrich.lookup` | method | `lookup(self, value)` | Returns the `osint_` fields for one value from memory, from the 24 hour KV cache or from the providers. Counts new lookups against the limit and reports provider errors in `osint_errors`. |
| 236 | `AethEnrich.stream` | method | `stream(self, records)` | Looks up the chosen field of each record, adds the answers to the record and passes it on. Records with an empty field pass unchanged. |

---

[Contents](README.md) | [Back: Function encyclopedia](27-function-encyclopedia.md) | [Next: Page scripts](29-page-scripts.md)

Aeternae SOC Community Edition, version 0.11.0 build 175. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
