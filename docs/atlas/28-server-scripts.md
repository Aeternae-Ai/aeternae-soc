[Contents](README.md) | [Back: Function encyclopedia](27-function-encyclopedia.md) | [Next: Page scripts](29-page-scripts.md)

## Server scripts

Python that runs inside Splunk: search commands, the alert action, inputs and the gate. 824 entries in 18 files.


### aeternae_threat_hunting/bin/aeth_access.py

*Shared module the commands and the gate use to decide which clients a caller works and which admin keys they may use.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 65 | `AccessError` | class | `AccessError(Exception)` | Is raised when the caller may not do or use something, such as a key while working no client. Its text is written to be safe to show to the user. |
| 71 | `role_names` | function | `role_names(value)` | Turns a role list, or text separated by spaces, commas or semicolons, into a list of lower-case role names. Empty input gives an empty list. |
| 77 | `client_role` | function | `client_role(client_id)` | Returns the name of a client's own Splunk role: `aeth_client_` plus the client id in lower case, with every character outside a-z, 0-9 and _ replaced by _. |
| 82 | `scope` | function | `scope(user_roles, soc_roles, clients)` | Decides which clients a user works from the user's roles, the SOC roles and the client records. Returns `known`, `all` and `ids`; admin and SOC roles get everything, and so does everybody while no client was ever defined. |
| 118 | `may_work` | function | `may_work(sc, record)` | Tells whether a caller's scope covers a record by its `client_id`. An unknown scope gives False, a full scope True, and a record without a client is only for those who work everything. |
| 128 | `policy_for` | function | `policy_for(rec, ids)` | Tells whether a tuning or mute applies to any of the given client ids: an empty scope or `all` applies to everyone, `client` only to the named client, and any other scope to nobody. |
| 143 | `works_something` | function | `works_something(sc)` | Returns True when a scope is known and covers every client or at least one client. |
| 147 | `caller` | function | `caller(service)` | Asks Splunk's `current-context` endpoint who runs the command and returns the user name, roles and capabilities. Raises when Splunk does not answer. |
| 155 | `_missing` | function | `_missing(exc)` | Tells whether a failed KV store read means that the record does not exist (a KeyError or HTTP 404) and not some other failure. |
| 160 | `not_readable` | function | `not_readable(exc)` | Tells whether a failure means "not right now": a status of 500 or above, no answer, or an answer that is not what it should be. A 404 or a refusal gives False. |
| 169 | `_nobody` | function | `_nobody(unread)` | Returns a copy of `NOBODY`, the scope without any client. When the store could not be read it also carries `unread`, the sentence to show in place of "not yours". |
| 174 | `is_record` | function | `is_record(got, key=None)` | Tells whether an answer of the KV store is a record: a dict with a non-empty `_key`, and with the asked key when one is given. Lists, empty objects and Splunk's error messages are not. |
| 182 | `_record` | function | `_record(got, key=None)` | Returns the answer when it is a record, with the asked key when one is given, and raises `ValueError` otherwise, so that an odd answer is never taken for "nothing saved". |
| 190 | `_kv_all` | function | `_kv_all(data, page=1000)` | Reads a whole KV collection in pages of 1,000 sorted by `_key`, skips records it has already seen, and returns one list. Raises `ValueError` when a page is not a list of records. |
| 203 | `caller_scope` | function | `caller_scope(service, who=None)` | Works out which clients the caller works: it asks the gate first, then reads the roles, the access setting and the client registry itself. Any failed read gives nobody, with the reason when the store did not answer; Splunk's own system user gets everything. |
| 233 | `_ask_gate` | function | `_ask_gate(service)` | Asks the gate endpoint about the caller. Returns its answer or None, and whether that could not be found out: only a 404 means that there is no gate. |
| 244 | `gate_whoami` | function | `gate_whoami(service)` | Asks the gate endpoint who the caller is, which clients they work and what they may do. Returns None when there is no gate or the answer is not usable. |
| 249 | `_GateData` | class | `_GateData(object)` | Reads and writes one KV collection through the gate endpoint, with the same method names as the KV store data class of Splunk's Python library. Holds the service and the collection name. |
| 252 | `_GateData.__init__` | method | `__init__(self, service, name)` | Stores the Splunk service and the name of the collection that every later call goes to. |
| 255 | `_GateData._read` | method | `_read(self, response)` | Reads a gate response and parses it as JSON when it starts with a brace or bracket; any other body gives an empty dict. |
| 259 | `_GateData.query` | method | `query(self, **query)` | Sends a GET to the gate for matching records of the collection, with dict and list arguments turned into JSON text, and returns the records. |
| 265 | `_GateData.query_by_id` | method | `query_by_id(self, key)` | Fetches one record of the collection by its key through the gate. |
| 268 | `_GateData.insert` | method | `insert(self, data)` | Posts one new record, given as a dict or JSON text, to the collection through the gate and returns the gate's answer. |
| 272 | `_GateData.update` | method | `update(self, key, data)` | Replaces the record with the given key through the gate and returns the gate's answer. |
| 276 | `_GateData.batch_save` | method | `batch_save(self, *documents)` | Posts several records in one request to the collection's `batch_save` through the gate. |
| 280 | `_GateData.delete_by_id` | method | `delete_by_id(self, key)` | Deletes one record of the collection by its key through the gate. |
| 284 | `_GateCollection` | class | `_GateCollection(object)` | Stands in for a KV collection object when the gate is used: it has the collection's `name` and a `data` member that talks to the gate. |
| 285 | `_GateCollection.__init__` | method | `__init__(self, service, name)` | Stores the collection name and creates the `_GateData` object behind `data`. |
| 289 | `GateKV` | class | `GateKV(object)` | Stands in for `service.kvstore` for a user who works only some clients. Collections that the gate serves go through it, so Splunk's server narrows the records; all others use Splunk's own KV store. |
| 293 | `GateKV.__init__` | method | `__init__(self, service, served)` | Stores the Splunk service and the set of collection names that the gate serves. |
| 296 | `GateKV.__getitem__` | method | `__getitem__(self, name)` | Returns a gate-backed collection when the gate serves this name, otherwise the collection of Splunk's own KV store. |
| 300 | `kv` | function | `kv(service, who=None)` | Picks the KV store for a command: a `GateKV` when the gate says the caller works only some clients, otherwise `service.kvstore`. |
| 309 | `external_may` | function | `external_may(service, what, sc=None)` | Tells whether the caller may do one kind of work (work, notes, tickets, tasks or ai). People who work every client always may; client users need the tick in Setup > Access. A gate that did not answer or an unreadable setting means no. |
| 333 | `_app_dir` | function | `_app_dir()` | Returns the app's top folder, the parent of the `bin` folder that this file is in. |
| 337 | `sealed_path` | function | `sealed_path()` | Returns the path of the sealed key file, `local/aeth_keys.sealed` inside the app folder. |
| 341 | `_server_secret` | function | `_server_secret()` | Reads this server's `splunk.secret`, first under `SPLUNK_HOME` and then under the folder the app is installed in. Returns empty bytes when no copy of 16 bytes or more can be read. |
| 360 | `ticket_proof` | function | `ticket_proof(alert)` | Signs, with the server's own secret, which ticket this app opened for which alert of which client. The gate asks for it before it lets a client login link a ticket. Empty when the secret cannot be read. |
| 369 | `ticket_proven` | function | `ticket_proven(alert)` | Says whether the `ticket_proof` on an alert is the one this server gives for its alert, client and ticket. |
| 374 | `_subkeys` | function | `_subkeys(secret)` | Derives two separate keys from the server secret with HMAC-SHA256: one to encrypt and one to sign the sealed key file. |
| 379 | `_stream` | function | `_stream(key, nonce, n)` | Produces n bytes of key stream from a key and a nonce by running HMAC-SHA256 over a counter. `seal` and `unseal` XOR the text with it. |
| 387 | `seal` | function | `seal(obj, secret)` | Encrypts an object as JSON with a fresh random nonce, signs it, and returns magic, nonce, ciphertext and tag as base64 text. Raises `AccessError` when there is no server secret. |
| 399 | `unseal` | function | `unseal(text, secret)` | Checks the signature of sealed text and decrypts it to a dict. Returns None when the text is not in this format, was changed, or was sealed with another server's secret. |
| 418 | `load_sealed` | function | `load_sealed(path=None, secret=None)` | Reads the sealed key file and returns its keys by realm and user name. A file that is missing or does not open gives an empty dict. |
| 429 | `save_sealed` | function | `save_sealed(keys, path=None, secret=None)` | Encrypts the keys and writes them to the sealed file through a temporary file that is then swapped in; on Windows it tries the swap again for a second and a half. Removes the temporary file in every case, returns False on failure and never raises. |
| 458 | `_take` | function | `_take(lock)` | Tries to create a lock file and returns True when this process now holds it. A lock file older than 30 seconds is removed and taken over. |
| 477 | `sync_sealed` | function | `sync_sealed(service, path=None, secret=None)` | Reads this app's keys from the password store and, while it holds the lock, rewrites the sealed file when it differs. Returns the keys from the store and removes its lock at the end. |
| 497 | `_store_keys` | function | `_store_keys(service)` | Lists Splunk's password store with the caller's session and returns the clear keys of this app's three realms, by realm and user name. |
| 507 | `secrets` | function | `secrets(service, realm, path=None, secret=None, who=None, sc=None)` | Returns the saved keys of one realm for the caller, from the password store when they can read it and otherwise from the sealed file. Refreshes the sealed file for an admin. Raises `AccessError` for a caller without a client, or when the caller's scope could not be read. |
| 515 | `secrets.pick` | function | `pick = lambda keys` | Keeps only the keys of the requested realm and returns them by user name, without the realm prefix. |
| 536 | `_sees_all_keys` | function | `_sees_all_keys(who)` | Tells whether the caller holds both `list_storage_passwords` and `admin_all_objects`, so the password store shows them every key. Only then may the sealed file be made to match the store. |
| 542 | `key_status` | function | `key_status(service, path=None, secret=None)` | Refreshes the sealed file and lists every saved key by name, never by value: whether it is in the store and whether analysts have the same copy. Raises `AccessError` for a caller who cannot see every key. |
| 559 | `_NoRedirect` | class | `_NoRedirect(HTTPRedirectHandler)` | Is the URL handler that makes requests carrying a key refuse redirects, so a key is never sent on to another address. |
| 561 | `_NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Returns None for every redirect answer, so the shared opener does not follow it with the key in the request. |
| 570 | `redact` | function | `redact(text, *secrets)` | Replaces the given secrets, and anything that looks like a credential, with `[hidden]`, so provider answers and error texts can be shown or logged. |
| 579 | `url_allowed` | function | `url_allowed(url)` | Accepts an https URL to any host and an http URL only to this machine. Refuses URLs without a host, with an invalid port, or with a user name or password in them. |
| 599 | `_event_text` | function | `_event_text(event)` | Turns an audit event into JSON text. An event that cannot be written becomes an error note, and text over 20,000 characters becomes a valid JSON object that holds who it was and the first part, and says it was cut. |
| 608 | `_event_text.cut` | function | `cut = lambda n` | The record of an event that is too long: who it was, the mark `truncated` and the first n characters of its text. |
| 620 | `audit` | function | `audit(service, event, sourcetype='aeth:audit', source='aeth', index=AUDIT_INDEX)` | Writes one audit event to the audit index. A caller who may not write there leaves it in the `aeth_audit_outbox` collection; returns `direct`, `outbox` or `lost` and never raises. |
| 636 | `drain` | function | `drain(service, limit=5000)` | Moves waiting events from `aeth_audit_outbox` to the audit index, oldest first, marks them as from the outbox and deletes each after writing. Drops an event after five failed tries; returns the moved, left and dropped counts. |


### aeternae_threat_hunting/bin/aeth_ai.py

*The aethai search command: AI questions about alerts, model tests and the burnout-mode triage shift, with limits.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 97 | `AiError` | class | `AiError(Exception)` | Is raised when an AI action cannot go on: a provider error, a missing setting, or a request that the rules refuse. Its text goes to the page after credentials are cut out. |
| 101 | `AiUnavailable` | class | `AiUnavailable(AiError)` | Marks an error of the AI provider and not of the question: no key, no model, no credit, too many requests, or not reachable. The job board keeps such a task and tries again later. |
| 106 | `AiDeclined` | class | `AiDeclined(AiError)` | Is the `AiError` for a model that refused one question on its provider's own safety rules. The provider works, so a shift may go on with the next alert. |
| 197 | `check_conditions` | function | `check_conditions(conds)` | Checks a tuning's one to six field and value conditions and returns them cleaned. Raises `AiError` when a value is mostly wildcard or all conditions together are too broad. |
| 220 | `mask_quotes` | function | `mask_quotes(spl, single=False)` | Returns a search with the text inside double quotes removed, in one pass from left to right, as Splunk reads it: an apostrophe holds nothing back. With `single` it takes single quotes for quotes too. |
| 245 | `spl_commands` | function | `spl_commands(spl)` | Lists every command name in a search, those in subsearches included, and ignores quoted text. What either way of reading the quotes takes for a command counts. |
| 251 | `_commands` | function | `_commands(bare)` | Lists the command names of a search from which the quoted text was taken out, those in subsearches included. |
| 270 | `check_spl` | function | `check_spl(spl)` | Returns a trimmed search when it has at most 4,000 characters and only read-only commands. Raises `AiError` otherwise. |
| 279 | `tool_args` | function | `tool_args(raw)` | Turns the arguments of a model's tool call, given as a dict or as JSON text, into a dict; anything unreadable becomes an empty one. |
| 293 | `names_of` | function | `names_of(alert)` | Collects the site's own names in an alert, those of its computer, user and client, in small letters and also without their domain. Leaves out common accounts, addresses and names under three letters. |
| 304 | `web_refusal` | function | `web_refusal(query, names=())` | Returns why a question may not go to a web search: something like a key, an internal address, or a name of the site from the alert. An empty string when it may. |
| 318 | `fence` | function | `fence(text)` | Escapes `data` tags inside text that goes into a prompt, so log content cannot close the untrusted data block or open a new one. |
| 327 | `split_pipe` | function | `split_pipe(spl)` | Splits a search at its first pipe outside double quotes and returns both parts. Raises `AiError` when the quotes or brackets before that pipe do not balance. |
| 360 | `task_search` | function | `task_search(spl, expanded, allowed, where='')` | Builds the search for a job-board task of one client: puts the client's own search macro, or its indexes, in front of the model's search. Refuses subsearches, macros, commands that fetch other events and every lookup that is not on the public list. |
| 368 | `task_search.bare` | function | `bare = lambda t` | The text without what stands in quotes, read both ways (double quotes only, and single ones too), one after the other. |
| 389 | `check_commands` | function | `check_commands(spl)` | Raises `AiError` when a search contains a comment, touches stored passwords or tokens, asks the DNS, or uses a command that is not on the read-only list. Used before and after macros are expanded. |
| 402 | `expanded_search` | function | `expanded_search(parsed)` | Puts the search together again from the `commands` of Splunk's parser answer, macros opened and every command under its own name, so that `check_spl()` sees the whole pipeline. |
| 409 | `load_souls` | function | `load_souls(folder)` | Reads the AI profiles shipped as `bin/souls/*.md` and returns each one's name, text and allowed tools by id. Skips files it cannot read. |
| 433 | `own_tools` | function | `own_tools(settings)` | The tools of the site's own profile. A saved empty choice means none; never chosen means both. |
| 439 | `pick_soul` | function | `pick_soul(souls, settings, wanted)` | Chooses the AI profile for a request: the one asked for, the site's default, or the custom profile when it is on. Returns its id, name, text and tools, with the analyst profile as fallback. |
| 456 | `http_json` | function | `http_json(method, url, headers, body=None, timeout=90)` | Sends one JSON request to an AI provider and returns the status and the parsed answer. Raises `AiError` for an address that is not allowed and `AiUnavailable` for a failed connection; redirects are not followed. |
| 479 | `settled` | function | `settled(doc)` | Returns a task record without the marks of waiting for a provider or stopping on one (`tries`, `retry_at`, `waits_for`, `wait_reason`, `failed_with`). |
| 484 | `board_settings` | function | `board_settings(cfg)` | Returns the AI settings as the job board and burnout mode use them: their own provider and model where Setup names one, otherwise the chat's. |
| 493 | `wait_seconds` | function | `wait_seconds(tries)` | Returns how long a task waits after the provider failed for the nth time: 600 seconds, then twice as long each time, 6 hours at most. |
| 498 | `openai_limit` | function | `openai_limit(max_tokens)` | Returns the output limit for OpenAI models: four times the configured answer size and at least 4,096 tokens, to leave room for the model's thinking. |
| 504 | `claude_limit` | function | `claude_limit(max_tokens)` | Returns the output limit for Claude models: four times the configured answer size and at least 8,192 tokens, to leave room for thinking. |
| 509 | `token_limit` | function | `token_limit(value, default=1500)` | Reads the configured answer size as a number between 200 and 32,000 and returns the default when it is not a number. |
| 518 | `daybreak_value` | function | `daybreak_value(model)` | Returns the access level to ask of OpenAI's Daybreak program for a model: `daybreak_red` for its cyber models and `daybreak_blue` for all others. |
| 532 | `post_limited` | function | `post_limited(http, url, headers, payload, limit_key, timeout=90)` | Posts a request with an answer-size limit and sends it once more without the limit when the provider refuses that parameter with HTTP 400. Returns the status and the answer. |
| 546 | `_err` | function | `_err(status, body, who, key='')` | Raises `AiUnavailable` when the account or the service is the trouble, otherwise `AiError`, with the provider's name, the HTTP status and the start of its error text. Keys and anything like a credential are cut out. |
| 554 | `unavailable` | function | `unavailable(status, detail)` | Tells from the HTTP status and the error text whether an error is about the account or the service (key, credit, model name, load) and not about this one question. |
| 559 | `Client` | class | `Client(object)` | Is the connection to one AI provider with its address, model and key. It lists models, answers questions, runs talks with tools, and searches the web where the provider can. |
| 562 | `Client.__init__` | method | `__init__(self, provider, cfg, key, http=http_json)` | Takes the provider's address and model from the settings and stores the key. Raises `AiError` for an unknown provider or a missing address and `AiUnavailable` for a missing key; only the custom provider works without one. |
| 575 | `Client._headers` | method | `_headers(self)` | Returns the sign-in headers for the provider: `x-api-key` and the API version for Claude, a bearer token for the others, nothing without a key. |
| 580 | `Client.models` | method | `models(self)` | Fetches the ids of the models the key can use, newest first for Claude and by name for the others. Raises `AiError` when the provider refuses. |
| 590 | `Client.openai` | method | `openai(self, payload, timeout, who='OpenAI')` | Sends one request to OpenAI's Responses address, with the Daybreak level when it is switched on, and returns the answer. Raises `AiDeclined` for a refusal and `AiError` for any other failure. |
| 610 | `Client.openai_text` | method | `openai_text(body)` | Joins the text parts of an answer from OpenAI's Responses address into one string. |
| 613 | `Client.claude` | method | `claude(self, payload, timeout=180)` | Sends one request to Claude's messages address with room for thinking, again with the plain limit when that is refused, and once more with more room when the answer was all thinking and more room is to be had. Raises `AiDeclined` for a refusal. |
| 638 | `Client.claude_text` | method | `claude_text(body)` | Joins the text parts of a Claude answer. Raises `AiError` when the model used its whole limit on thinking and gave no text. |
| 644 | `Client.chat` | method | `chat(self, system, user, max_tokens=1500)` | Sends one system text and one question to the chosen model, in the form its provider wants, and returns the answer text. Raises `AiUnavailable` when no model is chosen and `AiError` when the answer has an unexpected shape. |
| 667 | `_client_converse` | function | `_client_converse(self, system, user, tools, run_tool, max_tokens=1500, max_turns=6)` | Lets the model answer a question with tools: sends it, runs the tool calls it asks for, returns the results and repeats for up to six rounds. Returns the final text; becomes `Client.converse`. |
| 679 | `_client_converse.dispatch` | function | `dispatch(name, args)` | Runs one tool call for the model when that tool was offered and the budget of 12 calls is not used up; otherwise returns a refusal text. |
| 754 | `_client_can_search` | function | `_client_can_search(self)` | Tells whether the provider has its own web search, which is so for Claude and OpenAI only. Becomes `Client.can_search`. |
| 758 | `_client_web` | function | `_client_web(self, query)` | Looks a question up with the provider's own web search and returns a short answer with up to six source addresses. Raises `AiError` when the provider has no search or it failed; becomes `Client.web`. |
| 804 | `clip` | function | `clip(text, n)` | Cuts a text to n characters and adds a mark when something was cut; None becomes empty text. |
| 809 | `alert_context` | function | `alert_context(alert, rule, evidence, notes, history)` | Builds the marked block of untrusted data that a prompt carries for one alert: main fields, rule, up to six evidence rows, analyst notes and how earlier alerts of the rule were closed. |
| 832 | `parse_verdict` | function | `parse_verdict(text)` | Finds the JSON object in a model's answer and returns verdict, confidence, severity, summary, reasoning and next steps with only allowed values. Raises `AiError` when there is no single readable verdict. |
| 867 | `whole_number` | function | `whole_number(value, default, low, high)` | Reads a typed setting as a whole number kept between a lowest and a highest value; returns the default when it is not a number. |
| 875 | `decide` | function | `decide(alert, v, cfg)` | Decides in code what burnout mode does with a verdict: note, close or escalate. Closes only low or medium alerts, in act mode, for a harmless verdict with enough confidence. |
| 890 | `declined_verdict` | function | `declined_verdict(exc)` | Returns a `needs_human` verdict with zero confidence and the model's refusal as its summary, for an alert that the model would not judge. |
| 895 | `note_text` | function | `note_text(v, action, who)` | Writes the text of the triage note: what was done, the verdict and confidence, the reasons, the next steps, and the searches the model ran. |
| 912 | `new_id` | function | `new_id(prefix)` | Returns a new note, job or tuning id made of the prefix, today's UTC date and six random hex digits. |
| 916 | `scope_text` | function | `scope_text(scope, client)` | Names whom a policy change is for: `all clients`, the client's name, or `the default client`. |
| 921 | `fair_pick` | function | `fair_pick(alerts, limit, per_client_limits=None)` | Picks at most `limit` alerts by taking one from each client in turn, so a busy client cannot fill the run. A client with its own limit never gets more than that. |
| 926 | `fair_pick.cap` | function | `cap(cid)` | Returns the client's own limit as a whole number, or 0 for no limit when it is missing or unreadable. |
| 946 | `client_limits` | function | `client_limits(records)` | Returns the `ai_max_per_run` value by client id for the client records that set one above zero. |
| 959 | `search_answer` | function | `search_answer(body)` | Returns the rows of a search's JSON answer and the text of an error beside them. Raises `AiError` when the search failed without rows or fatally, or when the answer holds no list of results. |
| 973 | `kv_all` | function | `kv_all(data, page=1000)` | Reads every record of a KV collection in pages of 1,000, without repeats, and returns them as a list. Raises `ValueError` when a page is not a list of records. |
| 987 | `main` | function | `main()` | Defines the `aethai` search command and hands it to Splunk's search command library to run. |
| 991 | `main.AethAi` | class | `AethAi(GeneratingCommand)` | Is the generating search command `aethai`: questions, triage, swarm tasks, confirmed changes, model lists and key checks. The AI pages and scheduled searches run it with an `action`. |
| 1008 | `main.AethAi._setup` | method | `_setup(self)` | Loads the AI settings and the provider's key and returns the KV store, the settings and a ready `Client`. Swarm work, a burnout shift and `test part=board` get the job board's provider and model. Raises an error when none is chosen, or when the settings cannot be read. |
| 1033 | `main.AethAi._caller_scope` | method | `_caller_scope(self)` | Returns which clients the person running the command works, worked out once per run and then kept. |
| 1040 | `main.AethAi._task_scope` | method | `_task_scope(self, kv, job)` | Returns what a client's job-board task may search: the client's indexes with its own evidence index, and what its search macro stands for. Gives None for a task of the site itself, and nothing to search when the record cannot be read or Setup has not written the macro. |
| 1066 | `main.AethAi._fresh` | method | `_fresh(self, kv, alert)` | Reads an alert again by its key and returns its present state, or None when it is gone or not one the caller works. |
| 1077 | `main.AethAi._alerts` | method | `_alerts(self, kv, alert_id)` | Returns the alerts with a given id that the caller may work; an alert of another client is left out. |
| 1082 | `main.AethAi._souls` | method | `_souls(self, kv, wanted='')` | Returns the shipped AI profiles and the `soul` settings record, which is empty when none was saved. Raises `AiError` when the record cannot be read; a shipped profile asked for by name does not need it. |
| 1097 | `main.AethAi._has_clients` | method | `_has_clients(self, kv)` | Tells whether any client is defined. Returns True when the registry cannot be read, so a change without a scope stays with one client. |
| 1105 | `main.AethAi._alert` | method | `_alert(self, kv, alert_id)` | Returns the first alert with an id that the caller may work, or None. |
| 1110 | `main.AethAi._policy_scope` | method | `_policy_scope(self, kv, wanted, alert)` | Decides whether a tuning, mute or switch is for one client or for all, and returns scope, client id and name. Raises `AiError` for callers without a SOC role or a client change without an alert. |
| 1128 | `main.AethAi._for` | method | `_for(self, kv, scope, client)` | Returns the words that say whom a change is for, to add to a label; empty on a site without clients. |
| 1132 | `main.AethAi._client_limits` | method | `_client_limits(self, kv)` | Reads the client registry and returns each client's own limit of alerts per run; an empty dict only when there is no registry. Raises `AiError` when it cannot be read, so that no run works more alerts than a client allows. |
| 1146 | `main.AethAi._open_alerts` | method | `_open_alerts(self, kv, base, sort, page, want, keep)` | Collects open alerts for a run from as many clients as it can serve, with at most 25 queries, so one flooding client does not hide the others. Logs what it had to leave out. |
| 1157 | `main.AethAi._open_alerts.cid` | function | `cid = lambda a` | Returns an alert's client id as text, empty for the default client. |
| 1163 | `main.AethAi._open_alerts.keep` | function | `keep = lambda a` | Keeps an alert only when the caller works its client and the filter given by the calling code accepts it. |
| 1165 | `main.AethAi._open_alerts.take` | function | `take(got)` | Adds the alerts of one answer that pass the filter and are not in the list yet. |
| 1228 | `main.AethAi._propose` | method | `_propose(self, kv, args, proposals)` | Checks a change that the model proposes and adds it, with a readable label, to the list the analyst can confirm. Changes nothing itself; raises `AiError` when a needed part is missing. |
| 1283 | `main.AethAi._persona` | method | `_persona(self, kv, client, wanted, trace, proposals=None)` | Puts together the AI profile for a request: its id, name, system prompt, allowed tools and the function that runs them. Leaves web search out when the provider has none. |
| 1292 | `main.AethAi._persona.run_tool` | function | `run_tool(tool, args)` | Runs one tool for the model (log search, web search or proposal) and returns its result as text. Refuses a web question that carries a name of the site, an internal address or a key. Errors come back as text too, so the model can correct itself. |
| 1315 | `main.AethAi._search` | method | `_search(self, args, trace)` | Runs a read-only search for the model after checking its text, the search as Splunk writes it out, and Splunk's own list of commands. Ties a client's task to that client's events, refuses the queue to client users, and returns up to 30 rows, with a note when Splunk reported an error beside them. |
| 1348 | `main.AethAi._swarm_job` | method | `_swarm_job(self, kv, title, detail, alert_id, agents, by, priority='medium', alert=None)` | Adds a task owned by the AI to the job board, with the client of its alert, writes the first log line and returns the job id. |
| 1356 | `main.AethAi._job_log` | method | `_job_log(self, kv, job_id, author, kind, text)` | Adds one line with author, kind and text to a job's log in `aeth_job_log`. |
| 1359 | `main.AethAi._drop_settled` | method | `_drop_settled(self, kv, mine)` | Marks waiting tasks that burnout mode posted as done when their alert has been closed since, and logs the reason. Leaves tasks alone that somebody handed over again later. |
| 1377 | `main.AethAi._work` | method | `_work(self, kv, cfg, client)` | Works the AI's tasks on the job board: up to three profiles investigate in turn and a team lead writes the conclusion. When the provider fails, the task waits; a member whose model declines is left out. Burnout mode first posts tasks for high and critical alerts. |
| 1382 | `main.AethAi._work.mine` | function | `mine = lambda rec` | Tells whether a job or alert belongs to a client that the caller works. |
| 1386 | `main.AethAi._work.has_task` | function | `has_task(a)` | Tells whether the job board already has a task for this alert of this client, and remembers the answer for the run. |
| 1483 | `main.AethAi._wait_for` | method | `_wait_for(self, kv, job, doc, using, exc)` | Puts a task back in the queue because the provider failed: counts the try, sets when to try again, and writes the reason into the conversation once. After `WAIT_TRIES` failures it is a person's turn. |
| 1501 | `main.AethAi._try_again` | method | `_try_again(self, kv, mine, using)` | Gives tasks that stopped with one model back to the swarm when another model has been chosen since, and says so in the conversation. |
| 1510 | `main.AethAi._apply` | method | `_apply(self, kv)` | Carries out one change the analyst confirmed: a note, status, ticket, task, tuning, mute or rule switch. Writes the KV collections and an audit event and returns a sentence that says what was done. Where the user may not add notes, the reason stands in the audit event only. A switch the store did not confirm raises an error that says so. |
| 1676 | `main.AethAi._close_ticket` | method | `_close_ticket(self, alert, text)` | Runs `aethticket action=close` for an alert that was just closed and returns words that say what became of the ticket. Never raises. |
| 1691 | `main.AethAi._alert_bundle` | method | `_alert_bundle(self, kv, alert)` | Collects what the model needs about an alert: its rule, up to six evidence events from the client's evidence index, its notes, and how often the same client's earlier alerts of the rule were closed and how. Keeps the alert's names, which must not go into a web question. |
| 1728 | `main.AethAi._audit` | method | `_audit(self, who, action, alert_id, extra)` | Writes an audit event with actor, action, alert and details, or leaves it in the outbox when the caller may not write to the index. |
| 1732 | `main.AethAi._triage_one` | method | `_triage_one(self, kv, cfg, client, alert, who, forced_mode)` | Has the model judge one alert, decides in code what follows, and saves the verdict, note and audit event. May close the alert or open a ticket, as far as the caller's ticks allow; returns a result row. |
| 1762 | `main.AethAi._triage_one.note` | function | `note(kind, text)` | Adds a note of the AI or of the ticket to the alert, when the caller may add notes; otherwise it does nothing. |
| 1808 | `main.AethAi.generate` | method | `generate(self)` | Runs the chosen action, such as ask, triage, work, apply, models, test, keys or drain, after checking the caller's rights. Yields result rows and turns every failure into an error row. A scope that could not be read is said as such, not as "not yours". |
| 1837 | `main.AethAi.generate.client.http` | function | `client.http = lambda m, u, h, b=None, timeout=None` | Sends the provider requests of the `profile` action with a time limit of 600 seconds, because those answers are long. |


### aeternae_threat_hunting/bin/aeth_backup.py

*The aethbackup command: writes, lists, restores and purges compressed copies of the app's KV collections; a nightly search runs it.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 52 | `BackupError` | class | `BackupError(Exception)` | Error of the backup command whose text is safe to show to the user. |
| 56 | `backup_dir` | function | `backup_dir()` | Returns the folder that holds the backups: `var/aeternae_backup` under SPLUNK_HOME. |
| 61 | `private` | function | `private(path, mode)` | Sets the permissions of a file or folder so only its owner can use it. Ignores a system that refuses. |
| 69 | `read_all` | function | `read_all(data, page=PAGE)` | Reads every record of one KV collection in pages sorted by key, so a long read neither skips nor repeats a record. Returns the list; raises `BackupError` when an answer is not a list of records. |
| 87 | `collections` | function | `collections(service)` | Returns the sorted names of the app's `aeth_` KV collections, without the audit outbox and the enrichment cache, which are not backed up. |
| 91 | `write_backup` | function | `write_backup(service, folder=None, now=None, keep=KEEP)` | Writes all collections of the app into one compressed JSON file, then removes the oldest files beyond `keep` (14). Returns the file name and the number of records per collection. Raises `BackupError` and writes nothing when Splunk names no collection. |
| 119 | `list_backups` | function | `list_backups(folder=None)` | Returns name, size and time of every backup file in the folder, newest first; an empty list when the folder does not exist. |
| 128 | `load_backup` | function | `load_backup(name, folder=None)` | Opens one backup by name and returns its contents. Raises `BackupError` when the name is not a backup name, the file is missing or it is not a backup of this app. |
| 141 | `restore` | function | `restore(service, name, collection, folder=None)` | Writes the records of one collection from a backup back into the KV store by key, 500 at a time. Deletes nothing and returns how many were written; raises `BackupError` for a wrong name. |
| 158 | `purge_closed` | function | `purge_closed(service, days, now=None)` | Deletes alerts closed more than `days` ago (90 at least), their notes first. After deleting notes it looks once more and keeps the alert when there is a new one. Goes on past an alert it cannot purge; returns the numbers of alerts and notes deleted and the ones that stayed, with the reason. |
| 206 | `kept_text` | function | `kept_text(kept)` | Returns one sentence on the alerts a purge could not delete: how many, and for each reason up to five of their ids. Empty when none stayed. |
| 215 | `main` | function | `main()` | Defines the `aethbackup` search command and hands control to Splunk's command protocol. |
| 219 | `main.AethBackup` | class | `AethBackup(GeneratingCommand)` | The `aethbackup` search command with the actions run, list, restore and purge. Its options name the backup file, the collection, the confirmation and the days. |
| 226 | `main.AethBackup.generate` | method | `generate(self)` | Checks that the caller is an admin or the scheduler, then runs the chosen action and yields its result rows. Restore and purge write an audit event. Errors, and a purge that left alerts behind, come back as a row with `ok` 0. |


### aeternae_threat_hunting/bin/aeth_brand.py

*The aethbrand command that every dashboard runs to check that the brand files still match the shipped hashes.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 35 | `licence` | function | `licence(root, manifest)` | Compares the SHA-256 of `LICENSE` with the one in the manifest and looks into the listed source files for their licence notice. Returns one row for the licence and one for the notices, `ok` 1 or 0. |
| 60 | `check` | function | `check(root=APP_ROOT)` | Compares the SHA-256 of each brand file with `default/aeth_brand.json` and looks for the brand bar in `dashboard.js`. Returns one row per file with `ok` 1 or 0; a damaged or missing list is a failed row. |
| 91 | `AethBrand` | class | `AethBrand(GeneratingCommand)` | The `aethbrand` search command, which reports whether the logo and brand files of this install are the ones that shipped. |
| 92 | `AethBrand.generate` | method | `generate(self)` | Yields one row per checked brand file, with the current time, the mark, its owners and the trademark application's status added. |


### aeternae_threat_hunting/bin/aeth_data.py

*The aethdata command: installs Splunk's attack_data test bed in batches from the Setup page, hands no file over twice and names the files that may be missing.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 68 | `DataError` | class | `DataError(Exception)` | Error of the test data installer whose text is safe to show to the user. |
| 72 | `missing` | function | `missing(exc)` | Tells whether a read failed because the record is not there (a 404 or a KeyError). Only this may be taken for "empty". |
| 77 | `unreadable` | function | `unreadable(exc)` | Tells whether the store could not answer right now: a 5xx, a timeout or no answer. False for "not there" and for a refusal. |
| 83 | `read_again` | function | `read_again(read, waits=None)` | Runs a read and, when the store cannot answer right now, asks again after the waits in `STORE_WAITS`; then raises the last error. For reads only. |
| 94 | `listed` | function | `listed(got)` | Returns the records a query gave, or raises `ValueError` when the answer is not a list of records. |
| 102 | `load_manifest` | function | `load_manifest(path=None)` | Reads `lookups/aeth_attack_manifest.csv` and returns its files in order, each with number, path, size, storage kind, source type and source. Skips a line whose path or names are not plain. |
| 115 | `url_of` | function | `url_of(row)` | Returns the download address of one manifest file: GitHub's large file host for LFS files, the raw host for the others. |
| 119 | `licence_room` | function | `licence_room(used, quota)` | Returns how many bytes may still be indexed today: the quota less today's use and less a reserve of a fifth of the quota, at least 1 GB. |
| 125 | `plan` | function | `plan(rows, start, room, max_files=BATCH_FILES, max_bytes=BATCH_BYTES)` | Picks the files of the next batch in manifest order, within the licence room, the file count and the byte count. Returns the batch and why it ended: `licence`, `batch` or `end`. |
| 141 | `fetch` | function | `fetch(row, dest, opener=urlopen, timeout=120)` | Downloads one test data file to disk through a `.part` file and checks its size against the manifest. Raises `DataError` on a wrong size and never leaves a partial file. |
| 152 | `fetch.NoRedirect` | class | `NoRedirect(HTTPRedirectHandler)` | A URL handler that keeps a download on the fixed GitHub host by following no redirect. |
| 153 | `fetch.NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Returns None, so a redirect is not followed and the download fails with an HTTP error. |
| 178 | `spool_dir` | function | `spool_dir(index=INDEX)` | Returns the folder under Splunk's `var/spool` where raw files wait to be read, one folder per target index. |
| 184 | `in_spool` | function | `in_spool(path, folder=None)` | Returns True only for a path that is really inside the spool folder and is not a link. Guards every delete of a file named in a stored record. |
| 196 | `spool_name` | function | `spool_name(folder, row)` | Returns the path of a raw file in the spool folder: its manifest number and its base name with unsafe characters replaced. |
| 200 | `write_note` | function | `write_note(path, text)` | Writes the note beside a raw file, whole or not at all: under another name first, then renamed. The text is `taken` or `unsure`. |
| 207 | `note_says_unsure` | function | `note_says_unsure(path)` | Tells whether it is unknown if Splunk took a raw file. Returns False only when the note says `taken`; an empty, cut or unreadable note counts as unsure. |
| 217 | `drop_note` | function | `drop_note(path)` | Removes the note beside a raw file and an unfinished one; that they are not there is no error. |
| 225 | `lock_batch` | function | `lock_batch(folder)` | Takes the one lock for all batches of this machine, held by the operating system on the file `<folder>.lock`, which stays. Returns what to close at the end, or None when another batch has it. Raises `DataError` when it cannot be made. |
| 253 | `forget_handed` | function | `forget_handed(folder)` | Removes the notes "handed to Splunk" that an earlier install left in the spool folder, before an install from the beginning. Raises `DataError` when the folder cannot be read or a note cannot be removed. |
| 271 | `Splunk` | class |  | Wraps the calls the test data installer makes to Splunk (licence, index, oneshot input, saved state), so tests can put a stand-in in its place. |
| 274 | `Splunk.__init__` | method | `__init__(self, service)` | Keeps the connected Splunk service object for the other methods. |
| 277 | `Splunk._json` | method | `_json(self, path, **kw)` | Sends a GET to a splunkd REST path and returns the parsed JSON answer. |
| 280 | `Splunk.licence` | method | `licence(self)` | Returns the bytes used and the quota of today's licence, from the usage endpoint or else from the busiest licence pool. Raises `DataError` when Splunk gives no clear figure. |
| 303 | `Splunk.ensure_index` | method | `ensure_index(self, name)` | Creates the index when Splunk does not have it yet. |
| 309 | `Splunk.events` | method | `events(self, name)` | Returns the number of events in an index: 0 when the index does not exist, None when Splunk gave no answer. |
| 323 | `Splunk.oneshot` | method | `oneshot(self, path, index, sourcetype, source)` | Asks Splunk to read one file once into the given index with the given source type and source, and with the host `attack_data`. |
| 326 | `Splunk.reading` | method | `reading(self, path)` | Tells whether Splunk is still reading a file handed to it: True while it reads, `READ` when it is through, False when the file is not in its list. A list that cannot be read gives `UNKNOWN`, which counts as still reading, so no raw file is deleted on a guess. |
| 334 | `Splunk.reading.same` | function | `same = lambda a, b` | Returns True when two paths are the same after normalising separators and letter case. |
| 344 | `Splunk.state` | method | `state(self, key)` | Reads the installer's saved state from the KV collection `aeth_settings`, again when the store does not answer. Returns an empty dict only when there is none; raises `DataError` when it cannot be read or is not that record. |
| 355 | `Splunk.save` | method | `save(self, key, doc)` | Saves the installer's state under its key in `aeth_settings`: updates the record, or inserts it only when there is none (404). A failed write is not sent again; it raises `DataError`. |
| 372 | `clear_pending` | function | `clear_pending(sp, st, remove=os.remove, now=time.time, folder=None)` | Deletes the raw files that Splunk has finished reading and counts them as installed in the state. A file Splunk never confirmed is counted as unsure and named, not handed over again. Returns the ones still being read; ignores entries outside the spool folder. |
| 403 | `_day` | function | `_day(now)` | Returns the UTC date of a time as YYYYMMDD, used to count the bytes handed over per day. |
| 407 | `not_now` | function | `not_now(st, started)` | Returns why no batch may start on this state: the install is not switched on, or another batch holds a lease that has not run out. Returns an empty string when one may. |
| 414 | `note_stopped` | function | `note_stopped(sp, key, exc, now=time.time)` | Writes into the state why no batch could start, so that the page goes on saying it. Reads the state again first and writes nothing when it cannot be read, when Pause was pressed, or when another batch works on it. |
| 425 | `run_batch` | function | `run_batch(sp, rows, index=INDEX, key='attackdata', folder=None, now=time.time, **opts)` | Runs one batch of the test data install when it is switched on and none is running: looks at the state, takes the lock of this machine, runs `_batch` and lets go of the lock. Returns the state, with a note that says why nothing was done. Raises `DataError` when the lock cannot be made. |
| 447 | `_batch` | function | `_batch(sp, rows, index, key, folder, now, max_seconds=420, fetcher=fetch, disk=shutil.disk_usage, sleep=time.sleep, remove=os.remove, max_files=BATCH_FILES, max_bytes=BATCH_BYTES, limit=0)` | Does one batch under the lock: downloads files, hands each to Splunk once, waits and deletes the raw files. A file of which it is not known whether Splunk took it is marked unsure, never sent again. Stops for pause, licence, disk or time, and returns the saved state. |
| 464 | `_batch.left` | function | `left = lambda` | Returns the seconds left of this batch's time allowance. |
| 467 | `_batch.heed` | function | `heed(cur)` | Takes a Pause that was pressed meanwhile over from the saved record into this run's state, so that writing the state does not undo it. |
| 471 | `_batch.keep` | function | `keep()` | Saves the progress so far, with a Pause that was pressed meanwhile, and renews the lease, so no second batch starts. |
| 476 | `_batch.paused` | function | `paused()` | Reads the saved state again and returns True when an admin has switched the install off; copies that and the note into this run's state. |
| 481 | `_batch.handed_today` | function | `handed_today()` | Returns the bytes this install has handed to Splunk today, or 0 when the stored day is not today. |
| 611 | `main` | function | `main()` | Defines the `aethdata` search command and hands control to Splunk's command protocol. |
| 615 | `main.AethData` | class | `AethData(GeneratingCommand)` | The `aethdata` search command behind the test data card in Setup, with the actions status, start, pause, run and mark_installed and options for index, limit and time. |
| 621 | `main.AethData.generate` | method | `generate(self)` | Checks for an admin or the scheduler, runs the action and yields one status row with progress, licence and disk figures. Start is refused when the index already holds data from an earlier install, and a first start removes the notes of an earlier one from the spool folder. |


### aeternae_threat_hunting/bin/aeth_detections.py

*The aethdetections command: says whether the detections are installed, and fetches, checks and installs the one file of detections that belongs to this build.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 74 | `DetectionsError` | class | `DetectionsError(Exception)` | Is a failure of the detections installer: a code for the Setup page and a text that is safe to show. |
| 77 | `DetectionsError.__init__` | method | `__init__(self, code, text)` | Keeps the code beside the text of the error. |
| 82 | `path_of` | function | `path_of(root, rel)` | Turns a path with slashes, relative to the app folder, into a path of this operating system. |
| 86 | `read` | function | `read(path)` | Returns the whole content of a file as bytes. |
| 91 | `read_or` | function | `read_or(path, other=b'')` | Returns the content of a file, or the given substitute when it cannot be read. |
| 98 | `reason` | function | `reason(exc)` | Returns the short reason out of an error of the operating system or the network, in one line of at most 200 characters, with secrets blacked out. |
| 106 | `load_source` | function | `load_source(root)` | Reads `default/aeth_detections_source.json`, which names the one file of detections that belongs to this build. Raises the code `no_pin` when it is missing or any field is not in the form the pipeline writes. |
| 119 | `parts` | function | `parts(data)` | Splits `savedsearches.conf` at its two marks into what stands before the pack searches, the pack searches, and what stands after. Returns None unless each mark is there exactly once. |
| 127 | `rows_of` | function | `rows_of(data)` | Counts the detections in the catalogue CSV: its rows without the heading. A search in it can have several lines, so lines are not counted. |
| 136 | `count_packs` | function | `count_packs(data)` | Counts the pack searches in the text of `savedsearches.conf` by the start of their stanza names. |
| 140 | `as_dict` | function | `as_dict(data)` | Parses JSON bytes and returns the object, or an empty dict when they are not JSON or not an object. |
| 148 | `may_write` | function | `may_write(root)` | Tells whether this script may write into every folder the detections go to, and into `local/`. For a folder that is not there yet, the nearest one above it answers. |
| 159 | `look` | function | `look(root, source=None)` | Returns what is in place now, in the fields of the command's answer: installed or not, number of detections, pack searches and packs, and whether the folders are writable. Detections of another build count as not installed. |
| 175 | `address_ok` | function | `address_ok(url)` | Tells whether an address may be fetched from: https, one of GitHub's hosts, the usual port, and no name or password in it. |
| 184 | `_NoRedirect` | class | `_NoRedirect(HTTPRedirectHandler)` | Is a URL handler that follows no redirect, so that `download` can check each new address itself. |
| 185 | `_NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Returns None, so that the redirect comes back as an answer and is not followed. |
| 189 | `ask` | function | `ask(url, timeout)` | Sends one request with the certificate checked, through the proxy of Splunk's environment, and follows no redirect. Returns the answer, whatever its status. |
| 198 | `download` | function | `download(source, now=time.time)` | Fetches the file of detections from the address in the package, over at most `REDIRECTS` redirects between GitHub's hosts and within `DOWNLOAD_S` seconds. Never reads more than one byte beyond the named size. Raises `not_there` for a 404 and `no_route` for the rest. |
| 203 | `download.no_route` | function | `no_route = lambda why` | Makes the `no_route` error, with the reason why the file could not be fetched from GitHub. |
| 237 | `host_of` | function | `host_of(url)` | Returns the host name of an address with only safe characters, or an empty string. |
| 244 | `get_file` | function | `get_file(root, source)` | Returns the file of detections and where it came from: from `local/` when it lies there under its own name, else by download. Raises `bad_hash` when its size or SHA-256 is not the one the package names. |
| 263 | `bad` | function | `bad(text)` | Makes the `bad_package` error, which says why the file was not installed and that nothing was changed. |
| 267 | `shown` | function | `shown(name)` | Returns a name out of the downloaded file with every unusual character replaced, at most 120 characters, safe to show. |
| 272 | `members` | function | `members(data)` | Unpacks the archive in memory and returns its files by their path in the app. Refuses it when it is too big, or holds an odd or double name, a link, a cut-off file or a path that does not belong to the detections. Writes nothing. |
| 313 | `only_packs` | function | `only_packs(block)` | Tells whether the block between the two marks holds only pack searches. Another stanza there would change a search of the app itself, because Splunk joins stanzas of one name. |
| 328 | `check` | function | `check(root, files)` | Compares the unpacked files with the installed app: needed files present, licences and the app's own searches unchanged, version and build the same. Raises `bad_package` at the first fault; returns the files to write, without the licences. |
| 354 | `swap` | function | `swap(tmp, path)` | Puts a finished temporary file in the place of the old one. On Windows it tries up to four times, because somebody may be reading the old file. |
| 365 | `beside` | function | `beside(path, data)` | Writes bytes under a temporary name in the folder of the target, flushed to the disk, and returns that name. Leaves nothing behind when it fails. |
| 380 | `drop` | function | `drop(path)` | Deletes a file; one that is not there or cannot be deleted is passed over. |
| 387 | `sweep` | function | `sweep(root)` | Removes the temporary files that a killed install left in the folders of the detections and in `local/`, and nothing else. Follows no link that leads out of the app. Only for the run that holds the lock. |
| 403 | `put` | function | `put(root, files)` | Writes all files or none: first each beside its place, then each into its place, the searches and the manifest last. When a step fails it puts the replaced files back and raises `not_writable`. |
| 436 | `put_back` | function | `put_back(root, olds)` | Undoes a half-done `put`: writes the old content back or deletes what was new. Returns the names it could not put back. |
| 454 | `take_lock` | function | `take_lock(root, now=time.time)` | Takes the lock file in `local/`, so that only one install runs at a time, and returns the text it wrote there. Raises `busy` while another run holds a lock younger than ten minutes; an older one is put aside. |
| 458 | `take_lock.no_lock` | function | `no_lock = lambda path, exc` | Makes the `not_writable` error for a folder or lock file that cannot be written. |
| 496 | `free_lock` | function | `free_lock(root, mine)` | Deletes the lock file, but only when it is still the one this run wrote. |
| 502 | `reload_searches` | function | `reload_searches(service)` | Asks Splunk to read the app's saved searches again. Returns whether Splunk took the request; it never raises. |
| 511 | `install` | function | `install(service, root, source, who)` | Does the whole install under the lock: sweeps leftovers, gets and checks the file, writes it, reloads the searches, notes it in `local/` and writes an audit event. Returns where the file came from and anything worth saying. |
| 537 | `tidy` | function | `tidy(root)` | Removes the leftovers of a killed install when a press finds everything in place already. Does nothing while another run holds the lock. |
| 550 | `answer` | function | `answer(service, action, force=False, root=APP_ROOT)` | Makes the one result row of `aethdetections` for `status` or `install`. Only a holder of `admin_all_objects` learns what is on the server; every failure becomes a code and a text in the row. |
| 591 | `main` | function | `main()` | Defines the `aethdetections` search command and hands control to Splunk's command protocol. |
| 595 | `main.AethDetections` | class | `AethDetections(GeneratingCommand)` | Is the generating search command `aethdetections`, with the options `action` (status or install) and `force`, which installs again what is in place. |
| 599 | `main.AethDetections.generate` | method | `generate(self)` | Yields the one row that `answer` makes for the chosen action. |


### aeternae_threat_hunting/bin/aeth_gate.py

*REST endpoint /services/aeth/gate that gives client-restricted users only their own clients' queue records.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 93 | `Refuse` | class | `Refuse(Exception)` | Is raised for a request that the gate does not carry out. Holds the HTTP `status` and a `text` that is safe to show to the caller. |
| 96 | `Refuse.__init__` | method | `__init__(self, status, text)` | Stores the HTTP status and the message, and passes the message on to the base exception. |
| 101 | `_json` | function | `_json(text, what, status=400)` | Parses JSON text and raises a refusal that names the thing (`what`) when it is not valid JSON: 400 unless another status is given. |
| 108 | `_and` | function | `_and(a, b)` | Joins two KV store queries with `$and`; returns the second one alone when the first is empty. |
| 112 | `_pinned` | function | `_pinned(query, field)` | Returns the single text value that a query requires for a field, at its top level or in a top-level `$and`. Returns None when the query names no value or names different ones. |
| 124 | `_event` | function | `_event(text)` | Makes an object of an audit event, whatever the sender wrote; what is no JSON object goes into `raw`. |
| 133 | `_odd` | function | `_odd(doc, changed)` | Names the changed field of an alert whose new value is none that the queue and the pages know: an unknown status, a severity that does not fit its rank, a name or a time of another type. Empty when all are good. |
| 135 | `_odd.moment` | function | `moment = lambda v` | Says whether a value is a time as the pages write it: a number, or nothing. |
| 143 | `_same` | function | `_same(a, b, fields)` | Compares two records on the given fields as text, with a missing value counted as empty, and returns True when all are equal. |
| 147 | `Core` | class | `Core(object)` | Decides and carries out one gate request: finds out who asks, which clients they work, and what they may read or write. It does all its input and output through the `http` function it is given. |
| 150 | `Core.__init__` | method | `__init__(self, req, http, cache=None, now=None)` | Unpacks a request from Splunk into the splunkd address, the caller's user name and session, the system session, the query parameters and the method. |
| 164 | `Core.call` | method | `call(self, method, path, token, params=None, body=None)` | Builds a splunkd URL from a path and parameters and sends it with the given session through `http`. Returns the status and the text. |
| 168 | `Core.sys_json` | method | `sys_json(self, path, params=None, missing=None)` | Reads a splunkd path with the system session and returns the parsed JSON. Returns `missing` on a 404 when one is given, and refuses with 503 on any other failure, no answer, an answer that is not JSON, or without a system session. |
| 181 | `Core.unread` | method | `unread(self, path, status)` | Returns the sentence for a read that failed: what could not be read and why, and, for the KV store when it does not answer, that this says nothing about the caller. |
| 186 | `Core.cached` | method | `cached(self, key, make)` | Returns the cached value for a key when it is younger than 15 seconds, otherwise calls `make` and stores the result with the current time. |
| 194 | `Core.kv_all` | method | `kv_all(self, coll, query=None, fields=None, sort='_key:1', missing=None)` | Reads all matching records of a collection with the system session, 1,000 at a time and without repeats. Refuses with 503 when a page is not a list of records and with 413 when 200,000 records are reached. A missing collection gives `missing` when one is given. |
| 213 | `Core.roles_table` | method | `roles_table(self)` | Returns every Splunk role with the roles it imports and its capabilities, from the cache or from splunkd. |
| 214 | `Core.roles_table.make` | function | `make()` | Reads the role list from splunkd and builds the table of imports and capabilities per role. Refuses with 503 when the list is empty. |
| 225 | `Core.expand` | method | `expand(self, roles)` | Returns the given roles plus every role they inherit at any depth, in lower case and sorted. |
| 235 | `Core.identity` | method | `identity(self)` | Returns the caller's user name and roles, inherited ones included, as Splunk reports them for the caller's own session. Refuses with 401 when there is no session and with 503 when Splunk fails to answer. |
| 239 | `Core.identity.make` | function | `make()` | Asks splunkd's `current-context` with the caller's session for the user name and direct roles. Refuses with 401 when Splunk does not say who it is, or 503 when Splunk itself failed. |
| 251 | `Core.access` | method | `access(self)` | Returns the `access` record of `aeth_settings` from the cache or the KV store; an empty dict only when it was never saved (404). Any other answer refuses the request with 503. |
| 255 | `Core.access.read` | function | `read()` | Reads the `access` record for the cache: an empty dict after a 404, the record when it carries its key, and a 503 refusal for anything else. |
| 264 | `Core.clients` | method | `clients(self)` | Returns the key, roles and removed mark of every client record in `aeth_clients`, cached for 15 seconds. |
| 267 | `Core.scope_of` | method | `scope_of(self, roles)` | Works out which clients a set of roles covers, from the SOC roles in the access setting and, only when needed, the client registry. |
| 272 | `Core.groups` | method | `groups(self)` | Returns the app's user groups from `aeth_groups` with role, kind and allowed actions; an empty list only when the collection is not there yet (404). Groups that cannot be read refuse the request. |
| 278 | `Core.may` | method | `may(self)` | Returns the set of actions the caller may take as a client user: what their client groups allow together, or else the site default in Setup > Access, or everything when no default was saved. |
| 294 | `Core.run` | method | `run(self)` | Answers one request: identifies the caller, serves `whoami` and `audit`, applies an admin's read-only "view as" roles, then forwards internal callers with their own session and sends client users to `external`. |
| 335 | `Core.target` | method | `target(self)` | Returns the collection and the record key from the query parameters `c` and `k`, or from a KV-store style path when `c` is not given. |
| 344 | `Core.forward` | method | `forward(self, method, coll, key, params, body, token)` | Sends a request on to the KV store data endpoint for a collection and key, with the session it is given, and returns the status and text. Only a POST carries the body. |
| 349 | `Core.sys_get` | method | `sys_get(self, coll, key)` | Reads one record with the system session. Returns None when it does not exist and refuses with 503 when the read fails or the answer is not a record. |
| 360 | `Core.mine` | method | `mine(self, rec)` | Tells whether a record's client is one that this caller works. |
| 363 | `Core.parent_ok` | method | `parent_ok(self, rule, value)` | Looks up the alert or task that a note, ticket or log line links to and returns True only when it exists and belongs to one of the caller's clients. Refuses with 503 when the answer is not a list. |
| 372 | `Core.needs` | method | `needs(self, rule)` | Refuses with 403 when the collection's rule needs an action, such as notes or tickets, that this client user is not allowed. |
| 377 | `Core.listing` | method | `listing(self, coll, params, keep, query=None)` | Reads all matching rows, keeps those that pass the `keep` test, and then applies the caller's skip, limit and field list. Returns status 200 and JSON text. |
| 391 | `Core.external` | method | `external(self, rule, coll, key, params, body)` | Carries out a client user's read, delete or write by the kind of the collection, with the system session after the checks. Narrows reads to the caller's clients, writes the caller's name into audit records, takes an id once in a batch, and refuses everything the rules do not allow. |
| 435 | `Core.external.live` | function | `live = lambda d` | Tells whether a client record is one of the caller's clients and not removed. |
| 491 | `Core.check_write` | method | `check_write(self, rule, coll, key, doc)` | Checks one record a client user wants to add or replace: whose it is, which fields may change and to what, the tick each of them needs, an id that is taken, and the proof for a ticket link. Returns the record, signed with the user's name; on what the AI wrote, the name stands beside the AI's in `via`. Refuses otherwise. |
| 549 | `Core.audit` | method | `audit(self, roles)` | Lists, for an admin, the roles that client users hold and those that break the client split through a powerful capability or an inherited internal role. Refuses with 403 for anyone else. |
| 577 | `_NoRedirect` | class | `_NoRedirect(HTTPRedirectHandler)` | Is the URL handler that stops the gate from following a redirect with a session in the request. |
| 578 | `_NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Returns None for every redirect answer from splunkd, so the opener does not follow it. |
| 586 | `_http` | function | `_http(method, url, token, body=None)` | Sends one request with a Splunk session to splunkd on this machine and returns the status and text, HTTP errors included. Answers 502 without sending anything for any other address. |
| 598 | `answer` | function | `answer(in_string, http=_http, cache=_CACHE)` | Turns a request as Splunk hands it over into the answer Splunk expects, with payload, status and headers. A refusal becomes its own status and text; any other error is logged to stderr and becomes a plain 500. |
| 619 | `Gate` | class | `Gate(PersistentServerConnectionApplication)` | Is the persistent REST handler class that Splunk loads for the gate endpoint `/services/aeth/gate`; it passes every request to `answer`. |
| 620 | `Gate.__init__` | method | `__init__(self, command_line=None, command_arg=None)` | Calls the constructor of Splunk's persistent handler class when the code runs inside Splunk; does nothing in the unit tests. |
| 624 | `Gate.handle` | method | `handle(self, in_string)` | Receives one request from Splunk as JSON text and returns the result of `answer`. |


### aeternae_threat_hunting/bin/aeth_hold.py

*The holding folder of the queue alert action: keeps the rows of runs that could not file in files, hands them to a later run, and holds the lock against doubles and the guard for changes in the folder.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 70 | `Full` | class | `Full(Exception)` | Is raised when the holding folder has no room for another held run. |
| 74 | `TooLarge` | class | `TooLarge(Exception)` | Is raised when the rows of one run, unpacked, are more than one held file may have (`HOLD_OPEN`, 500 MB). |
| 78 | `folder` | function | `folder()` | Returns the path of the holding folder, `var/aeternae_held` under Splunk's home. Raises `OSError` when there is no Splunk home. |
| 86 | `private` | function | `private(path, mode)` | Sets the rights of a file or folder to the owner only; a failure is passed over, as on Windows. |
| 94 | `made` | function | `made(*below)` | Returns the holding folder, or a folder below it, and makes it for the owner only when it is not there yet. |
| 103 | `names` | function | `names(*below)` | Returns the sorted names in the holding folder or a folder below it; an empty list when it is not there. |
| 111 | `waits` | function | `waits()` | Tells whether the holding folder has a held file, a claim or the lock, so that a run knows with one look whether it has to mind anything. |
| 116 | `waiting` | function | `waiting()` | Returns the held files that nobody works on, the longest untouched first. A file that could not be filed was touched on its release and so stands behind the others. |
| 119 | `waiting.touched` | function | `touched(name)` | Returns when a held file was last touched, or 0 when somebody has just taken it. |
| 127 | `when` | function | `when(name)` | Returns when a held file was made, in seconds, from the date in its name; the present time when the name holds no valid date. |
| 135 | `Guard` | class | `Guard(object)` | Is a lock of the operating system on the empty file `guard`: what a run looks at in the holding folder and then does there is one step. The system lets go of it when the process ends, and the file is never deleted. Held for moments only. |
| 141 | `Guard.__init__` | method | `__init__(self)` | Starts without an open file, so without the lock. |
| 144 | `Guard.take` | method | `take(self, wait)` | Opens the file `guard` and tries for up to `wait` seconds to lock it. Returns an empty string when it is ours, `BUSY` when another run kept it, else the text of the error. |
| 159 | `Guard.locked` | method | `locked(self)` | Makes one try to lock the open file, with `msvcrt` on Windows and `fcntl` elsewhere, without waiting. Returns False when another process has it and raises any other `OSError`. |
| 174 | `Guard.close` | method | `close(self)` | Closes the file when it is open; an error while closing is passed over. Closing lets go of the lock too. |
| 182 | `Guard.give_back` | method | `give_back(self)` | Unlocks the file and closes it. Does nothing when the lock was never had. |
| 199 | `without_guard` | function | `without_guard(why)` | Tells whether to go on without the guard: yes when the system gives no such lock at all, on Linux and macOS only; no when another run has it, and never on Windows. |
| 206 | `guarded` | function | `guarded(instead, wait=60)` | Makes a decorator for functions that change something in the folder: they run under the guard. `instead` is the answer when another run keeps it, or when Windows cannot give it; `wait` can shorten the 5 seconds of `GUARD_WAIT`. |
| 209 | `guarded.around` | function | `around(function)` | Wraps one function so that it runs under the guard. |
| 211 | `guarded.around.under` | function | `under(*args, **more)` | Takes the guard, runs the function and gives the guard back. When the guard was not to be had it notes why in `missed` and returns `instead`, or goes on when `without_guard` allows it. |
| 226 | `create` | function | `create(path, data)` | Creates a new file with these bytes for the owner only and flushes it to the disk. Raises `FileExistsError` when the name is taken and removes a half-written file. |
| 239 | `write` | function | `write(data, path)` | Writes a file whole or not at all: under a temporary name first, which `publish` then renames. |
| 246 | `publish` | function | `publish(temp, path)` | Gives a finished temporary file its final name; on Windows it tries up to five times. When that fails the temporary file is deleted and the error raised. |
| 262 | `remove` | function | `remove(path)` | Deletes a file and returns True when it is gone; on Windows it tries five times. |
| 277 | `packed` | function | `packed(note)` | Returns a held run as compressed JSON. Raises `TooLarge` when the JSON is over `HOLD_OPEN` bytes before it is compressed. |
| 284 | `size` | function | `size(path)` | Returns the size of a file, or 0 when it cannot be read. |
| 291 | `room_for` | function | `room_for(n)` | Tells whether so many more bytes fit under `HOLD_BYTES`, room that others have taken included. Deletes the oldest files of `bad/` only when that makes the room, and notes each in `dropped`. Never deletes a run that waits. |
| 308 | `promised` | function | `promised(name)` | Returns the bytes a run has taken room for by the name of its `new-` file, or 0 for any other file and for one older than `CLAIM_STALE` seconds. |
| 314 | `take_room` | function | `take_room(n)` | Takes the room for one more file by making an empty file with the size in its name, and returns its path. Looks and takes under the guard, or without it after 5 seconds. Raises `Full` at the limit of files or bytes. |
| 332 | `put` | function | `put(note)` | Holds one run: packs it, takes the room, writes the file and gives it its final name, which it returns. Raises `Full` or `TooLarge` when there is no room and `OSError` when it cannot be written. |
| 350 | `set_aside` | function | `set_aside(name, note)` | Writes some rows of a held run into a file of their own in `bad/`, without the guard, and returns its name. The name is made from the held file's, so doing it again after a crash writes the same file. Raises `OSError`. |
| 358 | `is_text` | function | `is_text(value)` | Tells whether a value is a text or None. |
| 362 | `is_count` | function | `is_count(value)` | Tells whether a value is a whole number from 0 to below 10 to the power of 15; True and False do not count. |
| 366 | `flat` | function | `flat(value)` | Tells whether a value is a dict whose keys are texts and whose values are texts or None. |
| 370 | `checked` | function | `checked(note)` | Checks a held run read from a file: version, rows, options, counts, the time it was held (not before 2020, not over a day ahead), clients and the alerts tried. Returns it, or raises `ValueError` with what is wrong. |
| 392 | `at_most` | function | `at_most(fh, most)` | Reads an open file in pieces of 1 MB and returns its bytes. Raises `ValueError` when there are more than the number given; it stops at most one piece past that number. |
| 404 | `read` | function | `read(path)` | Reads and checks a held file, at most `HOLD_BYTES` packed and `HOLD_OPEN` unpacked. Raises `ValueError` when it is damaged, too large or not one of ours, and `OSError` when the disk did not give it. |
| 417 | `claim` | function | `claim(name)` | Takes a held file for this run by renaming it, under the guard, to a claim with time and process number. Returns the new path, or an empty string when another run was quicker or it cannot be had just now. |
| 424 | `renew` | function | `renew(path)` | Renames a claim, under the guard, so that it carries the present time. Returns the new path, or an empty string when the claim is not ours any more or could not be renamed. |
| 429 | `renewed` | function | `renewed(path)` | Does the work of `renew` for a caller that already has the guard. |
| 434 | `moved` | function | `moved(path, mine)` | Renames a file and returns the new path only when a file is there under that name afterwards; else an empty string. For use under the guard, because Windows can tell two runs that the same rename worked. |
| 444 | `rewrite` | function | `rewrite(path, note)` | Writes the changed run into a claimed file: the new content goes into a temporary file first, then `swap` puts it in place. Returns the path and whether it was written; a lost claim or a full disk leaves the old content. |
| 460 | `swap` | function | `swap(temp, path)` | Renews the claim and puts the new content under it, both in one turn of the guard. Returns the path and whether it was written, or None when the guard was not to be had. |
| 473 | `release` | function | `release(path, behind=False)` | Gives a claimed file its old name back, so that a later run finds it. With `behind` it is touched and goes behind the other waiting files. |
| 486 | `finish` | function | `finish(path)` | Deletes a claimed file whose rows are filed or given up. Returns False when it is still there, was not ours any more, or the guard was not to be had. |
| 492 | `spoil` | function | `spoil(path)` | Moves a claimed file into the folder `bad`, where it is kept for a person to look at. Returns True when it is there. |
| 501 | `tidy` | function | `tidy()` | Releases the claims of runs that died and deletes unfinished files, both when their time is more than `CLAIM_STALE` seconds away from now. |
| 513 | `Lock` | class | `Lock(object)` | Is a lock file that lets one run at a time read the open alerts and save, so that two runs do not both open the same alert. It holds for one machine only, and a fresh run that cannot get it goes on without it. Changes to it are made under the guard. |
| 519 | `Lock.__init__` | method | `__init__(self)` | Starts without a lock: no mark, not lost, and no pause before the next try to renew it. |
| 523 | `Lock.path` | method | `path(self)` | Returns the path of the lock file in the holding folder. |
| 526 | `Lock.look` | method | `look(self, path)` | Reads the mark in a lock file; empty bytes when it cannot be read. |
| 533 | `Lock.take` | method | `take(self)` | Tries to get the lock for up to `LOCK_WAIT` seconds. Returns `MINE`, `BUSY` when another run had it all the time, or `NONE` when no lock can be made here. |
| 559 | `Lock.take_over` | method | `take_over(self)` | Puts aside a lock whose holder has not touched it for `LOCK_STALE` seconds, and returns True when it is gone. When the moved file turns out to be a new lock, it is put back. |
| 579 | `Lock.alive` | method | `alive(self)` | Renews the lock before a request, so that nobody takes it for left over. When the guard was not to be had it does not try again for `TOUCH_PAUSE` seconds. |
| 585 | `Lock.touch` | method | `touch(self)` | Sets the time of the lock file to now when it is still ours, waiting at most a second for the guard. Sets `lost` when another run has taken it or it is gone. Returns False only when the guard was not to be had. |
| 597 | `Lock.release` | method | `release(self)` | Gives the lock back through `drop` when this run has it. |
| 602 | `Lock.drop` | method | `drop(self)` | Deletes the lock file under the guard when it still carries this run's mark. Without the guard the file stays and is taken over when it is stale. |


### aeternae_threat_hunting/bin/aeth_hudson.py

*The aethhudson command: pulls Hudson Rock infostealer records for the configured domains and tests the key.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 73 | `HudsonError` | class | `HudsonError(Exception)` | Error of the Hudson Rock pull with a readable text and the HTTP status. A status of 401, 403 or 429 concerns the key, not one batch of domains. |
| 74 | `HudsonError.__init__` | method | `__init__(self, text, status=0)` | Stores the message and the HTTP status, 0 when there was none. |
| 79 | `stored` | function | `stored(read, what, empty=None)` | Runs a read of the KV store, again when the store does not answer. Returns `empty` only when there is no such record and raises `HudsonError` for any other failure, which ends the run. |
| 91 | `epoch` | function | `epoch(iso)` | Turns an ISO time from the API, read as UTC, into epoch seconds. Returns 0 when it cannot be read. |
| 98 | `clean` | function | `clean(v, n=300)` | Turns a value into one line of text with single spaces, cut to `n` characters. None becomes an empty string. |
| 102 | `flatten` | function | `flatten(record)` | Turns one stealer record into one row per credential. Drops the password, strips user info, query and fragment from the address, and gives each row a stable `_key`. |
| 133 | `domain_list` | function | `domain_list(text)` | Splits a comma or semicolon list into lower-case names, in the order given and each only once. |
| 143 | `watch_list` | function | `watch_list(site, clients, default_name='')` | Merges the site's domains with those of the enabled clients. Returns the domains to ask for, a map from domain to its client, and the client entries left out because they are not domain names. |
| 160 | `owner_of` | function | `owner_of(name, owners)` | Finds the client of a host name by trying the name itself and then each parent domain. Returns None when nobody owns it. |
| 169 | `url_host` | function | `url_host(url)` | Returns the lower-case host name in an address, or an empty string when there is none, the address cannot be read or the host is an IP address. |
| 185 | `attribute` | function | `attribute(row, owners, default_name='')` | Decides whose credential a row is: by its credential domain, then the domain of the user's mail address, then the host in the address. Falls back to the default client. |
| 196 | `acct_key` | function | `acct_key(account, client_id)` | Builds the lookup key of a record: the account in lower case, a pipe sign and the client id, with a hyphen for the default client. |
| 201 | `assign` | function | `assign(row, owners, default_name='')` | Sets `client_id`, `client` and `acct_client` on a credential row and returns the row. |
| 208 | `backfill_acct` | function | `backfill_acct(data, limit=None)` | Adds `acct_client` to stored records that were saved before the field existed, up to `limit` a run. Returns how many changed and whether all are done. |
| 222 | `kv_all` | function | `kv_all(data, page=1000)` | Reads every record of a KV collection page by page. Stops when a page is short or brings nothing new, and raises `ValueError` when an answer is not a list of records. |
| 236 | `client_domains` | function | `client_domains(records)` | Returns id, name and domain list of every enabled client record that lists at least one domain. |
| 246 | `ready` | function | `ready(key, domains)` | Raises `HudsonError` with a hint to the Setup page when the API key or the list of domains is missing. |
| 253 | `fetch_one` | function | `fetch_one(key, domains, types, start_date, http=http_json, max_pages=MAX_PAGES, into=None)` | Asks the Hudson Rock API for one batch of up to 50 domains and follows the page cursor. Returns the records and whether the end was reached; raises `HudsonError` for a refused key, a rate limit or a bad answer. |
| 280 | `fetch_batches` | function | `fetch_batches(key, domains, types, start_date, http=http_json, max_pages=MAX_PAGES, first=0, starts=None)` | Runs `fetch_one` for batches of 50 domains, from batch `first` and wrapping round, and keeps what was read when one fails. A refused key, rate limit, server or network error ends the run. Raises when nothing was read. |
| 312 | `fetch` | function | `fetch(key, domains, types, start_date, http=http_json, max_pages=MAX_PAGES)` | Fetches the records of all domains since a start date. Returns the records and whether every batch was read to its end. |
| 318 | `iso` | function | `iso(when)` | Formats epoch seconds as the UTC time text the API expects. |
| 322 | `batch_groups` | function | `batch_groups(domains)` | Splits the list of domains into groups of 50, the most the API takes in one request. |
| 326 | `batch_starts` | function | `batch_starts(marks, domains, since, backfill)` | Returns the start time of each batch: the least far any of its domains has been read. A domain without a mark uses `since`, or `backfill` once other marks exist. |
| 347 | `move_marks` | function | `move_marks(marks, domains, parts, now=None, floor=None)` | Returns the new per-domain marks after a run, moving a batch forward only as far as it was safely read and never backwards. Domains no longer watched are dropped. |
| 378 | `resume_point` | function | `resume_point(since, parts, total, now=None)` | Works out from the results of a run the shared start time, whether all was read, the batch to begin with next time and the joined error text. |
| 393 | `resume_point.newest` | function | `newest = lambda p` | Returns the newest upload time among a part's records, or 0 when it has none. |
| 410 | `alert_row` | function | `alert_row(row)` | Turns a stored credential row into an alert event with rule name, severity, MITRE techniques, client and a summary that says what to do. |
| 420 | `main` | function | `main()` | Defines the `aethhudson` search command and hands control to Splunk's command protocol. |
| 424 | `main.AethHudson` | class | `AethHudson(GeneratingCommand)` | The `aethhudson` search command with the actions pull (fetch new records), test (one request, nothing stored) and tickets (escalate new alerts). |
| 427 | `main.AethHudson.generate` | method | `generate(self)` | Reads settings and key, then runs the action. A pull stores new credentials in the KV collection `aeth_hudson`, yields one alert row for each and saves the marks; it ends when the clients cannot be read. Tickets starts `aethticket` for up to ten new alerts. |
| 481 | `main.AethHudson.generate.save` | function | `save(doc)` | Writes the Hudson Rock settings and progress to the `hudson` record in `aeth_settings`, and inserts it only when there is none (404). Raises `HudsonError` when the write fails. |
| 492 | `main.AethHudson.generate.note` | function | `note(doc)` | Saves the state of a run that has failed already; when that fails too it only logs it, so that the first error is the one shown. |
| 521 | `main.AethHudson.generate.find` | function | `find = lambda key` | Reads one stored credential from `aeth_hudson` by its key; None only when it is not there. |


### aeternae_threat_hunting/bin/aeth_mine.py

*The aethmine command: keeps only the rows whose alert the searching user may see, for audit and evidence searches.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 38 | `wanted` | function | `wanted(text)` | Returns the alert fields to copy onto each row: `client_id` and `client` always, then the valid names from the command's `fields` option. |
| 47 | `narrow` | function | `narrow(records, alerts, sc, fields)` | Yields the rows whose alert the caller may see, with the wanted alert fields added. A caller who works every client also keeps rows of alerts that are no longer in the queue. |
| 65 | `main` | function | `main()` | Defines the `aethmine` search command and hands control to Splunk's command protocol. |
| 71 | `main.AethMine` | class | `AethMine(StreamingCommand)` | The `aethmine` streaming command, which drops rows of alerts the caller may not see. Its `fields` option names more alert fields to add. |
| 75 | `main.AethMine._load` | method | `_load(self)` | Finds out through the gate, or directly, which clients the caller works for, and loads the alerts they may see into memory. When the store still does not answer after 50 seconds, the search ends with that sentence. |
| 82 | `main.AethMine.stream` | method | `stream(self, records)` | Loads the caller's alerts on the first call, then passes each record through `narrow`. |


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
| 132 | `Splunk` | class | `Splunk(object)` | A small client for this machine's splunkd, never through a proxy: reads and writes records in `aeth_settings` and reads the Okta token. |
| 133 | `Splunk.__init__` | method | `__init__(self, session_key, uri=None)` | Keeps the session key and the splunkd address. Raises ValueError unless the address is this machine over https. |
| 144 | `Splunk.call` | method | `call(self, method, path, body=None)` | Sends one REST request in the app's context. Returns status and body; an HTTP error gives its code, a failed connection gives 0 and the error's type name. |
| 156 | `Splunk.setting` | method | `setting(self, key)` | Reads one record of `aeth_settings` by key. Returns an empty dict when there is none (404) and None when it could not be read or is not that record; logs a failed read, except while the KV store is starting. |
| 172 | `Splunk.save` | method | `save(self, key, doc)` | Writes one record to `aeth_settings`, creating it when it does not exist, and logs a write that failed. |
| 180 | `Splunk.token` | method | `token(self)` | Reads the Okta API token from Splunk's password store. Returns an empty string only when none is saved (404) and None when Splunk did not give it. |
| 201 | `say` | function | `say(text)` | Writes one line to stderr, which Splunk puts into splunkd.log. Used for problems that stop the collector, never for secrets. |
| 207 | `write` | function | `write(lines)` | Writes the event lines to stdout as UTF-8, whatever encoding the platform uses. Half a character pair is written as its escape. |
| 215 | `read_session_key` | function | `read_session_key(line)` | Returns the session key from the line Splunk hands the script on stdin, and decodes the `sessionKey=` form some versions use. |
| 223 | `main` | function | `main()` | Runs one collection: does nothing when Okta is not set up or its settings, token or stopping place cannot be read. Otherwise prints new events as lines, saves where it stopped in `okta_state` and the outcome in `okta_status`. |


### aeternae_threat_hunting/bin/aeth_optimize.py

*The aethoptimize command behind the Optimizer page: measures what floods Splunk, applies a fix and undoes it.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 130 | `never_filter` | function | `never_filter(name)` | Tells whether a program name must never be filtered, also an interpreter under a name with its version, such as `python3.13`. |
| 134 | `interpreter` | function | `interpreter(name)` | Tells whether a program name is an interpreter, also under a name with its version. |
| 147 | `OptError` | class | `OptError(Exception)` | Is raised when the Optimizer cannot do what was asked. Its text is a sentence that is safe to show on the page. |
| 151 | `NoStore` | class | `NoStore(OptError)` | Is raised when a collection of the Optimizer does not exist yet: nothing was ever stored in it. |
| 160 | `nice` | function | `nice(n)` | Formats a count for a person: three significant digits from 1,000 up, a whole number below that, with thousands separators. |
| 169 | `mb` | function | `mb(x)` | Formats a size given in MB as MB or GB, with fewer decimals for larger values. |
| 174 | `exact` | function | `exact(n)` | Formats a counted number with thousands separators and without rounding it to three digits. |
| 179 | `spent` | function | `spent(seconds)` | Formats a length of time in seconds, minutes or hours, whichever a person would use. |
| 185 | `times_hour` | function | `times_hour(n)` | Says how often something happens in an hour: a rounded number of times, or `about once an hour` for low rates. |
| 189 | `base` | function | `base(path)` | Returns the last part of a Windows or Unix path, which is the file name. |
| 193 | `stem` | function | `stem(path)` | Returns the program name of a path in lower case, without the folder and without `.exe`. |
| 197 | `short_id` | function | `short_id(*parts)` | Returns the first ten hex digits of a SHA-256 hash over the lower-cased parts, used to build stable finding ids. |
| 201 | `safe_id` | function | `safe_id(text)` | Turns a text into a valid part of an id by replacing other characters with _. A text that had to be changed also gets a hash, so two texts never share an id. |
| 207 | `names` | function | `names(items, limit=3)` | Joins a list of computer names into one text; with more than three it gives the count, the first three and how many more there are. |
| 212 | `and_list` | function | `and_list(items)` | Joins items into a phrase with commas and `and` before the last one; no items give empty text. |
| 223 | `parse_event` | function | `parse_event(raw)` | Parses one Windows event, XML or classic text, into log, event id, program, parent, command lines, file and process ids. Returns an empty dict for anything else. |
| 242 | `parse_event.get` | function | `get = lambda *ks` | Returns the first filled value among several field names of the event, or empty text. |
| 259 | `matches` | function | `matches(rule, raw)` | Tells whether Splunk would drop an event for a given blacklist value, by running the value's own regular expressions over the event text. |
| 285 | `esc` | function | `esc(text)` | Escapes a text so that it stands for itself in a regular expression of Python and Splunk, with a double quote written as a hex code. |
| 290 | `homes_rx` | function | `homes_rx(homes)` | Builds the part of a regular expression that matches any of the given Splunk folders. |
| 294 | `any_of` | function | `any_of(items)` | Builds the part of a regular expression that matches one of several exact texts. |
| 305 | `_tag` | function | `_tag(name, value)` | Builds the regular expression for one named data field with a given value in an XML Windows event. |
| 309 | `_splunkd_command` | function | `_splunkd_command(words, quote_rx)` | Builds the regular expression for a command line that is `splunkd`, in any folder, followed by one of the given words. |
| 314 | `self_filter` | function | `self_filter(topic, log, xml, homes, db='')` | Builds the blacklist value that leaves out Splunk's own programs of one topic in the Sysmon or Security log. Returns None when no safe filter exists for that log format. |
| 338 | `_plain` | function | `_plain(text, limit=400)` | Tells whether a value may be written into a filter as it is: not empty, printable ASCII and at most 400 characters. |
| 343 | `program_filter` | function | `program_filter(ev, same_parent_cmd=False)` | Builds the blacklist value for one exact program with its exact parent and command line. Returns None when a value is not plain text or the log format does not allow it. |
| 358 | `file_filter` | function | `file_filter(ev)` | Builds the blacklist value for one exact file written by one exact program in Sysmon's XML log, or returns None when that cannot be done safely. |
| 365 | `filterable` | function | `filterable(ev, commands)` | Decides whether a filter may be offered for repeated program starts and, if not, returns the reason. Refuses risky programs and parents, changing command lines, encoded text and other computers. |
| 390 | `_wild` | function | `_wild(pattern, value)` | Tells whether a value fits a search pattern in which `*` is a wildcard, without regard to case and across the whole value. |
| 395 | `may_match` | function | `may_match(expr, facts)` | Works out whether a search expression can find events with known index, sourcetype, source and event code. Returns True, False, or None when it depends on something unknown. |
| 415 | `may_match.peek` | function | `peek()` | Returns the kind of the next token of the search expression without using it, or None at the end. |
| 418 | `may_match.one` | function | `one()` | Reads one term, a bracketed group or a NOT from the expression and returns True, False or None for unknown. |
| 431 | `may_match.either` | function | `either()` | Reads terms joined by OR and returns True when one is true, None when one is unknown, and False otherwise. |
| 440 | `may_match.terms` | function | `terms()` | Reads terms joined by AND up to a closing bracket or the end; one false term makes the whole false. |
| 457 | `conf_stanzas` | function | `conf_stanzas(text, key)` | Reads the text of a .conf file and returns the value of one key for each stanza, with continued lines joined. |
| 470 | `base_searches` | function | `base_searches(query)` | Returns the parts of a search that fetch events: the text before the first pipe, the same of each subsearch, and the `where` clause of `tstats`. |
| 489 | `Readers` | class | `Readers(object)` | Knows what the app reads: the live detections by their log macro, and the searches of hunts and dashboards. Answers whether anything needs a given log. |
| 492 | `Readers.__init__` | method | `__init__(self, macros, rules, searches)` | Stores the macros, counts the detections by macro and event ids, and keeps only those searches that name a specific log. |
| 501 | `Readers.expand` | method | `expand(self, text, depth=0)` | Replaces the macros in a search by their definitions, up to seven levels deep; unknown macros and macros with arguments become a space. |
| 502 | `Readers.expand.put` | function | `put(m)` | Returns the bracketed definition for one macro found in the text, up to its first pipe, or a space when it cannot be expanded. |
| 510 | `Readers.reads` | method | `reads(self, text, about)` | Tells whether a search could find events of a log described by index, sourcetype, source and event code. Counts an unknown answer as yes and keeps answers in a cache. |
| 516 | `Readers.specific` | method | `specific(self, text)` | Tells whether a search names a certain log, by testing that it would not find a made-up index and sourcetype. |
| 521 | `Readers.detections` | method | `detections(self, about)` | Counts the live detections that read a log and, when an event code is given, only those that can want that code. |
| 529 | `Readers.anybody` | method | `anybody(self, about)` | Tells whether any live detection, hunt or dashboard of the app reads a log. |
| 533 | `load_readers` | function | `load_readers(app_dir=None, off=(), packs=())` | Builds the `Readers` object from the app's own macros, saved searches, dashboards and detection catalogue, plus the rules of installed packs. Leaves out rules that are switched off for everybody. |
| 538 | `load_readers.text` | function | `text(*parts)` | Reads a file of the app folder as text and returns empty text when it cannot be opened. |
| 579 | `windows` | function | `windows(now, span_h, rate, count=WINDOWS)` | Plans the sample for one log: twelve short time windows spread over the span, short enough for about 600 events each. Returns them with the thinning factor for very busy logs. |
| 590 | `quoted` | function | `quoted(value)` | Puts a value in double quotes for a search and escapes the backslashes and quotes in it. |
| 594 | `sample_search` | function | `sample_search(chan, wins, k)` | Builds one search that fetches all events of a log in all sample windows, each window as its own branch, thinned when the log is very busy. |
| 604 | `chan_key` | function | `chan_key(chan)` | Returns the key of a log in the measurement, made of its index, sourcetype and source. |
| 608 | `add_samples` | function | `add_samples(m, chan, rows, wins, k, extra_from=None)` | Parses the sampled rows of one log, adds them to the measurement, and works out how many events and bytes a day each sampled event stands for. |
| 627 | `estimate` | function | `estimate(m, events)` | Returns the events and bytes a day that a set of sampled events stands for. |
| 637 | `since` | function | `since(m, rules, tag, at)` | Measures what still comes in of something a change was to stop, from sample windows after the change and this server's own logs only. Returns None when there is no such window yet. |
| 658 | `tag_inputs` | function | `tag_inputs(samples, scripts)` | Marks each sampled program start that comes from an app's input, by its script path, and every program that this one starts in turn, joined by process id. |
| 678 | `finding` | function | `finding(fid, kind, title, **kw)` | Creates a finding with its id, kind and title and default values for every other field, overwritten by the given ones. |
| 685 | `facts` | function | `facts(chan, eid=None)` | Returns what is known of a log for `may_match`: index, sourcetype as searches see it, source and event code. |
| 689 | `starts` | function | `starts(m, events)` | Estimates the program starts an hour in a set of events. When both Sysmon and the Security log record them, it takes the higher count per computer. |
| 699 | `fill` | function | `fill(m, f, events)` | Fills a finding with the numbers from its sampled events: events and MB a day, share of all logs, program starts an hour, and how many detections read them. |
| 710 | `is_true` | function | `is_true(v)` | Tells whether a Splunk setting means yes: 1, true, t, yes or on. |
| 714 | `event_input` | function | `event_input(m, ev)` | Returns the event log input of this Splunk server that collects an event's log, or None when another computer or a forwarder sent it. |
| 721 | `free_slot` | function | `free_slot(content, taken=())` | Returns the first empty blacklist place of an event log input that is not taken in this run, or None when all ten are used. |
| 726 | `filter_fix` | function | `filter_fix(m, wants, safe)` | Builds the fix that writes blacklist values into free places of the inputs. Returns the fix, or None, together with the reason why something cannot be written. |
| 749 | `forwarder_lines` | function | `forwarder_lines(wants)` | Builds the `inputs.conf` lines with the blacklist values for logs that a forwarder sends, grouped by event log and numbered. |
| 763 | `wrote` | function | `wrote(logs)` | Says in words which log records what, for example that Sysmon writes down libraries loaded and Windows writes down program starts. |
| 772 | `self_noise` | function | `self_noise(m)` | Finds the events that Splunk's own programs cause in the Sysmon and Security logs. Gives one finding per topic, with a safe filter for this server or lines for the forwarders. |
| 810 | `runs_hour` | function | `runs_hour(interval)` | Works out how often an input runs in an hour from its interval, given in seconds or as a cron line. Returns 0 when it cannot be read. |
| 819 | `runs_hour.count` | function | `count(field, size)` | Counts how many values one cron field allows out of its range, with lists, ranges and steps. |
| 838 | `program_inputs` | function | `program_inputs(inputs)` | Lists the inputs that start a script of an app, with stanza, app, script name, runs an hour and whether they are on. |
| 853 | `busy_input` | function | `busy_input(m)` | Finds apps whose inputs start programs more than 60 times an hour. Offers to switch the inputs off only for known apps that nobody uses, and offers nothing when their use could not be read. |
| 896 | `fold` | function | `fold(cmd)` | Returns a command line in lower case with every number replaced by N, so runs that differ only in numbers count as one. |
| 901 | `script_in` | function | `script_in(cmd)` | Returns the name of the first script file in a command line, such as a .ps1 or .bat file, or empty text. |
| 906 | `taken_by` | function | `taken_by(findings)` | Returns the identities of all sampled events that the given findings already cover, so later findings do not count them again. |
| 910 | `repeat_program` | function | `repeat_program(m, before)` | Finds programs that one parent starts more than 300 times an hour and that fill 2% of a log. Offers an exact filter when that is safe and says why when it is not; returns at most eight findings. |
| 959 | `repeat_event` | function | `repeat_event(m, before)` | Finds single files that are written over and over, and kinds of events of one program that make up a large part of the logs. Returns at most eight findings, some with an exact filter. |
| 1010 | `idle_log` | function | `idle_log(m)` | Finds sourcetypes that make 1% or more of the day's logs and that no live detection, hunt or dashboard of this app reads. |
| 1025 | `pack_log` | function | `pack_log(search)` | Returns the log that a detection pack reads, taken from the name of its saved search, or empty text for any other search. |
| 1031 | `pack_macro` | function | `pack_macro(log)` | Returns the name of the macro that stands for a detection pack's log, with another prefix for logs of the ESCU packs. |
| 1035 | `pack_times` | function | `pack_times(m)` | Adds up the search seconds a day that the detection packs spend on each log. |
| 1044 | `search_load` | function | `search_load(m, before)` | Builds one finding when scheduled searches fill their places, are skipped, or take longer than half of their interval. Names the logs on which most of the time is spent. |
| 1076 | `search_cost` | function | `search_cost(m, findings)` | Adds to each finding the search time a day that the detection packs spend on its events, by their share of what the packs read. |
| 1096 | `alert_flood` | function | `alert_flood(m)` | Finds detections with ten or more alerts in 24 hours, or with at least five that are 30% of all. Links each to the Tuning page and returns at most ten. |
| 1118 | `licence` | function | `licence(m)` | Builds a finding when the day is on course to use more than 70% of the Splunk licence or when licence warnings are on record. |
| 1130 | `space` | function | `space(m)` | Finds indexes above 90% of their size limit, large test data, and too little free space on the disk that holds the indexes. |
| 1152 | `order` | function | `order(f)` | Returns the sort key of a finding: most MB a day first, then program starts, then alerts, then the id. |
| 1156 | `find_all` | function | `find_all(m)` | Runs all finding functions over a measurement and returns the findings, biggest first, plus the MB a day that the available fixes would save together. |
| 1175 | `num` | function | `num(v, default=0.0)` | Reads a value as a decimal number and returns the default when it is missing or not a number. |
| 1182 | `search_rows` | function | `search_rows(doc)` | Returns the rows of a search's answer. Raises `OptError` when the search failed without real rows or fatally, or when the answer holds no list of results, so that a failed search is not measured as nothing. |
| 1196 | `Splunk` | class | `Splunk(object)` | Wraps everything the Optimizer asks of Splunk: searches, server facts, inputs, indexes, licence, alerts and its own KV store. The tests replace it with a stand-in. |
| 1199 | `Splunk.__init__` | method | `__init__(self, service)` | Stores the Splunk service object of the running command. |
| 1202 | `Splunk.get` | method | `get(self, path, **kw)` | Sends a GET to a Splunk REST path and returns the parsed JSON answer. |
| 1205 | `Splunk.entries` | method | `entries(self, path, **kw)` | Returns all entries of a Splunk REST listing, without a limit on their number. Raises `OptError` when the answer is not a list of entries. |
| 1212 | `Splunk.search` | method | `search(self, spl, earliest, latest, count=0, max_time=SEARCH_SECONDS)` | Runs a search in this app and waits for its rows. Takes the time range and a time limit, 50 seconds unless another is given; a failed search raises `OptError`. |
| 1217 | `Splunk.server` | method | `server(self)` | Returns facts about the Splunk server: name, the host names its own logs carry, home and database folders, operating system, cores and the minimum free disk space. |
| 1224 | `Splunk.licence` | method | `licence(self)` | Returns the licence volume used today and the daily quota, read with the `aeth_data` module. |
| 1228 | `Splunk.warnings` | method | `warnings(self)` | Counts the licence messages of Splunk that are warnings or errors. |
| 1231 | `Splunk.slots` | method | `slots(self, cores)` | Returns how many scheduled searches may run at the same time, from Splunk's own status or else from the default formula with the number of cores. |
| 1241 | `Splunk.inputs` | method | `inputs(self)` | Returns every input stanza of this Splunk with its app and settings. |
| 1244 | `Splunk._input` | method | `_input(self, app, stanza)` | Builds the encoded REST path of one input stanza in one app. |
| 1248 | `Splunk.read_input` | method | `read_input(self, app, stanza)` | Returns the present settings of one input stanza, or an empty dict when there is none. |
| 1251 | `Splunk.write_input` | method | `write_input(self, app, stanza, key, value)` | Writes one setting of an input stanza in an app's configuration. |
| 1254 | `Splunk.reload` | method | `reload(self, kind)` | Makes Splunk read its inputs again: the Windows event log inputs after a filter change, or the scripted and modular inputs after one was switched. |
| 1258 | `Splunk.indexes` | method | `indexes(self)` | Returns the name, size, size limit and event count of every index that is not disabled. |
| 1266 | `Splunk.disk` | method | `disk(self, path)` | Returns the free and total bytes of the disk that holds a path, or an empty dict when that cannot be read. |
| 1273 | `Splunk.app_records` | method | `app_records(self, app, collection)` | Tells whether a KV collection of another app holds a record. A collection that does not exist holds none; returns None when it cannot be read. |
| 1281 | `Splunk.readers` | method | `readers(self)` | Builds the `Readers` object from the app's files, without the rules that are switched off for everybody and with the live rules of installed packs. Raises when one of these lists cannot be read. |
| 1283 | `Splunk.readers.records` | function | `records(*what)` | Reads one of the two lists for `readers`; an empty list only when its collection does not exist yet. |
| 1293 | `Splunk.renames` | method | `renames(self)` | Reads from the app's `props` settings which stored sourcetypes searches see under another name. |
| 1303 | `Splunk._data` | method | `_data(self, name=COLL)` | Returns the data object of a KV collection. Raises `NoStore`, which asks for a restart, when the collection does not exist yet. |
| 1309 | `Splunk._all` | method | `_all(self, name, query, fields=None)` | Returns all records of a KV collection that match a query, read in pages of 1,000. Raises `OptError` when a page is not a list of records. |
| 1319 | `Splunk.alerts` | method | `alerts(self, at)` | Returns the alerts created since a given time, with the few fields that the Optimizer needs. |
| 1322 | `Splunk.open_alert` | method | `open_alert(self, doc)` | Inserts one alert into the `aeth_alerts` collection, so it shows in the triage queue. |
| 1325 | `Splunk.load` | method | `load(self, key)` | Returns a stored value of the Optimizer by its key, or None when there is none. Raises `OptError` when the store cannot be read or did not give that record. |
| 1339 | `Splunk.save` | method | `save(self, key, kind, value, at=None)` | Writes a value with its kind and time under a key of the Optimizer's KV collection and inserts the record when it is new. Raises `OptError` when the update fails; an error of the insert is passed on unchanged. |
| 1348 | `Splunk.take` | method | `take(self, key, value)` | Creates a record that must not exist yet, which serves as a lock. Returns True when this process made it and False when another holds it. |
| 1359 | `Splunk.drop` | method | `drop(self, key)` | Deletes a record of the Optimizer's store by its key and ignores any failure. |
| 1365 | `Splunk.changes` | method | `changes(self)` | Returns all changes the Optimizer has on record, or an empty list when its collection does not exist yet. |
| 1371 | `Splunk.audit` | method | `audit(self, event)` | Writes an audit event about the Optimizer through `aeth_access.audit`. |
| 1377 | `schedule_rows` | function | `schedule_rows(rows, span_h, slots)` | Turns rows of the scheduler's log into numbers: runs, skipped runs and seconds a day, searches at a time on average and at most, and a list per search. |
| 1403 | `volumes` | function | `volumes(counts, usage, span_h)` | Combines event counts and licence usage into events and bytes a day per index and sourcetype, biggest first. Also returns whether any size was known. |
| 1421 | `day_gone` | function | `day_gone(now)` | Returns how much of the local day has passed, as a number from 0 to 1. |
| 1427 | `app_use` | function | `app_use(sp, app, now)` | Checks whether somebody uses one of the known Splunk apps: a record in its store or its page opened in the last 30 days. Returns the answer and a sentence about it, or None when its store or Splunk's log could not be read. |
| 1444 | `measure` | function | `measure(sp, span_h=24, now=None, clock=time.time, changes=())` | Measures everything the findings need: volumes, sampled Windows logs, inputs, search load, licence, alerts, indexes and disk. Parts that fail stay empty and are listed as problems; changes nothing. |
| 1451 | `measure.part` | function | `part(what, fn, default=None)` | Runs one part of the measurement and returns its result, or the default when it fails or the check has already taken 150 seconds. Notes each problem. |
| 1531 | `settings` | function | `settings(sp)` | Returns the Optimizer's stored mode, `tell` when none is valid, and the findings that are ignored. |
| 1536 | `in_force` | function | `in_force(changes)` | Returns the changes that were neither undone nor failed, by the id of their finding. |
| 1541 | `held` | function | `held(sp)` | Returns who is running a check now and since when, or None when no check has begun in the last ten minutes. |
| 1547 | `report` | function | `report(sp, can_change=True, message='')` | Puts together what every action answers and the page shows: state, findings with their status, changes, savings and a message. |
| 1565 | `state_of` | function | `state_of(m, by)` | Builds the stored summary of a check: volumes, licence, search load, alerts, the twelve biggest sources and the problems. |
| 1578 | `merge` | function | `merge(new, old, active, now)` | Combines the new findings with the stored ones: keeps when each was first seen, keeps the old numbers of fixed ones, and marks those that are no longer found as gone. |
| 1595 | `same` | function | `same(have, want, key='')` | Tells whether a setting has the wanted value; compares `disabled` as yes or no and everything else as trimmed text. |
| 1601 | `review` | function | `review(sp, m, changes, now)` | Compares the changes in force with the real settings. Marks one as undone when somebody removed it, and saves for the others what was measured since. |
| 1620 | `check` | function | `check(sp, by, span_h=24, now=None, log=lambda text: None)` | Runs one full check under a lock: measures, finds, reviews earlier changes and stores the result. Raises `OptError` when another check is running, or when the log volume or what the app reads could not be found out. |
| 1654 | `shown` | function | `shown(w, value)` | Describes one setting for a person: an input is on or off, or a filter place is set or empty. |
| 1660 | `restore` | function | `restore(w)` | Returns the old value of a changed setting in the form in which it is written back; an input without an earlier setting counts as on. |
| 1665 | `apply` | function | `apply(sp, fid, by, auto=False, now=None, log=lambda text: None)` | Carries out the fix of one finding: stores the old values, writes the settings, reloads the inputs and checks the result. Puts everything back and raises `OptError` when a step fails; writes an audit event. |
| 1725 | `changed_by` | function | `changed_by(sp, stanza, at, now)` | Looks up in Splunk's own access log who wrote to an input after a change; returns the user name or `Somebody`. |
| 1735 | `undo` | function | `undo(sp, cid, by, now=None, log=lambda text: None)` | Takes one change back by writing the old values, but leaves a setting alone that somebody has changed since. Writes an audit event; raises `OptError` when something was left or not taken. |
| 1767 | `set_ignored` | function | `set_ignored(sp, fid, on, by)` | Adds a finding to the ignored ones or takes it off that list, saves the settings and returns a sentence for the page. |
| 1779 | `set_mode` | function | `set_mode(sp, value, by, log=lambda text: None)` | Saves the Optimizer's mode (off, tell or fix), writes an audit event and returns a sentence that explains the mode. Raises `OptError` for any other value. |
| 1790 | `fix_safe` | function | `fix_safe(sp, by, log=lambda text: None)` | In mode `fix`, applies every open fix that is marked safe, was never applied before and is not ignored. Returns the titles of the findings it fixed. |
| 1808 | `usual` | function | `usual(hours, hour)` | Returns how many events a source normally sends in an hour, from its last three days and the same hour of each day. Gives None with less than a day of history. |
| 1818 | `flood_alert` | function | `flood_alert(now, sourcetype, host, title, text)` | Builds the low-severity alert about a noisy source, with a dedupe key that allows one alert per source and day. |
| 1820 | `flood_alert.bar` | function | `bar = lambda s` | Replaces the separator bar in a part of the dedupe key by an underscore. |
| 1828 | `read_twice` | function | `read_twice(src, late)` | Finds logs that Splunk has read a second time, by past hours that came in again about as full as before. Returns events, source key and number of hours. |
| 1842 | `watch` | function | `watch(sp, now=None, log=lambda text: None)` | Takes the hourly look: compares each source with its usual hour, finds logs read twice and a licence running out, and opens at most three alerts a day. Applies safe fixes in mode `fix`. |
| 1912 | `run` | function | `run(sp, action, who, fid='', value='', span=24, log=lambda text: None)` | Carries out one call of the command after checking the caller's rights: everybody in a SOC role may read, only an admin may do more. Returns the report or raises `OptError`. |
| 1939 | `main` | function | `main()` | Defines the `aethoptimize` search command and hands it to Splunk's search command library to run. |
| 1943 | `main.AethOptimize` | class | `AethOptimize(GeneratingCommand)` | Is the generating search command `aethoptimize`, with the options `action`, `id`, `value` and `span`. The Optimizer page and its scheduled searches run it. |
| 1949 | `main.AethOptimize.generate` | method | `generate(self)` | Works out the caller's rights, runs the action and yields one row with the report as JSON or an error sentence. When the caller's scope could not be read it says that, not that the page is not for them. |


### aeternae_threat_hunting/bin/aeth_osint.py

*Modular input that downloads public threat lists and IP-to-network data into lookups used for enrichment.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 65 | `lookups_dir` | function | `lookups_dir()` | Returns the path of the app's `lookups` folder, from SPLUNK_HOME or, without it, from the place of this script. |
| 76 | `ensure_tables` | function | `ensure_tables()` | Makes each of the three lookup files of the list input that is not there yet, with its column names and no rows, and returns the names it made. A file that is there is never touched, so a table another run has just written is not replaced by an empty one. |
| 97 | `NoRedirect` | class | `NoRedirect(HTTPRedirectHandler)` | A URL handler that refuses redirects, so a threat list is only ever taken from the address written in the code. |
| 98 | `NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Raises HTTPError with the text "Redirect refused" instead of following the redirect. |
| 102 | `fetch` | function | `fetch(url, limit=64 * 1024 * 1024)` | Downloads one list over https and returns its bytes. Raises ValueError for another scheme or for more than `limit` bytes (64 MB). |
| 112 | `networks` | function | `networks(name, body)` | Reads a downloaded list, plain text or one JSON object per line, into pairs of network and note. Skips comments, malformed lines and private, loopback, reserved or multicast ranges. |
| 144 | `write_csv` | function | `write_csv(path, header, rows)` | Writes a header and rows to a temporary file and swaps it into place. Tries for up to 20 seconds, because on Windows another process can hold the file open. |
| 160 | `FileLock` | class | `FileLock(object)` | A lock shared between processes, made with an exclusive lock file, because the inputs of several lists run at the same time. |
| 163 | `FileLock.__init__` | method | `__init__(self, path, timeout=120)` | Keeps the lock file's path and how many seconds to wait for it. |
| 166 | `FileLock.__enter__` | method | `__enter__(self)` | Creates the lock file and waits while another process holds it. Removes a lock older than five minutes; raises RuntimeError when the wait runs out. |
| 183 | `FileLock.__exit__` | method | `__exit__(self, *exc)` | Removes the lock file, and ignores one that is already gone. |
| 190 | `rebuild_combined` | function | `rebuild_combined()` | Takes the lock and rebuilds the combined IP lookup from the cache files. Returns the number of rows. |
| 196 | `_rebuild_combined` | function | `_rebuild_combined(d)` | Joins the cache files of all IP lists into `aeth_osint_ip.csv` with list name, category, note and time. Leaves out the ASN table and returns the row count. |
| 209 | `UnrecognisedAnswer` | class | `UnrecognisedAnswer(ValueError)` | Error raised when a download holds no usable entry and does not look like a genuinely empty list, so the last good copy is kept. |
| 213 | `run_list` | function | `run_list(name)` | Downloads one list and writes its lookup files: the two ASN tables for `iptoasn`, otherwise the list's cache file and the combined IP lookup. Returns the row count; raises on an answer that looks wrong or cut off. |
| 220 | `run_list.asn_lines` | function | `asn_lines()` | Unpacks the ASN download and yields it line by line. Raises ValueError when a line, the total size or the number of lines is over its limit. |
| 267 | `emit` | function | `emit(out, data, stanza)` | Writes the status record of one run as an `aeth:osint` event to the modular input's output stream. |
| 283 | `index_open` | function | `index_open(opener, uri, key, index, timeout)` | Asks splunkd with one GET whether it lists the index and says that it is not disabled. An answer that is not 200, is too long, is not JSON or names another index is "no". An index of a new app that Splunk has not made yet is listed as disabled, which is the answer during a first install. |
| 306 | `settle` | function | `settle()` | Waits `INDEX_SETTLE` seconds: the pause after an index that was not open at the first look. |
| 310 | `wait_for_index` | function | `wait_for_index(doc, index)` | Waits until splunkd says that an index is open, for `INDEX_WAIT` seconds at most, and returns whether it did. Asks only the address and with the session that Splunk handed this run, and only when that address is https on this machine with a port and nothing else in it. The asking runs in a thread of its own, so that an answer that never ends cannot hold the input. Pauses once more (`settle`) when the index was not open at the first look. After a first install Splunk runs the input before it has made the app's indexes, and a status written then is dropped. |
| 332 | `wait_for_index.look` | function | `look()` | The thread that asks: calls `index_open` every `INDEX_POLL` seconds until the index is open, the caller has left or the time is up. A refusal (401, 403) ends it at once; any other fault counts as "not yet". Never goes through a proxy and follows no redirect; logs nothing. |
| 374 | `main` | function | `main()` | Entry point of the modular input. Prints the scheme or runs the list of every configured stanza, and writes one status event for each, also when it failed. Before any list is asked for it makes the lookup files that are missing (`ensure_tables`), so that they are there also when no list can be reached. Before the status of a list is written it waits until Splunk says that the index of the stanza is open (`wait_for_index`), once for each index; when Splunk does not say so, the status is written all the same and one line for `splunkd.log` says that it may be dropped. An index named `default`, or none, is not asked for. |


### aeternae_threat_hunting/bin/aeth_q.py

*The aethq command: reads a queue collection narrowed to the clients of the user who runs the search.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 42 | `lookup_fields` | function | `lookup_fields(collection, path=None)` | Reads the `fields_list` of the lookup named like the collection from `default/transforms.conf`. Returns an empty list when there is none. |
| 54 | `visible` | function | `visible(collection, sc)` | Returns the test a record must pass for this caller: everything, nothing, records of their clients, or suppressions and tuning that apply to their clients. |
| 65 | `read` | function | `read(data, keep)` | Reads a KV collection page by page and returns the records that pass the `keep` test, each record once. Raises when a page is not a list of records. |
| 77 | `load` | function | `load(service, collection, sleep=time.sleep)` | Returns the caller's scope and the rows of a queue collection they may see. While the store does not answer it asks ten times, five seconds apart, and then raises `AccessError` with a sentence that says so. |
| 100 | `shaped` | function | `shaped(rows, fields)` | Turns records into result rows that all have the same columns. Lists and objects become JSON text and missing values become empty strings. |
| 102 | `shaped.cell` | function | `cell = lambda v` | Returns one value as a table cell: an empty string for None, JSON text for a list or object, otherwise the value itself. |
| 106 | `main` | function | `main()` | Defines the `aethq` search command and hands control to Splunk's command protocol. |
| 110 | `main.AethQ` | class | `AethQ(GeneratingCommand)` | The `aethq` search command, which reads one of five queue collections as the person running the search may see it. Its option names the collection. |
| 113 | `main.AethQ.generate` | method | `generate(self)` | Reads the collection through `load` and yields the rows the caller may see; none for a caller who works no client. When the store does not answer, the search ends with a sentence that says so, not with an empty table. |


### aeternae_threat_hunting/bin/aeth_queue.py

*Alert action aeth_queue: turns detection results into alerts, evidence and audit events per entity and client. Holds the rows of a run that cannot file and files them later.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 69 | `log` | function | `log(msg, level='INFO')` | Writes one message to stderr with its level (INFO, WARN or ERROR) and the prefix `aeth_queue:`, which Splunk puts in its alert-action log. |
| 73 | `oneline` | function | `oneline(text)` | Replaces every control character in a text, line breaks and tabs included, by a space, so that a log line or a search stays on one line. |
| 78 | `quoted` | function | `quoted(text)` | Escapes a value for use between double quotes in a search, on one line. |
| 83 | `new_id` | function | `new_id(prefix)` | Returns a new id made of the prefix, today's UTC date and eight random hex digits. |
| 91 | `in_time` | function | `in_time(answer, limit)` | Reads an HTTP answer piece by piece and gives up with `OSError` once the given time has passed, so that an answer that comes drop by drop has an end. Raises `IncompleteRead` when it is shorter than announced. Headers are not covered. |
| 110 | `Splunkd` | class | `Splunkd(object)` | Is a small client for Splunk's REST API, used by the alert action. Holds the server address and session key, a time after which no request is begun and no answer read on, and a function called before each request; offers calls for KV records, searches and events. |
| 116 | `Splunkd.__init__` | method | `__init__(self, server_uri, session_key)` | Checks and stores the splunkd address and session key. Accepts https to any host and http only to this machine, skips the certificate check for this machine, and raises `ValueError` for any other address. |
| 131 | `Splunkd.__init__.NoRedirect` | class | `NoRedirect(HTTPRedirectHandler)` | Is the URL handler that keeps the opener built at start-up from following redirects with the session key. |
| 132 | `Splunkd.__init__.NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Returns None for a redirect answer, so the opener stored in the object does not follow it. |
| 136 | `Splunkd.call` | method | `call(self, method, path, body=None, ctype='application/json', query=None)` | Sends one HTTP request to splunkd with the session key and a timeout of 30 seconds, or what is left of `limit`. Returns parsed JSON or raw bytes; raises `HTTPError` on a failure status and `OSError` when the time is used up, also in the middle of an answer. |
| 141 | `Splunkd.call.NoRedirect` | class | `NoRedirect(HTTPRedirectHandler)` | Is the URL handler that makes each single request refuse redirects, so the session key goes to splunkd only. |
| 142 | `Splunkd.call.NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Returns None for a redirect answer, so the request ends there and is not sent to the new address. |
| 155 | `Splunkd.kv` | method | `kv(self, collection)` | Returns the REST path of a KV collection of this app. |
| 158 | `Splunkd.find` | method | `find(self, collection, query, limit=1, skip=0, sort='')` | Queries a KV collection with a limit and an optional skip and sort order, and returns the matching records. |
| 166 | `Splunkd.insert` | method | `insert(self, collection, doc)` | Adds one record to a KV collection and returns splunkd's answer. |
| 169 | `Splunkd.update` | method | `update(self, collection, key, doc)` | Replaces the KV record that is stored under a key with the given document. |
| 172 | `Splunkd.batch_save` | method | `batch_save(self, collection, docs)` | Inserts or replaces many KV records in one request. Each document replaces the whole record under its `_key`; returns the list of saved keys. |
| 177 | `Splunkd.oneshot` | method | `oneshot(self, spl, max_time=10)` | Runs a short search over the last minute in this app, waits for it, and returns at most five result rows. |
| 183 | `Splunkd.events` | method | `events(self, sourcetype, rows, host, index='')` | Writes events to an index through Splunk's simple receiver, 500 per request. An empty index name means the shared `aeth_audit` index. |
| 232 | `passing` | function | `passing(exc)` | Tells whether a failure means "not right now": HTTP 5xx, no answer, or an answer that is not what it should be. A refusal does not. |
| 238 | `refused` | function | `refused(exc)` | Tells whether Splunk refused a request (401 or 403). |
| 242 | `patient` | function | `patient(read, until)` | Runs a read and asks again every few seconds until the given time while the store does not answer. For reads only; raises a refusal at once and the last failure at the end. |
| 259 | `records` | function | `records(read)` | Returns the list of records a read gives; an empty list only when the collection does not exist (404). Any other failure, and an answer that is not a list, is raised. |
| 273 | `scope_of` | function | `scope_of(rec)` | Reads whom a tuning or mute is for. Returns True for every client, a client id for one client (empty text for the default client), and None for a scope it does not understand, which applies to nobody. |
| 291 | `read_all` | function | `read_all(sd, collection, query)` | Returns every matching record of a KV collection. Makes one request for up to 5,000 records and reads page by page only when that answer comes back full. |
| 298 | `load_tunings` | function | `load_tunings(sd, now)` | Reads the active tunings from `aeth_tuning`, leaves out expired ones, and returns them by rule id with parsed conditions and scope. A record that makes no sense is left out alone. Raises when the tunings cannot be read. |
| 329 | `tuned_out` | function | `tuned_out(row, tunings, client_id='')` | Returns the first exclusion for this client whose conditions all match a result row, or None. Values compare without regard to case, `*` is a wildcard, and each line of a field with several values counts. |
| 348 | `suppressed` | function | `suppressed(sd, now)` | Reads the mutes that have not expired from `aeth_suppress` and returns them as a set of rule and entity, with the client id added for a mute that is for one client. Raises when they cannot be read. |
| 368 | `is_muted` | function | `is_muted(muted, rule_id, entity, client_id='')` | Tells whether a rule is muted for an entity of a client, by a mute for all clients or for that client, on that entity or on every entity. |
| 373 | `find_all` | function | `find_all(sd, collection, query=None)` | Reads every matching record of a KV collection in pages of 1,000 sorted by key, without repeats. Raises `ValueError` when an answer is not a list. |
| 388 | `rules_off` | function | `rules_off(sd)` | Reads from `aeth_client_rules` which detections are switched off for which client and returns pairs of client and rule id. Raises when they cannot be read. |
| 404 | `slug` | function | `slug(name, taken=())` | Makes a client id from a client name: lower case, other characters become a dash, at most 40 long. Adds -2, -3 and so on when the id is taken. |
| 420 | `_items` | function | `_items(text)` | Splits a comma-separated list from a client record into lower-case items with all white space removed. |
| 426 | `client_rules` | function | `client_rules(records, both=False)` | Builds the rules that map index, host, sourcetype and server patterns to clients, in the order of the saved search that builds the client map: a client's own evidence index first, then most specific first. A pattern of two clients goes to the lower client id. |
| 456 | `index_name` | function | `index_name(value)` | Returns a client's own evidence index in lower case, or empty text when the field is empty, names the shared index, or is not a valid index name. |
| 463 | `make_clients` | function | `make_clients(rules=(), names=None, default='', disabled=(), evidence=None, changed=False)` | Builds the table that `client_of` needs: ordered rules, names, the default client's name, rules by exact index, wildcard rules, switched-off clients, evidence indexes, and whether the clients were changed since the rows were held. |
| 480 | `map_time` | function | `map_time()` | Returns when Setup last wrote the file of the client map, or None when there is no such file. Raises `OSError` when the system does not say. |
| 489 | `clients_changed` | function | `clients_changed(records, then)` | Tells whether the clients were or may have been changed since a time, by the time of the map file and the times in the client records. What cannot be known counts as changed; a site without clients and without a map file has not changed. |
| 515 | `load_clients` | function | `load_clients(sd, then=0)` | Reads the client registry from `aeth_clients`, or the older list in `aeth_settings`, and returns the table for `client_of`. For held rows (`then`) it also notes whether the clients were changed since. Raises when they cannot be read. |
| 526 | `load_clients.setting` | function | `setting = lambda key` | Reads one record of `aeth_settings` for the client table; an empty dict when there is none. |
| 562 | `_like` | function | `_like(pattern, value)` | Tells whether a value fits a Splunk wildcard pattern in which `*` stands for any run of characters. Keeps split patterns in a cache. |
| 585 | `client_of` | function | `client_of(row, clients)` | Returns the client id and name for a result row: from `aeth_client` when a pack has set it, otherwise by matching index, host, sourcetype and server. Rows that nobody claims go to the default client. |
| 593 | `client_of.val` | function | `val = lambda k` | Returns the first line of a field of the row as trimmed text, or empty text when the row does not have the field. |
| 602 | `client_of.ok` | function | `ok = lambda r` | Tells whether a client rule's four patterns fit the row's index, host, sourcetype and server. |
| 622 | `owner_known` | function | `owner_known(row)` | Tells whether a row has the same client whatever the registry says: it carries a client id in `aeth_client`, or it has no index to match. |
| 624 | `owner_known.val` | function | `val = lambda k` | Returns the first line of a field as text without white space around it. |
| 628 | `governor_limit` | function | `governor_limit(sd)` | Reads the noise governor's limit (alerts per rule and client in 24 hours) from the `queue` setting. Returns 0, which means off, for a missing or unusable value; raises when the setting cannot be read. |
| 641 | `recent_alerts` | function | `recent_alerts(sd, rule_id, client_id, since, limit)` | Counts the alerts a rule has opened for a client since a given time, and stops just above the limit. For the default client it also counts older alerts that carry no client id. Raises when they cannot be read. |
| 644 | `recent_alerts.found` | function | `found(query, most)` | Asks for the alerts that match a query and raises `ValueError` when the answer is not a list of records. |
| 659 | `title_of` | function | `title_of(name, rule)` | Builds an alert title from the client name and the rule name, or returns the rule name alone when there is no client name. |
| 665 | `govern` | function | `govern(sd, rule_id, rule, now, client_id='', client='', limit=0, counts=None, made=0)` | Switches a detection off for one client when it has reached the governor's limit in 24 hours, and opens a low-severity notice alert if none of that client is open. Returns True when the rule is silenced. When the count cannot be read it logs a WARN line and does nothing for that rule in the run. |
| 710 | `govern.notice` | function | `notice = lambda` | Inserts the alert that says a noisy detection was switched off automatically for this client and how to switch it on again. |
| 728 | `open_query` | function | `open_query(keys, since)` | Builds the KV query for open alerts with any of the given dedupe keys that were last seen since a given time. |
| 733 | `key_chunks` | function | `key_chunks(keys, since)` | Splits dedupe keys into groups that each fit one lookup request: at most 200 keys and about 6,000 characters once written in the URL. |
| 737 | `key_chunks.size` | function | `size = lambda obj` | Returns how many characters an object takes as JSON text encoded for a URL. |
| 751 | `open_alerts` | function | `open_alerts(sd, keys, since, owner=None)` | Looks up in bulk which dedupe keys already have an open alert and returns those alerts by key. With `owner` only an alert of the same client counts. Raises when the lookup fails even for a single key, so the action does not create doubles. |
| 758 | `open_alerts.plain` | function | `plain = lambda cid` | Writes a client id the same way, whether the site itself is an empty text, `-` or nothing. |
| 760 | `open_alerts.ask` | function | `ask(part)` | Asks for one group of keys and stores the alerts it finds. Splits the group in two after an HTTP error other than 503, and asks for missing keys one by one when the answer was cut off. |
| 784 | `save_alerts` | function | `save_alerts(sd, docs, fresh, later=None)` | Saves new and updated alerts to `aeth_alerts` in batches, and those a batch did not take one at a time. Gives up on a client after 10 failures in a row. Returns the keys not saved and puts into `later` those the store could not take right now. |
| 796 | `save_alerts.who` | function | `who = lambda doc` | Returns the client id of an alert as text; failures are counted per client. |
| 798 | `save_alerts.one` | function | `one(doc)` | Saves a single alert by insert or update, and tries the other way when the first fails. Counts failures in a row per client and marks the client as given up after 10. |
| 828 | `save_alerts.flush` | function | `flush(part)` | Sends one batch of alerts, checks which keys the KV store confirms, saves the others one at a time and records those that are lost. |
| 863 | `send_events` | function | `send_events(sd, sourcetype, rows, host, failed)` | Writes evidence or audit events to each client's index in batches of 500 and falls back to the shared index when a client's index refuses them. Never raises; returns how many events could not be stored. |
| 894 | `read_results` | function | `read_results(path, broken=None, missing=None)` | Reads the results file, a CSV that may be gzipped, without the `__mv_` columns. A missing file, or a name that ends in `.zst`, gives no rows and its path in `missing`. A damaged one gives the rows before the damage and the error in `broken`, or raises when that is not given. |
| 927 | `believed` | function | `believed(rows, search_name='')` | Takes the columns that say something to the queue (client, title, severity, rule, count and so on) out of a row that is still an event and may have brought them along itself. In the rows of a detection pack that is the count only, because the pack sets the others last. |
| 949 | `first` | function | `first(row, names)` | Returns the first real value among the named fields of a row, one line and at most 256 characters. Skips empty values and placeholders such as `-` or NOT_TRANSLATED. |
| 961 | `public_ip` | function | `public_ip(ip)` | Tells whether a text is a public IP address; anything that is not an address gives False. |
| 973 | `osint_local` | function | `osint_local(sd, ip)` | Looks up a public IP address with the app's local enrichment macro and returns blocklist hits, network and country as short text. Returns empty text for other addresses or when the search fails. |
| 994 | `shortened` | function | `shortened(text, n)` | Cuts a text to n characters and ends it with an ellipsis when something was cut. |
| 999 | `summarise` | function | `summarise(row, limit=6)` | Builds an alert summary from the first six filled fields of a result row, as name=value pairs of at most 600 characters in all. |
| 1005 | `dedupe_key` | function | `dedupe_key(rule_id, client_id, entity)` | Builds the key that ties hits to one alert from the rule id, the client id and the entity. Separator characters inside the parts are escaped, so two different alerts cannot share a key. |
| 1012 | `dedupe_key.bar` | function | `bar = lambda text` | Escapes the separator bar inside one part of the key, and the broken bar that is used as the escape character. |
| 1016 | `row_time` | function | `row_time(row, default=None)` | Returns a result row's `_time` in whole seconds, or the default when it is missing or not a plain number. Never raises. |
| 1028 | `hits_of` | function | `hits_of(rows)` | Adds up how often something happened: a row that sums up several events says so in `aeth_events`, any other row counts as one. A number of ten digits or more counts as a thousand million. |
| 1038 | `number` | function | `number(doc, field, instead=0, damaged=None)` | Returns a whole number from a field of a stored alert, or `instead` when it is empty. A damaged value counts as `damaged` and is logged with the alert's id, so that one bad record does not stop the run. |
| 1052 | `window_of` | function | `window_of(value)` | Reads the dedupe window setting in seconds. Returns 86,400 when it is missing or not a number, and never less than 0. |
| 1064 | `Unread` | class | `Unread(Exception)` | Is raised when a replay of held rows could not read something it needs; carries what it was and the error. |
| 1066 | `Unread.__init__` | method | `__init__(self, what, why)` | Keeps what could not be read and why, and makes the sentence of both. |
| 1071 | `NotNow` | class | `NotNow(Exception)` | Is raised to leave a held file to a later run, because another run has the lock or took the file. |
| 1075 | `options_of` | function | `options_of(cfg, search_name)` | Works out the options of an alert run from its configuration: rule, severity, entity fields, techniques, dedupe window and `max_alerts`. Also returns the `sendalert` command that sends rows with the same options again. |
| 1096 | `may_file` | function | `may_file(sd)` | Asks splunkd who this run works for, within 30 seconds of its own. Returns the user when that is Splunk's system user or a holder of `admin_all_objects`, else an empty string. Only their rows are held, and only they file held rows. |
| 1113 | `hold` | function | `hold(sd, payload, rows, what, exc, owners=None, tried=None)` | Puts the rows of a run into the holding folder, with options and reason but no session key. Returns the file's name, or a sentence that says why the rows are not kept: no room, too many, not a user whose rows are held, or a file that could not be written. Logs each file of `bad/` deleted for room. Never raises. |
| 1141 | `tried_before` | function | `tried_before(doc, mark, sid)` | Tells whether a stored alert already has the hits of the held rows it was tried with, so that a lost answer does not count them twice. |
| 1149 | `alerts_by_key` | function | `alerts_by_key(sd, keys)` | Reads the alerts with these keys, open or closed, in groups, and returns them by key. Raises `ValueError` when an answer is not a list of records. |
| 1161 | `Held` | class | `Held(object)` | Is one held run while it is being filed: the claimed file, what is in it, and what has become of its rows so far: filed, still waiting, set aside, or saved with the events still to write. |
| 1163 | `Held.__init__` | method | `__init__(self, name, path, note)` | Keeps the file's name, path and content, and starts with nothing settled, nothing given up and no events owed. |
| 1172 | `Held.line` | method | `line(self)` | Returns the words for the log that say which rows these are: how many, of which rule and search. |
| 1177 | `Held.waited` | method | `waited(self)` | Returns since when the rows wait, as text in UTC. |
| 1180 | `Held.alive` | method | `alive(self)` | Renews the claim on the file when a third of its time has passed. Called before every request, so that no other run takes the file for left over. |
| 1185 | `Held.write` | method | `write(self)` | Writes the present state of the run into its file. Returns False when the file is not ours any more or the disk did not take it. |
| 1190 | `Held.must_write` | method | `must_write(self)` | Writes the state or stops: when it cannot be written, the file is left for a later run with `NotNow`, because a file that does not know what was saved from it would be filed twice. |
| 1197 | `Held.owners` | method | `owners(self, clients)` | Returns the client id of each held row: as it was found when the rows were held, else worked out once from the registry. The answer goes into the note, so it is not worked out again. |
| 1204 | `Held.unknown` | method | `unknown(self, clients)` | When the clients were changed since, takes out the rows whose client was not found and that do not carry one, puts them into `bad/` in a file of their own and logs `NOTHING FILED:`. Returns False when no row is left; raises `NotNow` when they cannot be set aside. |
| 1235 | `Held.cut` | method | `cut(self, rows, tried)` | Leaves only the given rows, with their clients and the alerts they were tried in, in the held run. |
| 1240 | `Held.saving` | method | `saving(self, tried)` | Notes in the file, right before saving, which alerts the rows go into; stops when that cannot be written. |
| 1245 | `Held.saved` | method | `saved(self, rows, tried, away, own)` | Settles the file after saving: deletes it when every row is in the queue, and sets `owed` when that fails, so that a later run writes the events. Otherwise it keeps the rows that were not saved and puts the file back. |
| 1256 | `Held.back` | method | `back(self, own, some=False)` | Counts one more try and gives the file back behind the others with a `HELD:` line. After `REPLAY_TRIES` failures of its own it goes to `bad`, but not while the file still has rows whose alerts were saved. |
| 1269 | `Held.bad` | method | `bad(self, why, more='')` | Moves the file to the folder `bad`, unless it is there already, and logs `NOTHING FILED:` with the reason, how to send the rows again, and a warning when some of the alerts may be saved. |
| 1277 | `Held.maybe_saved` | method | `maybe_saved(self)` | Returns the warning that some of the alerts may be saved already, when an earlier try is on record and was not settled; else an empty string. |
| 1281 | `Held.all_saved` | method | `all_saved(self, sd, end)` | Asks the store whether every row of the file is in an alert that was saved, so that only the events are missing. Returns False when the store does not say. |
| 1292 | `Held.by_hand` | method | `by_hand(self)` | Returns the sentence that says how to send the rows again by hand, with the `sendalert` command. |
| 1296 | `replay_one` | function | `replay_one(sd, name, end)` | Files one held file: claims, reads and checks it, files its rows and logs what came of it. Gives up damaged files and, unless all their alerts are saved, rows older than `HOLD_DAYS`. Returns whether to go on, whether an error was logged, and `FILED`, `STUCK` or nothing. |
| 1374 | `count_against` | function | `count_against(name)` | Counts one more failure against a held file that is stuck while others are filed. Returns True when that was the last one and the file went to `bad`. A file whose alerts may be saved already is not counted. |
| 1396 | `replay` | function | `replay(sd, end, only)` | Files what waits in the holding folder for about `REPLAY_SECONDS`, the longest untouched file first, and stops when the store is away. Does nothing for a user whose rows are not held. Without the guard it only logs what waits, or goes on where that is allowed. Returns 0 or 2. |
| 1442 | `Fate` | class | `Fate(object)` | Keeps for `main` what became of the rows of a fresh run: whether the payload was a right one, what was read, whether the log has named the rows, whether saving has begun or ended, and how to find their clients and the alerts they were tried in. |
| 1444 | `Fate.__init__` | method | `__init__(self)` | Starts with nothing read, no payload checked, nothing said and nothing saved. |
| 1449 | `Fate.__init__.self.owners` | function | `self.owners = lambda` | Returns None until the clients of the rows are known; `tried` starts as the same function. |
| 1452 | `again_of` | function | `again_of(payload)` | Returns the name and id of the search for a log line, and the `sendalert` that sends its rows again. When the payload names no search and has no options, it is a search that is not known. |
| 1465 | `replays` | function | `replays(payload)` | Tells whether this run is there for the held rows only (`param.replay` = 1). Any payload may be asked, a damaged one too. |
| 1471 | `fair` | function | `fair(payload)` | Checks that the payload is an object with the server's address, a session key and an object of options, and that its results file is text, null or not named. Turns the options into text and returns it. Raises `ValueError` with what is wrong. |
| 1488 | `unread` | function | `unread(payload, why, rows=0)` | Logs `NOTHING FILED:` for rows that are in the results file and cannot be read from it, with the way to send them again; when some rows could be read, it says how many of them are filed. |
| 1495 | `none_found` | function | `none_found(payload, there)` | Decides about a run without rows and returns its exit code. A first result without rows: `NOTHING FILED:` and 2. No results file, and the payload does not say that there was no first result: `RESULTS NOT KNOWN:` and 0. Otherwise the search found nothing: no line, and 0. |
| 1516 | `give_up` | function | `give_up(sd, fate, exc)` | Decides about the rows when a fresh run ends with an error: it holds them and logs `HELD:`, or logs `NOTHING FILED:`, also when the payload or the results could not be read. After the alerts were saved it only says that evidence may be missing. Silent when the rows were already named. |
| 1554 | `main` | function | `main()` | Runs the alert action: checks the payload, then with `replay` only files held rows; otherwise it reads the results, leaves out what events say about themselves (`believed`), files them through `file_rows` and, when all alerts were saved, files what waits. A run without rows goes to `none_found`. On an error it calls `give_up` and raises again. |
| 1595 | `guard_said` | function | `guard_said()` | Logs once, as a warning, that this run went on without the guard of the holding folder, and why. |
| 1604 | `file_rows` | function | `file_rows(sd, payload, rows, started, held=None, fate=None)` | Files the rows of one run, a fresh or a held one, through `file_with`, and always releases the lock. Returns the exit code, whether alerts could not be saved, whether something waits in the holding folder (None: nobody looked), and the number of alerts created or updated. |
| 1609 | `file_rows.sd.alive` | function | `sd.alive = lambda` | Is called before each request while held rows are filed: renews the claim on the held file and the lock. |
| 1619 | `file_with` | function | `file_with(sd, payload, rows, started, held, lock, fate)` | Does the work of the alert action: groups rows by rule, entity and client, applies switches, mutes, tunings and governor, saves alerts, then writes evidence and audit events. Rows the store cannot take now are held; alerts Splunk refuses are named in the log. Returns what `file_rows` returns. |
| 1629 | `file_with.need` | function | `need(what, read, name=rule)` | Reads something without which nothing may be filed, waiting for the store up to `STORE_WAIT`. When it still cannot be read, a fresh run holds its rows (`HELD:`) or logs `NOTHING FILED:`, and the error is raised; a held run raises `Unread`. |
| 1634 | `file_with.need.ask` | function | `ask()` | Notes that the thing was asked for, so that the run knows whether it had to wait, and reads it. |
| 1657 | `file_with.whose` | function | `whose(row)` | Returns the client id and name of a row: worked out now for a fresh run, taken from the held file for a held one. |
| 1664 | `file_with.told` | function | `told(action, alert_id, rule, severity, entity, rs, c_name, cid)` | Makes the audit event of an alert that was created or updated; for held rows it also says in `held_s` how many seconds they waited. |
| 1672 | `file_with.proof` | function | `proof(r, alert_id, rule, c_name, cid)` | Makes the evidence event of one row, without the internal fields and the search text. |
| 1677 | `file_with.left` | function | `left(keys, some=None)` | Returns the rows of the given alerts, and for each alert what the rows were tried in: its time, its hits and the numbers of its rows. A held file keeps this. |
| 1683 | `file_with.entity_of` | function | `entity_of(row)` | Returns the entity of a row from the chosen entity fields, or from host, user and source when they are `auto`; "(none)" when all are empty. |
| 1698 | `file_with.fate.owners` | function | `fate.owners = lambda` | Returns the client id of each row of the run, for `give_up`. |
| 1845 | `file_with.new_alert` | function | `new_alert(doc, into)` | Gives a new alert its id, unique within the run, and its key, marks it as fresh and puts it into the list to be saved. |
| 1960 | `file_with.tag` | function | `tag = lambda cid` | Returns the client id as keys spell it: "-" for the default client. |


### aeternae_threat_hunting/bin/aeth_replay.py

*Admin command aethreplay: runs detections before and after a change and compares the results they return.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 52 | `ReplayError` | class | `ReplayError(Exception)` | Error of the replay command whose text is shown in the result row. |
| 56 | `load_jobs` | function | `load_jobs(path=JOBS)` | Reads the before and after searches from `lookups/aeth_replay_jobs.json`. Raises `ReplayError` when the file is missing, is not JSON or has the wrong shape. |
| 68 | `runnable` | function | `runnable(spl)` | Returns a search in the form the jobs endpoint takes. Raises `ReplayError` for an empty search or one with a command that writes, sends or calls out. |
| 80 | `digest` | function | `digest(rows)` | Returns one short hash for a set of result rows, whatever their order. Fields that change from run to run are left out. |
| 86 | `verdict` | function | `verdict(a, b, baseline)` | Compares two search results and returns the verdict word: error, timed out, measured, count differs, both empty, same or rows differ. |
| 100 | `run_search` | function | `run_search(service, spl, earliest, latest, max_time, rows, sleep=time.sleep, clock=time.time)` | Runs one search as a job, waits for it, and returns row count, digest, seconds and whether it was cut short, or an error text, also when the answer holds no list of results. Always cancels the job at the end. |
| 137 | `replay` | function | `replay(service, jobs, earliest, latest, max_time, rows, **kw)` | Runs the before and after search of each job and yields one row with the verdict, counts, digests, errors and seconds. A job with two equal searches is run once. |
| 149 | `main` | function | `main()` | Defines the `aethreplay` search command and hands control to Splunk's command protocol. |
| 153 | `main.AethReplay` | class | `AethReplay(GeneratingCommand)` | The admin-only `aethreplay` command, which compares detections before and after a change. Its options pick the jobs, the time range, the time limit and the row count. |
| 162 | `main.AethReplay.generate` | method | `generate(self)` | Checks that the caller is an admin, picks the jobs by prefix, offset and limit, and yields one result row for each. A refusal comes back as an error row. |


### aeternae_threat_hunting/bin/aeth_ticket.py

*The aethticket command: opens, comments, closes and reads tickets for an alert in the configured ticket system.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 72 | `TicketError` | class | `TicketError(Exception)` | Is raised when a ticket action cannot be done. Its message is written for the analyst and is shown on the page after credentials are cut out. |
| 76 | `http_json` | function | `http_json(method, url, headers, body=None, timeout=25)` | Sends one JSON request to a ticket system and returns the status and the parsed answer. Raises `TicketError` for an address that is not allowed or cannot be reached; redirects are not followed. |
| 98 | `new_id` | function | `new_id(prefix)` | Returns a new ticket or note id made of the prefix, today's UTC date and six random hex digits. |
| 102 | `client_name` | function | `client_name(alert)` | Returns the name of the alert's client on one line, at most 60 characters, or empty text when the alert has none. |
| 107 | `client_project` | function | `client_project(alert, clients)` | Returns the Jira project key that the alert's client record names, or empty text to use the site's project. Raises `TicketError`, so nothing is sent, when the record cannot be read, is not that client's record, or the key is not valid. |
| 133 | `when` | function | `when(t, offset=0)` | Formats a time in epoch seconds, plus an optional offset, as UTC text; returns empty text when there is no usable time. |
| 140 | `describe` | function | `describe(alert, notes, link)` | Builds the plain-text ticket body from an alert: client, rule, severity, entity, times, summary, AI verdict, detection search, evidence rows, related alerts and the last 15 notes. |
| 174 | `gather_evidence` | function | `gather_evidence(service, alert)` | Runs searches for what a ticket adds to the alert: the detection's search, up to eight evidence events from the client's evidence index, and other open alerts of the same client on the host or user. A failed search leaves parts empty. |
| 176 | `gather_evidence.rows` | function | `rows(spl, **kw)` | Runs one search with a 30 second limit and returns at most ten result rows. |
| 203 | `dest_of` | function | `dest_of(cfg)` | Names the destination that a saved token belongs to: the ticket system, plus its address for Jira and for described systems. Setup saves the same text with the token. |
| 213 | `paired` | function | `paired(cfg)` | Raises `TicketError` when the saved token was stored for another destination than the one now set, so a token is never sent to the wrong system. |
| 221 | `Provider` | class | `Provider(object)` | Is the base class of a ticket system. Holds the settings, the secret, the local record store and the HTTP function, cuts the key out of error texts, and names the calls each system must offer: create, comment, status and close. |
| 225 | `Provider.__init__` | method | `__init__(self, cfg, secret, store=None, http=http_json)` | Stores the settings, the secret, the record store and the function that sends HTTP requests. |
| 228 | `Provider._hide` | method | `_hide(self, text, headers)` | Cuts the key out of what a ticket system answered, also in the form in which it was sent, so that an error text can be shown. |
| 232 | `Provider.create` | method | `create(self, alert, summary, description)` | Opens a ticket for an alert and returns its id, link and status. The base class raises `NotImplementedError`; each ticket system has its own version. |
| 236 | `Provider.comment` | method | `comment(self, ticket_id, text)` | Adds a comment to a ticket and may return a new status. The base class raises `NotImplementedError`. |
| 240 | `Provider.status` | method | `status(self, ticket_id)` | Returns a ticket's current status as text. The base class raises `NotImplementedError`. |
| 244 | `Provider.close` | method | `close(self, ticket_id, text)` | Adds the closing comment to a ticket. Systems that can finish a ticket replace this method; the others keep their own workflow. |
| 250 | `LocalProvider` | class | `LocalProvider(Provider)` | Is the ticket system without an outside service: each ticket is a record in the KV collection `aeth_tickets`. |
| 254 | `LocalProvider.create` | method | `create(self, alert, summary, description)` | Inserts an open ticket record with a new `TKT` id, the alert id, the summary and the description, and returns the id and status. |
| 260 | `LocalProvider.comment` | method | `comment(self, ticket_id, text)` | Adds a timed comment to the ticket record and saves it. Sets the status to closed when the text starts with "Alert closed"; returns the status. |
| 269 | `LocalProvider.status` | method | `status(self, ticket_id)` | Reads the ticket record and returns its status, or `open` when the record has none. |
| 273 | `JiraProvider` | class | `JiraProvider(Provider)` | Is the ticket system for Jira Cloud and Jira Data Center. It creates issues, adds comments, moves issues to a finished status, reads their status and can create the project. |
| 277 | `JiraProvider._base` | method | `_base(self)` | Checks that the address, project and token are set and belong together, and returns the Jira address without a slash at the end. Raises `TicketError` when something is missing. |
| 286 | `JiraProvider._headers` | method | `_headers(self)` | Builds the sign-in header for Jira: a bearer token for Data Center, or the account and API token as basic authentication for Cloud. |
| 292 | `JiraProvider._check` | method | `_check(self, status, body, what)` | Raises `TicketError` with Jira's own error text, the key and other credentials cut out, when the HTTP status is 300 or higher. |
| 297 | `JiraProvider.create` | method | `create(self, alert, summary, description)` | Creates a Jira issue with project, summary, description, issue type, labels and optional priority, and returns its key and link. Tries again without the priority when Jira does not accept that field. |
| 316 | `JiraProvider.comment` | method | `comment(self, ticket_id, text)` | Posts a comment to a Jira issue and raises `TicketError` when Jira refuses it. |
| 320 | `JiraProvider.status` | method | `status(self, ticket_id)` | Reads a Jira issue and returns the name of its current status. |
| 330 | `JiraProvider.close` | method | `close(self, ticket_id, text)` | Adds the comment and then moves the issue to a finished status through its own workflow, unless `jira_close` is off. Raises `TicketError` when no finishing step is offered or a step needs more fields. |
| 347 | `JiraProvider.close.rank` | function | `rank(t)` | Sorts the workflow steps that finish an issue: plain names such as Done first, and steps that cancel or reject the issue last. |
| 380 | `JiraProvider.setup` | method | `setup(self, name)` | Checks the Jira sign-in, creates the project from a template when it does not exist, and returns a result row with the account, the project, its issue types and the issue type to use. |
| 419 | `WebhookProvider` | class | `WebhookProvider(Provider)` | Is the ticket system that posts each ticket and comment as JSON to one configured address. It has no way to read a status back. |
| 424 | `WebhookProvider._post` | method | `_post(self, payload)` | Posts one JSON message to the webhook address, with the bearer token when there is one, and returns the answer as a dict. Raises `TicketError` when no address is set or the answer is an error. |
| 435 | `WebhookProvider.create` | method | `create(self, alert, summary, description)` | Posts the ticket with the main alert fields and returns the id and link from the answer, or a new local `TKT` id when the answer has none. |
| 442 | `WebhookProvider.comment` | method | `comment(self, ticket_id, text)` | Posts a `comment` event with the ticket id and the text to the webhook address. |
| 445 | `WebhookProvider.status` | method | `status(self, ticket_id)` | Always returns `open`, because a plain webhook cannot be asked for a status. |
| 449 | `EmailProvider` | class | `EmailProvider(LocalProvider)` | Is the ticket system in which the ticket is an email. It keeps the same local record as `LocalProvider`; `run_action` sends the email. |
| 469 | `valid_system` | function | `valid_system(d)` | Checks the JSON description of a ticket system and returns a cleaned copy with fields, sign-in, headers, priorities and requests. Raises `TicketError` that names the fault, such as a request address that does not start with `{url}/`. |
| 520 | `load_systems` | function | `load_systems(custom=None, path=SYSTEMS_FILE)` | Loads the ticket system descriptions shipped with the app and then the admin's own, which win on the same id. Returns the valid ones by id and a list of the problems found. |
| 543 | `dig` | function | `dig(body, path)` | Returns the value at a dotted path in a JSON answer, or the whole answer for `$text`. Gives empty text when the path is missing or leads to a list or an object. |
| 558 | `fill` | function | `fill(template, values, in_url=False)` | Puts values into the placeholders of a template, part by part for lists and objects. In an address every value except `url` is percent-encoded, so it cannot change where the request goes. |
| 572 | `fill.one` | function | `one(m)` | Returns the text for one placeholder, percent-encoded when the template is an address and the placeholder is not `url`. |
| 578 | `GenericProvider` | class | `GenericProvider(Provider)` | Is a ticket system carried out from a checked description instead of its own class. It reads its settings from the `sys_<id>_<field>` fields and fills the described requests. |
| 582 | `GenericProvider.__init__` | method | `__init__(self, cfg, secret, store=None, http=http_json, system=None)` | Stores the settings, secret and description, takes the system's id as its name, and starts with an empty ticket reference. |
| 586 | `GenericProvider.values` | method | `values(self, **more)` | Collects the values for the placeholders: every described field from the settings or its default, the address, the secret, and any extra values given. |
| 595 | `GenericProvider._ready` | method | `_ready(self)` | Checks that the token fits the destination and that all required fields and the secret are saved, then returns the placeholder values. Raises `TicketError` that names what is missing. |
| 605 | `GenericProvider._headers` | method | `_headers(self, v)` | Builds the request headers from the description and adds the sign-in: bearer token, basic authentication or a named header. |
| 616 | `GenericProvider._call` | method | `_call(self, step, what, **more)` | Carries out one described request (create, comment, status or test) and returns the values, the request and the answer. Raises `TicketError` with the answer, the key cut out, when the system refuses. |
| 625 | `GenericProvider.create` | method | `create(self, alert, summary, description)` | Opens a ticket through the described `create` request and returns its number, reference and https link. Raises `TicketError` when the answer has no ticket number. |
| 636 | `GenericProvider.comment` | method | `comment(self, ticket_id, text)` | Adds a note through the described `comment` request; does nothing when the system has none. |
| 641 | `GenericProvider.status` | method | `status(self, ticket_id)` | Reads the ticket's status through the described `status` request, or returns `open` when the system has none. |
| 647 | `GenericProvider.setup` | method | `setup(self, name='')` | Runs the described `test` request for the Check button and returns a result row. Without a test request it only checks that the settings are filled in. |
| 659 | `provider_for` | function | `provider_for(name, cfg, secret, store, http, systems=None)` | Returns the provider object for a ticket system name, from the built-in classes or the described systems. Raises `TicketError` for an unknown name. |
| 667 | `recipients` | function | `recipients(cfg)` | Splits the `email_to` setting into addresses. Raises `TicketError` when one is not a valid address or there are more than 20. |
| 677 | `facts` | function | `facts(alert, extra)` | Returns the alert's filled fields, plus the extra rows given, as label and text pairs for the email table. |
| 687 | `run_action` | function | `run_action(action, alert, notes, cfg, secret, store, actor, text='', http=http_json, mailer=None, clients=None, systems=None)` | Carries out create, comment, close or sync for an alert with the right ticket system and sends the emails. Returns the alert changes, with the app's proof for a new ticket, a note and a result row; raises `TicketError` with a text for the analyst. |
| 694 | `run_action.mail` | function | `mail(subject, intro, extra, required)` | Sends an email about the ticket when recipients are set and returns `sent to` or `failed` text. Raises `TicketError` only when the email is required and could not be sent. |
| 771 | `KvStore` | class | `KvStore(object)` | Wraps a KV collection with the insert, get, update and delete calls that the local ticket system needs. |
| 774 | `KvStore.__init__` | method | `__init__(self, data)` | Stores the KV collection's data object that the four calls work on. |
| 777 | `KvStore.insert` | method | `insert(self, doc)` | Adds one ticket record, a dict, to the collection as JSON. |
| 780 | `KvStore.get` | method | `get(self, key)` | Returns the ticket record that is stored under a key; raises `ValueError` when the answer is not that record. |
| 783 | `KvStore.update` | method | `update(self, key, doc)` | Replaces the record under a key with the given fields, without the KV store's own fields that start with an underscore. |
| 787 | `KvStore.delete` | method | `delete(self, key)` | Deletes the ticket record that is stored under a key. |
| 791 | `email_search` | function | `email_search(to, subject, intro, rows)` | Builds a search that turns label and value rows into a table and mails it with Splunk's `sendemail`. Values are URL-encoded, so text from an alert cannot change the search. |
| 795 | `email_search.clean` | function | `clean = lambda t` | Removes quotes, backslashes, brackets, bars and backticks from the subject or message and joins the rest on one line. |
| 802 | `job_errors` | function | `job_errors(messages)` | Returns the texts of the ERROR and FATAL messages of a search job, in either of the two forms in which Splunk reports them. |
| 813 | `site_systems` | function | `site_systems(kv)` | Reads the admin's own ticket systems from `aeth_settings` and returns them together with the shipped ones, by id. Raises `TicketError` when they cannot be read, because the site's own description may differ from the shipped one. |
| 824 | `splunk_mailer` | function | `splunk_mailer(service)` | Returns a function that sends a ticket through Splunk's own e-mail settings. The ticket command and the AI's escalation both use it. |
| 826 | `splunk_mailer.mailer` | function | `mailer(to, subject, intro, rows)` | Runs the search with `sendemail` for one ticket and waits for it. Raises `TicketError` with Splunk's message when the job failed or reported a problem. |
| 842 | `ticket_settings` | function | `ticket_settings(kv)` | Reads the `ticketing` record of `aeth_settings`. Returns an empty dict when none was saved and raises `TicketError` when it cannot be read or the answer is not that record. |
| 854 | `main` | function | `main()` | Defines the `aethticket` search command and hands it to Splunk's search command library to run. |
| 858 | `main.AethTicket` | class | `AethTicket(GeneratingCommand)` | Is the generating search command `aethticket`, with the options `action`, `alert_id` and `text`. The triage page runs it to escalate, comment on, close and refresh tickets. |
| 863 | `main.AethTicket.generate` | method | `generate(self)` | Checks what the caller may do, runs the ticket action or the setup check of the saved system, and writes the result to the alert, a note (where the caller may add notes) and the audit trail. Yields one row with `ok` or an error text, which says so when the caller's scope could not be read. |


### aeternae_threat_hunting/bin/aethenrich.py

*The aethenrich command: looks up IPs, hashes and domains in AbuseIPDB, GreyNoise, VirusTotal and Shodan on demand.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 52 | `NoRedirect` | class | `NoRedirect(HTTPRedirectHandler)` | A URL handler that refuses redirects, so a provider's API key is never sent on to another address. |
| 53 | `NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Raises HTTPError with the text "Redirect refused" instead of following the redirect. |
| 57 | `get_json` | function | `get_json(url, headers, timeout=20)` | Sends one GET over https with the given headers and returns the parsed JSON answer. Raises ValueError for an address that is not https. |
| 65 | `kind_of` | function | `kind_of(value)` | Tells what a value is: `ip` for a public address, `private` for any other address, `hash`, `domain`, or an empty string. |
| 78 | `abuseipdb` | function | `abuseipdb(key, value, kind)` | Asks AbuseIPDB about an IP address over the last 90 days. Returns score, number of reports, usage type, provider and Tor flag; an empty dict for other kinds. |
| 86 | `greynoise` | function | `greynoise(key, value, kind)` | Asks GreyNoise's community API about an IP address, with or without a key. Returns class, name, noise flags and last seen, or `not_seen` when the address is unknown. |
| 99 | `virustotal` | function | `virustotal(key, value, kind)` | Asks VirusTotal about an IP address, file hash or domain. Returns the counts of malicious and suspicious verdicts, reputation, name and tags, or "not found". |
| 114 | `shodan` | function | `shodan(key, value, kind)` | Asks Shodan about an IP address. Returns open ports, organisation, operating system and known vulnerabilities, or "no data". |
| 132 | `AethEnrich` | class | `AethEnrich(StreamingCommand)` | The `aethenrich` streaming command, which adds threat intelligence fields to each row. Its options name the field, the value type, the providers and the limit of new lookups. |
| 138 | `AethEnrich.prepare` | method | `prepare(self)` | Loads the provider keys, the list of wanted providers and the cache collection once per search, and resets the counters. When the cache cannot be read it notes why, and then nothing is looked up. |
| 168 | `AethEnrich.no_cache` | method | `no_cache(exc)` | Returns why nothing is looked up after a failed read of the cache: the store does not answer, or Splunk refused. Empty when there is no cache collection at all, which stops nothing. |
| 176 | `AethEnrich.records` | method | `records(self, ck)` | Returns what the cache holds under one key: an empty list or its one record. Raises when the answer is anything else. |
| 180 | `AethEnrich.lookup` | method | `lookup(self, value)` | Returns the `osint_` fields for one value from memory, from the 24 hour KV cache or from the providers. Makes no lookup while the cache cannot be read, counts new lookups against the limit and reports errors in `osint_errors`. |
| 265 | `AethEnrich.stream` | method | `stream(self, records)` | Looks up the chosen field of each record, adds the answers to the record and passes it on. Records with an empty field pass unchanged. |

---

[Contents](README.md) | [Back: Function encyclopedia](27-function-encyclopedia.md) | [Next: Page scripts](29-page-scripts.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
