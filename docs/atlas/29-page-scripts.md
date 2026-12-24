[Contents](README.md) | [Back: Server scripts](28-server-scripts.md) | [Next: Detection pipeline](30-detection-pipeline.md)

## Page scripts

JavaScript of the pages. 885 entries in 8 files.


### aeternae_threat_hunting/appserver/static/aeth_detections.js

*Script of the Detections page: a click on a row opens that detection's description, licence and search at the foot of the window.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 23 | `el` | function | `el(tag, attrs, kids)` | Creates an HTML element with the given attributes, where `text` becomes its text content, and appends the given child nodes or strings. Empty children are skipped. |
| 29 | `key` | function | `key()` | Returns the Splunk Web form key (CSRF token) from Splunk's own JavaScript helper, or from the cookie when that helper is missing. An empty string means none was found. |
| 33 | `search` | function | `search(spl)` | Runs an SPL string as a one-shot search job over REST and returns a promise of its first result row. Throws an error with the HTTP status when Splunk refuses it. |
| 39 | `ruleQuery` | function | `ruleQuery(id)` | Builds the SPL that looks up one detection by rule id in the `aeth_detections` lookup with its texts, licence and search. Quotes and backslashes are taken out of the id. |
| 43 | `ruleFacts` | function | `ruleFacts(d)` | Turns a catalogue row into what the panel shows: title, labelled lines, search text, whether that search is short enough for a link, and a reference link only if it is https. |
| 51 | `shut` | function | `shut()` | Closes the detection panel, makes any answer still on its way be ignored, and clears the `rid` token so that a click on the same row opens it again. |
| 57 | `open` | function | `open(id)` | Opens the panel at the foot of the Detections page for a rule id, reads that rule from the lookup and shows its facts, its search, and links to run it, copy it or see the original. |


### aeternae_threat_hunting/appserver/static/aeth_jobs.js

*Script of the Job board: tasks in the aeth_jobs collection in three columns, tied to alerts and narrowed by client.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 26 | `el` | function | `el(tag, attrs, kids)` | Creates an HTML element with the given attributes (`text` sets its text content) and appends the children; strings become text nodes and empty children are skipped. |
| 32 | `key` | function | `key()` | Returns Splunk's form key for POST requests, from `Splunk.util.getFormKey` or else from the `splunkweb_csrf_token` cookie of the current port. |
| 38 | `call` | function | `call(method, url, body)` | Sends a JSON request to Splunk, through the gate when it applies, with the form key and session cookie. Resolves to the parsed answer and throws on an HTTP error. |
| 44 | `now` | function | `now()` | Returns the current time as whole seconds since 1970, the format of the task time fields. |
| 45 | `clean` | function | `clean(j)` | Copies a task record without the fields that start with `_`, so that it can be written back to the KV store. |
| 46 | `save` | function | `save(j, changes)` | Reads the task again, checks that it is the same one and that the user may work its client, applies the changes and writes it to `aeth_jobs`; then reloads the board. Starting an unowned task takes it. |
| 59 | `fail` | function | `fail(e)` | Shows in the status line of the form that an action did not go through, with the error message. |
| 68 | `clientPick` | function | `clientPick(v)` | Returns the value as a string when it is a valid picker value ('-' for this site, or 1 to 40 lowercase letters, digits, `_` or `-`), otherwise an empty string. |
| 71 | `clientPicks` | function | `clientPicks(v)` | Turns a comma-separated string from `?client=`, a list or one value into a list of valid picker values without repeats; anything invalid is dropped. |
| 79 | `clientParam` | function | `clientParam(picks)` | Joins the valid picks with commas, ready for the `client` parameter of the page address. |
| 80 | `pickList` | function | `pickList(picks)` | Returns the picks as a list: a list as it is, one value wrapped in a list, and nothing picked as an empty list. |
| 82 | `clientId` | function | `clientId(rec)` | Returns the client id of a record as trimmed text; a missing `client_id`, an empty one and '-' all return an empty string, which means this site. |
| 85 | `clientRecs` | function | `clientRecs(rows)` | Maps raw `aeth_clients` rows to `{id, name, off, removed, macro}` and sorts them by name with removed clients last; a macro that is not a plain name is dropped. |
| 95 | `loadClientList` | function | `loadClientList(get)` | Reads the whole client registry in pages of 1,000 through the given `get`, waits until the user's scope is known, and resolves to the sorted client list. One unreadable page rejects it. |
| 97 | `loadClientList.page` | function | `page(skip)` | Reads the registry page that starts at `skip`, adds rows not seen before, and goes on until a page brings nothing new; then returns the finished client list. |
| 106 | `clientOf` | function | `clientOf(list, id)` | Finds a client in the list by id, or returns null. Builds an id index on the list object at the first call. |
| 111 | `clientName` | function | `clientName(list, id)` | Returns the name of the client with this id, or an empty string when the list does not hold it. |
| 118 | `clientNewPick` | function | `clientNewPick(list, pick, mode)` | Corrects the pick for a new record: a removed client, or one the user may not work, is replaced by '-', by '?' (scope mode) or by the user's first client. |
| 124 | `clientOptions` | function | `clientOptions(list, pick, find, mode)` | Builds the option pairs of a one-value client picker for the mode (filter, 'assign' or 'scope') and the find text, lists at most 200 clients, and returns them with the count left out. |
| 147 | `clientCond` | function | `clientCond(picks)` | Builds the KV store condition for the picked clients: null for none or for more than 50, one `client_id` term for one, an `$or` of terms for several. |
| 151 | `withClient` | function | `withClient(query, picks)` | Adds the client condition for the picks to a KV store query with `$and`; returns the query alone when no condition applies. |
| 155 | `inClient` | function | `inClient(rec, picks)` | Returns true when the record belongs to one of the picked clients, or when nothing is picked. |
| 157 | `thisSite` | function | `thisSite(rec)` | Returns true when a record belongs to the site itself: no `client_id` field, an empty one or '-'. |
| 171 | `roleNames` | function | `roleNames(v)` | Splits a role list (array, or text with commas, semicolons or spaces) into lowercase role names without empty entries. |
| 173 | `clientRoleName` | function | `clientRoleName(id)` | Returns the name of a client's own Splunk role: `aeth_client_` and the id in lowercase, with every other character than a-z, 0-9 and `_` replaced by `_`. |
| 174 | `clientScope` | function | `clientScope(userRoles, socRoles, rows)` | Works out which clients a user may work from the user's roles, the SOC roles and the registry rows. Returns `{known, all, ids}`; admin, SOC roles and an empty registry give all. |
| 191 | `setScope` | function | `setScope(s)` | Stores the scope object as the page's `SCOPE` and returns it. |
| 193 | `mayWorkId` | function | `mayWorkId(id)` | Returns true when the scope is known and the user works every client or the client with this id; the site itself counts only for users who work every client. |
| 194 | `mayWork` | function | `mayWork(rec)` | Returns true when the user may work the client that the record belongs to. |
| 199 | `gated` | function | `gated(url)` | Rewrites a KV store address to the `/services/aeth/gate` endpoint when the gate handles that collection for this user; every other address comes back unchanged. |
| 204 | `useGate` | function | `useGate(w)` | Records which collections must be read through the gate, taken from its whoami answer; clears the list for a user who works all clients or when there is no answer. Returns the answer. |
| 205 | `askGate` | function | `askGate()` | Asks the gate endpoint once per page load who the user is (`op=whoami`), shares the answer in `window.__aethGate`, and resolves to it, or to null when there is no usable gate. |
| 214 | `loadScope` | function | `loadScope()` | Finds out which clients the user may work, from the gate or else from the user's roles, the `access` setting and the registry, and stores it. Any failure gives no clients, never all. |
| 217 | `loadScope.j` | function | `j(u)` | Reads one Splunk address as JSON; resolves to null on a 404 and throws on any other HTTP error. |
| 225 | `loadScope.page` | function | `page(skip)` | Reads the registry's role fields 1,000 rows at a time and, after the last page, returns the user's scope from `clientScope`. Throws when the answer is not a list. |
| 239 | `scopedPicks` | function | `scopedPicks(picks)` | Narrows the ticked clients to those the user may work. Returns null for everything, an empty list for nothing at all, and all of the user's clients when nothing usable is ticked. |
| 246 | `clientPasses` | function | `clientPasses(picks)` | Returns the server reads needed for the picked clients: one entry per read with `picks` for the server filter and `keep` for rows the page must pick out itself. |
| 249 | `clientPasses.keep` | function | `keep = function ()` | Rejects every record; used for the pass of a user who has no client to work. |
| 250 | `clientPasses.keep` | function | `keep = function (rec)` | Keeps a record when it belongs to one of the ticked clients; used when too many are ticked for one server condition. |
| 254 | `scopeOf` | function | `scopeOf(rec)` | Returns the policy scope of a mute or tuning record: 'all' (also when the field is missing), 'client', or 'unknown' for any other text. |
| 255 | `clientLabel` | function | `clientLabel(rec, list)` | Returns the display name of a record's client: the registry name, the name stored on the record or the id; 'This site' when it has no client. |
| 256 | `scopeLabel` | function | `scopeLabel(rec, list)` | Returns who a policy record applies to as text: 'All clients', the client's name (its id when no name is known, 'This site' without a client), or a note that an unknown scope applies to no client. |
| 258 | `appliesTo` | function | `appliesTo(rec, picks)` | Returns true when a scoped record matters for the picked clients: its scope is all clients, it belongs to a picked client, or nothing is picked. |
| 260 | `clientRuleKey` | function | `clientRuleKey(id, ruleId)` | Builds the `aeth_client_rules` key of a detection switched off for one client: the client id ('-' for the site), a vertical bar and the rule id. |
| 264 | `clientPicker` | function | `clientPicker(list, pick, onPick, mode)` | Builds the select for one client, with a find box above 200 clients, and calls `onPick` on a change or when the pick had to be corrected. Returns null when there is nothing to choose. |
| 269 | `clientPicker.fill` | function | `fill()` | Refills the select from `clientOptions` for the current find text, keeps the pick selected and adds a disabled line that counts the clients not listed. |
| 282 | `clientsLabel` | function | `clientsLabel(list, picks)` | Returns the text of the multi-select button: all clients, all my clients, 'This site', one client's name, or the number of clients. |
| 289 | `clientChoices` | function | `clientChoices(list, picks, find, every)` | Builds the `[value, label, ticked]` rows of the multi-select: this site, ticked clients, then the rest. Applies the find text and stops at 200 clients unless `every` is set. |
| 292 | `clientChoices.hit` | function | `hit(text)` | Returns true when the text contains the find text, or when there is no find text. |
| 309 | `clientMulti` | function | `clientMulti(list, picks, onPick)` | Builds the drop-down with tick boxes for several clients, a find box above 20 clients and the All, None and Apply controls. Calls `onPick` once on close or Apply; null when there is nothing to pick. |
| 322 | `clientMulti.label` | function | `label()` | Writes the current choice, such as '3 clients', on the button of the multi-select. |
| 323 | `clientMulti.set` | function | `set(v, on)` | Adds a client value to the ticked list or removes it, without doubling an entry. |
| 324 | `clientMulti.fill` | function | `fill()` | Redraws the tick box rows for the find text, connects each box to the ticked list, and adds a line with the number of clients not listed. |
| 333 | `clientMulti.apply` | function | `apply()` | Drops ticks for clients the user may not work and calls `onPick` with the list, but only when the choice differs from the one applied last. |
| 337 | `clientMulti.each` | function | `each(on)` | Ticks or unticks every client that matches the find text, also those beyond the 200 listed, then redraws the rows and the button text. |
| 350 | `readPage` | function | `readPage(get, path)` | Reads one page of a collection through `get` and resolves to its rows; throws when the answer is not a list, so that an error page never looks like the end. |
| 376 | `pagedList` | function | `pagedList(cfg)` | Creates the object that reads a KV collection page by page: loaded `rows`, the place of each pass, the `more`, `busy` and `failed` marks, and the methods `reload`, `next`, `loadAll` and `stop`. |
| 378 | `pagedList.changed` | function | `changed(what)` | Tells the page that the list changed ('busy', 'page' or 'done') by calling `cfg.changed` when there is one. |
| 379 | `pagedList.mark` | function | `mark(rows)` | Returns a fingerprint of a page (row count, first key and last key) that shows when the server sent the same page twice. |
| 382 | `pagedList.fetch` | function | `fetch(ps, from, want, gen)` | Reads each pass onward from its stored place until it has `want` more rows, ends, fails or reaches its page limit. Resolves to rows, places, read count and error text, never rejects, and does not change the list. |
| 385 | `pagedList.fetch.pass` | function | `pass(i)` | Reads one pass, works out how many pages it may take, and goes on to the next pass; skips a pass that is marked as having no client. |
| 389 | `pagedList.fetch.pass.page` | function | `page()` | Reads one page of the pass, keeps new rows that pass the `keep` test, moves the place forward and repeats. Throws when a full page comes back twice. |
| 410 | `pagedList.take` | function | `take(r, fresh, sort)` | Puts the result of a read into the list without repeating a key, replaces the old rows when `fresh`, sorts lists of several passes, and updates `more`, `failed` and `complete`. |
| 419 | `pagedList.L.reload` | function | `L.reload = function (want, fresh)` | Reads the list again from the top as a new generation, which cancels older reads; `fresh` empties the rows at once. Resolves to true when its result became the list. |
| 432 | `pagedList.L.next` | function | `L.next = function (want)` | Reads about `want` more rows from where the list stopped, also as a retry after a failed page. Resolves to false when a read is under way or nothing is left. |
| 447 | `pagedList.sweep` | function | `sweep(gen, want)` | Reads the passes in `_key` order, each page asking for keys after the last one, so changes during the read cannot skip rows. Replaces listed rows with newer copies and remembers its place. |
| 451 | `pagedList.sweep.finish` | function | `finish(failed)` | Ends a read by key: clears the busy marks, stores the error text, works out `more` and `complete`, sorts the rows and reports 'done'. |
| 459 | `pagedList.sweep.page` | function | `page()` | Reads the next page by key, checks that the keys ascend, merges its rows and goes on until the passes end, Stop is pressed, the page limit is reached or a read fails. |
| 488 | `pagedList.L.loadAll` | function | `L.loadAll = function ()` | Reads everything that is left, by key when every pass has a `sweep`, otherwise by position, and reports each page. Does nothing while another read is running. |
| 493 | `pagedList.L.loadAll.step` | function | `step()` | Reads one more page by position, adds it and repeats until the list is complete, stopped or failed; then sorts the rows and reports 'done'. |
| 505 | `pagedList.L.stop` | function | `L.stop = function ()` | Ends a running 'Load all' after the page being read; the rows already loaded stay. |
| 513 | `jobClient` | function | `jobClient(alert, choice, list)` | Returns the `client` and `client_id` of a new task: those of its alert when it is tied to one, otherwise the form's choice. Returns no fields when there are no clients. |
| 521 | `swarmModel` | function | `swarmModel(cfg)` | Returns `provider/model` as the job board and burnout mode use it, by the same rule as `board_settings()` in `aeth_ai.py`, or an empty string when no model is chosen. |
| 523 | `swarmSays` | function | `swarmSays(cfg, list, now)` | Writes the line above the board: which model the swarm works with, that it has none yet, or why it waits for the provider and when it tries again. |
| 531 | `swarmLabel` | function | `swarmLabel(j, now)` | Returns the badge of a task the swarm owns (swarm, working, waiting, stopped) and, for a waiting one, the provider's answer and the time of the next try. |
| 537 | `clock` | function | `clock(at)` | Turns a time in seconds into `HH:MM` in the browser's time zone. |
| 589 | `keepClient` | function | `keepClient()` | Writes the ticked clients into the `client` parameter of the page address without reloading; removes it when none are ticked or the list is over 1,500 characters. |
| 596 | `drawPickers` | function | `drawPickers()` | Redraws the client filter above the board and the client picker of the new task form. A new filter choice clears the chat, updates the address and reloads the tasks. |
| 606 | `card` | function | `card(j)` | Builds the card of one task: badges, the reason when the swarm waits, title, details, owner, priority, due date, client, alert link, the model that did it, result and the buttons. A click selects it and loads its conversation. |
| 608 | `card.btn` | function | `btn(label, changes)` | Adds an action button to the card that disables itself on a click and saves the given field changes to the task. |
| 642 | `draw` | function | `draw()` | Redraws the three columns from the loaded tasks, sorted by priority, due date and age, applies 'Only my tasks', refreshes the owner suggestions, and clears a selection that is gone. |
| 659 | `clearChat` | function | `clearChat()` | Deselects the task and puts the default heading and hint back in the conversation panel. |
| 664 | `selectedTask` | function | `selectedTask()` | Returns the selected task when it is loaded, passes 'Only my tasks' and has a status that a column shows; otherwise undefined. |
| 670 | `showChat` | function | `showChat()` | Reads up to 200 messages of the selected task from `aeth_job_log`, oldest first, and shows them with author and time. An answer that comes after a newer request is dropped. |
| 688 | `get` | function | `get = function (path)` | Reads one page of a KV collection for the task list with a GET request to the app's collection address. |
| 689 | `passes` | function | `passes = function ()` | Returns the reads that make up the board for the clients asked for, each with its row filter, its path by position and its path by key. |
| 692 | `passes.path` | function | `path = function (skip, size)` | Builds the `aeth_jobs` address of one page by position, sorted by `_key`, with the client condition when there is one. |
| 693 | `passes.sweep` | function | `sweep = function (after, size)` | Builds the `aeth_jobs` address of the page after a given `_key`, combined with the client condition when there is one. |
| 696 | `changed` | function | `changed = function ()` | Redraws the note and the board whenever the paged task list reports a change. |
| 697 | `show` | function | `show()` | Takes the loaded tasks of the asked clients, writes the reading note or the failure note with a Retry button, and redraws the board and the swarm's line. |
| 708 | `drawSwarm` | function | `drawSwarm()` | Puts the swarm's line above the board, with a link to the AI section of Setup. |
| 712 | `load` | function | `load()` | Reads the AI settings for the swarm's line and every task of the picked clients again from the top, and shows the board unless a newer read has taken over. |


### aeternae_threat_hunting/appserver/static/aeth_optimize.js

*Script of the Optimizer page: shows what floods Splunk and, through the aethoptimize command, applies or undoes a change.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 26 | `el` | function | `el(tag, attrs, kids)` | Creates an element for the Optimizer page from a tag, attributes (`text` sets its text content) and children; empty children are skipped. |
| 32 | `key` | function | `key()` | Returns the form key of this Splunk Web from the cookie `splunkweb_csrf_token_<port>`, or an empty string; `post` sends it with every request. |
| 41 | `num` | function | `num(v)` | Reads a value from the command as a positive number; text is parsed, and everything missing, negative or not a number becomes 0. |
| 42 | `known` | function | `known(v)` | Returns true when a value is present and is a number, also 0, so that the page can tell 'none' from 'not known'. |
| 43 | `str` | function | `str(v)` | Returns a value as trimmed text; missing values and objects become an empty string. |
| 44 | `lines` | function | `lines(v)` | Joins a list into text with one entry per line; any other value goes through `str`. |
| 45 | `count` | function | `count(n)` | Formats a number as a rounded whole number with commas between the thousands. |
| 47 | `near` | function | `near(n)` | Rounds a number from 1,000 up to three significant digits and a smaller one to a whole number, because figures estimated from samples are no more exact than that. |
| 48 | `size` | function | `size(mb)` | Formats megabytes as text such as '0.4 MB', '35 MB', '1.5 GB' or '<0.1 MB'. |
| 52 | `percent` | function | `percent(p)` | Formats a percentage: whole numbers from about 10, one decimal below that, and '<0.1%' for tiny shares. |
| 53 | `many` | function | `many(n, one, more)` | Returns a formatted count followed by the singular or the plural word. |
| 54 | `lasting` | function | `lasting(s)` | Formats a number of seconds as a duration in seconds, minutes or hours. |
| 55 | `ago` | function | `ago(t, now)` | Returns how long before `now` a time was, such as 'just now', '3 hours ago' or '2 days ago'. |
| 56 | `when` | function | `when(t)` | Formats a Unix time as 'YYYY-MM-DD HH:MMZ' in UTC, or returns an empty string when there is none. |
| 59 | `spl` | function | `spl(action, id, value)` | Builds the `aethoptimize` search text for one action with an optional id and mode value. Throws when the action, the id or the value has no known form. |
| 67 | `lookIn` | function | `lookIn(n, took)` | Returns the seconds to wait before the n-th look for the end of a check: 3, then about as long as the last check took, then 30 each time. |
| 69 | `finding` | function | `finding(f)` | Turns one raw finding of the command into a clean object with texts, numbers, the offered fix, link, manual lines and status; wrong or missing parts get safe defaults. |
| 80 | `viewOf` | function | `viewOf(v)` | Returns a page link when it is a plain page name of the app with an optional query or anchor, otherwise an empty string. |
| 81 | `change` | function | `change(c)` | Turns one raw change record into a clean object: what was written, by whom and when, the volume before and after, and whether it was undone. |
| 89 | `answer` | function | `answer(row)` | Parses the result row of the command into `{state, ok, message, findings, changes}` with clean values. Throws the command's own error text or a note that the answer is unreadable. |
| 101 | `errorSays` | function | `errorSays(e, http)` | Turns an error or an HTTP status into a sentence for the analyst, such as an ended session, a missing right or an unknown command. |
| 111 | `sorted` | function | `sorted(data, stay)` | Sorts findings and changes into the lists of the page: noise, left alone, done, undone and fixed without a change record. Entries in `stay` keep their place during this visit. |
| 113 | `sorted.at` | function | `at(a, b)` | Compares two changes by their time, newest first. |
| 119 | `verdict` | function | `verdict(state, findings)` | Returns headline, text and colour class for the top of the page: not checked yet, nothing floods, how much noise can be switched off, or how many things stand out. |
| 130 | `figures` | function | `figures(s)` | Returns the four figures at the top (logs a day, program starts an hour, searches at once, alerts a day), each with a line of text and a warning mark. |
| 139 | `numbers` | function | `numbers(f)` | Picks the numbers for a finding's card: the leading figure, its share of all logs, and the rest such as events, program starts and detections that read the log. |
| 152 | `stands` | function | `stands(data, id)` | Returns true when a change with this id, or for this finding, has not been undone; used to see whether an Undo really worked. |
| 154 | `effect` | function | `effect(c)` | Returns the volume before and after a change for its card, with a note on when it was measured or that the next check will do so. |
| 166 | `hostsSay` | function | `hostsSay(r)` | Returns where a log comes from as text: the host names, the one host, or the number of machines. |
| 170 | `post` | function | `post(url, body)` | Sends a GET or a form POST to Splunk's REST address of the app and resolves to the JSON. Throws a readable sentence on HTTP errors, unreadable answers and error messages of Splunk. |
| 181 | `form` | function | `form(o)` | Joins an object into a form body of `key=value` pairs with encoded values. |
| 182 | `ask` | function | `ask(action, id, value)` | Runs one `aethoptimize` action as a one-shot search with the time limit of that action and resolves to the parsed answer. |
| 187 | `pause` | function | `pause(s)` | Returns a promise that resolves after the given number of seconds. |
| 189 | `runCheck` | function | `runCheck(took)` | Starts a check as a search job of its own, waits for its end and resolves to the parsed answer. Throws when Splunk does not start it. |
| 192 | `runCheck.look` | function | `look(n)` | Waits, reads the state of the search job and looks again until it is done, then reads its result row. Throws when the job failed or is not done after 16 looks. |
| 206 | `now` | function | `now()` | Returns the current time as whole seconds since 1970, compared with the times in the command's answers. |
| 207 | `may` | function | `may()` | Returns true when the state has been read and does not say that this user cannot change anything. |
| 208 | `locked` | function | `locked()` | Returns true while an action of this page or anybody's check is running, which disables the buttons. |
| 209 | `note` | function | `note(id)` | Returns the status line of one card: the text of the running action, or how the last one went. |
| 210 | `button` | function | `button(k, label, fn, cls)` | Builds a button with a key for keyboard focus; it is disabled with an explanation while an action or a check is running. |
| 216 | `act` | function | `act(action, id, value, where, doing)` | Runs one action (apply, undo, ignore, unignore or mode), takes the new state from the answer, writes the result on the card and redraws. After an error it reads the real state again. |
| 228 | `toKey` | function | `toKey(k)` | Puts the keyboard focus on the button or field with this `data-k` key, without scrolling. |
| 229 | `toCard` | function | `toCard(id)` | Puts the keyboard focus on the card with this id, without scrolling. |
| 230 | `check` | function | `check()` | Runs a full check, shows it as running, and replaces the page's data with the result; after an error it shows the reason and reads the last state. |
| 239 | `follow` | function | `follow()` | Asks for the state every 30 seconds while a check started elsewhere is running, but not while the browser tab is hidden or this page is busy. |
| 247 | `load` | function | `load()` | Reads the result of the last check when the page opens or on 'Try again', then draws the page or the error. |
| 252 | `row` | function | `row(name, on)` | Shows or hides the dashboard row of one section, empties its box and returns the box when it is shown, otherwise null. |
| 253 | `head` | function | `head(box, title, text)` | Adds a section heading and an optional line of explanation to a box. |
| 255 | `draw` | function | `draw()` | Redraws the whole page from the last answer, starts or stops the timer of the 'is running' text, and gives the keyboard focus back to the same button. |
| 262 | `running` | function | `running()` | Updates the text about the running check: who started it, how long it has run and how long the last one took. |
| 268 | `drawTop` | function | `drawTop()` | Draws the top of the page: verdict, problems, 'Check now', last check, the choice of what the Optimizer does by itself and the four figures; or the error with 'Try again'. |
| 299 | `bar` | function | `bar(p)` | Returns a small bar for a percentage, between 0.5 and 100 percent wide. |
| 300 | `figure` | function | `figure(cls, r)` | Returns one number of a card with its value in bold, the words after it and optional words before it. |
| 301 | `numbersBox` | function | `numbersBox(f)` | Builds the number column of a finding's card with the leading figure, the share bar, the other figures and a note when they are estimated from samples. |
| 308 | `pair` | function | `pair(label, text)` | Returns a line with a label and its text, or null when there is no text. |
| 310 | `findingCard` | function | `findingCard(f)` | Builds the card of one finding with numbers, explanation, what is lost and kept, and the buttons for its status. A fix not marked safe asks for confirmation first. |
| 337 | `copyBox` | function | `copyBox(text)` | Returns a text block with a Copy button that uses the clipboard, or marks the text when the browser does not allow that. |
| 340 | `copyBox.pick` | function | `pick()` | Selects the whole text of the block and tells the user to press Ctrl+C. |
| 345 | `drawNoise` | function | `drawNoise(s)` | Draws the open findings: noisy logs first, seven at a time with a button for the rest, then the findings on searches, alerts, licence and disk space. |
| 359 | `changeCard` | function | `changeCard(c)` | Builds the card of one change: volume before and now, who made it and when, the settings that were written, and an Undo button while it is in force. |
| 371 | `drawDone` | function | `drawDone(s)` | Draws the 'Done' section with the changes in force, fixed findings without a change record, and a folded list of undone changes. |
| 380 | `drawLeft` | function | `drawLeft(s)` | Draws the 'Left alone' section with the findings that somebody chose to ignore; hides it when there are none. |
| 385 | `drawSources` | function | `drawSources()` | Draws the table of the largest logs with index, origin, share, volume, events and the number of live detections that read each one. |


### aeternae_threat_hunting/appserver/static/aeth_packs.js

*Script of the Setup page's Detection packs part: checks, installs and removes pack files without a restart.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 37 | `ruleId` | function | `ruleId(packId, detId)` | Builds the catalogue id of a pack's detection, in the form `pack:<pack id>:<detection id>`. |
| 38 | `sourceMacro` | function | `sourceMacro(pack, key)` | Returns the macro behind a pack's log source: the app macro the source names in `uses`, or the pack's own `aeth_pk_<pack>_<key>`. |
| 43 | `balanced` | function | `balanced(q)` | Tells whether square brackets outside quoted text pair up and all quotes are closed in a search. This matters because a detection is placed inside a subsearch. |
| 54 | `mitreList` | function | `mitreList(m)` | Turns a comma-separated string or an array of MITRE technique ids into a clean array of upper-case ids without empty ones. |
| 60 | `detectionProblem` | function | `detectionProblem(pack, d, seen)` | Checks one detection of a pack file (id, title, severity, MITRE ids, search, blanks to fill in, source, tests) and returns the first fault as text, or an empty string. Refuses searches that write, send or run anything. |
| 87 | `stages` | function | `stages(q)` | Splits a search into its pipeline stages at each pipe that is outside quotes and square brackets, and returns them trimmed. |
| 100 | `perEvent` | function | `perEvent(q)` | Returns the part of a search that looks at one event at a time: every stage up to the first one that counts, groups, sorts or cuts. |
| 105 | `splString` | function | `splString(t)` | Puts text in double quotes for SPL and escapes the backslashes and quotes in it. |
| 106 | `testSearch` | function | `testSearch(d)` | Builds a search that makes a detection's own test events with `makeresults`, runs the per-event part of the detection over them and returns the numbers of those that matched. |
| 111 | `testVerdict` | function | `testVerdict(d, hit)` | Compares the numbers of the matched test events with what each test expects. Returns an empty string when all agree, or a sentence that names up to two failed tests. |
| 117 | `packCheck` | function | `packCheck(p)` | Checks a whole pack file: format mark, id, name, version, licence, sources and detections. Returns `problems`, which stop the install, and `rules`, each detection with its own problem text. |
| 143 | `ruleSearch` | function | `ruleSearch(pack, d)` | Returns the search of one detection as it runs, with the macro of its log source in front when the detection names a source. |
| 147 | `minuteOf` | function | `minuteOf(name)` | Derives a fixed minute of the hour (0 to 59) from a search name, so that the scheduled searches of packs do not all start together. |
| 149 | `packSearches` | function | `packSearches(pack, live)` | Groups the live detections of a pack by log source, 15 at most per search, and returns the name, SPL, description, cron schedule and count of each `AETHP` search to schedule. |
| 168 | `searchBody` | function | `searchBody(s)` | Returns the REST fields that create a pack's scheduled search: a one-hour window that ends 5 minutes ago, and the `aeth_queue` alert action whenever there are results. |
| 173 | `ruleRecord` | function | `ruleRecord(pack, d, state, reason)` | Builds the `aeth_pack_rules` record of one detection, with its texts cut to their size limits, its search as it runs, its state (`live` or `parked`) and the reason. |
| 180 | `parityRows` | function | `parityRows(m, seen)` | Compares what the first-run check measured with the build's manifest. Returns one row per check with a state (`ok`, `differs` or `you`) and a sentence that explains it. |
| 182 | `parityRows.row` | function | `row(what, state, text)` | Adds one check to the first-run report: what was checked, its state and the sentence about it. |
| 204 | `reportHead` | function | `reportHead(good, rest, when)` | Builds the line that the folded part of the first-run report shows: how many checks came out as built, and when they were made. |
| 207 | `reportText` | function | `reportText(m, rows, when)` | Writes the first-run report as plain text for the clipboard: a dated title, one marked line per check, and how many differ or need the reader. |
| 213 | `splitLead` | function | `splitLead(text, want)` | Splits a long description into `lead` (whole sentences up to the wanted length, 280 by default) and `rest`. A text that is only a little longer comes back whole. |
| 222 | `oktaUrlProblem` | function | `oktaUrlProblem(u)` | Returns an error sentence when an address is not a plain https address of an Okta organisation on one of the four Okta domains, or an empty string when it is. |
| 229 | `aloneDef` | function | `aloneDef(def)` | Rewrites a source macro definition back to plain `sourcetype=` conditions by taking out the log-name alternatives that `alongsideDef` adds. |
| 232 | `alongsideDef` | function | `alongsideDef(def)` | Rewrites a source macro definition so that each Windows event log is found by its source type or by its log name in `source`. Splunk's Windows add-ons rename only the source type. |
| 236 | `addonWrites` | function | `addonWrites(macros, on)` | Picks the app's log-source macros whose definition changes when "Work alongside" is switched on or off, and returns each with its new and its old definition. |
| 243 | `key` | function | `key()` | Returns the form key of this Splunk Web from the cookie `splunkweb_csrf_token_<port>`, or an empty string when there is none. |
| 244 | `call` | function | `call(method, url, body, ctype)` | Sends a REST request to Splunk with the CSRF header and `output_mode=json`, and returns the fetch promise. The body is form-encoded unless another content type is given. |
| 247 | `form` | function | `form(o)` | Encodes an object as a URL-encoded form body for a REST call. |
| 248 | `ok` | function | `ok(r)` | Passes a successful REST response through. For any other it throws an error with Splunk's own message, or with the HTTP status when there is no message. |
| 249 | `el` | function | `el(tag, attrs, kids)` | Creates an HTML element with the given attributes, where `text` becomes its text content, and appends the given child nodes or strings. |
| 256 | `copyText` | function | `copyText(text, btn)` | Copies text to the clipboard and shows the outcome on the button for 2.5 seconds. Falls back to the browser's old copy command where the clipboard API is missing or refuses. |
| 258 | `copyText.done` | function | `done(ok)` | Shows "Copied" or a hint to copy by hand on the button, and puts its own text back after 2.5 seconds. |
| 259 | `copyText.byHand` | function | `byHand()` | Copies the text through a hidden text area and the browser's old copy command, and returns whether that worked. |
| 269 | `pool` | function | `pool(items, width, job, tick)` | Runs a job for each item with a limited number at the same time, and calls `tick` with the count done. Resolves to all results in order; a failed job gives `{error}` and never rejects. |
| 272 | `pool.next` | function | `next()` | Starts the next waiting job of the pool and calls itself when that job ends. Resolves the pool once every item is done. |
| 281 | `testOne` | function | `testOne(d)` | Runs the test events of a detection on this Splunk as a one-shot search. Resolves to an empty string when it has none or they come out right, otherwise to the reason they do not. |
| 290 | `checkOne` | function | `checkOne(q)` | Tries a search on this Splunk: it must parse, find nothing in one second of 1970, and return at most 10 results over the last 24 hours. Resolves to the reason it fails, or an empty string. |
| 318 | `describe` | function | `describe(text, by)` | Builds the description block of a pack: who made it, its first sentences, and the rest behind a "More about this pack" fold. |
| 325 | `packText` | function | `packText(p)` | Returns the description to show for an installed pack. Uses the full text shipped with the app if the versions match, and marks an old record that was cut at 600 characters. |
| 331 | `facts` | function | `facts(rows)` | Builds a definition list from pairs of a label and a text or node. Empty rows are skipped. |
| 336 | `parkedTable` | function | `parkedTable(rows)` | Builds the table of parked detections with two columns: the detection and why it was parked. |
| 340 | `say` | function | `say(t, cls)` | Shows a message in the status line above the list of installed packs, with an optional class for its colour. |
| 342 | `load` | function | `load()` | Reads the installed packs from the KV collection `aeth_packs` and redraws the list and the shelf of shipped packs. A read error is shown in the status line. |
| 346 | `searchesOf` | function | `searchesOf(id)` | Asks Splunk for the saved searches of one pack and resolves to the names that start with `AETHP <pack id>`. |
| 350 | `removePack` | function | `removePack(p, keepRecord)` | Deletes a pack's scheduled searches, its records in `aeth_pack_rules` and its own source macros, and then its `aeth_packs` record unless the caller keeps that for an update. Stops with an error when a scheduled search cannot be deleted. |
| 358 | `setOff` | function | `setOff(p, off)` | Switches all scheduled searches of a pack off or on and stores the new state in its `aeth_packs` record. Throws the first error when a search could not be changed. |
| 362 | `parkedOf` | function | `parkedOf(p, into)` | Reads the parked detections of a pack from `aeth_pack_rules` and shows them with their reasons in the given element. |
| 369 | `draw` | function | `draw()` | Draws the table of installed packs with version, licence, live and parked counts, and the buttons "Switch on/off" and "Remove". Removal needs a second click within six seconds. |
| 395 | `install` | function | `install(pack, rules, msg, btn)` | Installs or updates a pack: clears what an earlier try left, writes its source macros, tries each detection on this Splunk, stores the records in `aeth_pack_rules`, schedules the hourly searches and writes the `aeth_packs` record. |
| 442 | `rd.onload` | function | `rd.onload = function ()` | Shows what the chosen pack file contains as soon as the browser has read it. |
| 443 | `rd.onerror` | function | `rd.onerror = function ()` | Says next to the file chooser that the chosen pack file could not be read. |
| 447 | `refuse` | function | `refuse(why)` | Shows "This pack cannot be installed" with the list of reasons in the preview box, next to the file chooser. |
| 453 | `show` | function | `show(text)` | Parses the text of a pack file, checks it and shows a preview: maker, licence, sources, tests and faulty detections, with the buttons to install or cancel. Nothing is installed yet. |
| 476 | `drawShelf` | function | `drawShelf()` | Reads the index of the packs shipped with the app and draws them as a table, with a button to look at a pack, see its update or try its parked detections again. An up-to-date pack with none parked shows only "installed". |
| 499 | `field` | function | `field(label, input, hint)` | Wraps an input in a label with its name above it and an optional hint under it. |
| 501 | `heads` | function | `heads(list)` | Builds a table head from a list of column names; text after a bar in a name becomes the CSS class of that column. |
| 514 | `addonState` | function | `addonState()` | Finds out which of Splunk's CIM, Windows and Sysmon add-ons are installed and enabled, with their versions, and whether "Work alongside" is saved as on in `aeth_settings`. |
| 521 | `setAlongside` | function | `setAlongside(on)` | Rewrites the app's Windows source macros for "Work alongside" on or off and stores the mode in the `aeth_settings` record `addons`. Resolves to the number of macros it changed. |
| 533 | `drawAddons` | function | `drawAddons()` | Draws the table of Splunk add-ons with their versions, and the button that switches "Work alongside" on or off. Warns when a Windows add-on is installed and the mode is off. |
| 554 | `status` | function | `status()` | Reads the record of the last Okta collector run from `aeth_settings` and shows its time and result under the form, or says that it has not run yet. |
| 581 | `wait` | function | `wait(ms)` | Returns a promise that resolves after the given number of milliseconds. |
| 582 | `settled` | function | `settled(node, limit)` | Waits until a status line no longer ends in an ellipsis, or until the time limit has passed, and resolves to its text. The first-run check uses it to wait for the source scan. |
| 584 | `settled.look` | function | `look()` | Reads the status line once a second until its text no longer ends in an ellipsis or the time limit is over, and returns that text. |
| 587 | `one` | function | `one(spl, earliest)` | Runs a one-shot search for the first-run check, over the last minute unless another start time is given, and resolves to its result rows. |
| 590 | `show` | function | `show(m, rows, when)` | Draws the first-run report: checks that differ or need the reader stand in full, those as built fold behind one line, with a button that copies the report as text. |
| 596 | `show.table` | function | `table(list)` | Builds the table of the given first-run checks with the columns Check, Result and What was found. |
| 607 | `say1` | function | `say1(t)` | Shows the current step of the first-run check in the line next to its button. |
| 660 | `isCim` | function | `isCim = function (e)` | Tells whether a saved search is one of the shipped packs that run on Splunk's data models, by its name `AETHD Pack <number> - cim`. |


### aeternae_threat_hunting/appserver/static/aeth_triage.js

*Script of the Triage queue page: analysts claim, close, mute, note and escalate alerts, and every change is audited.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 45 | `formKey` | function | `formKey()` | Returns Splunk's form key for write requests, from `Splunk.util.getFormKey` or else from the `splunkweb_csrf_token` cookie of the current port. |
| 51 | `req` | function | `req(method, url, body, type)` | Sends a request to Splunk, through the gate when it applies, with the form key and session cookie; refuses redirects. Resolves to JSON or plain text and throws on an HTTP error. |
| 62 | `el` | function | `el(tag, attrs, kids)` | Creates an HTML element with attributes, `text` content and `on` event listeners, and appends the children; strings become text nodes and empty children are skipped. |
| 72 | `ago` | function | `ago(t)` | Returns how long ago a Unix time was as short text such as '45s', '12m', '3h' or '4d'; an empty string when the value is not a time. |
| 79 | `when` | function | `when(t)` | Formats a Unix time as 'YYYY-MM-DD HH:MM:SS UTC'; returns an empty string for an empty or invalid value. |
| 83 | `newId` | function | `newId(p)` | Returns a new id made of the given prefix, today's date (yymmdd) and six random hex digits, for example for a note. |
| 88 | `audit` | function | `audit(ev)` | Adds time and actor to an event and posts it to index `aeth_audit`; when that is refused, writes it to the `aeth_audit_outbox` collection. Never rejects, so triage goes on. |
| 95 | `searchUrl` | function | `searchUrl(q, earliest)` | Builds the address of the app's search page for a query, from the given earliest time (default all time) until now. |
| 106 | `clientPick` | function | `clientPick(v)` | Returns the value as a string when it is a valid picker value ('-' for this site, or 1 to 40 lowercase letters, digits, `_` or `-`), otherwise an empty string. |
| 109 | `clientPicks` | function | `clientPicks(v)` | Turns a comma-separated string from `?client=`, a list or one value into a list of valid picker values without repeats; anything invalid is dropped. |
| 117 | `clientParam` | function | `clientParam(picks)` | Joins the valid picks with commas, ready for the `client` parameter of the page address. |
| 118 | `pickList` | function | `pickList(picks)` | Returns the picks as a list: a list as it is, one value wrapped in a list, and nothing picked as an empty list. |
| 120 | `clientId` | function | `clientId(rec)` | Returns the client id of a record as trimmed text; a missing `client_id`, an empty one and '-' all return an empty string, which means this site. |
| 123 | `clientRecs` | function | `clientRecs(rows)` | Maps raw `aeth_clients` rows to `{id, name, off, removed, macro}` and sorts them by name with removed clients last; a macro that is not a plain name is dropped. |
| 133 | `loadClientList` | function | `loadClientList(get)` | Reads the whole client registry in pages of 1,000 through the given `get`, waits until the user's scope is known, and resolves to the sorted client list. One unreadable page rejects it. |
| 135 | `loadClientList.page` | function | `page(skip)` | Reads the registry page that starts at `skip`, adds rows not seen before, and goes on until a page brings nothing new; then returns the finished client list. |
| 144 | `clientOf` | function | `clientOf(list, id)` | Finds a client in the list by id, or returns null. Builds an id index on the list object at the first call. |
| 149 | `clientName` | function | `clientName(list, id)` | Returns the name of the client with this id, or an empty string when the list does not hold it. |
| 156 | `clientNewPick` | function | `clientNewPick(list, pick, mode)` | Corrects the pick for a new record: a removed client, or one the user may not work, is replaced by '-', by '?' (scope mode) or by the user's first client. |
| 162 | `clientOptions` | function | `clientOptions(list, pick, find, mode)` | Builds the option pairs of a one-value client picker for the mode (filter, 'assign' or 'scope') and the find text, lists at most 200 clients, and returns them with the count left out. |
| 185 | `clientCond` | function | `clientCond(picks)` | Builds the KV store condition for the picked clients: null for none or for more than 50, one `client_id` term for one, an `$or` of terms for several. |
| 189 | `withClient` | function | `withClient(query, picks)` | Adds the client condition for the picks to a KV store query with `$and`; returns the query alone when no condition applies. |
| 193 | `inClient` | function | `inClient(rec, picks)` | Returns true when the record belongs to one of the picked clients, or when nothing is picked. |
| 195 | `thisSite` | function | `thisSite(rec)` | Returns true when a record belongs to the site itself: no `client_id` field, an empty one or '-'. |
| 209 | `roleNames` | function | `roleNames(v)` | Splits a role list (array, or text with commas, semicolons or spaces) into lowercase role names without empty entries. |
| 211 | `clientRoleName` | function | `clientRoleName(id)` | Returns the name of a client's own Splunk role: `aeth_client_` and the id in lowercase, with every other character than a-z, 0-9 and `_` replaced by `_`. |
| 212 | `clientScope` | function | `clientScope(userRoles, socRoles, rows)` | Works out which clients a user may work from the user's roles, the SOC roles and the registry rows. Returns `{known, all, ids}`; admin, SOC roles and an empty registry give all. |
| 229 | `setScope` | function | `setScope(s)` | Stores the scope object as the page's `SCOPE` and returns it. |
| 231 | `mayWorkId` | function | `mayWorkId(id)` | Returns true when the scope is known and the user works every client or the client with this id; the site itself counts only for users who work every client. |
| 232 | `mayWork` | function | `mayWork(rec)` | Returns true when the user may work the client that the record belongs to. |
| 237 | `gated` | function | `gated(url)` | Rewrites a KV store address to the `/services/aeth/gate` endpoint when the gate handles that collection for this user; every other address comes back unchanged. |
| 242 | `useGate` | function | `useGate(w)` | Records which collections must be read through the gate, taken from its whoami answer; clears the list for a user who works all clients or when there is no answer. Returns the answer. |
| 243 | `askGate` | function | `askGate()` | Asks the gate endpoint once per page load who the user is (`op=whoami`), shares the answer in `window.__aethGate`, and resolves to it, or to null when there is no usable gate. |
| 252 | `loadScope` | function | `loadScope()` | Finds out which clients the user may work, from the gate or else from the user's roles, the `access` setting and the registry, and stores it. Any failure gives no clients, never all. |
| 255 | `loadScope.j` | function | `j(u)` | Reads one Splunk address as JSON; resolves to null on a 404 and throws on any other HTTP error. |
| 263 | `loadScope.page` | function | `page(skip)` | Reads the registry's role fields 1,000 rows at a time and, after the last page, returns the user's scope from `clientScope`. Throws when the answer is not a list. |
| 277 | `scopedPicks` | function | `scopedPicks(picks)` | Narrows the ticked clients to those the user may work. Returns null for everything, an empty list for nothing at all, and all of the user's clients when nothing usable is ticked. |
| 284 | `clientPasses` | function | `clientPasses(picks)` | Returns the server reads needed for the picked clients: one entry per read with `picks` for the server filter and `keep` for rows the page must pick out itself. |
| 287 | `clientPasses.keep` | function | `keep = function ()` | Rejects every record; used for the pass of a user who has no client to work. |
| 288 | `clientPasses.keep` | function | `keep = function (rec)` | Keeps a record when it belongs to one of the ticked clients; used when too many are ticked for one server condition. |
| 292 | `scopeOf` | function | `scopeOf(rec)` | Returns the policy scope of a mute or tuning record: 'all' (also when the field is missing), 'client', or 'unknown' for any other text. |
| 293 | `clientLabel` | function | `clientLabel(rec, list)` | Returns the display name of a record's client: the registry name, the name stored on the record or the id; 'This site' when it has no client. |
| 294 | `scopeLabel` | function | `scopeLabel(rec, list)` | Returns the text that says who a policy record applies to: 'All clients', the client's name, or a note that an unknown scope applies to no client. |
| 296 | `appliesTo` | function | `appliesTo(rec, picks)` | Returns true when a scoped record matters for the picked clients: its scope is all clients, it belongs to a picked client, or nothing is picked. |
| 298 | `clientRuleKey` | function | `clientRuleKey(id, ruleId)` | Builds the `aeth_client_rules` key of a detection switched off for one client: the client id ('-' for the site), a vertical bar and the rule id. |
| 302 | `clientPicker` | function | `clientPicker(list, pick, onPick, mode)` | Builds the select for one client, with a find box above 200 clients, and calls `onPick` on a change or when the pick had to be corrected. Returns null when there is nothing to choose. |
| 307 | `clientPicker.fill` | function | `fill()` | Refills the select from `clientOptions` for the current find text, keeps the pick selected and adds a disabled line that counts the clients not listed. |
| 320 | `clientsLabel` | function | `clientsLabel(list, picks)` | Returns the text of the multi-select button: all clients, all my clients, 'This site', one client's name, or the number of clients. |
| 327 | `clientChoices` | function | `clientChoices(list, picks, find, every)` | Builds the `[value, label, ticked]` rows of the multi-select: this site, ticked clients, then the rest. Applies the find text and stops at 200 clients unless `every` is set. |
| 330 | `clientChoices.hit` | function | `hit(text)` | Returns true when the text contains the find text, or when there is no find text. |
| 347 | `clientMulti` | function | `clientMulti(list, picks, onPick)` | Builds the drop-down with tick boxes for several clients, a find box above 20 clients and the All, None and Apply controls. Calls `onPick` once on close or Apply; null when there is nothing to pick. |
| 360 | `clientMulti.label` | function | `label()` | Writes the current choice, such as '3 clients', on the button of the multi-select. |
| 361 | `clientMulti.set` | function | `set(v, on)` | Adds a client value to the ticked list or removes it, without doubling an entry. |
| 362 | `clientMulti.fill` | function | `fill()` | Redraws the tick box rows for the find text, connects each box to the ticked list, and adds a line with the number of clients not listed. |
| 371 | `clientMulti.apply` | function | `apply()` | Drops ticks for clients the user may not work and calls `onPick` with the list, but only when the choice differs from the one applied last. |
| 375 | `clientMulti.each` | function | `each(on)` | Ticks or unticks every client that matches the find text, also those beyond the 200 listed, then redraws the rows and the button text. |
| 388 | `readPage` | function | `readPage(get, path)` | Reads one page of a collection through `get` and resolves to its rows; throws when the answer is not a list, so that an error page never looks like the end. |
| 414 | `pagedList` | function | `pagedList(cfg)` | Creates the object that reads a KV collection page by page: loaded `rows`, the place of each pass, the `more`, `busy` and `failed` marks, and the methods `reload`, `next`, `loadAll` and `stop`. |
| 416 | `pagedList.changed` | function | `changed(what)` | Tells the page that the list changed ('busy', 'page' or 'done') by calling `cfg.changed` when there is one. |
| 417 | `pagedList.mark` | function | `mark(rows)` | Returns a fingerprint of a page (row count, first key and last key) that shows when the server sent the same page twice. |
| 420 | `pagedList.fetch` | function | `fetch(ps, from, want, gen)` | Reads each pass onward from its stored place until it has `want` more rows, ends or fails. Resolves to rows, places, read count and error text, never rejects, and does not change the list. |
| 423 | `pagedList.fetch.pass` | function | `pass(i)` | Reads one pass, works out how many pages it may take, and goes on to the next pass; skips a pass that is marked as having no client. |
| 427 | `pagedList.fetch.pass.page` | function | `page()` | Reads one page of the pass, keeps new rows that pass the `keep` test, moves the place forward and repeats. Throws when a full page comes back twice. |
| 448 | `pagedList.take` | function | `take(r, fresh, sort)` | Puts the result of a read into the list without repeating a key, replaces the old rows when `fresh`, sorts lists of several passes, and updates `more`, `failed` and `complete`. |
| 457 | `pagedList.L.reload` | function | `L.reload = function (want, fresh)` | Reads the list again from the top as a new generation, which cancels older reads; `fresh` empties the rows at once. Resolves to true when its result became the list. |
| 470 | `pagedList.L.next` | function | `L.next = function (want)` | Reads about `want` more rows from where the list stopped, also as a retry after a failed page. Resolves to false when a read is under way or nothing is left. |
| 485 | `pagedList.sweep` | function | `sweep(gen, want)` | Reads the passes in `_key` order, each page asking for keys after the last one, so changes during the read cannot skip rows. Replaces listed rows with newer copies and remembers its place. |
| 489 | `pagedList.sweep.finish` | function | `finish(failed)` | Ends a read by key: clears the busy marks, stores the error text, works out `more` and `complete`, sorts the rows and reports 'done'. |
| 497 | `pagedList.sweep.page` | function | `page()` | Reads the next page by key, checks that the keys ascend, merges its rows and goes on until the passes end, Stop is pressed, the page limit is reached or a read fails. |
| 526 | `pagedList.L.loadAll` | function | `L.loadAll = function ()` | Reads everything that is left, by key when every pass has a `sweep`, otherwise by position, and reports each page. Does nothing while another read is running. |
| 531 | `pagedList.L.loadAll.step` | function | `step()` | Reads one more page by position, adds it and repeats until the list is complete, stopped or failed; then sorts the rows and reports 'done'. |
| 543 | `pagedList.L.stop` | function | `L.stop = function ()` | Ends a running 'Load all' after the page being read; the rows already loaded stay. |
| 550 | `alertQuery` | function | `alertQuery(view, picks, open)` | Builds the KV store query for the open, closed or all view from the list of open statuses, with the client condition for the picks added. |
| 560 | `silencedRule` | function | `silencedRule(key)` | Reads the dedupe key of a noise governor notice and returns the rule id and client it names; `client` is null for the old key form. Returns null for any other key. |
| 568 | `countLine` | function | `countLine(n, more, read, local, failed)` | Returns the sentence about how many alerts are loaded, whether more are available, how many were read to find them, and why the last read failed. |
| 575 | `groupByClient` | function | `groupByClient(rows, list, open)` | Groups alert rows by client into `{id, name, rows, open}`, this site first and then by name, and counts the open alerts of each group; the row order is kept. |
| 589 | `clientSearch` | function | `clientSearch(list, alert)` | Builds a search with the macro of the alert's client and the alert's host when it can be quoted safely. Returns an empty string when the client has no macro. |
| 596 | `byUrgency` | function | `byUrgency(a, b)` | Compares two alerts for sorting: higher severity first, then the latest `last_seen`, then `_key`, so that no two alerts tie. |
| 603 | `ruleInfoSearch` | function | `ruleInfoSearch(ruleId)` | Builds the search that reads description, false positives, triage guide and origin of a rule, from `aeth_pack_rules` for pack rules and from `aeth_detections` for all others. |
| 609 | `alertSweep` | function | `alertSweep(q, after, limit)` | Builds the `aeth_alerts` address of the page after a given `_key`, in key order, for the given query; 'Load all' uses it. |
| 613 | `alertPath` | function | `alertPath(q, skip, limit)` | Builds the `aeth_alerts` address of one page by position, sorted by severity, last seen and key, for the given query. |
| 621 | `get` | function | `get = function (path)` | Reads one page of a KV collection for the alert queue with a GET request to the app's collection address. |
| 622 | `passes` | function | `passes = function ()` | Returns the reads that make up the queue for the current view and ticked clients, each with its row filter, its path by position and its path by key. |
| 625 | `passes.path` | function | `path = function (skip, size)` | Returns the address of the queue page at a position, in order of urgency, for the query of this pass. |
| 625 | `passes.sweep` | function | `sweep = function (after, size)` | Returns the address of the queue page that follows a given key, for the query of this pass. |
| 629 | `changed` | function | `changed = function (what)` | Takes over the loaded rows as `alerts` and redraws what the event needs: the table when a read begins and at every fourth page, the progress text at other pages, all at the end. |
| 636 | `pinWanted` | function | `pinWanted()` | Finds the alert that a link asked for in the loaded rows, or reads it by `alert_id` and puts it on top when the user may see it; selects it at the first load. |
| 648 | `load` | function | `load(fresh)` | Reads the queue again from the top, as far down as it was loaded, then adds the alert asked for by a link and redraws the page. `fresh` drops the listed alerts at once. |
| 655 | `reset` | function | `reset()` | Forgets the listed alerts, the linked alert and the number of drawn rows, and reads the queue from the top; used when a filter that the server applies changes. |
| 659 | `loadMore` | function | `loadMore()` | Reads one more page of 500 alerts from where the list stopped; the Retry button calls it as well. |
| 660 | `loadAll` | function | `loadAll()` | Starts reading the rest of the queue, page after page, until it ends, fails or Stop is pressed. |
| 661 | `window.AETH_reload` | function | `window.AETH_reload = function ()` | Reloads the alert queue; a global function that the AI assist box calls after it has acted on alerts. |
| 664 | `counts` | function | `counts()` | Counts the alerts per severity that pass every filter except the severity filter, for the four counter buttons. |
| 671 | `inView` | function | `inView(a)` | Returns true when the alert's status fits the chosen view (open, closed or all), so an alert that was just closed leaves the open list at once. |
| 684 | `compactAge` | function | `compactAge(seconds)` | Formats a number of seconds as whole seconds, minutes, hours or days, such as '5m' or '2d', rounded down. |
| 690 | `alertAge` | function | `alertAge(a)` | Returns the seconds since the alert was created, never below 0, or null when its `created` time is missing or invalid. |
| 694 | `overdue` | function | `overdue(a)` | Returns true when an alert is still new, has no owner and no acknowledgement, and is older than the target time for its severity. |
| 698 | `visible` | function | `visible(anySeverity)` | Returns the loaded alerts that pass the view, severity, Mine, Unassigned or Overdue filters and the search text. `anySeverity` leaves the severity filter out. |
| 712 | `showClients` | function | `showClients()` | Returns true when the registry has clients or a client filter is set, which decides whether the table shows client data. |
| 713 | `keepClient` | function | `keepClient()` | Writes the ticked clients into the `client` parameter of the page address without reloading; leaves it out when the list is empty or longer than 1,500 characters. |
| 722 | `clientBox` | function | `clientBox()` | Returns the client multi-select and builds a new one only when the choice or the client list changed, so an open menu survives a redraw. A new choice reloads the queue. |
| 727 | `render` | function | `render()` | Redraws the whole triage page: severity counters, filters, alert table and detail panel, and keeps the scroll position of the list. |
| 733 | `render.click` | function | `click = function ()` | Turns the severity filter of the pressed counter on or off and redraws the page. |
| 737 | `render.change` | function | `change = function (e)` | Switches between open, closed and all alerts and reads the queue again from the server. |
| 741 | `render.input` | function | `input = function (e)` | Takes the search text as the filter for the loaded alerts, drops the alert asked for by a link, and redraws the table. |
| 742 | `render.change` | function | `change = function (e)` | Turns the 'Mine' filter on or off and redraws the table. |
| 744 | `render.change` | function | `change = function (e)` | Sets the assignment filter (everyone, unassigned or overdue) and redraws the table. |
| 746 | `render.click` | function | `click = function ()` | Reads the queue again from the top when Refresh is pressed. |
| 755 | `assignToMe` | function | `assignToMe(a, claim)` | Makes the current user the owner of an alert, moves a new one to 'triage' and adds a note. `claim` makes the save fail when somebody else already owns it. |
| 761 | `claimNext` | function | `claimNext(rows)` | Tries up to five open alerts without an owner from the list, one after another, until one can be assigned to the user; then selects it. |
| 765 | `claimNext.finish` | function | `finish(a)` | Ends the claim run: writes the result text, selects the claimed alert, clears an assignment filter that would hide it, and redraws the page. |
| 775 | `claimNext.next` | function | `next()` | Tries to claim the next candidate and shows the progress; goes on to the following one when the save fails. |
| 786 | `closeTicked` | function | `closeTicked(list, kind, reason)` | Closes every ticked alert one after another with the same decision and reason, writes a note on each, closes their tickets, and reports how many failed or kept an open ticket. |
| 789 | `closeTicked.next` | function | `next()` | Closes the next ticked alert and its ticket, counts the result, updates the progress text and goes on; an alert that fails stays ticked. |
| 808 | `assignTicked` | function | `assignTicked(list)` | Assigns the ticked open alerts that are not yet the user's to the user, one after another, and reports how many worked; failed ones stay ticked. |
| 813 | `assignTicked.next` | function | `next()` | Assigns the next alert of the batch, counts success or failure, updates the progress text and goes on. |
| 830 | `pick` | function | `pick(a)` | Returns the tick box of an alert row; a click adds the alert to the ticked ones or removes it, without selecting the row, and redraws the table. |
| 835 | `runBulk` | function | `runBulk(ids)` | Sends up to 25 ticked alerts, two at a time, to the server search `aethai action=triage mode=act`, counts finished and closed ones, stops at the first failure and reloads the queue. |
| 868 | `loadingText` | function | `loadingText()` | Returns the progress text of 'Load all' with the number of alerts read so far. |
| 869 | `moreButtons` | function | `moreButtons()` | Returns the controls for reading on: progress text and Stop while 'Load all' runs, otherwise 'Load more' (or Retry) and 'Load all', disabled during a read. |
| 871 | `moreButtons.click` | function | `click = function (e)` | Stops 'Load all' after the page being read and disables the Stop button. |
| 878 | `countBar` | function | `countBar(shown, rows)` | Builds the line that says how many alerts are loaded, shown and drawn, warns that filters look only at loaded alerts, and holds the buttons to load more. |
| 885 | `drawTable` | function | `drawTable()` | Updates the severity counters and rebuilds the alert table, and keeps the scroll position of the list. |
| 924 | `fillTable` | function | `fillTable(box)` | Fills the list: batch buttons, the form that closes ticked alerts, the count line and the rows, grouped by client if asked. Clears a selection that is no longer visible. |
| 951 | `fillTable.change` | function | `change = function (e)` | Turns grouping by client on or off and redraws the table. |
| 959 | `fillTable.click` | function | `click = function ()` | Claims the next open unassigned alert of the visible rows when 'Claim next' is pressed. |
| 961 | `fillTable.click` | function | `click = function ()` | Assigns the ticked open alerts to the user when 'Assign ticked to me' is pressed. |
| 976 | `fillTable.click` | function | `click = function ()` | Closes the form for closing ticked alerts without saving and redraws the table. |
| 995 | `fillTable.click` | function | `click = function ()` | Selects the clicked alert, marks its row and shows its details. |
| 1006 | `fillTable.click` | function | `click = function ()` | Draws up to 500 more of the loaded alerts as table rows. |
| 1012 | `save` | function | `save(a, change, note)` | Saves a change to an alert with its note and an audit event, without a policy change; passes everything on to `saveChecked`. |
| 1017 | `saveChecked` | function | `saveChecked(a, change, note, policy)` | Reads the alert again and checks that the user may change it, then writes the policy change, the note, the alert and an audit event. Rejects on failure; resolves to a warning when only the policy change is certain. |
| 1045 | `savePolicy` | function | `savePolicy(a, note, policy)` | Runs a policy change (mute or rule switch) and writes its note on the alert, redraws the page, and shows a warning when the change was made but could not be recorded. |
| 1052 | `noteFor` | function | `noteFor(a, kind, text)` | Builds a note record for an alert with a new note id, the time, the current user, the kind and the text; it does not save it. |
| 1059 | `flash` | function | `flash(msg)` | Shows a message under the alert's buttons, or hides the message line when the text is empty. |
| 1060 | `oneshot` | function | `oneshot(spl)` | Runs a search at once through the Splunk search API and resolves to its first result row, or to an empty object. |
| 1065 | `ticket` | function | `ticket(action, a, text)` | Runs the server command `aethticket` for an alert (create, sync or close) with optional text, escaped and cut to 3,000 characters. Rejects on a bad alert id or a failed answer. |
| 1076 | `closeTicket` | function | `closeTicket(a, kind, reason)` | Closes the ticket of a closed alert and puts the reason on it. Resolves to an empty string when done or when there is no ticket, otherwise to a message that it is still open. |
| 1081 | `reloadOne` | function | `reloadOne(a)` | Reads one alert again and replaces it in the list and the selection, or removes it when it is gone or belongs to a client the user may not work; then redraws the page. |
| 1094 | `resolveBar` | function | `resolveBar(a)` | Builds the action buttons of an alert: close, escalate, mute, switch the rule off or reopen, depending on its status and the user's rights, with the form that asks for a reason. |
| 1100 | `resolveBar.ask` | function | `ask(title, hint, button, needText, run, scoped)` | Opens the form under the buttons with a title, a reason box and, for policy changes, the choice of client or all clients; runs `run(text, target)` when it is confirmed. |
| 1105 | `resolveBar.ask.click` | function | `click = function ()` | Checks that a needed reason is written and that the user may change policy for the chosen scope, then runs the action; on an error shows it and enables the button again. |
| 1113 | `resolveBar.ask.click` | function | `click = function ()` | Hides the reason form and clears the message when Cancel is pressed. |
| 1125 | `resolveBar.click` | function | `click = function ()` | Asks for a reason, then saves the alert with this closing status and a note, closes its ticket too and reloads the alert. |
| 1135 | `resolveBar.click` | function | `click = function ()` | Asks for an optional text, saves it as a note, creates a ticket through `aethticket`, reloads the alert and reports a failed ticket email. |
| 1148 | `resolveBar.click` | function | `click = function ()` | Asks for a reason and scope, then writes a 30-day mute of this detection for the alert's entity to `aeth_suppress` and a note on the alert. |
| 1158 | `resolveBar.click` | function | `click = function ()` | Asks for a reason and scope, then switches the detection off in `aeth_client_rules` (one client) or `aeth_rule_state` (all), creating the record when it is missing, and writes a note. |
| 1175 | `resolveBar.click` | function | `click = function ()` | Asks for a reason, sets the closed alert back to 'triage' with a note, changes the view to all alerts and reloads the queue. |
| 1188 | `switchedOff` | function | `switchedOff(a, bar, cid, who, many)` | Looks up whether the alert's detection is off for its client or for everyone, and adds a separate 'switch back on' button for each. Only for users who work all clients. |
| 1195 | `switchedOff.state` | function | `state(coll, key, assume)` | Reads one switch record and resolves to true when its state is 'off'; resolves to false when it is missing or cannot be read. |
| 1199 | `switchedOff.button` | function | `button(label, title, coll, key, note)` | Adds a button that deletes one switch record, which turns the detection back on, and notes it on the alert. |
| 1200 | `switchedOff.button.click` | function | `click = function ()` | Checks the user's rights again, deletes the switch record from its collection, saves a note on the alert and redraws the page; shows an error when it fails. |
| 1218 | `folded` | function | `folded(box, text, kind)` | Adds a text block that shows its first lines, with a 'Show all' button only when the text is longer than the block. |
| 1221 | `folded.click` | function | `click = function ()` | Shows the whole text or folds it again, and changes the button label to match. |
| 1226 | `drawDetail` | function | `drawDetail()` | Redraws the detail panel of the selected alert: status, severity, owner, actions, facts, links, rule information and notes. Sets `window.AETH_SELECTED` for the AI assist box. |
| 1245 | `drawDetail.click` | function | `click = function ()` | Assigns the selected alert to the current user and redraws the table and the detail panel; shows an error when the save fails. |
| 1255 | `drawDetail.click` | function | `click = function ()` | Reads the ticket status back from the ticket system through `aethticket action=sync` and reloads the alert. |
| 1277 | `drawDetail.click` | function | `click = function ()` | Saves the typed text as a note on the alert, empties the box if it was not changed meanwhile, and reloads the notes. |
| 1304 | `loadRuleInfo` | function | `loadRuleInfo(a, box)` | Adds what is known about the alert's detection: description, triage guide, false positives, author, licence and source from the catalogue, or, for an own alert, what its author wrote in Setup. Stays silent when nothing is found. |
| 1333 | `loadNotes` | function | `loadNotes(a, box)` | Reads the notes of an alert from `aeth_notes`, oldest first, and lists them with id, author, time and kind. Drops an answer that a newer request has overtaken. |
| 1349 | `promoteForm` | function | `promoteForm()` | Builds the form in `aeth-promote` that sends the results of a saved hunt to the alert queue, and fills its list with the saved searches named 'AETH - ...'. |
| 1355 | `promoteForm.click` | function | `click = function ()` | Runs the chosen hunt over the last 7 days and pipes up to 500 results to the `aeth_queue` alert action with the chosen severity and entity fields; then reloads the queue. |


### aeternae_threat_hunting/appserver/static/aeth_tuning.js

*Script of the Tuning page: lists exclusions, switched-off detections and mutes, per client, each with Undo.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 24 | `el` | function | `el(tag, attrs, kids)` | Creates an element for the tuning page from a tag, attributes (`text` sets its text content) and children; strings become text nodes and empty children are skipped. |
| 30 | `key` | function | `key()` | Returns the form key of this Splunk Web from the cookie `splunkweb_csrf_token_<port>`, or an empty string. |
| 31 | `call` | function | `call(method, url, body)` | Sends a JSON request to Splunk, through the gate when it applies. Resolves to the parsed answer, or to an empty object for a delete or a status other than 200; throws on an HTTP error. |
| 37 | `now` | function | `now()` | Returns the current time as whole seconds since 1970, used for the `at` and `undone_at` fields. |
| 38 | `when` | function | `when(t)` | Formats a Unix time as 'YYYY-MM-DD HH:MM UTC', or returns an empty string when there is none. |
| 40 | `fail` | function | `fail(e)` | Shows in the page's status line that a change did not go through, with the error message. |
| 41 | `conds` | function | `conds(t)` | Turns the JSON conditions of an exclusion into readable text such as 'Image = x AND User = y'; returns an empty string when they cannot be parsed. |
| 43 | `card` | function | `card(title, lines, who, cls, buttons, scope)` | Builds one policy card with a title, detail lines, the scope label, the facts about who made it and when, and its action buttons. |
| 49 | `button` | function | `button(label, fn)` | Builds a button that runs an action once, reloads all lists when it worked, and shows the error and enables itself again when it failed. |
| 51 | `canChange` | function | `canChange(rec)` | Returns true when the user works every client, because only the SOC roles may change exclusions, mutes and rule switches; the record itself is not looked at. |
| 52 | `setState` | function | `setState(t, state)` | Reads an exclusion again and saves the change to `aeth_tuning`: state `undone` or `active`, or for `keep` an `until` of 0, so it never expires. Rejects when it changed meanwhile or the user may not change it. |
| 75 | `clientPick` | function | `clientPick(v)` | Returns the value as a string when it is a valid picker value ('-' for this site, or 1 to 40 lowercase letters, digits, `_` or `-`), otherwise an empty string. |
| 78 | `clientPicks` | function | `clientPicks(v)` | Turns a comma-separated string from `?client=`, a list or one value into a list of valid picker values without repeats; anything invalid is dropped. |
| 86 | `clientParam` | function | `clientParam(picks)` | Joins the valid picks with commas, ready for the `client` parameter of the page address. |
| 87 | `pickList` | function | `pickList(picks)` | Returns the picks as a list: a list as it is, one value wrapped in a list, and nothing picked as an empty list. |
| 89 | `clientId` | function | `clientId(rec)` | Returns the client id of a record as trimmed text; a missing `client_id`, an empty one and '-' all return an empty string, which means this site. |
| 92 | `clientRecs` | function | `clientRecs(rows)` | Maps raw `aeth_clients` rows to `{id, name, off, removed, macro}` and sorts them by name with removed clients last; a macro that is not a plain name is dropped. |
| 102 | `loadClientList` | function | `loadClientList(get)` | Reads the whole client registry in pages of 1,000 through the given `get`, waits until the user's scope is known, and resolves to the sorted client list. One unreadable page rejects it. |
| 104 | `loadClientList.page` | function | `page(skip)` | Reads the registry page that starts at `skip`, adds rows not seen before, and goes on until a page brings nothing new; then returns the finished client list. |
| 113 | `clientOf` | function | `clientOf(list, id)` | Finds a client in the list by id, or returns null. Builds an id index on the list object at the first call. |
| 118 | `clientName` | function | `clientName(list, id)` | Returns the name of the client with this id, or an empty string when the list does not hold it. |
| 125 | `clientNewPick` | function | `clientNewPick(list, pick, mode)` | Corrects the pick for a new record: a removed client, or one the user may not work, is replaced by '-', by '?' (scope mode) or by the user's first client. |
| 131 | `clientOptions` | function | `clientOptions(list, pick, find, mode)` | Builds the option pairs of a one-value client picker for the mode (filter, 'assign' or 'scope') and the find text, lists at most 200 clients, and returns them with the count left out. |
| 154 | `clientCond` | function | `clientCond(picks)` | Builds the KV store condition for the picked clients: null for none or for more than 50, one `client_id` term for one, an `$or` of terms for several. |
| 158 | `withClient` | function | `withClient(query, picks)` | Adds the client condition for the picks to a KV store query with `$and`; returns the query alone when no condition applies. |
| 162 | `inClient` | function | `inClient(rec, picks)` | Returns true when the record belongs to one of the picked clients, or when nothing is picked. |
| 164 | `thisSite` | function | `thisSite(rec)` | Returns true when a record belongs to the site itself: no `client_id` field, an empty one or '-'. |
| 178 | `roleNames` | function | `roleNames(v)` | Splits a role list (array, or text with commas, semicolons or spaces) into lowercase role names without empty entries. |
| 180 | `clientRoleName` | function | `clientRoleName(id)` | Returns the name of a client's own Splunk role: `aeth_client_` and the id in lowercase, with every other character than a-z, 0-9 and `_` replaced by `_`. |
| 181 | `clientScope` | function | `clientScope(userRoles, socRoles, rows)` | Works out which clients a user may work from the user's roles, the SOC roles and the registry rows. Returns `{known, all, ids}`; admin, SOC roles and an empty registry give all. |
| 198 | `setScope` | function | `setScope(s)` | Stores the scope object as the page's `SCOPE` and returns it. |
| 200 | `mayWorkId` | function | `mayWorkId(id)` | Returns true when the scope is known and the user works every client or the client with this id; the site itself counts only for users who work every client. |
| 201 | `mayWork` | function | `mayWork(rec)` | Returns true when the user may work the client that the record belongs to. |
| 206 | `gated` | function | `gated(url)` | Rewrites a KV store address to the `/services/aeth/gate` endpoint when the gate handles that collection for this user; every other address comes back unchanged. |
| 211 | `useGate` | function | `useGate(w)` | Records which collections must be read through the gate, taken from its whoami answer; clears the list for a user who works all clients or when there is no answer. Returns the answer. |
| 212 | `askGate` | function | `askGate()` | Asks the gate endpoint once per page load who the user is (`op=whoami`), shares the answer in `window.__aethGate`, and resolves to it, or to null when there is no usable gate. |
| 221 | `loadScope` | function | `loadScope()` | Finds out which clients the user may work, from the gate or else from the user's roles, the `access` setting and the registry, and stores it. Any failure gives no clients, never all. |
| 224 | `loadScope.j` | function | `j(u)` | Reads one Splunk address as JSON; resolves to null on a 404 and throws on any other HTTP error. |
| 232 | `loadScope.page` | function | `page(skip)` | Reads the registry's role fields 1,000 rows at a time and, after the last page, returns the user's scope from `clientScope`. Throws when the answer is not a list. |
| 246 | `scopedPicks` | function | `scopedPicks(picks)` | Narrows the ticked clients to those the user may work. Returns null for everything, an empty list for nothing at all, and all of the user's clients when nothing usable is ticked. |
| 253 | `clientPasses` | function | `clientPasses(picks)` | Returns the server reads needed for the picked clients: one entry per read with `picks` for the server filter and `keep` for rows the page must pick out itself. |
| 256 | `clientPasses.keep` | function | `keep = function ()` | Rejects every record; used for the pass of a user who has no client to work. |
| 257 | `clientPasses.keep` | function | `keep = function (rec)` | Keeps a record when it belongs to one of the ticked clients; used when too many are ticked for one server condition. |
| 261 | `scopeOf` | function | `scopeOf(rec)` | Returns the policy scope of a mute or tuning record: 'all' (also when the field is missing), 'client', or 'unknown' for any other text. |
| 262 | `clientLabel` | function | `clientLabel(rec, list)` | Returns the display name of a record's client: the registry name, the name stored on the record or the id; 'This site' when it has no client. |
| 263 | `scopeLabel` | function | `scopeLabel(rec, list)` | Returns the text that says who a policy record applies to: 'All clients', the client's name, or a note that an unknown scope applies to no client. |
| 265 | `appliesTo` | function | `appliesTo(rec, picks)` | Returns true when a scoped record matters for the picked clients: its scope is all clients, it belongs to a picked client, or nothing is picked. |
| 267 | `clientRuleKey` | function | `clientRuleKey(id, ruleId)` | Builds the `aeth_client_rules` key of a detection switched off for one client: the client id ('-' for the site), a vertical bar and the rule id. |
| 271 | `clientPicker` | function | `clientPicker(list, pick, onPick, mode)` | Builds the select for one client, with a find box above 200 clients, and calls `onPick` on a change or when the pick had to be corrected. Returns null when there is nothing to choose. |
| 276 | `clientPicker.fill` | function | `fill()` | Refills the select from `clientOptions` for the current find text, keeps the pick selected and adds a disabled line that counts the clients not listed. |
| 289 | `clientsLabel` | function | `clientsLabel(list, picks)` | Returns the text of the multi-select button: all clients, all my clients, 'This site', one client's name, or the number of clients. |
| 296 | `clientChoices` | function | `clientChoices(list, picks, find, every)` | Builds the `[value, label, ticked]` rows of the multi-select: this site, ticked clients, then the rest. Applies the find text and stops at 200 clients unless `every` is set. |
| 299 | `clientChoices.hit` | function | `hit(text)` | Returns true when the text contains the find text, or when there is no find text. |
| 316 | `clientMulti` | function | `clientMulti(list, picks, onPick)` | Builds the drop-down with tick boxes for several clients, a find box above 20 clients and the All, None and Apply controls. Calls `onPick` once on close or Apply; null when there is nothing to pick. |
| 329 | `clientMulti.label` | function | `label()` | Writes the current choice, such as '3 clients', on the button of the multi-select. |
| 330 | `clientMulti.set` | function | `set(v, on)` | Adds a client value to the ticked list or removes it, without doubling an entry. |
| 331 | `clientMulti.fill` | function | `fill()` | Redraws the tick box rows for the find text, connects each box to the ticked list, and adds a line with the number of clients not listed. |
| 340 | `clientMulti.apply` | function | `apply()` | Drops ticks for clients the user may not work and calls `onPick` with the list, but only when the choice differs from the one applied last. |
| 344 | `clientMulti.each` | function | `each(on)` | Ticks or unticks every client that matches the find text, also those beyond the 200 listed, then redraws the rows and the button text. |
| 357 | `readPage` | function | `readPage(get, path)` | Reads one page of a collection through `get` and resolves to its rows; throws when the answer is not a list, so that an error page never looks like the end. |
| 383 | `pagedList` | function | `pagedList(cfg)` | Creates the object that reads a KV collection page by page: loaded `rows`, the place of each pass, the `more`, `busy` and `failed` marks, and the methods `reload`, `next`, `loadAll` and `stop`. |
| 385 | `pagedList.changed` | function | `changed(what)` | Tells the page that the list changed ('busy', 'page' or 'done') by calling `cfg.changed` when there is one. |
| 386 | `pagedList.mark` | function | `mark(rows)` | Returns a fingerprint of a page (row count, first key and last key) that shows when the server sent the same page twice. |
| 389 | `pagedList.fetch` | function | `fetch(ps, from, want, gen)` | Reads each pass onward from its stored place until it has `want` more rows, ends or fails. Resolves to rows, places, read count and error text, never rejects, and does not change the list. |
| 392 | `pagedList.fetch.pass` | function | `pass(i)` | Reads one pass, works out how many pages it may take, and goes on to the next pass; skips a pass that is marked as having no client. |
| 396 | `pagedList.fetch.pass.page` | function | `page()` | Reads one page of the pass, keeps new rows that pass the `keep` test, moves the place forward and repeats. Throws when a full page comes back twice. |
| 417 | `pagedList.take` | function | `take(r, fresh, sort)` | Puts the result of a read into the list without repeating a key, replaces the old rows when `fresh`, sorts lists of several passes, and updates `more`, `failed` and `complete`. |
| 426 | `pagedList.L.reload` | function | `L.reload = function (want, fresh)` | Reads the list again from the top as a new generation, which cancels older reads; `fresh` empties the rows at once. Resolves to true when its result became the list. |
| 439 | `pagedList.L.next` | function | `L.next = function (want)` | Reads about `want` more rows from where the list stopped, also as a retry after a failed page. Resolves to false when a read is under way or nothing is left. |
| 454 | `pagedList.sweep` | function | `sweep(gen, want)` | Reads the passes in `_key` order, each page asking for keys after the last one, so changes during the read cannot skip rows. Replaces listed rows with newer copies and remembers its place. |
| 458 | `pagedList.sweep.finish` | function | `finish(failed)` | Ends a read by key: clears the busy marks, stores the error text, works out `more` and `complete`, sorts the rows and reports 'done'. |
| 466 | `pagedList.sweep.page` | function | `page()` | Reads the next page by key, checks that the keys ascend, merges its rows and goes on until the passes end, Stop is pressed, the page limit is reached or a read fails. |
| 495 | `pagedList.L.loadAll` | function | `L.loadAll = function ()` | Reads everything that is left, by key when every pass has a `sweep`, otherwise by position, and reports each page. Does nothing while another read is running. |
| 500 | `pagedList.L.loadAll.step` | function | `step()` | Reads one more page by position, adds it and repeats until the list is complete, stopped or failed; then sorts the rows and reports 'done'. |
| 512 | `pagedList.L.stop` | function | `L.stop = function ()` | Ends a running 'Load all' after the page being read; the rows already loaded stay. |
| 519 | `switchParts` | function | `switchParts(rec)` | Returns the client id and rule id of a per-client rule switch, read from its key or, when the key has another form, from its fields. |
| 525 | `scopeFields` | function | `scopeFields(pick, list)` | Returns the scope fields of a new exclusion for the picker value: `scope` 'all', or 'client' with the client's id and name. |
| 532 | `nameQueries` | function | `nameQueries(ids)` | Builds up to two searches that look up rule titles by id, one in `aeth_detections` and one in `aeth_pack_rules` for ids that start with 'pack:'. |
| 538 | `newestFirst` | function | `newestFirst(rows)` | Returns a copy of the rows sorted by their `at` time, newest first. |
| 551 | `get` | function | `get = function (path)` | Reads one page of a KV collection for one of the four tuning lists with a GET request. |
| 552 | `passes` | function | `passes = function ()` | Returns the reads for one tuning list: per-client switches are filtered by the server for the ticked clients, the other three collections are read whole. |
| 555 | `passes.keep` | function | `keep = function (rec)` | Keeps an exclusion or a mute when the user works every client, when it is for all clients (also a record from before scopes existed), or when it belongs to one of the user's clients. |
| 558 | `passes.path` | function | `path = function (skip, size)` | Builds the address of one page of this collection by position, sorted by `_key`, with the client condition when there is one. |
| 559 | `passes.sweep` | function | `sweep = function (after, size)` | Builds the address of the page of this collection that follows a given `_key`, combined with the client condition when there is one. |
| 562 | `changed` | function | `changed = function ()` | Redraws the note and the cards whenever one of the four paged lists reports a change. |
| 564 | `keepClient` | function | `keepClient()` | Writes the ticked clients into the `client` parameter of the page address without reloading; removes it when none are ticked or the text is over 1,500 characters. |
| 573 | `field` | function | `field(label, input, cls)` | Wraps an input of the exclusion form in a label with its caption and an optional extra class. |
| 574 | `box` | function | `box(example, more)` | Creates a text input without spell check, with an example as its placeholder and any further attributes given. |
| 605 | `drawPickers` | function | `drawPickers()` | Redraws the client filter with the sentence that says what is shown, and the scope picker of the new exclusion form. A new filter choice updates the address and reloads the lists. |
| 620 | `askNames` | function | `askNames()` | Looks up the titles of up to 100 rule ids on the cards through one-shot searches, stores them in `names`, redraws the page and repeats until every id was asked once. |
| 632 | `load` | function | `load()` | Reads all four collections again from the top for the ticked clients and shows them, unless a newer read has started meanwhile. |
| 636 | `show` | function | `show()` | Writes the reading note or the failure note with Retry and, once all four lists have been read, draws the cards and asks for the rule names. |
| 647 | `draw` | function | `draw()` | Draws the five sections of the page: active exclusions, rules off for all clients, rules off for one client, mutes and undone exclusions, each with the buttons the user may use. |
| 654 | `draw.scope` | function | `scope(rec)` | Returns the scope label of a record, or an empty string on an install without clients when the record is for all clients. |
| 655 | `draw.known` | function | `known(id)` | Returns the title of a rule when it has been looked up, otherwise the rule id. |
| 656 | `draw.idLine` | function | `idLine(id)` | Returns the text 'Rule id: ...' when the card shows a title instead of the id, otherwise an empty string. |
| 659 | `draw.section` | function | `section(title, rows, make, empty, most)` | Adds a column with a title, the row count and the cards that `make` builds, drawn in portions with a 'Show more' button, or the given text when there are no rows. |
| 662 | `draw.section.next` | function | `next()` | Draws the next portion of cards in the column (24 unless set otherwise) and updates or hides the 'Show more' button. |


### aeternae_threat_hunting/appserver/static/dashboard.js

*Script that Splunk loads on every dashboard: draws the brand bar with the open-alert counts that link to the triage queue.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 30 | `el` | function | `el(tag, attrs, kids)` | Creates an HTML element for the brand bar from a tag, attributes (`text` sets its text content) and children. |
| 59 | `restoreTitle` | function | `restoreTitle()` | Puts the original page title back after a notice about critical alerts had changed it. |
| 63 | `criticalNotice` | function | `criticalNotice(n)` | Compares the number of open critical alerts with the last count. When it rose, marks the counter for a minute, changes the page title and shows a browser notification if allowed. |
| 118 | `gated` | function | `gated(url)` | Rewrites a KV store address to the `/services/aeth/gate` endpoint when the gate handles that collection for this user; every other address comes back unchanged. |
| 123 | `useGate` | function | `useGate(w)` | Records which collections must be read through the gate, taken from its whoami answer; clears the list for a user who works all clients or when there is no answer. Returns the answer. |
| 125 | `askGate` | function | `askGate()` | Asks the gate endpoint once per page load who the user is (`op=whoami`), shares the answer in `window.__aethGate`, and resolves to it, or to null when there is no usable gate. |
| 134 | `scope` | function | `scope()` | Finds out whose alerts the counters may count and resolves to `{all, ids}`: from the gate when it answers, otherwise from the user's roles and the client registry. |
| 136 | `scope.j` | function | `j(u)` | Reads one address as JSON; a missing access setting gives null, and every other HTTP error is thrown. |
| 137 | `scope.names` | function | `names(v)` | Splits a role list (array, or text with commas, semicolons or spaces) into lowercase names without empty entries. |
| 139 | `scope.legacy` | function | `legacy()` | Works out the user's clients without the gate, from the user's roles, the SOC roles in `aeth_settings` and the roles on each client record. Throws when the roles cannot be read. |
| 146 | `scope.legacy.clientPage` | function | `clientPage()` | Reads the client registry in pages of up to 5,000 until an empty page and returns all rows; throws when the answer is not a list of records with keys. |
| 156 | `scope.legacy.own` | function | `own(r)` | Returns the name of a client's own Splunk role, `aeth_client_` and its cleaned id. |
| 163 | `refresh` | function | `refresh()` | Counts the open alerts per severity that the user may see and updates the counters, the pulse line and the critical notice. Runs every minute; shows a dash when the count fails. |
| 171 | `refresh.page` | function | `page(skip)` | Reads the open alerts from a position on, keeps those of the user's clients and goes on until a page is empty; returns all matches. |
| 205 | `el` | function | `el(tag, attrs, kids)` | Creates an HTML element for the AI assist box from a tag, attributes (`text` sets its text content) and children. |
| 211 | `key` | function | `key()` | Returns Splunk's form key for the requests of the AI assist box, from `Splunk.util.getFormKey` or else from the CSRF cookie of the current port. |
| 217 | `call` | function | `call(method, url, body, type)` | Sends a request to Splunk, through the gate when it applies, with form key and session cookie. Resolves to the raw response; the caller checks the status. |
| 222 | `quote` | function | `quote(t)` | Escapes text for a quoted search argument: line breaks become a return sign, and backslashes and quotes get a backslash. |
| 223 | `search` | function | `search(spl)` | Runs a one-shot search of up to 240 seconds and resolves to at most 50 result rows; throws when the request fails. |
| 245 | `loadSouls` | function | `loadSouls()` | Reads the AI profiles once through `aethai action=souls`, fills the profile list and selects the one remembered in this browser. A failed read may be tried again. |
| 257 | `showWork` | function | `showWork(r)` | Lists the searches and web queries that the model ran for an answer; each search links to the Search page with its time range. |
| 270 | `appUrl` | function | `appUrl()` | Returns the address of the app's pages, with the locale in front. |
| 275 | `actionScope` | function | `actionScope(a)` | Returns the scope of a proposed change, 'client' or 'all', or an empty string for proposals without one. |
| 276 | `actionFor` | function | `actionFor(a)` | Returns who a proposed change is for: 'for all clients', 'for' and the client's name, or 'for this site'; an empty string when the proposal has no scope. |
| 283 | `scopeArg` | function | `scopeArg(a)` | Returns the `scope` argument for the apply search of a proposal, or an empty string when it carries no scope. |
| 286 | `answerBlocks` | function | `answerBlocks(t)` | Splits an answer into blocks of running text and preformatted parts (fenced code and tables), so that the parts that must keep their shape get their own box. |
| 288 | `answerBlocks.flush` | function | `flush()` | Closes the running text collected so far as a block, without empty lines at its ends, and starts a new one. |
| 289 | `answerBlocks.cells` | function | `cells(l)` | Splits one table row into its trimmed cells, without the bars at the ends. |
| 290 | `answerBlocks.table` | function | `table(rows)` | Turns markdown table rows into plain text with aligned columns and leaves out the separator row. |
| 312 | `showActions` | function | `showActions(r)` | Shows a card with 'Do it' and 'No' for each change the model proposes. 'Do it' applies it through `aethai` as the analyst, or triages a list of alerts two at a time. |
| 363 | `appendMessage` | function | `appendMessage(kind, text, extra)` | Adds a message to the stored conversation, cut to 6,000 characters, and keeps only the last 40; it does not save. |
| 367 | `remember` | function | `remember(kind, text, extra)` | Adds a message to the stored conversation and saves the conversation to the KV store. |
| 371 | `saveHistory` | function | `saveHistory()` | Writes the conversation to the user's record in `aeth_chat`, creating it when it is missing. Saves run one after another and only the newest is written; errors are ignored. |
| 383 | `restore` | function | `restore()` | Loads the user's stored conversation once, shows it in the box and hands the last three questions with answers to the model as context. |
| 423 | `showHelp` | function | `showHelp()` | Shows the help text of the assistant in the chat log, with example questions that go into the input box when clicked. |
| 439 | `say` | function | `say(kind, t)` | Adds a message to the chat log and scrolls to it; answers of the AI are split into text and preformatted blocks. Returns the element. |
| 442 | `selected` | function | `selected()` | Returns the id of the alert selected on the triage page, from `window.AETH_SELECTED`, or an empty string when it is not a valid alert id. |
| 443 | `paint` | function | `paint()` | Updates the box: provider and model in the title, the burnout badge, and whether the controls for the selected alert are shown. |
| 450 | `loadCfg` | function | `loadCfg()` | Reads the AI settings from `aeth_settings` and updates the box; after an error it draws the box with the settings it had. |
| 454 | `busy` | function | `busy(b)` | Disables the Ask and Triage buttons and shows 'Thinking' while a request is running, or enables them again. |
| 500 | `place` | function | `place(x, y)` | Moves the AI box to a position and keeps it inside the browser window. |
| 516 | `guardText` | function | `guardText(rows)` | Turns the rows of `\| aethbrand` into the sentence of the licence warning: which file is missing or changed, whose program it is and what the GPL asks. Returns an empty text when every row is right. |
| 522 | `guardShow` | function | `guardShow(t)` | Puts the licence warning below the top bar of the page, or takes it away when the text is empty. |
| 544 | `tidyCells` | function | `tidyCells()` | Lets long unbroken text in result tables wrap, keeps dates, CVEs and alert ids on one line, and puts texts of 500 characters or more in a box that scrolls. |


### aeternae_threat_hunting/appserver/static/setup_token.js

*Script of the Setup page: data discovery, clients, access, keys, tickets, AI assistant, detection packs, test data and the other settings, saved in this Splunk.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 17 | `window.aethReadSettings` | function | `window.aethReadSettings = function (saveIds, statusId, what)` | Returns a handler for the answer to a settings read. A 404 counts as an empty record; any other failure switches the named Save buttons off, shows why and throws, so nothing is overwritten. |
| 40 | `fk` | function | `fk()` | Returns the CSRF token of the Splunk Web port this page came from. With no cookie for that port it takes the only token there is, or returns an empty string. |
| 51 | `call` | function | `call(method, url, params)` | Sends a form-encoded REST request with the CSRF header and `output_mode=json` for the threat-lookup provider keys block, and returns the fetch promise. |
| 56 | `say` | function | `say(t, cls)` | Shows a message in the status line of the threat-lookup provider keys block. |
| 57 | `nameOf` | function | `nameOf(user)` | Returns the display name of a lookup provider from the `data-name` of its input field, or the provider id when it has none. |
| 58 | `refresh` | function | `refresh()` | Lists the credentials saved in realm `aeth_osint` and names the providers that have a key. The keys themselves are never put in the page. |
| 91 | `key` | function | `key()` | Returns the CSRF token of the Splunk Web port this page came from, or the only token there is, for the requests of the ticketing block. |
| 102 | `call` | function | `call(method, url, body, type)` | Sends a REST request with the CSRF header and `output_mode=json` for the ticketing block. The body is JSON unless another content type is given. |
| 106 | `form` | function | `form(o)` | Encodes an object as a URL-encoded form body for the credential and search requests of the ticketing block. |
| 109 | `ticketDest` | function | `ticketDest(c)` | Returns the text that says which destination a saved ticket token belongs to: the ticket system and its address, in the same spelling as `dest_of()` in `bin/aeth_ticket.py`. |
| 120 | `el2` | function | `el2(tag, attrs, text)` | Creates an HTML element with attributes and an optional text, for the form fields of described ticket systems. |
| 123 | `systemProblem` | function | `systemProblem(d)` | Checks the JSON description of a ticket system (id, fields, `url` field, the create, comment, status and test requests). Returns the first fault as text, or an empty string. |
| 135 | `systemList` | function | `systemList(shipped, mine)` | Merges the shipped ticket system descriptions with the admin's own, where an own one replaces a shipped one of the same id. Returns the valid systems and the faults of the others. |
| 141 | `drawSystems` | function | `drawSystems()` | Rebuilds the ticket form for the described systems: an option in the Ticket system list, a note and the fields of each, and for which systems the token field and the check button appear. |
| 162 | `labelOf` | function | `labelOf(p)` | Returns the name to show for a ticket system: the built-in name, the label from its description, or its id. |
| 163 | `tokenName` | function | `tokenName()` | Sets the label of the token field to what the chosen ticket system calls its secret, and the placeholder to whether one is saved. |
| 168 | `tell` | function | `tell(t, cls)` | Shows a message in the status line of the ticketing block. |
| 170 | `sayState` | function | `sayState()` | Says in the status line which ticket system is in use and whether its token or webhook URL is saved. Marked as an error when something it needs is missing. |
| 182 | `loadSystems` | function | `loadSystems()` | Reads the shipped ticket systems from a static file and the admin's own from `aeth_settings`, merges them, redraws the form and loads the saved ticketing settings into it. |
| 196 | `told` | function | `told(t, cls)` | Shows a message in the status line under the box for the admin's own ticket system descriptions. |
| 208 | `putHook` | function | `putHook(url)` | Saves the webhook URL as credential `webhook_url` in realm `aeth_ticket`, and updates it when it exists already. Throws an error when Splunk refuses. |
| 214 | `moveHook` | function | `moveHook(cfg)` | Moves a webhook URL that an old version left in the readable settings record into the credential store, and clears it from the record. A URL already in the store is kept. |
| 222 | `refresh` | function | `refresh()` | Reads the ticketing settings and the names of the saved credentials, fills in the form and shows the state. Starts moving an old webhook URL when the record still holds one. |
| 322 | `modelRows` | function | `modelRows(names, chosen, state)` | Builds the options of the AI model list: a first line that says how the list stands, the saved model if the provider does not list it, the provider's models, and "Another model". |
| 331 | `daybreakSays` | function | `daybreakSays(r)` | Says in words whether OpenAI's Daybreak setting was applied in the AI test, or which safeguards answered instead. Returns an empty string when it was not asked for. |
| 336 | `workRows` | function | `workRows(names, chosen, state, own, usual)` | Makes the rows of the model list for the job board and burnout mode. The first row says what an empty choice means: the chat's model, or the other provider's usual one. |
| 342 | `boardModel` | function | `boardModel(c)` | Returns provider and model as the job board and burnout mode use them, and whether they have a choice of their own. Follows the rule of `board_settings()` in `aeth_ai.py`. |
| 344 | `workProblem` | function | `workProblem(next, have, nameOf)` | Says what stops the job board's settings from being saved: no key for its provider, or no model. Returns an empty string when they are fine. |
| 350 | `holdProvider` | function | `holdProvider(old, next)` | Tells whether a new chat provider has no model yet while the old one works. Then only its key is saved and the old provider stays in use. |
| 352 | `key` | function | `key()` | Returns the CSRF token of the Splunk Web port this page came from, or the only token there is, for the requests of the AI block. |
| 363 | `call` | function | `call(method, url, body, type)` | Sends a REST request with the CSRF header and `output_mode=json` for the AI block. The body is JSON unless another content type is given. |
| 367 | `form` | function | `form(o)` | Encodes an object as a URL-encoded form body for the credential and search requests of the AI block. |
| 368 | `say` | function | `say(t, cls)` | Shows a message in the status line of the AI block. |
| 370 | `nameOf` | function | `nameOf(p)` | Returns the name of an AI provider as the provider list shows it, or its id when the list does not have it. |
| 371 | `run` | function | `run(args)` | Runs the `aethai` search command with the given arguments as a one-shot search and resolves to its first result row. Throws an error on an HTTP failure. |
| 375 | `fillModels` | function | `fillModels(state)` | Fills the model list for the chosen provider from the models loaded so far, selects the saved model, shows the free text field while "Another model" is chosen, and updates the hint. |
| 384 | `loadModels` | function | `loadModels(loud)` | Asks the chosen AI provider for its models through `aethai action=models` once a key or address is saved, and fills both model lists. With `loud` it asks again and reports in the status line. |
| 404 | `fillWork` | function | `fillWork(state)` | Fills the model list for the job board and burnout mode from what the provider sent, keeps the saved choice, and shows the text field when a name is typed. |
| 410 | `loadWork` | function | `loadWork()` | Asks the provider chosen for the job board for its models once, when it is another one than the chat's and has a key, and fills the list. |
| 427 | `showProvider` | function | `showProvider()` | Shows the saved model, address and key state of the provider chosen in the form, says in the status line what is set or missing, also for the job board, and starts loading the models. |
| 438 | `refresh` | function | `refresh()` | Reads the AI settings record and the names of the saved provider keys, fills in the form with the choice for the job board, and shows the state of the provider. |
| 451 | `aiNumbersProblem` | function | `aiNumbersProblem(o)` | Checks the two numbers of burnout mode: minimum confidence from 50 to 100 and alerts per run from 1 to 50, each of them or empty. Returns an error sentence or an empty string. |
| 452 | `aiNumbersProblem.out` | function | `out(v, lo, hi)` | Tells whether a typed value is not empty and is not a whole number between the two limits. |
| 516 | `el` | function | `el(tag, attrs, kids)` | Creates an HTML element with the given attributes, where `text` becomes its text content, and appends the child nodes or strings. Used by the log source and client blocks. |
| 522 | `key` | function | `key()` | Returns the CSRF token of the Splunk Web port this page came from, or the only token there is, for the requests of the log source and client blocks. |
| 533 | `call` | function | `call(method, url, body, type)` | Sends a REST request with the CSRF header and `output_mode=json` for the log source and client blocks. The body is JSON unless another content type is given. |
| 537 | `form` | function | `form(o)` | Encodes an object as a URL-encoded form body for the macro, index, lookup and search requests of the log source and client blocks. |
| 538 | `search` | function | `search(spl, earliest)` | Runs a one-shot search over all time, or from the given start, for at most 240 seconds and resolves to its rows. Throws Splunk's message when there are no results at all. |
| 542 | `say` | function | `say(t, cls)` | Shows a message in the status line of the log source scan. |
| 543 | `settings` | function | `settings()` | Collects the values of the deployment form into an object, trimmed, with the settings names as keys. |
| 560 | `strOf` | function | `strOf(v)` | Turns a value into a string, with an empty string for null and undefined. |
| 561 | `clientFromRecord` | function | `clientFromRecord(r)` | Turns an `aeth_clients` record into the row object the page edits: strings for the lists, true or false for `enabled`, and the record itself in `orig`. |
| 567 | `clientDoc` | function | `clientDoc(c)` | Turns an edited client row into the form that is stored: cleaned pattern lists, a valid Jira key, domains, AI limit, evidence index and roles, with "1" or "0" for enabled. |
| 576 | `clientUnsaved` | function | `clientUnsaved(c)` | Tells whether a client row still has changes that are not saved. A new or removed client always counts as unsaved. |
| 581 | `clientBlank` | function | `clientBlank(c)` | Tells whether a client row is new and has nothing filled in, so that it can be ignored. |
| 582 | `clientDirty` | function | `clientDirty(c)` | Tells whether a client has to be written on the next save: it is new, changed, removed or restored, or its stored pattern lists are in an older form. |
| 589 | `liveClients` | function | `liveClients()` | Returns the clients in the list without the empty new rows. |
| 590 | `takenIds` | function | `takenIds()` | Returns every client id in use, also those of removed clients, so that no id is ever given out twice. |
| 592 | `entomb` | function | `entomb(c)` | Marks a client as removed: switches it off, sets the time of removal and moves it to the list of removed clients. The next save writes that to its record. |
| 593 | `restoreClient` | function | `restoreClient(c)` | Puts a removed client back into the list, switched on, or as it was if the removal was never saved. Clears the filter, redraws and says that this is not saved yet. |
| 599 | `sayClients` | function | `sayClients(t, cls)` | Shows a message in the status line of the Clients section, if that section has been built. |
| 600 | `showProblems` | function | `showProblems(chk)` | Lists the errors and warnings of a client check under the list, at most 30 of each, with a line for how many more there are. |
| 607 | `clientUi` | function | `clientUi()` | Builds the Clients section once: the filter, the Save button, the status line, the problem list, the form to add one and the "Paste many" box, with what each control does. |
| 641 | `clientRow` | function | `clientRow(c)` | Builds the editor row of one client with its name, place, indexes, on switch, macro and Remove button, and the optional settings behind "More". Every edit goes into the client object at once. |
| 664 | `clientRow.showMore` | function | `showMore()` | Shows or hides the optional settings of a client row and puts the number of filled ones on the "More" button. |
| 669 | `clientRow.showId` | function | `showId()` | Shows the id of a client or the one it will get on save, its search macro, and which indexes the save will create. |
| 675 | `clientRow.edited` | function | `edited()` | Updates the id line, the tooltips and the client counter after a field of the row was changed. |
| 677 | `clientRow.showWhole` | function | `showWhole()` | Puts the full client name and index list into the tooltips of their fields, for texts longer than the field. |
| 698 | `drawGone` | function | `drawGone()` | Draws the button that shows or hides the removed clients and, when they are shown, their list, 50 at a time, each with its removal date and a Restore button. |
| 719 | `countClients` | function | `countClients()` | Updates the line with the number of clients, how many are shown or match the filter, and whether there are unsaved changes. |
| 725 | `moreClients` | function | `moreClients()` | Builds the next client rows up to the limit now shown and updates the "Show more" button. Rows come 50 at a time so that thousands do not freeze the page. |
| 732 | `drawClients` | function | `drawClients()` | Applies the filter on name, id and index, and redraws the client list from the start together with the list of removed clients. |
| 740 | `copyText` | function | `copyText(text, btn)` | Copies text such as a client's search macro to the clipboard, with the browser's old copy command as a fallback, and shows the outcome on the button. |
| 741 | `copyText.done` | function | `done(ok)` | Shows "Copied" or "Not copied" on the button for 1.5 seconds and then "Copy" again. |
| 742 | `copyText.byHand` | function | `byHand()` | Copies the text through a hidden text area with the browser's old copy command, for Splunk Web over plain http, and returns whether that worked. |
| 752 | `indexesThere` | function | `indexesThere(names)` | Asks Splunk for each index name whether it exists. Resolves to an object with true, false or null (could not tell) per name. |
| 764 | `openClientForm` | function | `openClientForm()` | Opens the "Add a client" form: name, place of the logs, index names, evidence index and optional settings. Add puts an unsaved client in the list; nothing is written until Save clients. |
| 784 | `openClientForm.names` | function | `names()` | Returns the index names typed in the form as a list, in lower case when the client gets its own index on this Splunk. |
| 785 | `openClientForm.evName` | function | `evName()` | Returns the evidence index name made from the first index name when the evidence box is ticked, otherwise an empty string. |
| 786 | `openClientForm.toMake` | function | `toMake()` | Returns the indexes that the save is asked to create: the client's own ones when "Create this index now" is ticked, and its evidence index. |
| 791 | `openClientForm.show` | function | `show()` | Adapts the form to the chosen place of the logs: shows or hides fields, sets the hints and says for each index whether it exists. |
| 800 | `openClientForm.settle` | function | `settle()` | Ticks "Create this index now" by itself when a named index is not on this Splunk yet, unless the user has set the box, and then redraws the notes. |
| 805 | `openClientForm.check` | function | `check()` | Asks Splunk whether the index names typed in the form exist, at most 12 new ones at a time. Older answers do not redraw the form. |
| 811 | `openClientForm.later` | function | `later()` | Waits until typing has stopped for 400 milliseconds before the index names are checked, and updates the notes at once. |
| 812 | `openClientForm.prefill` | function | `prefill()` | Fills in the index name from the client name for as long as the user has not typed one, and empties it when the logs are elsewhere. |
| 813 | `openClientForm.shut` | function | `shut()` | Closes the "Add a client" form, empties it and makes index checks that are still running be ignored. |
| 823 | `openClientForm.no` | function | `no(text, at)` | Shows why the client cannot be added yet and puts the cursor in the field concerned. |
| 848 | `cleanClients` | function | `cleanClients()` | Returns the name, mode and indexes of the enabled clients that have both a name and indexes, for the log source scan. Characters that do not belong in an index list are taken out. |
| 849 | `readRegistry` | function | `readRegistry()` | Reads all records of the KV collection `aeth_clients`, page by page, and resolves to them without duplicates. Throws an error on an HTTP failure. |
| 851 | `readRegistry.page` | function | `page(skip)` | Reads up to 1000 client records from the given offset and goes on until a page comes back empty, because a server may give fewer than asked for. |
| 860 | `readLegacy` | function | `readLegacy()` | Reads the client list that versions before the registry kept in `aeth_settings/clients`, as unsaved client rows. Any failure counts as an empty list. |
| 867 | `sortClients` | function | `sortClients()` | Sorts the clients in the list by name without regard to case, and by id when names are the same. |
| 870 | `loadClients` | function | `loadClients()` | Loads the clients from the registry into the page and says when the map or the search macros are out of date. On the first run it moves the old client list into the registry. |
| 904 | `ensureIndexes` | function | `ensureIndexes(names)` | Creates the named Splunk indexes that do not exist yet, one after the other. Resolves to what was created, what existed and why it was refused; it never changes or deletes an index. |
| 923 | `writeClients` | function | `writeClients(dirty)` | Writes new, changed and removed clients to `aeth_clients`, six at a time, after making the indexes they asked for. Gives new clients an id that is not in use; resolves to what was written and what failed. |
| 925 | `writeClients.ok` | function | `ok()` | Counts a client that was saved and shows the progress after every 25. |
| 934 | `writeClients.create` | function | `create()` | Creates the KV record of a client under its id, for a new client or for one whose record is missing. |
| 948 | `writeClients.next` | function | `next()` | Runs the next waiting save job and goes on until none is left; up to six such chains run side by side. |
| 958 | `writeMacro` | function | `writeMacro(name, definition)` | Writes the definition of a search macro to the app's local `macros.conf` over REST, and creates the macro when it does not exist. Throws an error on an HTTP failure. |
| 966 | `auditIndexDef` | function | `auditIndexDef(records)` | Builds the definition of `aeth_audit_idx`: the shared audit index, all indexes that end in `_aeth`, and by name each client's evidence index that is called something else. |
| 975 | `writeAuditMacro` | function | `writeAuditMacro()` | Writes the macro `aeth_audit_idx` when it differs from what the client registry asks for. Resolves to an empty string or to a sentence about what went wrong; it never rejects. |
| 985 | `storedRecords` | function | `storedRecords()` | Returns the stored records of all clients that have been saved, the removed ones included. |
| 986 | `writeMacros` | function | `writeMacros()` | Works out the search macro of every stored client again and writes those that changed, six at a time. Resolves to the number written, the failures and the clients that share a macro name. |
| 991 | `writeMacros.one` | function | `one(w)` | Writes one client's macro in three steps: marks its record as not confirmed, writes the macro, then stores the macro name and definition on the record. A failure is noted, not thrown. |
| 1010 | `writeMacros.next` | function | `next()` | Writes the next waiting macro and goes on until the list is empty; up to six such chains run side by side. |
| 1018 | `mapSays` | function | `mapSays(m)` | Says in one sentence how many indexes are recognised by name and how many patterns are in the client map. |
| 1024 | `buildClientMap` | function | `buildClientMap()` | Runs the saved search that rebuilds the client map, checks that the file holds as many rows as were built, and points the lookup `aeth_client_map` at it. Throws an error if any step fails. |
| 1046 | `evidenceTrouble` | function | `evidenceTrouble(list)` | Checks new or changed evidence indexes of the clients to be saved: whether they exist, and whether other logs went into them in the last 30 days. Resolves to a list of errors. |
| 1062 | `saveClients` | function | `saveClients(opt)` | Saves all client changes: checks them, writes the records and indexes, updates the search macros and the audit macro, and rebuilds the client map. Rejects with an error that carries `clients` when something failed. |
| 1068 | `saveClients.stop` | function | `stop(text)` | Makes an error with the given text and the mark `clients`, which says that the message is already shown in the Clients section. |
| 1114 | `saveSettings` | function | `saveSettings()` | Saves the clients first and then the deployment settings. |
| 1117 | `saveDeployment` | function | `saveDeployment()` | Writes the deployment form to the `aeth_settings` record `deployment`, and creates that record when it does not exist yet. |
| 1125 | `splName` | function | `splName(v)` | Tells whether a name found in the data may be put into a search: 1 to 300 characters, without a backtick or control characters. |
| 1126 | `sq` | function | `sq(v)` | Puts a value in double quotes for SPL and escapes the backslashes and quotes in it. |
| 1127 | `sourcetypes` | function | `sourcetypes(def)` | Returns all source types that a search or macro definition names, in lower case. |
| 1128 | `patternRe` | function | `patternRe(pattern)` | Turns a pattern with `*` into a regular expression that has to match the whole value; every other character counts as itself. |
| 1129 | `like` | function | `like(pattern, value)` | Tells whether a value matches a pattern in which `*` stands for any run of characters. |
| 1136 | `matchSource` | function | `matchSource(signature, data)` | Compares the source types of one log source with what is in the indexes. Returns the matching data, its indexes and a proposed macro definition; Windows channels carried in `source` count too. |
| 1138 | `matchSource.via` | function | `via(term, source)` | Notes that a Windows channel was found under a value of the `source` field, and returns true. |
| 1164 | `xmlClassicChannels` | function | `xmlClassicChannels(data)` | Returns the Windows Application logs in the data that arrive in XML format, which the detections written for the classic format cannot read. |
| 1173 | `readyDetections` | function | `readyDetections(rules, have, generic)` | Counts for a log source how many detections list their fields, how many do not, and how many have every field they filter on in the data. |
| 1177 | `readySays` | function | `readySays(mapped, needed, ready, total)` | Says in words how many of the needed fields are present and how many detections can work, or that the catalogue does not list the fields of these detections. |
| 1181 | `fieldGaps` | function | `fieldGaps(needed, present, synonyms)` | Compares the fields the detections need with those seen in a sample. Returns the number present and the missing ones, most needed first, each with a likely other name from the data. |
| 1194 | `guessKnown` | function | `guessKnown(present, known)` | Guesses which documented source type a sample looks like, from field names that at most three documented types carry. Returns the best match with its score, or null when none is good enough. |
| 1207 | `fitsSource` | function | `fitsSource(needed, present, synonyms)` | Tells whether data carries the up to three most needed fields of a log source, by their own or a known other name. General fields such as `EventCode` or `user` do not count. |
| 1212 | `quoteField` | function | `quoteField(f)` | Returns a field name as it is when it is a plain identifier, otherwise in double quotes, for use in a `FIELDALIAS` setting. |
| 1214 | `aliasLine` | function | `aliasLine(existing, pairs)` | Merges new pairs of field names into an existing `FIELDALIAS` value and returns the new value. New pairs use `ASNEW`, which never overwrites a field that has a value. |
| 1223 | `mapWrites` | function | `mapWrites(content, pairs)` | Works out what to write into a `props.conf` stanza so that fields get a second name: aliases for fields in the event, a copied `EVAL-` setting for fields that are calculated. |
| 1230 | `detectFormat` | function | `detectFormat(raw)` | Finds out whether a sample event is JSON, XML, key=value, CSV or plain text, and whether a syslog header stands in front. Returns the kind and the event without that header. |
| 1236 | `flattenJson` | function | `flattenJson(o, pre, out)` | Collects the fields of a JSON value into `out` with Splunk's names for nested fields (`a.b`, `a{}`) and example values of up to 120 characters. Reads the first five items of an array. |
| 1242 | `parseSample` | function | `parseSample(text)` | Reads pasted sample events as JSON, XML, key=value or CSV and returns the format, whether there was a syslog header, the number of lines and the fields with an example value each. |
| 1253 | `parseSample.csvRow` | function | `csvRow = function (line)` | Splits one CSV line into its values, with support for quoted values and doubled quotes. Returns null when the line is not valid CSV. |
| 1269 | `autoMap` | function | `autoMap(needed, present, synonyms)` | Finds for each needed field the matching field in a sample: the same name, then the same name in another letter case, then a known other name. Says which of the three it was. |
| 1279 | `patternList` | function | `patternList(s)` | Splits a comma-separated text into trimmed parts without empty ones. |
| 1282 | `clientSlug` | function | `clientSlug(name, takenIds)` | Makes a client id from a name: lower case, letters, digits, `_` and `-`, at most 40 characters. Adds `-2`, `-3` and so on when the id is taken or differs only in `-` and `_`. |
| 1285 | `clientSlug.flat` | function | `flat = function (x)` | Returns an id with every `-` written as `_`, so that two ids that would share one Splunk role compare as equal. |
| 1287 | `clientSlug.has` | function | `has = function (x)` | Tells whether a client id is already taken, with `-` and `_` treated as the same. |
| 1298 | `parseClientLines` | function | `parseClientLines(text)` | Reads the "Paste many" text, one client per line with up to five comma- or tab-separated fields. Returns the clients, and every line it could not use with the reason. |
| 1300 | `parseClientLines.pats` | function | `pats(v)` | Turns the patterns of one field, separated by semicolons or commas, into a clean comma-separated list. |
| 1301 | `parseClientLines.fields` | function | `fields(t, sep)` | Splits one line into its fields at the separator, with support for quoted fields. Returns a sentence instead of a list when a quote is wrong. |
| 1303 | `parseClientLines.fields.gap` | function | `gap()` | Moves the reading position past spaces, but never past a tab, because a tab can separate fields. |
| 1324 | `parseClientLines.skip` | function | `skip(why)` | Notes a pasted line that could not be used, with its number, its text and the reason. |
| 1344 | `clientPatterns` | function | `clientPatterns(list, kind)` | Reads a pattern list of a client in the one way all code uses: runs of `*` become one, repeats count once, and for hosts, source types and servers a lone `*` means no restriction. |
| 1354 | `clientListsOld` | function | `clientListsOld(rec)` | Tells whether a stored client record holds a pattern list that is not written the way the page writes it now, so that the record has to be saved again. |
| 1359 | `clientRuleParts` | function | `clientRuleParts(c)` | Returns the index, host and source type patterns, in lower case, that make up the map rules of a client. A federated index is listed with and without its prefix. |
| 1360 | `clientRuleParts.lower` | function | `lower(list, kind)` | Returns the cleaned patterns of one list of the client in lower case. |
| 1370 | `clientRemoved` | function | `clientRemoved(c)` | Tells whether a client record is marked as removed, which means that its field `removed` is not empty. |
| 1372 | `clientIdsTaken` | function | `clientIdsTaken()` | Collects the ids of all clients in the given lists into one object, so that a new client never gets one of them. |
| 1388 | `clientRecord` | function | `clientRecord(old, d, now)` | Builds the KV record to store for a client from its old record and the edited fields. A removed client keeps its old record with `removed` set and `enabled` "0"; empty settings are left out. |
| 1404 | `clientJira` | function | `clientJira(v)` | Returns a Jira project key trimmed and in upper case. |
| 1405 | `clientDomains` | function | `clientDomains(v)` | Cleans a list of domain names: lower case, no dot at the end, each name once, separated by commas. |
| 1410 | `clientAiMax` | function | `clientAiMax(v)` | Returns the AI limit of a client as a plain number without leading zeros, or the typed text when it is not a number, so that a check can report it. |
| 1412 | `clientExtraProblems` | function | `clientExtraProblems(c)` | Checks a client's optional settings: role names, Jira project key, domain names and AI alerts per run. Returns the faults as sentences. |
| 1426 | `checkClients` | function | `checkClients(list)` | Checks all clients before a save and returns errors, which stop it, and warnings. Finds rules that two clients claim, shared roles, evidence indexes that mix with logs, and overlapping patterns. |
| 1429 | `checkClients.isOff` | function | `isOff(c)` | Tells whether a client in the list is switched off, in any of the forms in which that is stored. |
| 1430 | `checkClients.who` | function | `who(c)` | Returns how to name a client in a message: its name in quotes, or its id, or its index patterns. |
| 1499 | `checkClients.bare` | function | `bare(idx)` | Returns the index patterns of a list in lower case, without the `federated:` prefix and without repeats. |
| 1569 | `clientServers` | function | `clientServers(c)` | Returns the cleaned `splunk_server` patterns of a client in lower case. |
| 1570 | `clientEvidence` | function | `clientEvidence(v)` | Returns the name of an evidence index trimmed and in lower case, or an empty string when none is set. |
| 1572 | `clientMacroName` | function | `clientMacroName(id)` | Returns the name of a client's search macro: `aeth_c_` and the id, with every character other than lower-case letters, digits and `_` written as `_`. |
| 1575 | `roleList` | function | `roleList(text)` | Reads Splunk role names from typed text, separated by spaces, commas or semicolons. Returns the valid ones in lower case, each once, and the invalid ones. |
| 1584 | `accessRoles` | function | `accessRoles(text)` | Reads a list of SOC roles and puts `admin` first in every case, so that the person who saves cannot lock themselves out. |
| 1587 | `lockReaders` | function | `lockReaders(socRoles, clientRows)` | Returns the roles that may read the queue collections while the lock is on: admin and the SOC roles only. Client users get their records through the gate instead. |
| 1602 | `externalRoles` | function | `externalRoles(clientRows)` | Lists the roles of client users: `aeth_analyst`, the roles each client names and each client's own role. Removed clients are left out. |
| 1604 | `externalRoles.add` | function | `add(v)` | Adds a role to the list of client-user roles unless it is already there. |
| 1609 | `roleProblems` | function | `roleProblems(table, external, socRoles)` | Finds roles of client users that break the split between clients, because they hold a powerful capability or inherit admin or a SOC role. Returns each with what is wrong. |
| 1611 | `roleProblems.expand` | function | `expand(role)` | Returns a role together with all roles it inherits, directly or through others. |
| 1625 | `wideUsers` | function | `wideUsers(users, table, external, socRoles)` | Finds client users with a role that may search every index, so that they could read other clients' logs in the search bar. Users with admin or a SOC role are left out. |
| 1627 | `wideUsers.expand` | function | `expand(role)` | Returns a role and every role it inherits, to work out what a user can do in the end. |
| 1649 | `macroReaders` | function | `macroReaders(rec, socRoles, isLocked)` | Returns the roles that may use one client's search macro: everybody while the lock is off, otherwise the SOC roles, the roles this client names and its own role. |
| 1652 | `macroReaders.add` | function | `add(v)` | Adds a role to the readers of a client's macro unless it is already there. |
| 1656 | `collWrite` | function | `collWrite(coll, socRoles, clientRows, current)` | Returns the roles that may write a KV collection: only admin for the client list and the stolen-credential records, and the SOC roles for all others. |
| 1660 | `collRead` | function | `collRead(coll, want, socRoles, current)` | Returns the roles that may read a KV collection: the SOC roles for stolen-credential records, otherwise the wanted list, the present one, or everybody. |
| 1664 | `withAnalyst` | function | `withAnalyst(writers)` | Adds the role `aeth_analyst` to a list of writers that names `user` but not everybody. |
| 1667 | `evidenceProblems` | function | `evidenceProblems(ask, there, peers, logs)` | Turns the findings about evidence indexes into error sentences: an index that already takes in logs, or one that does not exist on a Splunk without search peers. |
| 1680 | `clientShares` | function | `clientShares(rec, all)` | Says why a client cannot have a Splunk role of its own: its data is told apart by host or source type, or another client reads the same index. Returns an empty string when it can. |
| 1682 | `clientShares.some` | function | `some(v)` | Tells whether a pattern list holds at least one pattern that is more than a lone `*`. |
| 1696 | `removedRoleNote` | function | `removedRoleNote(gone)` | Writes the note shown after clients were removed: their Splunk roles, if they exist, still search the indexes until an admin deletes them. |
| 1704 | `missingRoles` | function | `missingRoles(want, have)` | Returns the wanted roles that this Splunk does not have, without regard to case. `admin` is never reported. |
| 1705 | `clientRoleName` | function | `clientRoleName(id)` | Returns the name of a client's own Splunk role: `aeth_client_` and the id in lower case, with other characters written as `_`. |
| 1706 | `clientRoleIndexes` | function | `clientRoleIndexes(c)` | Returns the indexes that a client's own role may search: its log indexes and its evidence index. A pattern of only `*` is left out because it would cover every client. |
| 1719 | `patternsOverlap` | function | `patternsOverlap(a, b)` | Tells whether some name could match both of two patterns with `*`. Patterns longer than 200 characters count as overlapping, which is the safe answer for the macros. |
| 1739 | `clientKeyOf` | function | `clientKeyOf(c)` | Returns the id of a client from a stored record (`_key`) or from a row of the editor (`id`). |
| 1743 | `clientRuleGroups` | function | `clientRuleGroups(c)` | Returns the map rules of a client, one group per index pattern, with the rank that decides which rule wins. Adds a rule for its evidence index; a removed client has none. |
| 1755 | `ruleBeats` | function | `ruleBeats(o, mine)` | Tells whether another client's rule wins over mine in the client map: the more specific rule first, then the longer index pattern, then the lower client id. |
| 1759 | `clientRuleIndex` | function | `clientRuleIndex(list)` | Arranges the map rules of many clients by exact index name and by the fixed start of each wildcard pattern, so that rules near an index are found without a look at every client. |
| 1772 | `rulesNear` | function | `rulesNear(ix, i)` | Returns the rules in a rule index whose index pattern could match the same index name as the given pattern. |
| 1774 | `rulesNear.take` | function | `take(groups)` | Adds those of the given rules to the result whose index pattern overlaps the one searched for. |
| 1775 | `rulesNear.from` | function | `from(keys, map)` | Finds the sorted keys that begin with the fixed start of the pattern, by binary search, and takes their rules. |
| 1790 | `clientMacroPlan` | function | `clientMacroPlan(record, others)` | Works out what a client's search macro consists of: one term per index, host and source type, with exclusions where another client's rule wins. Marks a plan with over 200 exclusions. |
| 1792 | `clientMacroPlan.vals` | function | `vals(list, kind)` | Reads one pattern list of the client and takes out all characters that could break out of a quoted search value. |
| 1793 | `clientMacroPlan.low` | function | `low(v)` | Returns a pattern in lower case for the comparison with map rules. |
| 1807 | `clientMacroPlan.part` | function | `part(field, v)` | Writes one part of an exclusion as `field="value"`. Returns an empty string for "any" and null for an unsafe value, which makes the exclusion wider and never narrower. |
| 1859 | `clientMacro` | function | `clientMacro(record, others)` | Builds the definition of a client's search macro, which returns that client's data and nothing the map gives to others. Returns a definition that matches nothing when that is not possible. |
| 1862 | `clientMacro.term` | function | `term(field)` | Returns a function that writes a value as `field="value"` for the given field name. |
| 1875 | `clientMacroWrites` | function | `clientMacroWrites(records)` | Works out every stored client's macro again and returns those that differ from what the record says, plus the clients whose macro name belongs to another client. |
| 1888 | `clientMacroOwner` | function | `clientMacroOwner(list)` | Decides which client owns a macro name when two ids give the same one: a client in use before a removed one, then the lower id. |
| 1901 | `indexNameProblem` | function | `indexNameProblem(name)` | Checks whether Setup may create an index of this name for a client. Returns a sentence that says what is wrong, or an empty string; Splunk's own indexes are refused. |
| 1909 | `clientIndexName` | function | `clientIndexName(id)` | Suggests the index name for a new client from its id: lower case, with `-` written as `_`, at most 80 characters. |
| 1911 | `clientEvidenceName` | function | `clientEvidenceName(indexes)` | Makes the name of a client's evidence index from its first index name and the ending `_aeth`. Returns an empty string when no name can be made. |
| 1917 | `clientCreateList` | function | `clientCreateList(c)` | Returns the indexes that Setup still has to create for a client: those asked for when it was added, as long as the client still names them. |
| 1923 | `setMacro` | function | `setMacro(macro, definition)` | Writes the definition of a log source macro to the app's local `macros.conf` over REST. Throws an error that names the macro when Splunk refuses it. |
| 1928 | `field` | function | `field(label, input, hint, cls)` | Wraps an input in a label with its name above it, an optional hint under it and an optional CSS class. |
| 1930 | `heads` | function | `heads(list)` | Builds a table head for the log source and client tables from a list of names; text after a bar in a name becomes the CSS class of that column. |
| 1932 | `soft` | function | `soft(t)` | Splits a name into text pieces with break marks after characters such as `_`, `:` and `/`, so that long names wrap there and the copied text stays the same. |
| 1937 | `count` | function | `count(n)` | Writes a number with commas between the thousands. |
| 1939 | `fillSources` | function | `fillSources(sel, choices)` | Fills a "what is this data" list with the log sources, grouped by vendor and with the number of detections, and keeps the present choice when it still exists. |
| 1950 | `foundCell` | function | `foundCell(r)` | Builds the table cell with the indexes and source types found for a log source and their event counts. More than three are behind a "Show more" button. |
| 1961 | `draw` | function | `draw()` | Draws the table of log sources with what was found, the number of detections, the field check and the state. Each row can switch its source on, off or back to the shipped macro. |
| 1992 | `busiest` | function | `busiest(a, b)` | Sorts log sources: those with data first, then the ones that most detections read. |
| 1995 | `scan` | function | `scan(again)` | Searches the indexes for source types, compares them with the known log sources and redraws the table. Then starts the first-run switch-on, the field check and the list of unknown data. |
| 2042 | `loadTables` | function | `loadTables()` | Loads the three lookups for the field check once: the fields each log source needs, known other names of fields, and documented source types. |
| 2051 | `sample` | function | `sample(def)` | Reads the field names that occur in the newest 20,000 events of a source definition and resolves to them as an object. |
| 2058 | `keptSamples` | function | `keptSamples()` | Reads the field samples kept in this browser tab's session storage. Returns an empty object when they are older than half an hour or cannot be read. |
| 2061 | `keepSamples` | function | `keepSamples()` | Stores the field samples with their time in the session storage of the browser tab. Does nothing when the browser does not allow it. |
| 2062 | `forgetSamples` | function | `forgetSamples()` | Drops all kept field samples, in memory and in session storage, so that the next check reads the events again. |
| 2063 | `toCheck` | function | `toCheck()` | Returns the log sources that have data and a list of needed fields, which are the ones the field check covers. |
| 2064 | `sayFields` | function | `sayFields()` | Shows above the table how many log sources have had their field names compared, and hides that line when all are done. |
| 2071 | `renewCell` | function | `renewCell(r)` | Redraws only the Fields cell of one log source and the progress line, so that the rest of the table and the keyboard focus stay as they are. |
| 2075 | `checkFields` | function | `checkFields()` | Compares the needed fields of each log source with a sample of its events, three sources at a time and the busiest first. Uses kept samples where there are any. |
| 2077 | `checkFields.next` | function | `next()` | Takes the next log source without a field check, samples it or uses the kept sample, stores the gaps and redraws its cell, until none is left. |
| 2086 | `fieldCell` | function | `fieldCell(r)` | Builds the Fields cell of a log source: how many needed fields were seen, which are missing, and a "Map" button when the data has a missing field under another name. |
| 2105 | `stanzaUrl` | function | `stanzaUrl(name)` | Returns the REST address of a `props.conf` stanza of this app, with a slash in the name encoded twice, as Splunk needs it. |
| 2106 | `writeAliases` | function | `writeAliases(stanza, pairs)` | Writes field mappings for one source type or source into the app's `props.conf`, on top of those already there, and creates the stanza when it is missing. Throws an error when refused. |
| 2114 | `mapFields` | function | `mapFields(r)` | Writes the proposed field mappings of a log source to every source type or source stanza its data was found under, one after the other. |
| 2120 | `showUnclaimed` | function | `showUnclaimed()` | Draws the list of data that no detection reads, if the page has a place for it. |
| 2121 | `drawUnclaimed` | function | `drawUnclaimed()` | Lists up to 12 source types that no log source covers, the busiest first, with a guess of what each one is and a choice to add it to a log source. |
| 2137 | `drawUnclaimed.one` | function | `one()` | Adds one unknown source type to the list, samples its fields and suggests a log source. "Use it" maps the fields, extends the macro of the chosen source and scans again. |
| 2145 | `drawUnclaimed.one.tell` | function | `tell(t, cls)` | Shows a message in the row of one unknown source type. |
| 2199 | `say2` | function | `say2(t, cls)` | Shows a message in the status line of the "Add a data source" wizard. |
| 2200 | `fill` | function | `fill()` | Fills the wizard's list of arriving data with up to 200 pairs of index and source type, the busiest first, and its list of log sources. Keeps the present choice. |
| 2235 | `draw2` | function | `draw2()` | Draws the wizard's preview: how many needed fields are matched, how many detections are ready or fired on the data, and one table row per field with an example value. |
| 2243 | `draw2.example` | function | `example(m)` | Returns the example value of a matched field for the preview table, with an ellipsis when it was cut at 120 characters. |
| 2259 | `one` | function | `one()` | Runs the next detection of the preview against the newest data with the mapped fields and counts whether it fires or fails, until the list is empty. |
| 2305 | `pending` | function | `pending()` | Returns the log sources that have data but are off or miss an index. A source that was switched off by hand, or with any of its data in a test index such as BOTS, is left out. |
| 2306 | `enableAll` | function | `enableAll(auto)` | Writes the proposed macro for every pending log source, one after the other, and scans again. When nothing is pending it says so, and how many stay off because they were switched off by hand. |
| 2315 | `firstRun` | function | `firstRun()` | Switches on all found log sources by itself, once, when the app is not yet marked as configured in Splunk. |
| 2333 | `told` | function | `told(v)` | Says in words what the noise limit does: a detection is silenced for a client after that many alerts in 24 hours, or it is off. |
| 2364 | `liveClients` | function | `liveClients()` | Returns the stored records of the clients in the list, without edits that are not saved yet, for the Access and Users sections. |
| 2365 | `say3` | function | `say3(t, cls)` | Shows a message in the status line of the Access section. |
| 2366 | `ok` | function | `ok(r, what)` | Passes a successful response through; for any other throws an error with the name of what was read or written, the HTTP status, and a hint about the admin role on a 403. |
| 2368 | `hint` | function | `hint(t)` | Creates a small explanation text for a settings row in the Access section. |
| 2384 | `checkRoles` | function | `checkRoles()` | Checks that the server-side gate runs and that no client role or client user can see more than its own clients. Shows every role and user that breaks the split and what to change. |
| 2417 | `keysSync` | function | `keysSync = function ()` | Runs `aethai action=keys`, which updates the sealed copy of the API keys that analysts' commands use, and shows which keys are ready and which are not. |
| 2431 | `setRead` | function | `setRead(coll, readers, soc)` | Sets who may read and write one KV collection of the app over REST, with its sharing and owner kept. Resolves to the lists it asked for, so that the caller can compare. |
| 2441 | `readList` | function | `readList(coll, includeWrite)` | Reads the roles that may open a KV collection, or both its read and write lists. Throws an error when Splunk's answer holds no valid list. |
| 2452 | `readers` | function | `readers()` | Reads the read lists of all collections that belong to the alert queue lock and resolves to them in the same order. |
| 2455 | `setAcl` | function | `setAcl(url, read, write)` | Sets the read and write roles of one knowledge object, such as a lookup or a macro, with its sharing and owner kept. An object that does not exist is skipped. |
| 2464 | `applyMap` | function | `applyMap(soc, isLocked)` | Sets who may read the client map lookups and each client's search macro to match the lock. Tries all of them and then throws an error that names those that failed. |
| 2467 | `applyMap.each` | function | `each()` | Sets the permissions of the next lookup or macro in the list and notes its name when that fails, until all are done. |
| 2474 | `sameReaders` | function | `sameReaders(list, want)` | Tells whether two lists of roles hold the same roles, in whatever order. |
| 2475 | `applyReads` | function | `applyReads(want, soc)` | Sets the read and write roles of all queue collections, reads them back to check what Splunk saved, and then sets the client map and macros. Throws an error that names what failed. |
| 2478 | `applyReads.each` | function | `each()` | Sets the permissions of the next collection and keeps what was asked for or that it failed, until all are done. |
| 2497 | `fillClients` | function | `fillClients()` | Fills the client list of the "Role for a client" row with the saved clients that are not removed. |
| 2509 | `byClients` | function | `byClients()` | Checks the roles and fills the client list once the client registry has been read, so that no client is missed. |
| 2536 | `saveAccess` | function | `saveAccess(a, next)` | Applies the lock to the collections and then stores the SOC roles, the lock and what client logins may do in the `aeth_settings` record `access`. Shows whether all of it was saved. |
| 2548 | `afterClientsSaved` | function | `afterClientsSaved = function ()` | Brings the access lists and client macros up to date after the clients were saved. Holds the detections that cannot be split while no choice was made, and releases them when no client is left. |
| 2598 | `ensureClientRole` | function | `ensureClientRole(rec)` | Creates or updates the Splunk role of one client, limited to its indexes, and the base role `aeth_analyst` it inherits. Refuses a client that shares an index with others. |
| 2636 | `groupId` | function | `groupId(name, taken)` | Makes a group id from its name: lower case, letters, digits and `_`, at most 30 characters, with a number added when it is taken. |
| 2641 | `groupRole` | function | `groupRole(id)` | Returns the name of the Splunk role that stands for a group: `aeth_g_` and the group id. |
| 2643 | `rolesAfter` | function | `rolesAfter(current, add, remove)` | Returns the role list of a user after roles were added and taken off, each role once and in the old order. |
| 2648 | `rolesWithInherited` | function | `rolesWithInherited(list, table)` | Returns the given roles and all roles they inherit, in lower case. |
| 2655 | `userSees` | function | `userSees(userRoles, table, socRoles, clientList)` | Works out from a user's roles whether they see every client or which ones, and which of their own roles search every index. |
| 2670 | `sayG` | function | `sayG(t, cls)` | Shows a message in the status line above the groups. |
| 2671 | `sayU` | function | `sayU(t, cls)` | Shows a message in the status line above the list of users. |
| 2672 | `socNow` | function | `socNow()` | Returns the SOC roles as last saved, or as typed in the form when nothing is saved, with admin first. |
| 2673 | `clientList` | function | `clientList()` | Returns the saved clients with their names, the roles that work each one, and whether a Splunk role can be limited to the client's own indexes. |
| 2676 | `mayText` | function | `mayText(g)` | Returns in words what the members of a client group may do in the app, or "look only" when nothing is ticked. |
| 2677 | `load` | function | `load()` | Reads the groups, the Splunk users and the Splunk roles, prepares them for the page and redraws both lists. Says so when Splunk needs a restart before groups can be used. |
| 2692 | `members` | function | `members(g)` | Returns the users who hold the Splunk role of a group, which is what makes them its members. |
| 2693 | `draw` | function | `draw()` | Redraws the list of groups and the list of users. |
| 2695 | `namesCell` | function | `namesCell(names, none)` | Builds a table cell with client names: up to eight in full, more of them folded behind their number. |
| 2699 | `drawGroups` | function | `drawGroups()` | Draws the table of groups with kind, clients, permissions, number of members and Splunk role, and buttons to edit or, with a second click, delete each one. |
| 2717 | `openForm` | function | `openForm(g)` | Opens the form to add or edit a group: name, kind, the clients it sees and what its members may do. Checks the input and saves the group with its Splunk role. |
| 2725 | `openForm.sayF` | function | `sayF(t, cls)` | Shows a message next to the buttons of the group form. |
| 2731 | `openForm.show` | function | `show()` | Shows the client and permission rows of the group form only for a client team. |
| 2748 | `writeRole` | function | `writeRole(role, imports)` | Creates or updates a Splunk role so that it inherits exactly the given roles. Throws an error when Splunk refuses. |
| 2754 | `socRolesWith` | function | `socRolesWith(role, on)` | Adds a group's role to the SOC roles in the Access form or takes it out, and presses "Save access". Returns whether anything had to change. |
| 2761 | `saveGroup` | function | `saveGroup(g, name, kind, ids, may)` | Saves a group: makes the roles of its clients, writes the group's Splunk role and the `aeth_groups` record, and updates the SOC roles. Resolves to the sentence to show. |
| 2777 | `setRoles` | function | `setRoles(u, next)` | Sets the roles of a Splunk user over REST. Refuses to leave a user without any role, and explains when the user comes from an outside directory. |
| 2783 | `removeGroup` | function | `removeGroup(g)` | Takes the group's role from all members, deletes that Splunk role and the group record, and takes it off the SOC roles. Stops first if a member would be left without a role. |
| 2793 | `drawUsers` | function | `drawUsers()` | Draws up to 200 Splunk users that match the filter, with what each sees, their groups and roles, controls to add or remove a group, and a warning when a role searches every index. |
| 2822 | `change` | function | `change(u, next, told)` | Sets new roles for a user, shows the given sentence or the error, and loads users and groups again. |
| 2833 | `held` | function | `held()` | Reads from `aeth_rule_state` the detections that Setup switched off because they cannot be split per client. |
| 2848 | `setMode` | function | `setMode(holding, automatic)` | Holds or releases the detections that cannot be split per client by writing or deleting their `aeth_rule_state` records, and saves the choice. Leaves alone what an analyst switched off. |
| 2870 | `setMode.del` | function | `del()` | Deletes the switch-off record of the next held detection after checking that it is still Setup's own, until all are done. |
| 2924 | `key` | function | `key()` | Returns the CSRF token from Splunk's own JavaScript helper, or from the cookie of this port, for the requests of the AI profile block. |
| 2930 | `call` | function | `call(method, url, body)` | Sends a JSON REST request with the CSRF header for the AI profile block and returns the fetch promise. |
| 2933 | `say` | function | `say(t, cls)` | Shows a message in the status line of the AI profile block. |
| 2955 | `key` | function | `key()` | Returns the CSRF token from Splunk's own JavaScript helper, or from the cookie of this port, for the requests of the Hudson Rock block. |
| 2961 | `call` | function | `call(method, url, body, type)` | Sends a REST request with the CSRF header for the Hudson Rock block. The body is JSON unless another content type is given. |
| 2964 | `say` | function | `say(t, cls)` | Shows a message in the status line of the Hudson Rock block. |
| 2967 | `domainsProblem` | function | `domainsProblem(text)` | Checks that every entry of a typed list is a plain domain name. Returns a sentence that names the wrong ones, or an empty string. |
| 2972 | `when` | function | `when(t)` | Writes a time in epoch seconds as date and time in UTC, or "never" when there is none. |
| 2978 | `save` | function | `save()` | Checks the domains and stores the Hudson Rock settings in the `aeth_settings` record `hudson`, with fields it does not show kept. Rejects when a domain is wrong or missing. |
| 3006 | `key` | function | `key()` | Returns the form key of this Splunk Web from its cookie, by port, for the requests of the test data block. |
| 3007 | `el` | function | `el(tag, attrs, kids)` | Creates an HTML element with the given attributes, where `text` becomes its text content, and appends the child nodes or strings, for the test data block. |
| 3013 | `run` | function | `run(action, seconds)` | Runs the search command `aethdata` with an action such as status, start, run or pause, and resolves to its result row. Throws the error the command or Splunk reports. |
| 3030 | `big` | function | `big(n)` | Writes a number with commas between the thousands; a missing value becomes 0. |
| 3031 | `dataSays` | function | `dataSays(r)` | Turns the status row of the test data install into a headline, a list of facts (files, index, licence, disk) and whether it is running or done. |
| 3042 | `show` | function | `show(r)` | Shows the state of the test data install, sets which buttons can be used, and asks again after 20 seconds while the install runs. |
| 3051 | `fail` | function | `fail(e)` | Shows an error of the test data block in its status line. |
| 3053 | `refresh` | function | `refresh()` | Asks for the state of the test data install and shows it. After an error it tries again, first after 20 seconds and then with a wait that doubles up to two minutes. |
| 3091 | `tabOf` | function | `tabOf(id)` | Returns the Setup section a dashboard row belongs to from its id `aeth_tab_NAME` or `aeth_tab_NAME_2`, or an empty string. |
| 3092 | `pickTab` | function | `pickTab(want, names)` | Returns the section to open: the wanted one if it exists or is "all", otherwise the first one. |
| 3094 | `whenTrue` | function | `whenTrue(expr, values)` | Tells whether a `data-when` condition holds for the values of a form: every `field=value` part joined by `&` must be true, and a part may allow several values. |
| 3102 | `brief` | function | `brief(text)` | Shortens a status line to its first sentence and at most about 60 characters, for the label of a section button. |
| 3112 | `remember` | function | `remember(n)` | Keeps the name of the open Setup section in the session storage of the browser tab. |
| 3113 | `remembered` | function | `remembered()` | Returns the Setup section last opened in this browser tab, or an empty string. |
| 3114 | `show` | function | `show(n, quiet)` | Shows the rows of one Setup section, or of all, and marks its button. Unless `quiet` is set it also keeps the choice in the address and the browser tab. |
| 3126 | `button` | function | `button(key, label)` | Adds a button for a Setup section to the navigation, with its name and a small line for its state, that opens the section. |
| 3136 | `text` | function | `text(id)` | Returns the text of the element with the given id, or an empty string when the page has no such element. |
| 3137 | `tone` | function | `tone(id)` | Returns `err` or `ok` when the status line with the given id carries that class, otherwise an empty string. |
| 3140 | `sayData` | function | `sayData(t)` | Shortens the result of the log source scan to "N on, M with data" for the button of the Data section. |
| 3141 | `sayFeed` | function | `sayFeed(t)` | Shortens the status line of the threat-lookup keys for the button of the Keys section; empty while it is still being checked. |
| 3143 | `named` | function | `named(start, t)` | Takes the name out of a status sentence such as "Provider: NAME.", up to the full stop and without text in brackets. |
| 3144 | `sayTickets` | function | `sayTickets(t)` | Returns the name of the ticket system in use, with "no token" when none is saved, for the button of the Tickets section. |
| 3145 | `sayAi` | function | `sayAi(t)` | Returns the name of the AI provider and the burnout mode when it is on, or "not set up", for the button of the AI section. |
| 3146 | `sayTest` | function | `sayTest(t)` | Returns "installed", the start of the status line or "optional" for the button of the Test data section. |
| 3149 | `status` | function | `status(say, id)` | Returns the three things a section button needs from a status line: the short words, the colour and the whole sentence for the tooltip. |
| 3151 | `unread` | function | `unread(id)` | Returns the button state "could not be read" when a section shows a read error, otherwise null, so that a failed read never looks like an empty list. |
| 3153 | `data` | function | `data = function ()` | Returns the button state of the Data section from the status line of the log source scan. |
| 3154 | `clients` | function | `clients = function ()` | Returns the button state of the Clients section: the number of clients, "none", or that the list could not be read. |
| 3158 | `access` | function | `access = function ()` | Returns the button state of the Access section: whether the alert queue is locked or open, or empty while that is not known. |
| 3162 | `keys` | function | `keys = function ()` | Returns the button state of the Keys section from the status line of the threat-lookup keys. |
| 3163 | `tickets` | function | `tickets = function ()` | Returns the button state of the Tickets section from the ticketing status line. |
| 3164 | `ai` | function | `ai = function ()` | Returns the button state of the AI section from the status line of the AI settings. |
| 3165 | `users` | function | `users = function ()` | Returns the button state of the Users section: the number of groups, "no groups", or that the lists could not be read. |
| 3166 | `packs` | function | `packs = function ()` | Returns the button state of the Detection packs section from the count that the catalogue table leaves in `data-says`. |
| 3167 | `endpoints` | function | `endpoints = function ()` | Returns the fixed words "Windows commands" for the button of the Endpoints section. |
| 3168 | `test` | function | `test = function ()` | Returns the button state of the Test data section from the status line of the test data install. |
| 3170 | `fieldValues` | function | `fieldValues(formEl)` | Collects the present values of all settings fields in a form; a ticked checkbox counts as "on". |
| 3175 | `refresh` | function | `refresh()` | Updates the state line on every section button and shows or hides the fields that carry a `data-when` condition. Runs twice a second and writes only what changed. |
| 3211 | `key` | function | `key()` | Returns the form key of this Splunk Web from its cookie, by port, for the requests of the Detection packs block. |
| 3212 | `call` | function | `call(method, url, body)` | Sends a form-encoded REST request with the CSRF header and `output_mode=json` for the Detection packs block, and returns the fetch promise. |
| 3215 | `form` | function | `form(o)` | Encodes an object as a URL-encoded form body for the saved searches of the user's own alerts. |
| 3216 | `el` | function | `el(tag, attrs, kids)` | Creates an HTML element with the given attributes, where `text` becomes its text content, and appends the child nodes or strings, for the Detection packs block. |
| 3222 | `search` | function | `search(spl)` | Runs a one-shot search over the last minute, for at most 120 seconds, and resolves to its rows. Throws Splunk's message when there are no results at all. |
| 3233 | `ownId` | function | `ownId(name)` | Makes the rule id of an own alert: `own:` and its name in small letters, with `_` for every other sign. |
| 3234 | `ownEnd` | function | `ownEnd(name)` | Returns the end that is added to the search of an own alert: its rule id, and the look into `aeth_rule_state`, so that Switch rule off works. |
| 3236 | `alertProblem` | function | `alertProblem(a, taken)` | Checks the form of an own alert: name (also one that gives the same rule id), search, severity, ATT&CK ids and entity fields. Returns the first fault as a sentence; searches that write or send are refused. |
| 3250 | `alertBody` | function | `alertBody(a)` | Builds the REST fields of the scheduled search for an own alert: the search with its rule id, schedule and time range, and the `aeth_queue` action with severity, name, entity fields and techniques. |
| 3260 | `everyText` | function | `everyText(cron)` | Returns in words how often a schedule runs, or the cron expression itself when it is not one of the five on offer. |
| 3263 | `big` | function | `big(n)` | Writes a number with commas between the thousands for the table of built-in packs. |
| 3264 | `num` | function | `num(n)` | Builds a right-aligned table cell with a number. |
| 3282 | `say` | function | `say(t, cls)` | Shows a message in the status line of the user's own alerts. |
| 3283 | `load` | function | `load()` | Reads the saved searches named `AETH Custom - ...` from Splunk, takes the added end off for display, and redraws the list of the user's own alerts. |
| 3289 | `draw` | function | `draw()` | Draws the table of the user's own alerts with severity, schedule, state and search, and buttons to switch each on or off or, with a second click, delete it. |
| 3308 | `field` | function | `field(label, control, hint, wide)` | Wraps a control of the "Add an alert" form in a label with its name and an optional hint; `wide` makes it span the form. |
| 3315 | `tell` | function | `tell(t, cls)` | Shows a message at the foot of the "Add an alert" form. |
| 3320 | `read` | function | `read()` | Collects what is typed in the "Add an alert" form: name, search, severity, schedule, entity fields, techniques and description. |

---

[Contents](README.md) | [Back: Server scripts](28-server-scripts.md) | [Next: Detection pipeline](30-detection-pipeline.md)

Aeternae SOC Community Edition, version 0.11.0 build 176. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
