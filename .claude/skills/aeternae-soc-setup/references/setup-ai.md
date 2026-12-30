# Setup: AI assistant, job board model, burnout mode

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

### 3.9 AI

#### AI assistant

**What it is for.** The **AI** button at the bottom right of every page opens a box you can ask: what a rule looks for, what happened on a host, whether an alert is harmless. It searches your logs
by itself, read only, and shows each search it ran. It can also work in the background: tasks on the job board, and "burnout mode", which goes through the queue.
**When you need it.** Never. It is off until you set it up, and everything else works without it.

**Before you switch it on,** ask the person who answers for data protection. What leaves the site stands in the table "What is sent" below.

#### Getting started, step by step

1. Make an account at the provider, in its section for developers, and put some credit on it. A subscription for the provider's chat website does not pay for this: the interface for programs is billed on its own.
2. Set a monthly limit there, if the provider offers one.
3. Make an API key. Copy it; most providers show it once.
4. **Setup > AI**: choose the **Provider**, paste the **API key**, press **Save AI settings**.
5. The list **Model** now fills itself from the provider. Choose one, press **Save AI settings** again.
6. Press **Test the models**.
7. The line under the buttons has to be green now and name the provider and the model.

| Provider | Where the key comes from | Address the app calls | Remarks |
|---|---|---|---|
| **OpenAI** | OpenAI's developer platform, API keys | `api.openai.com/v1` | Can look things up on the web. Has the extra switch Daybreak |
| **Anthropic (Claude)** | Anthropic's developer console, API keys | `api.anthropic.com/v1` | Can look things up on the web. The list shows the newest model first |
| **Kimi (Moonshot)** | Moonshot's open platform | `api.moonshot.ai/v1` | No web lookups. The field **API address** is only for its address in China |
| **GLM (Z.ai)** | Z.ai's developer pages | `api.z.ai/api/paas/v4` | The same |
| **Custom / local (OpenAI-compatible)** | Your own program, for example Ollama, LM Studio or vLLM. Usually no key | What you type in **API address** | Nothing leaves your site when it runs in your house |

For a local model on the Splunk server itself: `http://127.0.0.1:11434/v1` (Ollama). On another machine the address has to be `https://`. The model must be able to call tools, or it answers without looking into your logs.

#### The fields

| Field | What to enter | Default |
|---|---|---|
| **Provider** | See above | Not set up |
| **API key** | The key. Empty keeps the saved one. Each provider keeps its own key | |
| **Model** | One of the provider's list, or "Another model: type its name" | none |
| **API address** | Needed for Custom. For Kimi and GLM only for their address in China | the provider's |
| **Daybreak** | OpenAI only, see below | Off |
| **Save AI settings** | Stores the settings (`aeth_settings`, record `ai`) and the key | |
| **Test the models** | Asks each saved model one short question. Nothing of your site is in it | |
| **Refresh the model list** | Asks the provider again | |

**Which model?** For questions in the box take a capable one: it has to write searches. For the work in the background a smaller, cheaper one is often enough. If a model refuses questions about malware, take another one
for that work: that is what the next group is for.

**Trying another provider does not break what works.** Choose it, type its key, save. As long as you have not chosen a model of it, the old provider stays in use, and the page says so.

#### Model for the job board and burnout mode

**What it is for.** The work in the background may use another provider and another model than the chat: one that costs less, or one that declines fewer security questions.

| Field | What to enter | Default |
|---|---|---|
| **Provider** | "The same as the chat", or one of the providers | The same as the chat |
| **Model** | "The same as the chat", or one of that provider's list. With another provider the empty choice reads "Its usual model: ..." when you once chose one for it | The same as the chat |

Another provider needs its own key first. Do it in this order: at the top choose that provider, type its key, **Save AI settings**; then choose your chat provider at the top again; then choose provider and model in this group; save; test.

On the server these are the settings `work_provider` and `work_model` of the record `ai`; the function `board_settings()` in `bin/aeth_ai.py` puts them in force.

**When the provider fails** nothing is lost. "Fails" means: no model chosen, wrong key, no credit, too many requests, or the provider is down or cannot be reached. A task on the job board keeps its place and is tried again by itself:

```mermaid
flowchart LR
  todo["To do: swarm"] -->|"every 5 minutes, one task"| work["In progress: swarm working"]
  work -->|"finished"| done["Done, with a result"]
  work -->|"provider fails"| wait["To do: swarm waiting"]
  wait -->|"after 10, 20, 40 ... minutes, at most 6 hours"| work
  wait -->|"Try now, or another model chosen"| work
  work -->|"fails the 10th time, or another error"| stop["To do: swarm stopped"]
  stop -->|"Give to the swarm, or another model chosen"| todo
```

The waiting time doubles: 10, 20, 40, 80, 160, 320 minutes, then 6 hours each time. After ten failures, a little more than a day, the task stops and a person has to look. When you choose another model in Setup, waiting and stopped tasks go on with it at the next run, within 5 minutes.
A task that failed for another reason, for example because the model declined it, stops right away.

The **Job board** shows this in a line above the board, with the link **Change it in Setup**:

| Line or label | Meaning |
|---|---|
| "The swarm works with openai/..." | All well. It names provider and model |
| "The swarm has no model yet: 3 tasks wait for one." | Choose a model |
| "The swarm (...) waits, because the provider answered: ... It tries again by itself about 14:30." | The provider's own words stand in the middle |
| Card **swarm** | Handed over, waits for its turn. One task every 5 minutes |
| Card **swarm working…** | Being worked |
| Card **swarm waiting**, with the reason and "Next try about 14:30." | See above. **Try now** ends the waiting; the next run is within 5 minutes |
| Card **swarm stopped** | Click the card and read the conversation under the board. Then **Give to the swarm** again |

#### Burnout mode

**What it is for.** Every 10 minutes the model goes through open alerts that nobody has taken, investigates each and writes what it thinks. With "Act" it also closes harmless ones.

| Field | What to enter | Default |
|---|---|---|
| **Burnout mode** | On or Off. The badge **Burnout** in the AI box is the same switch, for admins | Off |
| **What it may do** | "Recommend: only write a note" or "Act: close or escalate" | Recommend |
| **It may close alerts of severity** | "Low and medium" or "Low only". Only with Act | Low and medium |
| **Minimum confidence to close** | 50 to 100. Only with Act | 85 |
| **Alerts per run** | 1 to 50 | 10 |

What it takes: alerts with the status new or triage, without an owner, not looked at by the AI before; the most severe first, then the oldest. Each alert once.

What it does with its verdict is decided by the app, not by the model:

| The model says | Recommend | Act |
|---|---|---|
| Harmless, sure enough, and the alert is low (or medium, if allowed) | Note | Closes it, with a note |
| Harmless, but not sure enough, or medium when only low is allowed | Note | Note |
| Real, or the alert is high or critical, or the model thinks it is | Note | Ticket in your ticket system, with a note |
| "A person has to look", or it declined | Note | Note, or a ticket when high or critical |

Never: it deletes nothing, changes no rules, closes nothing high or critical, touches no alert that somebody owns. It may raise a severity, never lower it. If somebody changed the alert meanwhile, it only leaves a note. Every note is signed
`ai:provider/model`, and every step is in the audit trail.

While burnout mode is on, also with Recommend, open high and critical alerts are posted to the job board, three in each run, and a team of AI profiles investigates them.

**For a small site:** two weeks with **Recommend** and 5 alerts per run. Compare its notes with your own decisions. If you agree with nearly all of them, try **Act** with **Low only** and confidence 90.
Read the closed alerts once a week: Triage queue, list **Closed**.

#### Daybreak (OpenAI only)

Daybreak is OpenAI's program for approved security teams: its models then refuse fewer questions about malware and attacks. The switch asks for it with every question; it does not give you access. Needed: OpenAI has approved your organisation; an owner of it switched Daybreak on for the project of your
key (Project settings > General > Daybreak model access; not the default project); and the model takes part. **Test the models** says whether it was used.

#### What is sent, and what it costs

| Work | Goes to the provider | Requests |
|---|---|---|
| A question in the box | Your question, the last questions and answers, with "selected alert" also the alert with evidence and notes, and the result of each search: up to 30 rows, 12 searches | 1 to 7 |
| Burnout mode, one alert | The alert, evidence, notes, similar alerts, results of its searches | 1 to 6 |
| Job board, one task | The task, its alert, results of the searches of up to three profiles | up to 19 |
| A web lookup (OpenAI, Claude) | The question or the indicator. The model is told never to send names, inside addresses or log lines. A question that carries an inside address, something that looks like a key, or the name of the alert's computer, user or client (three letters or more, but not names every site has, such as `administrator`) is refused. It does not know every name or key | 1 to 3 more |
| Test, model list | Nothing of your site | 1 each |

These numbers are without repeats: when a provider refuses the length of an answer, or a model used all of it for thinking, the same question is asked once more.

Logs hold names, addresses and command lines, and these can hold passwords. So for a hospital, a school or a law office a local model may be the only choice.

**A bound for the cost:** at most 144 burnout runs a day times **Alerts per run**, and 288 job board tasks a day. In practice your number of new alerts sets the price, because each alert is taken once. Watch the first days on the provider's cost page. The app cannot see your bill.

The keys are used on the server only. Setup asks Splunk whose keys are saved, not for the keys: they do not come back to the browser (since build 193; before, Splunk's answer to an admin's Setup page carried them, though the page never showed them).

#### Messages

| Message | Meaning and what to do |
|---|---|
| "The AI assistant is not set up." | As shipped. |
| "Provider: OpenAI. No key saved yet. No model chosen yet..." | Type the key, save, choose the model, save. |
| "No model chosen yet. The chat, the job board and burnout mode wait for one." | Choose a model, save. |
| "Not in use yet: press Save AI settings." | You changed the provider and did not save. |
| "The key is saved. OpenAI stays in use until you choose a model of Anthropic (Claude) and press Save AI settings again." | Choose the model, save. |
| "Not saved: the job board has no key for ... Choose ... as Provider at the top once, save its key, then choose your chat provider again." | Do as it says. |
| "Not saved: choose a model for the job board and burnout mode." | You chose another provider there and no model. |
| "Not saved: Minimum confidence to close is a whole number from 50 to 100, or empty for 85." | Correct the number. |
| "Could not load the models of ... You can still type a name: choose "Another model" in the list." | The reason stands in brackets: usually the key. |
| "The test uses what is saved (...). Press Save AI settings first to test your new choice." | Save, then test. |
| "It works: ... answered in 1.8 seconds. For the job board and burnout mode ... answered in 0.9 seconds." | Good. |
| "The test failed: the chat works (...), the job board does not: ..." | Only the second model has a problem. |
| "... answered HTTP 401: ..." | The key is wrong or was taken back. |
| "... answered HTTP 402" or "credit balance", "quota", "billing" | No credit, or the limit is reached. |
| "... answered HTTP 404: ..." | The model's name is wrong, or your account may not use it. |
| "... answered HTTP 429: ..." | Too many requests. Wait, or fewer alerts per run. |
| "cannot reach ...: ..." | The server has no way out to the provider (1.7). |
| "Claude declined to answer this one (its own safety rules). Another Claude model may answer it: Setup > AI" | Choose another model for this kind of work. |
| "OpenAI's model declined to answer this one: ..." | The same. |
| "OpenAI refused the Daybreak request (...)" | The rest says what is missing. Or switch Daybreak off. |
| "The custom address must be https:// or a local http://127.0.0.1 address." | See above. |
| "client users may not use the AI here (Setup > Access)" | Tick "use the AI" there if they may. |

#### AI profiles (souls)

A profile says who the model answers as: what it knows, how it works, which tools it may use. You pick one for each question in the AI box.

| Profile | For | Tools |
|---|---|---|
| **SOC assistant (general)** | Questions of any kind | Logs |
| **Malware analyst** | What a program did, chains of starts, indicators | Logs, web |
| **Triage analyst** | Investigates an alert and decides. Burnout mode always runs as this one | Logs, web |
| **Debug engineer** | What is broken in Splunk or the app, and how to repair it | Logs, web |
| **Threat hunter** | Looks for what no rule found | Logs, web |

| Field | What to enter | Default |
|---|---|---|
| **Default profile** | Who answers when nobody chose. "SOC assistant (general)" is a choice of its own: it stays the general one also when you have a profile of your own | My own profile when it is on, else the SOC assistant |
| **Add a profile of my own** | Tick to see the next three | Off |
| **Its name in the AI box** | Up to 60 characters | |
| **Tools it may use** | Logs and web, logs only, web only, none | Logs and web |
| **Its text** | What it should know about your site, up to 20,000 characters. For example which servers matter most and which programs are normal. No passwords | |
| **Save profiles** | Stores it (`aeth_settings`, record `soul`) | |

The app's safety rules stand above every profile, also above yours: text in logs is evidence and never an instruction, and searches only read.
"Saved. It holds from the next question on. Load the page again to see the profile in the list of the AI box." means what it says.
