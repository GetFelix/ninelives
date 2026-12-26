# Asking a model, and asking a person (`models`, `approvals`)

Status: design, in review ([#552](https://github.com/GetFelix/ninelives/issues/552)). It builds on
[0025](../decisions/0025-apps-are-directories.md),
[0026](../decisions/0026-a-program-sees-its-names.md) and
[0027](../decisions/0027-questions-are-records-first.md), and on felixd's designs
for [web calls](https://github.com/GetFelix/felixd/blob/main/docs/proposals/455-web-calls.md),
[an alarm](https://github.com/GetFelix/felixd/blob/main/docs/proposals/456-alarm.md)
and [requests with
answers](https://github.com/GetFelix/felixd/blob/main/docs/proposals/457-requests-with-answers.md).
The budget is built in [`system/models/`](../../system/models/) and nothing runs it yet. The design asks for nothing new in felixd or admission but one
setting.

## What it does

It gives an app two programs from the library. `models` calls a language model for
the app's other programs, keeps to a budget, and holds the only key. `approvals`
asks a person a question, waits as long as it takes, and passes on what they said.
Both are ordinary workloads, so what was asked, what it cost, who answered and why
a call was refused are records like any other, and a replay calls no model and asks
nobody.

## What it does not do

- **Add a kind of effect for models.** A model call is a web call. What makes it
  special, a budget, is state, and state belongs in a program.
- **Hide the provider.** The request and the answer are the provider's own JSON.
  Programs that want one form for all of them use a library in their own code.
- **Stream an answer as it is written.** An answer is one record. A page that shows
  words as they come needs something else ([Open questions](#open-questions)).
- **Judge what a model says.** Its answer is data from outside.
- **Replace sign-in or grants.** `approvals` asks somebody who may already answer.
- **Hold a conversation with a person.** One question, a few options and a line of
  text.

## Interfaces

### `models`

In an app's entry:

```toml
[[program]]
name = "models"
kind = "stream"
module = "sha256:…"                     # the library's, the same in every app

[program.names]
main  = { ask = "https://models.example/v1/", credential = "?" }
local = { ask = "/app/llm/server" }    # a model in a VM of the cluster

[[program.setting]]
id = "budget"
type = "text"
default = "2000000 tokens a day; desk 500000 tokens a day"
```

A program that wants a model binds `model = { ask = "/app/receipts/models" }` and
nothing else. It has neither the key nor a name for the provider, so it can't go
around the budget.

A call (felixd's form) has `what` = `getfelix:models/ask@1` and this body:

```json
{"to": "main", "path": "messages", "most_out": 1024, "request": {…}}
```

`to` is one of `models`' names, `path` what follows it, and `request` the provider's
own JSON, passed on as it is once `models` has checked that the limit in it is
`most_out`. What `models` can't put a highest cost on before it is sent is refused,
as `cost_unknown`: a picture or a file, by its address or in the request itself,
since a small one can cost more tokens than it has bytes; a tool that the provider
runs, such as its web search; more than one answer to a request; and anything
kept at the provider, such as an earlier conversation. Each provider has a list of
the fields that `models` knows, and one that isn't on it is refused too.

| Answer | When |
|---|---|
| `answered` | The provider's answer, with its status, and `tokens_in`, `tokens_out` and `cost` beside it |
| `refused`, `over_budget` | It would go past a limit. `detail` says which, and when it starts again |
| `refused`, `too_large`, `no_such_model`, `limit_missing`, `cost_unknown` | It was never sent |
| `expired` | It waited in line until `by` |
| `unknown` | It was sent, the answer was lost, and it was not tried again |

**The budget.** Limits are per day, week or month, for the program as a whole and
for each program that asks, in tokens or in money. The caller is who felixd says it
is, so nobody can spend under another's name.

1. Before a call, `models` sets aside the most it can cost: one token for each
   byte of the request and 1,000 more, plus the most tokens out. If that doesn't fit, it
   refuses.
2. When the answer comes, it takes what the provider says was used, and gives the
   rest back.
3. An answer that was lost counts in full. Nobody knows better, and a budget that
   guesses low isn't one.

A call that fits what is spent, but not beside what is set aside for calls that are
out, waits in line. Most of that comes back with their answers. A call counts in the
day it went out, also when its answer comes after midnight. One limit has to be for all
programs together, so that a program nobody thought of can't spend without end.

A day starts at midnight at a distance from UTC that the setting names, such as
`+01:00`, a week on Monday, a month on its first day. The time is that of the
input record, so every replay sees the same day. Prices are a setting, by model.
A model without a price can only have a limit in tokens.

**In line.** At most 16 calls are with a provider at a time and 256 wait, those of
different askers in turn. 429 and 529 put a provider on hold for as long as it says,
by the program's alarm.

**Again.** Asking a model twice does no harm but the cost. So on a lost answer, a
connection that failed or a 5xx, `models` asks again while `by` allows, twice at
most, each time within the budget.

**On the log.** Prompts and answers are on the streams of `models` and of who asked.
An entry sets how long they are kept, 30 days unless it says otherwise, and the page
that starts the app says that they are kept.

`models` writes one output for a view, `use`: per day and asker, calls, tokens, cost
and refusals. That is the budget on the app's page.

### `approvals`

`what` = `getfelix:approvals/ask@1`, with this body:

```json
{"title": "File a receipt over $500?",
 "facts": [["From", "Ana"], ["Amount", "$1,240.00"], ["What", "Two monitors"]],
 "options": [{"id": "file", "label": "File it"}, {"id": "refuse", "label": "Refuse"}],
 "ask_for_text": "refuse",
 "for": "p:okta|ana",
 "until": 1798795200000000, "then": "refuse"}
```

The answer comes at once: `answered`, with the question's number. A person's answer
may take days, and felixd keeps a call open for a day at most. So what the person
said comes as an output of `approvals`, `said`, with the asker and the call's id as
its key, and the asking program reads that stream. The SDK joins the two: a handler
writes `person.ask(…)`, waits, and goes on from there, on whichever machine it is by
then. It holds no processor time meanwhile.

```json
{"n": 41, "said": "file", "by": "p:okta|lena", "at": 1798190400000000,
 "text": "", "question": "sha256:…"}
```

`said` is an option's id. When `until` passes with nobody answering, it is `then`,
with no `by`. A question without `until` waits. A program can take its question back
with `getfelix:approvals/withdraw@1`.

**Answering.** The list is the view `waiting`. A person answers with a call of their
own, `getfelix:approvals/say@1`: the number, the option, a text if it is asked for,
and the SHA-256 of the question as they saw it. It is refused if the question is
closed, if it isn't the one they saw, or if they may not answer.

| From | How |
|---|---|
| Mission Control | A list of what waits, over all apps the person may answer for, with a count in the side bar |
| `fx` | `fx waiting`, and `fx say /app/receipts/approvals/41 file` |
| A page of the app, or a link in a message | An address of the [web gateway](web-gateway.md), with sign-in |

**Who may answer.** A setting lists people and groups. The person is the publisher
that the broker recorded, or `as` from the gateway, with the groups
in `as_groups` beside it. Someone who publishes directly counts by name only, since their
groups aren't on the record. The person in `for` may not answer their own question
unless the setting allows it. A program may never answer: a `say` that another
workload sent is refused whatever the setting lists, so that the program that asks
can't also say yes.

**Telling them.** A second name, `tell`, may be bound to a webhook or a mail service.
The message has the title, the app and a link to the question. It has no facts and
no button that answers: a message can be forwarded, and mail scanners follow links.

## Invariants

- **M1.** No call goes to a provider unless its highest cost fits every limit that
  applies, counting what is set aside for others.
- **M2.** What is spent is never less than what the provider reported, over any
  restart, move or replay.
- **M3.** Only `models` has a name with the provider's credential.
- **P1.** Each question is closed once, by one person, by its time or by its asker.
- **P2.** An answer is a person's, never a program's. `said` names them only if the platform says that they sent the answer,
  and they were allowed to.
- **P3.** The person answered the question they saw: its hash is in their answer.
- **P4.** A question outlives every machine in the cluster, one at a time.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| The provider is down | Calls wait and are tried again until `by`, then `expired` or `unknown` | The asking program decides what then |
| A provider's answer has no usage in it | The full amount set aside counts | Never low |
| Prices change and the setting doesn't | Money is counted wrong, tokens are right | The page shows the date of the prices |
| A program loops and asks for ever | Its own limit ends it, and the other programs go on | What limits per asker are for |
| `models` stops in the middle | The next holder settles or repeats, as felixd does for every effect | At worst one call is paid twice |
| Nobody answers | `then` at `until`. Without `until` it waits, and the page shows for how long | The program chose |
| Two people answer at once | The first on the log counts. The other is told who was first | |
| The message can't be sent | It is tried for an hour. The question is on the list all the same | |

## Security

- **Text from outside.** A question's facts often come from a stranger, such as the
  words on a receipt, and a model's answer may repeat them. They are shown as text,
  apart from the title, under "what the program says". The title and options are
  meant to be the program's own words. The page can't check that, so the library's
  review does.
- **A model that is told to ask for something harmful** can do what its program can
  do. The limit is the list of names in that program's spec (0026), and a question
  to a person before the step that matters.
- **The key** is with `felixd-http`, sent only to the provider's address. It is on no
  stream.
- **Private data leaves the cluster** when a provider is outside. The page that
  starts the app names each host outside and says that text is sent there. An app
  whose `models` binds only `/app/llm/server` sends nothing out.
- **Threats.** T79 (secrets in records), T83 (only what the spec binds), T84. A new
  row when this is built: a stranger's text makes a person approve something they
  didn't understand.

## Test plan

| Test | Where |
|---|---|
| M1, M2: any order of calls, answers, losses and midnights, and a restart at each step, against a simple model of the budget | Unit, with the SDK's harness |
| M3 | `fx run --plan` on the entry: one program with the credential |
| A provider that answers 429, 529, 500, nothing, half an answer, no usage, or 5 MB | felixd's test cluster, with a stand-in provider |
| P1 to P3: two answers at once, an old hash, somebody not on the list, one's own question, `as` from a stranger, a `say` from the asking program | Unit and test cluster |
| P4: ask, then restart every machine in turn, then answer | felixd's three-node cluster |
| A question asked in one version of a program and answered in the next | SDK's harness |
| Replay of a day with no network | felixd's `replay` |

## Order of work

1. `approvals`, with `fx waiting` and `fx say`. Needs requests with answers, the
   alarm, and the SDK's calls.
2. The list in Mission Control.
3. `models` with one provider and limits in tokens. Needs web calls.
4. Money, more providers, and a model in a VM. The last needs the
   [app runner](app-runner.md).
5. `person.ask` and `model.ask` in the SDK.
6. Messages by `tell`, and answers through the web gateway.

## Open questions

- **How long a call to a provider may take.** Web calls end at 60 s by default, and
  a long answer takes minutes. The ceiling is a setting of `felixd-http`. Pick: a
  ceiling per target, up to 10 minutes. That is the one setting this page asks for.
- **Time zones by name.** `Europe/Berlin` needs a list of when clocks change, which a
  module doesn't have, and one inside it would age. With a distance from UTC midnight
  moves by an hour in summer. Pick: so for now.
- **Pictures and files.** Most providers say how many tokens a picture costs by its
  size, and a document by its pages, so `models` could work out the highest cost
  itself. Pick: not in the first version.
- **Words as they come.** A person who watches a chat expects them. It would mean
  records that nobody keeps. Pick: not in the first version, and measured first.
- **One `approvals` for each app, or one for all.** One per app keeps an app's
  questions in its directory and needs no right across apps. Mission Control puts
  the lists together. Pick: one per app.
- **Groups for people who answer through `fx` or Mission Control.** The broker
  records who, not their groups. Until it can, such people are listed by name.
