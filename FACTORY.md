# The factory

Red Tag is four coding agents in one BAND room. One human message starts a job. After that the seats plan, build, inspect, reject and repair among themselves until the lead seat posts its final report.

## Seats

| Seat | Harness | Model | Effort | Owns |
|---|---|---|---|---|
| Foreman | Codex until 21:43, then Antigravity | gpt-6.3-astra, then gemini-4-neon-high | medium, then high | plan, assignments, verdict on each stage |
| Builder | Codex until 21:33, then Antigravity | gpt-6.3-astra, then gemini-4-neon-high | medium, then high | core, storage, HTTP service, container |
| Finisher | Antigravity | gemini-4-neon-high | high (part of the model name) | interface, planner, independent tests |
| Inspector | Claude Code | claude-sonnet-5-6 | medium | acceptance; it never edits the product |

The mandates are in [mandates/](mandates/), about 1,300 words in all. They are the versions in force at the end of the run. They contain no word about the challenge itself. The job arrives only in the first room message.

## Why it is shaped this way

The seat that judges must not be the seat that wrote. The Inspector has no permission in its mandate to fix anything, so its only way forward is to send evidence back. It also runs on a different model family from both authors, because two copies of one model tend to miss the same thing.

Two seats write at once. The Foreman agrees a file boundary before they start, and each author commits under its own name, so the git log shows who made what.

A handoff has to carry the full task: paths, specification text, numbered requirements, file boundary and the exact commit. The Inspector gets the same requirements at the start of a stage, so it prepares its probes while the others build.

A green check is where inspection starts. The Inspector goes through the numbered requirements and tries the largest stated size, wrong callers, repeated and conflicting requests, and abrupt restarts.

## Bad work it caught

Stage 1 came back with every supplied check passing. The Inspector rejected it (commits `f41f35d` and `37301cd`). At the largest size the specification allows, one planner call took 56.6 seconds against a limit of 1 second, and a smaller case with 30 shared packages took 1.05 seconds. It attached a script that reproduced both.

The Foreman split the repair. The Builder indexed the fleet lookups (`523fe0b`) and measured 138 ms for a mix of 50 requests. The Finisher replaced the nested range loops in the planner (`72f75c7`). The Inspector accepted `72f75c7` at 21:12:52, about eleven minutes after rejecting it.

Stage 3 was rejected once, at 22:35 (`8c65ff5`), again with the supplied checks passing. A release dated day 1,000,000 made the service loop over every day in between and stop answering. A plan at the largest size, with requirements between packages, gave no answer within 15 seconds. The Finisher fixed both in `f6564bb` three minutes later, and the Inspector accepted it at 22:41 with plans at 0.10 to 0.52 seconds.

One minute after that acceptance the Builder committed one more optimisation (`502dc1a`) that nobody had inspected. The Foreman reverted it (`64e7a02`), so each stage folder is identical to the commit the Inspector accepted.

## Setup

- BAND Desktop 0.4.12 on Windows 11, Docker Desktop, WSL2 with Ubuntu 22.04.
- The Claude Code and Codex seats run from their own empty configuration folders, so no personal instructions, memories, skills or plugins reach them.
- When we first created the Claude seat it could see the owner's personal connectors, such as mail and chat. We turned on strict MCP configuration and blocked the tools that reach outside the machine before any work started.
- The Antigravity seat connects through ACP, which does not accept owner instructions in this BAND version. It reads the same mandate from an `AGENTS.md` / `GEMINI.md` file in its own folder.
- Every seat runs without permission prompts, so nobody has to approve anything during a run.

To use it on another project, create four seats with these mandates, put them in one room, and send the Foreman a brief with the folder, the specification and the checks.

## Practice run

We ran the factory once on the small practice challenge that comes with the kit, in a separate room and repository. It finished both stages in 21 minutes. Three things changed in the mandates afterwards: a handoff must include the complete requirements, each seat commits under its own name, and the Inspector reports all defects in one reply. Nothing from the practice run is in this repository.

## The submitted run

The brief was sent at 20:39:29 on 22 December 2026 (UTC+7) and the final report came at 22:42:49, 2 hours 3 minutes later.

| Stage | Accepted at | Commit | Rejected before |
|---|---|---|---|
| 1 | 21:12 | `72f75c7` | `f41f35d` and `37301cd`, in one report |
| 2 | 21:55 | `390e840` | none |
| 3 | 22:41 | `f6564bb` | `8c65ff5` |
| 4 | not started | | |

### What a human did during the run

The brief was the only message a human posted in the room. There were two actions outside it, and we list them because the room log does not show them clearly.

At 21:33 and 21:43 the team owner decided to move the Builder and then the Foreman from Codex to Antigravity, because the ChatGPT Plus quota had about 18% left and would not reset before the deadline. No task, hint or verdict was given.

A new session has no memory of the job, so a generic section called "Taking over" was added to those two mandates. It tells a seat that joins late to read the room and the git log first. The mandates as they were before the switch are in [docs/mandates-before-switch/](docs/mandates-before-switch/).

The Foreman read the room history and carried on within two minutes. The Builder did not. Its new session stayed silent for more than 20 minutes at the start of stage 3, until the Foreman recorded a failover and gave its work to the Finisher. That is why the Finisher wrote all of the accepted stage 3 code.

## Cost

All seats ran on flat subscriptions the owner already had: ChatGPT Plus, Claude Pro and a Google AI plan. There was no spend beyond them.

| Model | Seats | Output tokens | Cached input tokens |
|---|---|---|---|
| gpt-6.3-astra | Foreman and Builder, first hour | 44,283 | 12,631,665 |
| claude-sonnet-5-6 | Inspector | 119,361 | 23,780,256 |
| gemini-4-neon-high | Finisher, later also Foreman and Builder | not reported by the tool | not reported by the tool |

The first two rows are from [usage.json](usage.json). The harness cannot read Antigravity sessions, and we have no token count for them. The practice run is not included. It used part of the same five-hour quotas.

## What went wrong

- The isolated mode of the harness fails on native Windows because of backslash paths. We run it inside WSL2.
- One part of a long handoff to the Finisher did not arrive. The Finisher noticed that part 5 of 5 was missing and the Foreman sent it again.
- BAND 0.4.12 reports a decoding error when a seat is added to a room, although the seat is added.
- The five-hour ChatGPT Plus quota was too small for two seats plus a practice run on the same evening. Next time the practice run goes on another day, or the lead seat runs on a plan with more room.
- Changing a seat's harness in this BAND version failed at first, because the live session kept a Codex-only option. The seat had to be stopped and its old session detached.
- After the switch some messages arrived with only a handle and no text. The Inspector noticed and asked for the content. The real stage 3 handoffs were complete.
- The Antigravity quota ran out a minute after the final report, and the seats posted quota warnings to each other until we stopped them.
