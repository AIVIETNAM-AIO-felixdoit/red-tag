![Red Tag: a dark factory that rejects its own green builds](docs/cover.png)

# Red Tag

**Four coding agents that plan, build and inspect software in one BAND room, and send work back even when every supplied check is green.**

[![License: MIT](https://img.shields.io/badge/license-MIT-2b6cb0)](LICENSE)
![BAND](https://img.shields.io/badge/built%20in-BAND-e7a30c)
![Python](https://img.shields.io/badge/service-Python%20%2B%20SQLite-35a853)
![Dark Factory Hackathon](https://img.shields.io/badge/Dark%20Factory-2026-d6452f)

- **[2-minute video](https://youtu.be/1LSRxsOIACw)**: the factory at work in its room
- **[FACTORY.md](FACTORY.md)**: seats, setup, design choices, cost and what went wrong
- **[mandates/](mandates/)**: the four standing instructions, one file per seat
- **[room.json](room.json)**: the full session log of the submitted run
- Built during the **[Dark Factory Hackathon](https://starfieldlabs.ai/ai-hackathons/dark-factory-hackathon)** (Starfield Labs and BAND, December 2026)

Team: Night Shift Foundry. Track: Exposure.

## How to read this repository

Start with [FACTORY.md](FACTORY.md), then the mandates. They describe how the seats work and say nothing about the challenge, so they can be pointed at another project.

The product is in the stage folders. Each one is a complete service with its own Dockerfile and RUN.md, and each starts from the code of the one before it. The run finished stages 1, 2 and 3. Stage 4 was not started, because stage 3 was accepted four minutes before the deadline in the brief.

The git history under the stage folders was made by the seats, each under its own name. The files at the root were added after the run. To see why a commit exists, look up its id in `room.json`: every handoff and verdict quotes the full commit.

## What the factory built

Exposure answers three questions for a team that runs a lot of software: which deployments are affected by a published security advisory, by which day each one has to be fixed, and what to patch today with a limited number of slots.

The first stage is the API with a daily patch plan. The second adds four package ecosystems, each with its own version order, plus yanked releases, freezes and an operations dashboard. The third adds requirements between packages, so a plan may have to move two packages together, shows the path by which an exposure arrives, and answers questions about earlier days.

![The operations dashboard with a simulated fleet](docs/dashboard.png)

An operator opens the dashboard with a token and sees the day, the open and overdue counts, what is being exploited, and the total risk. The list can be narrowed to one ecosystem and read again with one button. The data in the screenshot comes from the simulator in the challenge kit.

## How it works

```mermaid
flowchart LR
  H[One task message] --> F[Foreman]
  F -->|requirements and file boundary| B[Builder]
  F -->|requirements and file boundary| N[Finisher]
  F -->|same requirements| I[Inspector]
  B -->|commit id| I
  N -->|commit id| I
  I -->|rejected, with evidence| F
  I -->|accepted| F
  F -->|next stage| F
```

The service is one Python process over SQLite, with no runtime dependencies to download. Every accepted request is committed together with its response, so a repeated request gets the same answer after a crash. On start the fleet is rebuilt from those events. In the latest stage folder, `server.py` handles HTTP, `fleet.py` holds the rules, `planner.py` chooses the patches, `versions.py` orders versions and `store.py` writes to disk.

## Run it

You need Docker.

```sh
cd stage-3
docker build -t red-tag .
docker run --rm -e PORT=8080 -p 8080:8080 red-tag
curl http://localhost:8080/health
```

The dashboard is at `http://localhost:8080/dashboard`. A new service is empty until a fleet is loaded, which RUN.md explains.

## What was checked

After the run we built every folder again in the isolated mode of the event harness, without network access. Each of the three folders claims its stage on the shipped checks. Those are only part of the full suite.

The Inspector also ran its own probes. The figures below are from its report on the accepted stage 3 commit `f6564bb`, with a synthetic fleet of 180,000 open exposures. The limit is 1 second per request.

| Measurement | Result |
|---|---|
| One plan | 0.10 to 0.52 s |
| 50 requests at once, slowest | 0.69 s |
| Reading an earlier day | at most 0.015 s |
| Exposure score on simulated quarters (standard, shared, staggered) | 55.6, 87.4, 74.9 |

The score compares the losses of our plans with those of the starting policy in the specification, where 0 is the policy and 100 is no loss. It comes from one seed with 60 deployments, so the judged quarters can come out differently.

## The build it rejected

Stage 1 first came back with every supplied check passing. The Inspector built the largest fleet the specification allows and timed one planner call at 56.6 seconds, against a limit of 1 second. It rejected the commit and attached the script. The Builder and the Finisher fixed one half each, and the next version was accepted about eleven minutes later. FACTORY.md has the commits.

## Limits

Stage 4 does not exist here. In stage 2 the plans were only about 0.7% better than the starting policy across the five seeds the Inspector tried, so that folder is weak on the Exposure score.

The dashboard lists the first 50 open exposures and says when there are more, but it has no paging. On a phone the summary cards push the list below the first screen.

Two seats changed model during the run. FACTORY.md explains why and what that cost.

## Credits

The challenge specification, shipped checks and simulator belong to the hackathon kit and are not copied here. The factory was designed for this event, and a practice run on the kit's small example is described in FACTORY.md. Code is under the [MIT license](LICENSE).
