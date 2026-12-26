# Issue tracker: local markdown

Tickets, epics and specs of this repo are markdown files in `tickets/`. The repo is public, so they
are too.

## Layout

```
tickets/
├── BOARD.md                  overview, written by `just board`; never edit it
├── <epic>/
│   ├── epic.md               goal, done when, out of scope
│   ├── spec.md               only when the epic needs one
│   └── issues/<NN>-<slug>.md one file per ticket, numbered from 01
└── misc/issues/…             tickets without an epic
```

A ticket's id is `<epic>/<NN>`, e.g. `mtbc-assays/03`. Numbers are never reused.

- **Epic**: an outcome that takes several tickets and can be finished. An endless topic
  ("documentation") is not an epic.
- **Ticket**: one change that can be finished and checked, hours to about two days of work. Smaller
  steps are a checklist in the ticket. A small fix needs no ticket.

## Ticket file

```markdown
# Title: what will be different

Status: ready-for-agent
Priority: normal
Blocked by: 01, other-epic/02

## Problem

What is wrong or missing, and why it matters.

## Done when

- [ ] Something that can be checked

## Comments

2026-12-26: dated notes, newest last
```

- `Status:` and `Priority:` are required, `Blocked by:` is optional. They stand above the first `##`.
- Statuses: see [triage-labels.md](triage-labels.md). At most two tickets are `in-progress`.
- Priorities: `high` (wrong or missing results in the lab, or a data-protection problem), `normal`,
  `low`. A wrong resistance or species call is always `high`.
- No sprints, estimates or due dates. Releases are the `tbprofiler-v*` tags.

## Working on a ticket

1. Take the first ticket under "Ready" on the board, unless the user names one. Agents take
   `ready-for-agent` only.
2. Set `Status: in-progress` before any work.
3. Name the ticket on a line of its own at the end of the commit message, before any
   `Co-Authored-By:` line: `Ticket: mtbc-assays/03`.
4. When every "Done when" item holds, tick them and set `Status: done`. Finished tickets stay where
   they are. New work found on the way gets its own ticket.
5. Run `just board` after every change to a ticket. It rewrites `BOARD.md` and reports mistakes.

## No lab data

Never write lab numbers, patient details or anything that identifies a sample into `tickets/`, commit
messages or branch names. Put them in the private folder, in a file named after the ticket
(`mtbc-assays-03.md`), and write only "see the private notes" in the ticket. The folder's path is in
`CLAUDE.local.md`, which git ignores. If that file is missing, ask the user. `just board` reports lab
numbers it finds, in the forms of [FILENAME_PARSING.md](../FILENAME_PARSING.md) (`2014900010`,
`2010_900008`, six digits in a name with a run date), but it can't recognise other identifying details.

## When a skill says "publish to the issue tracker"

Create the file under `tickets/<epic>/issues/`, or `tickets/misc/issues/` if no epic fits, with the next
free number. Then run `just board`.

## When a skill says "fetch the relevant ticket"

Read the file. The user will normally pass its path or id.

## Wayfinding operations

Used by `/wayfinder`. The **map** is a file with one **child** file per ticket.

- **Map**: `tickets/<effort>/map.md`, in place of `epic.md`.
- **Child ticket**: `tickets/<effort>/issues/NN-<slug>.md`, with the question in the body, the usual
  `Priority:` line, and a `Type:` line for the ticket type (`research`/`prototype`/`grilling`/`task`).
  Open tickets are `ready-for-agent` (`research`, and a `task` the agent can do) or `ready-for-human`
  (the rest); this replaces the skill's rule that they carry no triage label.
- **Blocking**: the `Blocked by:` line. A ticket is unblocked when every ticket it lists is closed.
- **Frontier**: the effort's tickets under "Ready" on the board; first by number wins.
- **Claim**: set `Status: in-progress` before any work.
- **Resolve**: append the answer under an `## Answer` heading, set `Status: done`, then append a
  context pointer (gist + link) to the map's Decisions-so-far in `map.md`.
