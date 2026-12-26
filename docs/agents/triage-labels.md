# Ticket statuses

The `Status:` line of a ticket holds one of these. The first four and `wontfix` are the skills' triage
roles, under the same names; `in-progress` and `done` are this repo's additions.

| Status            | Meaning                                                          |
| ----------------- | ---------------------------------------------------------------- |
| `needs-triage`    | Inbox: not yet decided whether or how to do it                   |
| `needs-info`      | Waiting for information, named in the ticket                     |
| `ready-for-agent` | Fully specified, an agent can do it without asking               |
| `ready-for-human` | Needs a person: a decision, lab records or looking at the screen |
| `in-progress`     | Being worked on; at most two tickets at a time                   |
| `done`            | Finished and checked                                             |
| `wontfix`         | Will not be done; the ticket says why                            |

Usual path: `needs-triage` → `ready-for-agent` or `ready-for-human` → `in-progress` → `done`.
