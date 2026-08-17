# gatekeep

A governance linter for AI automations. Point it at exported n8n workflows and it checks
the eight properties that decide whether an automation is safe to run unattended.

```
node gatekeep.mjs samples
node gatekeep.mjs ./my-workflows --out report.html
node gatekeep.mjs ./my-workflows --json
```

It grades each workflow A, B, or F, writes a self-contained HTML scorecard, and exits
nonzero when anything fails, so a CI job can block a merge on it.

## The checks

Five fail the run. Three warn.

| check | id | fires when |
|-------|----|------------|
| **ai-guard** | GK-AI-1 / CWE-807 | raw model output drives an external action with no Code or IF node validating it first |
| gate | CWE-778 | an external action is reachable without a human approval on its path |
| secrets | CWE-798 | an API key or token sits literally in a node's parameters, including URL query params |
| ssrf | CWE-918 | a request can reach cloud metadata (169.254.169.254) or an unpinned input-built host |
| code-sink | CWE-94 | a Code node reaches shell, eval, or the filesystem |
| tls-disabled | CWE-295 | certificate validation is off on an external call (warn) |
| webhook-auth | CWE-306 | a public webhook has no auth, so the URL alone fires it (warn) |
| resilience | CWE-755 | a model or network call has no retry and no error routing (warn) |

## The two that carry the tool

**ai-guard** is why this exists. An automation where the model's raw output lands straight
in a send, a write, or an external POST has no boundary between a bad generation and a
real-world action. gatekeep walks the graph backward from every external action and fails
the workflow if it reaches a model node without a deterministic guard in between.

**gate** is backward reachability too, and it is strict about what counts. A Wait node that
resumes on a timer is not a gate, it is a delay. Only a Wait whose `resume` is `webhook` or
`form` (a real human decision) passes, so a send parked behind an approval is told apart
from one that merely pauses on its way out the door.

## Why it exists

Everything I build follows one rule: nothing an AI system does reaches the outside world
without a human approving it, and no secret sits in the open. Enforcing that by reading
workflows node by node is how you miss one. I know, because I found an inline Anthropic key
in one of my own workflow headers. gatekeep makes the rule a check instead of a habit.

`samples/01-msp-triage-before-fix.json` keeps that moment: the shape of the workflow as it
was, with the key redacted, next to the fixed version. `06-naive-agent-antipattern.json` and
`07-governed-agent-reference.json` are the same idea for ai-guard, one of each.

## Scope and safety

- It reads exported JSON. It never needs credentials or a live instance.
- It never holds a real secret. Fixtures use redacted placeholders shaped like the real
  thing, so detection is tested without shipping a key.
- Node classification is a curated heuristic, not a full n8n type system. The rubric sits at
  the top of `gatekeep.mjs`.
- A pass is evidence about structure, not proof an automation is correct. It cannot see what
  a prompt says or whether a guard's logic is any good.

## Requirements

Node 18+, no dependencies. `node gatekeep.test.mjs` runs the suite.
