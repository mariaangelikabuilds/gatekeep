# gatekeep

A governance linter for AI automations. Point it at exported n8n workflows and it
checks the four properties that decide whether an automation is safe to run
unattended.

```
node gatekeep.mjs samples
node gatekeep.mjs ./my-workflows --out report.html
node gatekeep.mjs ./my-workflows --json
```

It writes a self-contained HTML scorecard and exits nonzero when anything fails, so
a CI job can block a merge on it.

## The four checks

| check | fails when |
|-------|-----------|
| **secrets** | an API key or token sits literally in a node's parameters |
| **gate** | an external action (send, post, write, external POST) is reachable without a human gate on its path |
| **webhook-auth** | a public webhook has no authentication (warning) |
| **resilience** | a model or network call has no retry and no error routing (warning) |

The gate check is real graph reachability: it walks backward from every action node
and passes it only if a Wait node (a human approval pause) sits on the path, so a send
that is correctly parked behind an approval is told apart from one that is genuinely
ungated.

## Why it exists

Everything I build follows one rule: nothing an AI system does reaches the outside
world without a human approving it, and no secret sits in the open. Enforcing that by
reading workflows node by node is how you miss one. I know, because I found an inline
Anthropic key in one of my own workflow headers. gatekeep makes the rule a check.

## Scope and safety

- It reads exported JSON. It never needs credentials or a live instance.
- It never holds a real secret. The sample fixtures use redacted placeholders that
  match the detection patterns, so the tool catches the shape without shipping a key.
- The node classification is a curated heuristic, not a full n8n type system. See the
  rubric at the top of `gatekeep.mjs`.

## Requirements

Node 18+. No dependencies.
