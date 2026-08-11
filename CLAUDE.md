# gatekeep, the Claude project

A governance linter for exported n8n workflows. When I ask to "audit my workflows" or
"run gatekeep", run:

```
node gatekeep.mjs <dir-of-workflow-json> [--out report.html] [--json]
```

Then tell me what failed, name the exact node, and open the report if I want to see it.

## Rules

- The analyzer lives in `gatekeep.mjs`; the rubric (secret patterns, action node types,
  gate type) is at the top. If you change any of it, run `node gatekeep.test.mjs`.
- Never write a real secret into this repo, including fixtures. Redacted placeholders
  that match the patterns are the rule.
- Keep it dependency-free and the rubric tight. A linter nobody trusts the scope of is
  a linter nobody runs.
- To audit a live instance, export the workflows to JSON first, then point gatekeep at
  the folder. Do not add live-credential code to the tool.
