#!/usr/bin/env node
// gatekeep — a governance linter for n8n automations.
//
// Point it at a folder of exported workflow JSON. For each workflow it builds the
// node graph and checks four things that decide whether an AI automation is safe to
// run unattended:
//
//   1. secrets      no API key or token sits literally in a node's parameters
//   2. gate         every external action is reachable only THROUGH a human gate
//   3. webhook-auth  public webhooks are not left unauthenticated
//   4. resilience    model and network calls retry or route their errors
//
//   node gatekeep.mjs <dir> [--out gatekeep-report.html] [--json]
//
// The classification is heuristic, not a full n8n type system: a curated set of
// action node types plus name patterns, documented below. It reads exported JSON so
// it never needs credentials or a live instance.

import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// ---- rubric ----------------------------------------------------------------

// Tokens that must never appear as a literal value. The first pattern is the exact
// shape of the key this tool was born from.
const SECRET_PATTERNS = [
  [/sk-ant-[a-z0-9-]{20,}/i, "Anthropic API key"],
  [/sk-[a-zA-Z0-9]{32,}/, "OpenAI-style secret key"],
  [/AKIA[0-9A-Z]{16}/, "AWS access key id"],
  [/AIza[0-9A-Za-z_-]{35}/, "Google API key"],
  [/xox[baprs]-[0-9A-Za-z-]{10,}/, "Slack token"],
  [/gh[pousr]_[0-9A-Za-z]{36,}/, "GitHub token"],
  [/\bBearer\s+[A-Za-z0-9._~+/-]{24,}=*/, "inline bearer token"],
];

// Node types whose job is an irreversible external effect. Reaching one without a
// human gate on the path is the failure this whole thesis is about.
const EGRESS_TYPES = {
  "n8n-nodes-base.emailSend": "sends an email",
  "n8n-nodes-base.gmail": "sends Gmail",
  "n8n-nodes-base.slack": "posts to Slack",
  "n8n-nodes-base.telegram": "sends a Telegram message",
  "n8n-nodes-base.twilio": "sends an SMS",
  "n8n-nodes-base.airtable": "writes to Airtable",
  "n8n-nodes-base.googleSheets": "writes to a Sheet",
  "n8n-nodes-base.executeCommand": "runs a shell command",
};

// Hosts that are model or infrastructure calls, not client-facing sends. A mutating
// httpRequest to anything else counts as egress.
const MODEL_HOSTS = /api\.(anthropic|openai)\.com|openai\.azure\.com/i;
const MUTATING = /^(POST|PUT|PATCH|DELETE)$/i;

const GATE_TYPE = "n8n-nodes-base.wait"; // resume:webhook = a human approval pause
const MODEL_OR_NET = new Set(["n8n-nodes-base.httpRequest"]);

// ---- graph helpers ---------------------------------------------------------

// n8n connections are keyed by SOURCE node name. Build reverse adjacency (name -> set
// of upstream names) so we can walk backward from an action to see what gates it.
function reverseAdjacency(connections) {
  const back = new Map();
  for (const [src, outputs] of Object.entries(connections || {})) {
    for (const port of Object.values(outputs)) {
      for (const conns of port || []) {
        for (const c of conns || []) {
          if (!c) continue;
          if (!back.has(c.node)) back.set(c.node, new Set());
          back.get(c.node).add(src);
        }
      }
    }
  }
  return back;
}

// Is any GATE node an ancestor of `start`? Backward BFS over reverse adjacency.
function hasGateAncestor(start, back, typeByName) {
  const seen = new Set([start]);
  const q = [...(back.get(start) || [])];
  while (q.length) {
    const n = q.shift();
    if (seen.has(n)) continue;
    seen.add(n);
    if (typeByName.get(n) === GATE_TYPE) return true;
    for (const up of back.get(n) || []) q.push(up);
  }
  return false;
}

// Deep-walk every parameter value of a node, yielding [path, string].
function* strings(value, path = "") {
  if (typeof value === "string") { yield [path, value]; return; }
  if (Array.isArray(value)) { for (let i = 0; i < value.length; i++) yield* strings(value[i], `${path}[${i}]`); return; }
  if (value && typeof value === "object") { for (const [k, v] of Object.entries(value)) yield* strings(v, path ? `${path}.${k}` : k); }
}

// ---- checks ----------------------------------------------------------------

function isEgress(node) {
  if (EGRESS_TYPES[node.type]) return EGRESS_TYPES[node.type];
  if (node.type === "n8n-nodes-base.httpRequest") {
    const p = node.parameters || {};
    const url = String(p.url || "");
    if (MUTATING.test(p.method || "GET") && !MODEL_HOSTS.test(url)) return "makes an external write request";
  }
  return null;
}

function analyze(wf) {
  const nodes = wf.nodes || [];
  const typeByName = new Map(nodes.map((n) => [n.name, n.type]));
  const back = reverseAdjacency(wf.connections);
  const findings = [];
  const add = (severity, check, node, detail) => findings.push({ severity, check, node, detail });

  for (const node of nodes) {
    // 1. secrets
    for (const [path, val] of strings(node.parameters)) {
      for (const [re, label] of SECRET_PATTERNS) {
        if (re.test(val)) add("fail", "secrets", node.name, `${label} hardcoded in ${path}`);
      }
    }
    // 2. gate reachability for every external action
    const egress = isEgress(node);
    if (egress && !hasGateAncestor(node.name, back, typeByName)) {
      add("fail", "gate", node.name, `${egress} with no human gate on its path`);
    }
    // 3. unauthenticated webhooks
    if (node.type === "n8n-nodes-base.webhook") {
      const auth = (node.parameters || {}).authentication;
      if (!auth || auth === "none") add("warn", "webhook-auth", node.name, "public webhook has no authentication");
    }
    // 4. resilience on model / network calls
    if (MODEL_OR_NET.has(node.type)) {
      const noRetry = !node.retryOnFail;
      const noRoute = !node.onError || node.onError === "stopWorkflow";
      if (noRetry && noRoute) add("warn", "resilience", node.name, "external call has no retry and no error routing");
    }
  }
  const rank = { fail: 0, warn: 1 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity]); // fails first in the report
  const fails = findings.filter((f) => f.severity === "fail").length;
  const warns = findings.filter((f) => f.severity === "warn").length;
  return { name: wf.name || "unnamed", nodeCount: nodes.length, findings, fails, warns, pass: fails === 0 };
}

function loadWorkflows(dir) {
  return readdirSync(dir).filter((f) => f.endsWith(".json")).sort().map((f) => {
    const raw = JSON.parse(readFileSync(join(dir, f), "utf8"));
    // Accept a bare workflow or a get_workflow_details {workflow:{...}} wrapper.
    return raw.nodes ? raw : (raw.workflow || raw);
  });
}

// ---- report ----------------------------------------------------------------

const esc = (s = "") => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const CHECK_LABEL = { secrets: "Secrets", gate: "Human gate", "webhook-auth": "Webhook auth", resilience: "Resilience" };

function reportHtml(results) {
  const total = results.length;
  const clean = results.filter((r) => r.pass).length;
  const fails = results.reduce((n, r) => n + r.fails, 0);
  const cards = results.map((r) => {
    const rows = r.findings.length
      ? r.findings.map((f) => `<tr class="${f.severity}"><td>${f.severity}</td><td>${esc(CHECK_LABEL[f.check])}</td><td>${esc(f.node)}</td><td>${esc(f.detail)}</td></tr>`).join("")
      : `<tr class="ok"><td>pass</td><td colspan="3">all four checks clear</td></tr>`;
    return `<section class="wf ${r.pass ? "wf-pass" : "wf-fail"}">
      <div class="wf-h"><h2>${esc(r.name)}</h2><span class="badge ${r.pass ? "b-pass" : "b-fail"}">${r.pass ? "PASS" : `${r.fails} to fix`}</span></div>
      <div class="wf-meta">${r.nodeCount} nodes &middot; ${r.fails} fail &middot; ${r.warns} warn</div>
      <table><thead><tr><th>severity</th><th>check</th><th>node</th><th>detail</th></tr></thead><tbody>${rows}</tbody></table>
    </section>`;
  }).join("\n");

  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>gatekeep report</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Newsreader:opsz,wght@6..72,400;6..72,500&family=IBM+Plex+Sans:wght@400;500&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root{--ground:#f3f2ef;--paper:#fffefb;--ink:#24221e;--body:#5d5a54;--line:#d8d5cd;--plum:#584a8f;--fail:#a3402f;--warn:#8a6d1f;--ok:#4a6b3f}
*{margin:0;box-sizing:border-box}body{background:var(--ground);color:var(--ink);font-family:"IBM Plex Sans",system-ui,sans-serif;line-height:1.5}
.wrap{max-width:1080px;margin:0 auto;padding:clamp(28px,5vw,64px) clamp(18px,3vw,36px)}
h1{font-family:"Newsreader",serif;font-weight:400;font-size:clamp(34px,5vw,60px);letter-spacing:-.02em;line-height:1}
.lead{color:var(--body);margin-top:14px;max-width:60ch;font-size:16px}
.tally{display:flex;gap:1px;background:var(--line);border:1.5px solid var(--ink);margin:26px 0 34px}
.tally div{background:var(--paper);padding:16px 20px;flex:1}
.tally .v{font-family:"Newsreader",serif;font-size:34px;line-height:1;display:block}.tally .k{font-family:"IBM Plex Mono",monospace;font-size:11.5px;color:var(--body);margin-top:8px;display:block}
.wf{border:1.5px solid var(--ink);background:var(--paper);margin-bottom:18px}
.wf-h{display:flex;justify-content:space-between;align-items:baseline;gap:14px;padding:16px 18px 0}
.wf-h h2{font-family:"Newsreader",serif;font-weight:500;font-size:22px}
.badge{font-family:"IBM Plex Mono",monospace;font-size:12px;padding:3px 10px;white-space:nowrap}.b-pass{background:#e7efe4;color:var(--ok)}.b-fail{background:#f3e2de;color:var(--fail)}
.wf-meta{font-family:"IBM Plex Mono",monospace;font-size:11.5px;color:var(--body);padding:6px 18px 14px}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th{text-align:left;font-family:"IBM Plex Mono",monospace;font-size:10.5px;text-transform:uppercase;letter-spacing:.06em;color:var(--body);border-top:1px solid var(--line);padding:8px 18px}
td{padding:9px 18px;border-top:1px solid var(--line);vertical-align:top}
tr.fail td:first-child{color:var(--fail);font-weight:600}tr.warn td:first-child{color:var(--warn)}tr.ok td,tr.ok td:first-child{color:var(--ok)}
td:first-child,td:nth-child(3){font-family:"IBM Plex Mono",monospace;font-size:12px}
footer{margin-top:30px;font-family:"IBM Plex Mono",monospace;font-size:12px;color:var(--body);border-top:1.5px solid var(--ink);padding-top:14px}
</style></head><body><div class="wrap">
<h1>Governance scorecard</h1>
<p class="lead">Every workflow checked for four properties that decide whether an AI automation is safe to run unattended: no hardcoded secrets, every external action behind a human gate, authenticated webhooks, and resilient network calls.</p>
<div class="tally">
  <div><span class="v">${total}</span><span class="k">workflows scanned</span></div>
  <div><span class="v">${clean}</span><span class="k">clean, no failures</span></div>
  <div><span class="v" style="color:${fails ? "var(--fail)" : "var(--ok)"}">${fails}</span><span class="k">failures to fix</span></div>
</div>
${cards}
<footer>gatekeep &middot; heuristic static analysis of exported n8n workflows &middot; no credentials required</footer>
</div></body></html>`;
}

// ---- cli -------------------------------------------------------------------

function main() {
  const args = process.argv.slice(2);
  const dir = args.find((a) => !a.startsWith("--"));
  if (!dir) throw new Error("usage: gatekeep <dir-of-workflow-json> [--out file.html] [--json]");
  const outFlag = args.indexOf("--out");
  const out = outFlag >= 0 ? args[outFlag + 1] : "gatekeep-report.html";
  const results = loadWorkflows(dir).map(analyze);
  if (args.includes("--json")) { process.stdout.write(JSON.stringify(results, null, 2) + "\n"); return; }
  writeFileSync(out, reportHtml(results));
  const fails = results.reduce((n, r) => n + r.fails, 0);
  for (const r of results) process.stdout.write(`${r.pass ? "PASS" : "FAIL"}  ${r.name}  (${r.fails} fail, ${r.warns} warn)\n`);
  process.stdout.write(`\n${results.length} workflows, ${fails} failures. report: ${out}\n`);
  process.exitCode = fails ? 1 : 0; // nonzero so CI can gate on it
}

if (process.argv[1]?.endsWith("gatekeep.mjs")) {
  try { main(); } catch (e) { console.error(`gatekeep: ${e.message}`); process.exit(2); }
}

export { analyze, isEgress, hasGateAncestor, reverseAdjacency };
