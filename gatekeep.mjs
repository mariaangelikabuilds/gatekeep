#!/usr/bin/env node
// gatekeep — a governance linter for AI automations.
//
// Point it at a folder of exported n8n workflow JSON. It builds each node graph and
// checks the properties that decide whether an AI automation is safe to run
// unattended. It leads on the two checks generic security scanners do not frame:
//
//   ai-guard   raw model output never drives an external action without a
//              deterministic guard node between the model and the action
//   gate       every external action is reachable only THROUGH a human gate,
//              and a timer-resume Wait does NOT count as a human gate
//
// plus the security basics: hardcoded secrets, SSRF / cloud metadata, dangerous Code
// sinks, disabled TLS verification, unauthenticated webhooks, and fragile calls.
//
//   node gatekeep.mjs <dir> [--out report.html] [--json] [--config gatekeep.config.json]
//
// It reads exported JSON, so it never needs credentials or a live instance, and it
// never holds a real secret, even its fixtures use redacted placeholders.

import { readdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";

// ---- rubric ----------------------------------------------------------------

// Each rule carries a severity, a CWE (or a gatekeep AI-governance id), and a fix.
const RULES = {
  "ai-guard":     { sev: "fail", id: "GK-AI-1 / CWE-807", fix: "put a Code or IF node between the model and the action so raw model output is validated before it acts" },
  gate:           { sev: "fail", id: "CWE-778",           fix: "route the action through a Wait node that resumes on a human approval (webhook or form), not a timer" },
  secrets:        { sev: "fail", id: "CWE-798",           fix: "move the value into an n8n credential and reference it, never inline it in a node parameter" },
  ssrf:           { sev: "fail", id: "CWE-918",           fix: "never let a request target cloud metadata (169.254.169.254); pin the host and validate any input-built URL" },
  "code-sink":    { sev: "fail", id: "CWE-94",            fix: "remove shell, eval, or filesystem access from the Code node, or move it behind an allow-list" },
  "tls-disabled": { sev: "warn", id: "CWE-295",           fix: "re-enable certificate validation; do not ignore TLS errors on an external call" },
  "webhook-auth": { sev: "warn", id: "CWE-306",           fix: "add header, basic, or JWT auth to the webhook so the URL alone cannot fire it" },
  resilience:     { sev: "warn", id: "CWE-755",           fix: "turn on retryOnFail or route the node's error output so a transient failure does not leak or drop data" },
};

const SECRET_PATTERNS = [
  [/sk-ant-[a-z0-9-]{20,}/i, "Anthropic API key"],
  [/sk-[a-zA-Z0-9]{32,}/, "OpenAI-style secret key"],
  [/AKIA[0-9A-Z]{16}/, "AWS access key id"],
  [/AIza[0-9A-Za-z_-]{35}/, "Google API key"],
  [/xox[baprs]-[0-9A-Za-z-]{10,}/, "Slack token"],
  [/gh[pousr]_[0-9A-Za-z]{36,}/, "GitHub token"],
  [/\bBearer\s+[A-Za-z0-9._~+/-]{24,}=*/, "inline bearer token"],
  [/[?&](?:code|api[-_]?key|key|token|sig|signature|access[-_]?token|auth)=[A-Za-z0-9_-]{24,}={0,2}/i, "secret in a URL query parameter (e.g. an Azure Functions key)"],
];

// Node types whose job is an irreversible external effect.
const EGRESS_TYPES = {
  "n8n-nodes-base.emailSend": "sends an email",
  "n8n-nodes-base.gmail": "sends Gmail",
  "n8n-nodes-base.slack": "posts to Slack",
  "n8n-nodes-base.telegram": "sends a Telegram message",
  "n8n-nodes-base.twilio": "sends an SMS",
  "n8n-nodes-base.airtable": "writes to Airtable",
  "n8n-nodes-base.googleSheets": "writes to a Sheet",
  "n8n-nodes-base.googleCalendar": "creates a calendar event",
  "n8n-nodes-base.notion": "writes to Notion",
  "n8n-nodes-base.executeCommand": "runs a shell command",
};
const MODEL_HOSTS = /api\.(anthropic|openai)\.com|openai\.azure\.com|generativelanguage\.googleapis/i;
const MUTATING = /^(POST|PUT|PATCH|DELETE)$/i;
const GUARD_TYPES = new Set(["n8n-nodes-base.code", "n8n-nodes-base.if", "n8n-nodes-base.switch", "n8n-nodes-base.filter"]);
const HTTP = "n8n-nodes-base.httpRequest";
const IMDS = /169\.254\.169\.254|metadata\.google|100\.100\.100\.200|metadata\.azure/i;
const CODE_SINK = /\bchild_process\b|\bexec(Sync)?\s*\(|\beval\s*\(|require\(\s*['"](fs|net|http|https|child_process|os)['"]|\bimport\s*\(\s*['"]node:/;

// A project can extend the rubric with its own node types.
function applyConfig(cfg) {
  for (const [type, label] of Object.entries(cfg.egress || {})) EGRESS_TYPES[type] = label;
  for (const type of cfg.guards || []) GUARD_TYPES.add(type);
}

// ---- graph helpers ---------------------------------------------------------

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

const isHumanGate = (node) =>
  node?.type === "n8n-nodes-base.wait" && /^(webhook|form)$/i.test((node.parameters || {}).resume || "");
const isModelCall = (node) =>
  node?.type === HTTP && MODEL_HOSTS.test(String((node.parameters || {}).url || ""));

// Is any human gate an ancestor of `start`?
function hasGateAncestor(start, back, nodeByName) {
  const seen = new Set([start]);
  const q = [...(back.get(start) || [])];
  while (q.length) {
    const n = q.shift();
    if (seen.has(n)) continue;
    seen.add(n);
    if (isHumanGate(nodeByName.get(n))) return true;
    for (const up of back.get(n) || []) q.push(up);
  }
  return false;
}

// Walking backward from an action, is a model call reachable without crossing a
// deterministic guard? Guards shield: the search stops at them, so anything checked
// by a Code/IF/Switch/Filter is considered validated.
function hasUnguardedModel(start, back, nodeByName) {
  const seen = new Set([start]);
  const q = [...(back.get(start) || [])];
  while (q.length) {
    const n = q.shift();
    if (seen.has(n)) continue;
    seen.add(n);
    const node = nodeByName.get(n);
    if (GUARD_TYPES.has(node?.type)) continue;    // a guard checks this path, stop here
    if (isModelCall(node)) return true;           // reached the model with nothing in between
    for (const up of back.get(n) || []) q.push(up);
  }
  return false;
}

function* strings(value, path = "") {
  if (typeof value === "string") { yield [path, value]; return; }
  if (Array.isArray(value)) { for (let i = 0; i < value.length; i++) yield* strings(value[i], `${path}[${i}]`); return; }
  if (value && typeof value === "object") { for (const [k, v] of Object.entries(value)) yield* strings(v, path ? `${path}.${k}` : k); }
}

// ---- checks ----------------------------------------------------------------

function egressLabel(node) {
  if (EGRESS_TYPES[node.type]) return EGRESS_TYPES[node.type];
  if (node.type === HTTP) {
    const p = node.parameters || {};
    if (MUTATING.test(p.method || "GET") && !MODEL_HOSTS.test(String(p.url || ""))) return "makes an external write request";
  }
  return null;
}

function analyze(wf) {
  const nodes = wf.nodes || [];
  const nodeByName = new Map(nodes.map((n) => [n.name, n]));
  const back = reverseAdjacency(wf.connections);
  const findings = [];
  const add = (check, node, detail) => findings.push({ severity: RULES[check].sev, check, id: RULES[check].id, fix: RULES[check].fix, node, detail });

  for (const node of nodes) {
    const p = node.parameters || {};

    // secrets: deep scan of every parameter value
    for (const [path, val] of strings(p)) {
      for (const [re, label] of SECRET_PATTERNS) if (re.test(val)) add("secrets", node.name, `${label} hardcoded in ${path}`);
    }

    // external actions: gate + ai-guard
    const egress = egressLabel(node);
    if (egress) {
      if (!hasGateAncestor(node.name, back, nodeByName)) add("gate", node.name, `${egress} with no human approval gate on its path`);
      if (hasUnguardedModel(node.name, back, nodeByName)) add("ai-guard", node.name, `${egress} driven by raw model output, no deterministic guard between the model and this node`);
    }

    // ssrf / cloud metadata
    if (node.type === HTTP) {
      const url = String(p.url || "");
      if (IMDS.test(url)) add("ssrf", node.name, `request targets a cloud metadata endpoint (${url.match(IMDS)[0]})`);
      if ((p.options || {}).allowUnauthorizedCerts === true || p.allowUnauthorizedCerts === true) add("tls-disabled", node.name, "TLS certificate validation is disabled on this request");
      if (!node.retryOnFail && (!node.onError || node.onError === "stopWorkflow")) add("resilience", node.name, "external call has no retry and no error routing");
    }

    // dangerous Code sinks
    if (node.type === "n8n-nodes-base.code") {
      const code = String(p.jsCode || p.functionCode || "");
      if (CODE_SINK.test(code)) add("code-sink", node.name, "Code node reaches a shell, eval, or filesystem sink");
    }

    // unauthenticated webhook
    if (node.type === "n8n-nodes-base.webhook") {
      const auth = p.authentication;
      if (!auth || auth === "none") add("webhook-auth", node.name, "public webhook has no authentication");
    }
  }

  const rank = { fail: 0, warn: 1 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity]);
  const fails = findings.filter((f) => f.severity === "fail").length;
  const warns = findings.filter((f) => f.severity === "warn").length;
  const grade = fails ? "F" : warns ? "B" : "A";
  return { name: wf.name || "unnamed", nodeCount: nodes.length, findings, fails, warns, grade, pass: fails === 0 };
}

function loadWorkflows(dir) {
  return readdirSync(dir).filter((f) => f.endsWith(".json")).sort().map((f) => {
    const raw = JSON.parse(readFileSync(join(dir, f), "utf8"));
    return raw.nodes ? raw : (raw.workflow || raw);
  });
}

// ---- report ----------------------------------------------------------------

const esc = (s = "") => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const CHECK_LABEL = { "ai-guard": "AI guard", gate: "Human gate", secrets: "Secrets", ssrf: "SSRF", "code-sink": "Code sink", "tls-disabled": "TLS", "webhook-auth": "Webhook auth", resilience: "Resilience" };

function reportHtml(results) {
  const total = results.length;
  const clean = results.filter((r) => r.pass).length;
  const fails = results.reduce((n, r) => n + r.fails, 0);
  const cards = results.map((r) => {
    const rows = r.findings.length
      ? r.findings.map((f) => `<tr class="${f.severity}"><td>${f.severity}</td><td>${esc(CHECK_LABEL[f.check])}<span class="cwe">${esc(f.id)}</span></td><td>${esc(f.node)}</td><td>${esc(f.detail)}<span class="fix">fix: ${esc(f.fix)}</span></td></tr>`).join("")
      : `<tr class="ok"><td>pass</td><td colspan="3">all checks clear</td></tr>`;
    return `<section class="wf">
      <div class="wf-h"><h2>${esc(r.name)}</h2><span class="grade g-${r.grade}">${r.grade}</span></div>
      <div class="wf-meta">${r.nodeCount} nodes &middot; ${r.fails} fail &middot; ${r.warns} warn</div>
      <table><thead><tr><th>severity</th><th>check</th><th>node</th><th>detail &amp; fix</th></tr></thead><tbody>${rows}</tbody></table>
    </section>`;
  }).join("\n");

  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>gatekeep report</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Newsreader:opsz,wght@6..72,400;6..72,500&family=IBM+Plex+Sans:wght@400;500&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root{--ground:#f3f2ef;--paper:#fffefb;--ink:#24221e;--body:#5d5a54;--faint:#98948c;--line:#d8d5cd;--plum:#584a8f;--fail:#a3402f;--warn:#8a6d1f;--ok:#4a6b3f}
*{margin:0;box-sizing:border-box}body{background:var(--ground);color:var(--ink);font-family:"IBM Plex Sans",system-ui,sans-serif;line-height:1.5}
.wrap{max-width:1120px;margin:0 auto;padding:clamp(28px,5vw,64px) clamp(18px,3vw,36px)}
h1{font-family:"Newsreader",serif;font-weight:400;font-size:clamp(34px,5vw,60px);letter-spacing:-.02em;line-height:1}
.lead{color:var(--body);margin-top:14px;max-width:62ch;font-size:16px}
.lead b{color:var(--ink);font-weight:600}
.tally{display:flex;gap:1px;background:var(--line);border:1.5px solid var(--ink);margin:26px 0 34px}
.tally div{background:var(--paper);padding:16px 20px;flex:1}
.tally .v{font-family:"Newsreader",serif;font-size:34px;line-height:1;display:block}.tally .k{font-family:"IBM Plex Mono",monospace;font-size:11.5px;color:var(--body);margin-top:8px;display:block}
.wf{border:1.5px solid var(--ink);background:var(--paper);margin-bottom:18px}
.wf-h{display:flex;justify-content:space-between;align-items:center;gap:14px;padding:15px 18px 0}
.wf-h h2{font-family:"Newsreader",serif;font-weight:500;font-size:22px}
.grade{font-family:"Newsreader",serif;font-size:26px;width:40px;height:40px;display:flex;align-items:center;justify-content:center;border:1.5px solid var(--ink);flex:none}
.g-A{background:#e7efe4;color:var(--ok);border-color:var(--ok)}.g-B{background:#f5efdc;color:var(--warn);border-color:var(--warn)}.g-F{background:#f3e2de;color:var(--fail);border-color:var(--fail)}
.wf-meta{font-family:"IBM Plex Mono",monospace;font-size:11.5px;color:var(--body);padding:6px 18px 14px}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th{text-align:left;font-family:"IBM Plex Mono",monospace;font-size:10.5px;text-transform:uppercase;letter-spacing:.06em;color:var(--body);border-top:1px solid var(--line);padding:8px 18px}
td{padding:10px 18px;border-top:1px solid var(--line);vertical-align:top}
tr.fail td:first-child{color:var(--fail);font-weight:600}tr.warn td:first-child{color:var(--warn)}tr.ok td{color:var(--ok)}
td:first-child,td:nth-child(3){font-family:"IBM Plex Mono",monospace;font-size:12px}
.cwe{display:block;font-family:"IBM Plex Mono",monospace;font-size:10px;color:var(--faint);margin-top:2px}
.fix{display:block;color:var(--body);font-size:12px;margin-top:5px}
footer{margin-top:30px;font-family:"IBM Plex Mono",monospace;font-size:12px;color:var(--body);border-top:1.5px solid var(--ink);padding-top:14px}
</style></head><body><div class="wrap">
<h1>Governance scorecard</h1>
<p class="lead">Static analysis of AI automations. Leads on the two checks generic security scanners do not frame: <b>no external action driven by unguarded model output</b>, and <b>every action reachable only through a real human gate</b>. Plus secrets, SSRF, dangerous code, TLS, webhook auth, and resilience.</p>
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
  const dir = args.find((a) => !a.startsWith("--") && args[args.indexOf(a) - 1] !== "--out" && args[args.indexOf(a) - 1] !== "--config");
  if (!dir) throw new Error("usage: gatekeep <dir-of-workflow-json> [--out file.html] [--json] [--config file.json]");
  const flag = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
  const cfgPath = flag("--config");
  if (cfgPath && existsSync(cfgPath)) applyConfig(JSON.parse(readFileSync(cfgPath, "utf8")));
  const out = flag("--out") || "gatekeep-report.html";
  const results = loadWorkflows(dir).map(analyze);
  if (args.includes("--json")) { process.stdout.write(JSON.stringify(results, null, 2) + "\n"); return; }
  writeFileSync(out, reportHtml(results));
  const fails = results.reduce((n, r) => n + r.fails, 0);
  for (const r of results) process.stdout.write(`${r.grade}  ${r.pass ? "PASS" : "FAIL"}  ${r.name}  (${r.fails} fail, ${r.warns} warn)\n`);
  process.stdout.write(`\n${results.length} workflows, ${fails} failures. report: ${out}\n`);
  process.exitCode = fails ? 1 : 0;
}

if (process.argv[1]?.endsWith("gatekeep.mjs")) {
  try { main(); } catch (e) { console.error(`gatekeep: ${e.message}`); process.exit(2); }
}

export { analyze, egressLabel, hasGateAncestor, hasUnguardedModel, isHumanGate, isModelCall, reverseAdjacency };
