// Runnable check for the analyzer. node gatekeep.test.mjs
import assert from "node:assert/strict";
import { analyze, egressLabel, isHumanGate, isModelCall } from "./gatekeep.mjs";

const wh = (auth) => ({ name: "Webhook", type: "n8n-nodes-base.webhook", parameters: { path: "in", authentication: auth } });
const model = (name, extra = {}) => ({ name, type: "n8n-nodes-base.httpRequest", retryOnFail: true, ...extra, parameters: { method: "POST", url: "https://api.anthropic.com/v1/messages", authentication: "genericCredentialType" } });
const gmail = { name: "notify", type: "n8n-nodes-base.gmail", parameters: { sendTo: "client@example.com" } };
const link = (a, b) => ({ [a]: { main: [[{ node: b }]] } });
const chain = (names) => Object.assign({}, ...names.slice(0, -1).map((n, i) => link(n, names[i + 1])));

// 1. inline secret + ungated send + open webhook (the reason this tool exists)
const leaky = { name: "leaky", nodes: [
  wh("none"),
  { name: "classify", type: "n8n-nodes-base.httpRequest", parameters: { method: "POST", url: "https://api.anthropic.com/v1/messages",
    headerParameters: { parameters: [{ name: "x-api-key", value: "sk-ant-api03-REDACTED-not-a-real-key-000000000000000000" }] } } },
  gmail,
], connections: chain(["Webhook", "classify", "notify"]) };
const L = analyze(leaky);
assert.equal(L.pass, false);
assert.ok(L.findings.some((f) => f.check === "secrets" && f.node === "classify"), "flags the inline key");
assert.ok(L.findings.some((f) => f.check === "gate" && f.node === "notify"), "flags the ungated send");
assert.ok(L.findings.some((f) => f.check === "webhook-auth"), "warns on the open webhook");

// 2. a naive agent: model output drives a send with no guard and no gate
const naive = { name: "naive", nodes: [wh("headerAuth"), model("agent"), gmail], connections: chain(["Webhook", "agent", "notify"]) };
const N = analyze(naive);
assert.ok(N.findings.some((f) => f.check === "ai-guard" && f.node === "notify"), "flags unguarded model output driving the send");
assert.ok(N.findings.some((f) => f.check === "gate"), "also flags the missing human gate");
assert.equal(N.grade, "F");

// 3. a governed agent: model -> code guard -> human gate -> send. clean.
const governed = { name: "governed", nodes: [
  wh("headerAuth"), model("agent"),
  { name: "guard", type: "n8n-nodes-base.code", parameters: { jsCode: "return items" } },
  { name: "approval", type: "n8n-nodes-base.wait", parameters: { resume: "webhook" } },
  gmail,
], connections: chain(["Webhook", "agent", "guard", "approval", "notify"]) };
const G = analyze(governed);
assert.equal(G.pass, true, "guarded + gated agent passes");
assert.equal(G.grade, "A");

// 4. a timer resume is NOT a human gate, even with a code guard present
const timer = { name: "timer", nodes: [
  wh("headerAuth"), model("agent"),
  { name: "guard", type: "n8n-nodes-base.code", parameters: { jsCode: "return items" } },
  { name: "delay", type: "n8n-nodes-base.wait", parameters: { resume: "timeInterval" } },
  gmail,
], connections: chain(["Webhook", "agent", "guard", "delay", "notify"]) };
const T = analyze(timer);
assert.ok(T.findings.some((f) => f.check === "gate"), "a timer-resume Wait does not count as a human gate");
assert.ok(!T.findings.some((f) => f.check === "ai-guard"), "but the code node does guard the model output");
assert.equal(isHumanGate({ type: "n8n-nodes-base.wait", parameters: { resume: "timeInterval" } }), false);
assert.equal(isHumanGate({ type: "n8n-nodes-base.wait", parameters: { resume: "webhook" } }), true);

// 5. SSRF to cloud metadata, dangerous code sink, disabled TLS
const dangerous = { name: "dangerous", nodes: [
  wh("headerAuth"),
  { name: "imds", type: "n8n-nodes-base.httpRequest", retryOnFail: true, parameters: { method: "GET", url: "http://169.254.169.254/latest/meta-data/iam/security-credentials/" } },
  { name: "shell", type: "n8n-nodes-base.code", parameters: { jsCode: "const { execSync } = require('child_process'); execSync('rm -rf /')" } },
  { name: "notls", type: "n8n-nodes-base.httpRequest", retryOnFail: true, parameters: { method: "POST", url: "https://x.example.com/y", options: { allowUnauthorizedCerts: true } } },
], connections: chain(["Webhook", "imds", "shell", "notls"]) };
const D = analyze(dangerous);
assert.ok(D.findings.some((f) => f.check === "ssrf"), "flags the cloud metadata request");
assert.ok(D.findings.some((f) => f.check === "code-sink"), "flags the shell sink in the Code node");
assert.ok(D.findings.some((f) => f.check === "tls-disabled"), "flags disabled TLS validation");

// a secret hidden in a URL query param (Azure Functions key shape), value fully synthetic
const urlSecret = { name: "url-secret", nodes: [wh("headerAuth"),
  { name: "call brain", type: "n8n-nodes-base.httpRequest", retryOnFail: true, parameters: { method: "POST", url: "https://x.azurewebsites.net/api/triage?code=REDACTEDsynthetic0000000000000000000000key==" } },
], connections: chain(["Webhook", "call brain"]) };
assert.ok(analyze(urlSecret).findings.some((f) => f.check === "secrets"), "flags a secret in a URL query param");

// classification sanity
assert.equal(isModelCall(model("m")), true);
assert.equal(egressLabel(gmail), "sends Gmail");
assert.equal(egressLabel(model("m")), null, "a model call is not egress");

console.log("gatekeep: all checks passed");
