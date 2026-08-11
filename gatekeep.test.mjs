// Runnable check for the analyzer. node gatekeep.test.mjs
import assert from "node:assert/strict";
import { analyze, isEgress } from "./gatekeep.mjs";

// A workflow with the exact failure this tool was born from: an inline Anthropic key,
// a Gmail send that no Wait node gates, and an unauthenticated webhook.
const leaky = {
  name: "leaky",
  nodes: [
    { name: "Webhook", type: "n8n-nodes-base.webhook", parameters: { path: "in", authentication: "none" } },
    { name: "classify", type: "n8n-nodes-base.httpRequest", parameters: { method: "POST", url: "https://api.anthropic.com/v1/messages",
        headerParameters: { parameters: [{ name: "x-api-key", value: "sk-ant-api03-REDACTED-not-a-real-key-000000000000000000" }] } } },
    { name: "notify", type: "n8n-nodes-base.gmail", parameters: { sendTo: "client@example.com" } },
  ],
  connections: {
    Webhook: { main: [[{ node: "classify" }]] },
    classify: { main: [[{ node: "notify" }]] },
  },
};

// The same shape done right: header auth, credential-based key (no literal), a Wait
// gate before the send, and retry on the model call.
const clean = {
  name: "clean",
  nodes: [
    { name: "Webhook", type: "n8n-nodes-base.webhook", parameters: { path: "in", authentication: "headerAuth" } },
    { name: "classify", type: "n8n-nodes-base.httpRequest", retryOnFail: true, parameters: { method: "POST", url: "https://api.anthropic.com/v1/messages", authentication: "genericCredentialType" } },
    { name: "approval", type: "n8n-nodes-base.wait", parameters: { resume: "webhook" } },
    { name: "notify", type: "n8n-nodes-base.gmail", parameters: { sendTo: "client@example.com" } },
  ],
  connections: {
    Webhook: { main: [[{ node: "classify" }]] },
    classify: { main: [[{ node: "approval" }]] },
    approval: { main: [[{ node: "notify" }]] },
  },
};

const L = analyze(leaky);
assert.equal(L.pass, false);
assert.ok(L.findings.some((f) => f.check === "secrets" && f.node === "classify"), "should flag the inline key");
assert.ok(L.findings.some((f) => f.check === "gate" && f.node === "notify"), "should flag the ungated send");
assert.ok(L.findings.some((f) => f.check === "webhook-auth"), "should warn on the open webhook");

const C = analyze(clean);
assert.equal(C.pass, true, "the gated, credential-based workflow passes");
assert.equal(C.fails, 0);

// classification: a model call is not egress, a client send is, and an external POST is.
assert.equal(isEgress(clean.nodes[1]), null, "POST to anthropic is a model call, not egress");
assert.ok(isEgress(leaky.nodes[2]), "gmail send is egress");
assert.ok(isEgress({ type: "n8n-nodes-base.httpRequest", parameters: { method: "POST", url: "https://hooks.example.com/x" } }), "external POST is egress");

console.log("gatekeep: all checks passed");
