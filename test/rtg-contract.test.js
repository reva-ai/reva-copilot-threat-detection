/**
 * End-to-end contract tests for the Reva evaluation contract.
 *
 * Unlike pdp-payload.test.js, nothing here stubs fetch. The analyze ROUTE is wrapped in the
 * real Lambda adapter (`lambdaHandler`) and fed API Gateway events, and it calls a mock Reva
 * over real HTTP on 127.0.0.1. So these pin what goes on the wire, what Copilot gets back,
 * and the single event line the request writes — and, because the adapter is in the path,
 * that an API Gateway event comes out as the response Lambda expects.
 *
 * A few tests pin behaviour that changed from 0.2.0 and is flagged for review rather than
 * endorsed; those say so in their names ("CHANGED:" / "GAP:").
 */
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import { mkdtemp, cp } from "node:fs/promises";
import { pathToFileURL, fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PREFIX = "UnderwriterCopilotStoreForAcmeInsurancePrd_"; // 44 bytes, like a real store

// ---------------------------------------------------------------------------------------------
// Mock RTG

function startMockRtg() {
  const requests = [];
  let script = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      let body = null;
      try {
        body = JSON.parse(raw);
      } catch {
        body = raw;
      }
      requests.push({ method: req.method, url: req.url, headers: req.headers, body, raw });
      const step = script.shift() || { status: 200, json: { decision: true } };
      if (step.destroy) {
        req.socket.destroy();
        return;
      }
      const send = () => {
        if (res.destroyed) return;
        if (step.text !== undefined) {
          res.writeHead(step.status, { "content-type": step.contentType || "text/html", server: "CloudFront" });
          res.end(step.text);
        } else {
          res.writeHead(step.status, { "content-type": "application/json" });
          res.end(JSON.stringify(step.json));
        }
      };
      if (step.delayMs) setTimeout(send, step.delayMs);
      else send();
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        base: `http://127.0.0.1:${port}`,
        requests,
        respond(...steps) {
          script = steps;
          requests.length = 0;
        },
        close: () => new Promise((r) => server.close(r))
      });
    });
  });
}

async function closedPort() {
  const s = net.createServer();
  await new Promise((r) => s.listen(0, "127.0.0.1", r));
  const { port } = s.address();
  await new Promise((r) => s.close(r));
  return port;
}

// ---------------------------------------------------------------------------------------------
// Route loading. A fresh route instance per env, because the route reads its config at module
// scope; the Lambda wrapper is the production one.

const ROUTES = {
  "analyze-tool-execution": "handleAnalyzeToolExecution"
};

const RTG_ENV_KEYS = [
  "REVA_HOST",
  "REVA_AUTH_TOKEN",
  "REVA_PDP_URL",
  "REVA_POLICY_STORE_ID",
  "REVA_PDP_TOKEN",
  "REVA_PDP_TIMEOUT_MS",
  "REVA_MODE",
  "REVA_FAIL_OPEN",
  "REVA_CONTEXT_ATTR_PREFIX",
  "REVA_PDP_ORIGIN",
  "REVA_PDP_SURFACE_RESPONSE",
  "BLOCKED_TERMS",
  "BLOCKED_TOOL_NAMES",
  "OBS_STORE_PROMPTS",
  "STORAGE_BACKEND",
  "CONFIG_API_TOKEN",
  "DYNAMODB_TABLE_NAME"
];

let loadSeq = 0;
/** Fresh module instance per env: the handler reads its config at module scope. */
async function loadHandler(name, env, exportName = ROUTES[name]) {
  const saved = {};
  for (const k of [...RTG_ENV_KEYS, "ALLOW_INSECURE_LOCAL_AUTH", "AUTH_TOKEN"]) {
    saved[k] = process.env[k];
    delete process.env[k];
  }
  // STORAGE_BACKEND=log: the one-line-per-request event goes to stdout, which is what these tests read.
  Object.assign(process.env, { ALLOW_INSECURE_LOCAL_AUTH: "true", AUTH_TOKEN: "dev-token", STORAGE_BACKEND: "log" }, env);
  // Imported only now: the adapter pulls in every route, and each builds its auth at module
  // scope, so the environment above has to be in place first.
  const { lambdaHandler } = await import("../src/adapters/lambda/index.mjs");
  const { resetStorage } = await import("../src/storage/index.mjs");
  resetStorage(); // the backend is chosen once per process; pick it again for this env
  loadSeq += 1;
  const mod = await import(new URL(`../src/routes/${name}.mjs?v=${loadSeq}`, import.meta.url).href);
  // storage.mjs reads OBS_* / redaction env at call time, so keep env in place for the call
  // and hand back a restore function.
  const restore = () => {
    for (const k of Object.keys(env)) delete process.env[k];
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  };
  return { handler: lambdaHandler(mod[exportName]), restore };
}

function fixture(name) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, "examples", "payloads", `${name}.json`), "utf8"));
}

function analyzeEvent(body, extraHeaders = {}) {
  return {
    requestContext: { http: { method: "POST" } },
    headers: {
      authorization: "Bearer dev-token",
      "x-ms-correlation-id": "44444444-4444-4444-4444-444444444444",
      ...extraHeaders
    },
    body: JSON.stringify(body)
  };
}

/** Run the handler, capturing the CloudWatch event lines it writes. */
async function invoke(handler, event) {
  const lines = [];
  const original = console.log;
  console.log = (...args) => {
    const s = args.map(String).join(" ");
    if (s.includes('"copilot-threat-detection.event"')) lines.push(s);
    else original(...args);
  };
  const started = Date.now();
  try {
    const res = await handler(event);
    return {
      status: res.statusCode,
      body: JSON.parse(res.body),
      lines,
      events: lines.map((l) => JSON.parse(l)),
      elapsedMs: Date.now() - started
    };
  } finally {
    console.log = original;
  }
}

let rtg;
test.before(async () => {
  rtg = await startMockRtg();
});
test.after(async () => {
  await rtg.close();
});

function env(extra = {}) {
  return { REVA_HOST: rtg.base, REVA_AUTH_TOKEN: "gw-token", REVA_PDP_TIMEOUT_MS: "400", ...extra };
}

async function analyze(envExtra, steps, body = fixture("microsoft-analyze-allow"), headers) {
  rtg.respond(...steps);
  const { handler, restore } = await loadHandler("analyze-tool-execution", env(envExtra));
  try {
    return await invoke(handler, analyzeEvent(body, headers));
  } finally {
    restore();
  }
}

// ---------------------------------------------------------------------------------------------
// Deploy configuration

test("DEPLOY HAZARD: old v2 env vars alone silently fall back to the local policy and allow", async () => {
  rtg.respond();
  const { handler, restore } = await loadHandler("analyze-tool-execution", {
    // What the currently deployed Lambda has. None of these is read any more.
    REVA_PDP_URL: `${rtg.base}/pdp/v2/ai/evaluation`,
    REVA_POLICY_STORE_ID: "store-uuid",
    REVA_PDP_TOKEN: "v2-token"
  });
  try {
    const out = await invoke(handler, analyzeEvent(fixture("microsoft-analyze-block-tool")));
    assert.equal(out.status, 200);
    assert.equal(rtg.requests.length, 0, "RTG must not have been called");
    assert.equal(out.events.length, 1);
    assert.equal(out.events[0].pdp, undefined, "no pdp diagnostics: Reva was never consulted");
    // With no BLOCKED_* set, the local fallback allows everything.
    assert.equal(out.body.blockAction, false);
  } finally {
    restore();
  }
});

test("Bearer prefix on REVA_AUTH_TOKEN is not doubled on the wire", async () => {
  const out = await analyze({ REVA_AUTH_TOKEN: "Bearer gw-token" }, [{ status: 200, json: { decision: true } }]);
  assert.equal(out.body.blockAction, false);
  assert.equal(rtg.requests[0].headers["x-api-token"], "Bearer gw-token");
});

// ---------------------------------------------------------------------------------------------
// Wire contract

test("wire: POST /pdp/ai/access/ai/evaluation with X-API-Token, no policyStoreId/Authorization/txn headers", async () => {
  const out = await analyze({ REVA_PDP_ORIGIN: "https://demo.preview.reva.ai" }, [
    { status: 200, json: { decision: true } }
  ]);
  assert.equal(out.status, 200);
  assert.equal(out.body.blockAction, false);
  assert.equal(rtg.requests.length, 1);
  const r = rtg.requests[0];
  assert.equal(r.method, "POST");
  assert.equal(r.url, "/pdp/ai/access/ai/evaluation");
  assert.equal(r.headers["x-api-token"], "Bearer gw-token");
  assert.equal(r.headers["content-type"], "application/json");
  assert.equal(r.headers.authorization, undefined);
  assert.equal(r.headers.policystoreid, undefined);
  assert.equal(r.headers["x-reva-token-request"], undefined);
  assert.equal(r.headers["x-transaction-token"], undefined);
  assert.equal(r.headers.origin, "https://demo.preview.reva.ai");
  assert.equal(r.headers["x-ms-correlation-id"], "44444444-4444-4444-4444-444444444444");
  assert.equal(r.headers["x-reva-thread-id"], "conv-1");
  // Pre-existing: "plan-1" and "conv-1" have under 8 hex digits, so no traceparent is derived.
  assert.equal(r.headers.traceparent, undefined);
});

// Copilot sends no trace id. The plugin derives one per user message from the planId, and keeps
// the chat together through threadId / session.id (the conversationId).
async function traceOf(conversationMetadata, headers) {
  const body = fixture("microsoft-analyze-allow");
  body.conversationMetadata = { ...body.conversationMetadata, ...conversationMetadata };
  await analyze({}, [{ status: 200, json: { decision: true } }], body, headers);
  const r = rtg.requests[0];
  const [, traceId, spanId] = r.headers.traceparent.split("-");
  return { traceId, spanId, thread: r.headers["x-reva-thread-id"], session: r.body["rtg/a2a"].session };
}

const CONV = "55555555-5555-5555-5555-555555555555";
const PLAN_MSG1 = "66666666-6666-6666-6666-666666666666";
const PLAN_MSG2 = "77777777-7777-7777-7777-777777777777";

test("wire: each user message (new planId) is a new trace in the same session", async () => {
  const first = await traceOf({ conversationId: CONV, planId: PLAN_MSG1 });
  const second = await traceOf({ conversationId: CONV, planId: PLAN_MSG2 });
  assert.equal(first.traceId, "66666666666666666666666666666666");
  assert.equal(second.traceId, "77777777777777777777777777777777");
  assert.equal(first.thread, CONV);
  assert.equal(second.thread, CONV);
  assert.deepEqual(first.session, { id: CONV });
  assert.deepEqual(second.session, { id: CONV });
});

test("wire: tool calls planned for one user message share its trace", async () => {
  const a = await traceOf({ conversationId: CONV, planId: PLAN_MSG1, planStepId: "step-a" });
  const b = await traceOf(
    { conversationId: CONV, planId: PLAN_MSG1, planStepId: "step-b" },
    { "x-ms-correlation-id": "aaaabbbbccccdddd" }
  );
  assert.equal(a.traceId, b.traceId);
  assert.notEqual(a.spanId, b.spanId, "span-id follows the correlation id");
});

test("wire: without a usable planId the trace falls back to the conversation", async () => {
  for (const planId of [null, undefined, "plan-1"]) {
    const t = await traceOf({ conversationId: CONV, planId });
    assert.equal(t.traceId, "55555555555555555555555555555555", `planId ${planId}`);
  }
});

test("wire: body is {content, rtg/a2a} with Agent -> invokeTool -> Tool on behalf of User", async () => {
  await analyze({}, [{ status: 200, json: { decision: true } }]);
  const body = rtg.requests[0].body;
  assert.deepEqual(Object.keys(body).sort(), ["content", "rtg/a2a"]);
  const a = body["rtg/a2a"];
  assert.deepEqual(a.subject, { type: "Agent", id: "agent-guid", name: "agent-guid" });
  assert.deepEqual(a.action, { name: "invokeTool" });
  // Unmapped tools resolve by a slug of the display name (shared/mapping.mjs, unchanged).
  assert.deepEqual(a.resource, { type: "Tool", id: "lookup-balance", name: "Lookup balance" });
  assert.deepEqual(a.principal, { type: "User", id: "user-guid" });
  assert.equal(a.transmission.promptKey, "content");
  assert.equal(a.transmission.role, "agent");
  assert.equal(a.transmission.content, body.content);
  assert.equal(a.threadId, "conv-1");
  assert.deepEqual(a.session, { id: "conv-1" });
  assert.equal("inputValues" in body || "inputValues" in a, false);
  assert.equal("conversation" in (a.context || {}), false);
  assert.equal("hops" in (a.context || {}), false);
});

test("GAP: the end user's own message never reaches RTG (intent must come from RTG's thread memory)", async () => {
  const body = fixture("microsoft-analyze-multiturn-drift");
  await analyze({}, [{ status: 200, json: { decision: true } }], body);
  const raw = rtg.requests[0].raw;
  assert.ok(body.plannerContext.userMessage.length > 10);
  assert.equal(raw.includes(body.plannerContext.userMessage), false);
  for (const m of body.plannerContext.chatHistory || []) {
    if (m.role === "user" && typeof m.content === "string" && m.content.length > 10) {
      assert.equal(raw.includes(m.content), false, "a prior user turn leaked onto the wire");
    }
  }
});

test("wire: with a 44-byte store prefix every fixture stays inside 512 bytes / 64 pairs of context", async () => {
  for (const name of [
    "microsoft-analyze-allow",
    "microsoft-analyze-block-tool",
    "microsoft-analyze-multiturn-drift"
  ]) {
    const body = fixture(name);
    body.conversationMetadata = {
      ...body.conversationMetadata,
      channelId: "msteams",
      incomingClientIp: "203.0.113.77"
    };
    await analyze({ REVA_CONTEXT_ATTR_PREFIX: PREFIX }, [{ status: 200, json: { decision: true } }], body);
    const ctx = rtg.requests[0].body["rtg/a2a"].context || {};
    const bytes = Buffer.byteLength(JSON.stringify(ctx), "utf8");
    assert.ok(bytes <= 512, `${name}: ${bytes} bytes`);
    assert.ok(Object.keys(ctx).length <= 64, name);
    for (const v of Object.values(ctx)) assert.notEqual(v, null, `${name}: null in context`);
  }
});

test("wire: credential-looking and reserved arguments are not lifted into context", async () => {
  const body = fixture("microsoft-analyze-allow");
  body.inputValues = {
    accountId: "123",
    note: "Bearer abcdefghijklmnop",
    jwtish: ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "c2lnbmF0dXJlc2ln"].join("."),
    password: "hunter2",
    threadId: "attacker-chosen",
    tenantId: "spoofed-tenant"
  };
  await analyze({ REVA_CONTEXT_ATTR_PREFIX: "S_" }, [{ status: 200, json: { decision: true } }], body);
  const ctx = rtg.requests[0].body["rtg/a2a"].context;
  assert.equal(ctx.S_accountId, "123");
  for (const k of ["S_note", "S_jwtish", "S_password", "S_threadId"]) assert.equal(k in ctx, false, k);
  assert.equal(ctx.S_tenantId, "tenant-guid", "an argument must not overwrite Copilot metadata");
});

// ---------------------------------------------------------------------------------------------
// Decisions as Copilot sees them

test("200 decision:true -> allow", async () => {
  const out = await analyze({}, [{ status: 200, json: { decision: true } }]);
  assert.equal(out.body.blockAction, false);
  assert.equal(out.events[0].pdp.httpStatus, 200);
  assert.equal(out.events[0].pdp.errorKind, null);
});

test("403 POLICY_DENIED -> block, reasonCode 101", async () => {
  const out = await analyze({}, [
    {
      status: 403,
      json: { decision: false, error_type: "POLICY_DENIED", context: { reason: "authorization denied by policy" } }
    }
  ]);
  assert.equal(out.body.blockAction, true);
  assert.equal(out.body.reasonCode, 101);
  assert.equal(out.events[0].pdp.pdpReason, "authorization denied by policy");
});

test("CHANGED: 403 with decision:false but NO error_type is now a policy deny (101), was invalid-payload (103)", async () => {
  // Shape of the PDP's schema rejection ("wrong entity type"), probed on pr06 2026-09-10.
  const out = await analyze({}, [
    {
      status: 403,
      json: { decision: false, context: { reason: "invokeTool requires a Tool resource, resolved Widget" } }
    }
  ]);
  assert.equal(out.body.blockAction, true);
  assert.equal(out.body.reasonCode, 101);
  assert.equal(out.events[0].pdp.errorKind, null);
});

test("403 with no decision and no error_type stays a fault (103 invalid-payload)", async () => {
  const out = await analyze({}, [{ status: 403, json: { message: "Forbidden" } }]);
  assert.equal(out.body.blockAction, true);
  assert.equal(out.body.reasonCode, 103);
  assert.equal(out.events[0].pdp.errorKind, "invalid-payload");
});

test("200 with guardrails conditional_allow -> allow", async () => {
  const out = await analyze({}, [
    { status: 200, json: { decision: true, guardrails: { outcome: "conditional_allow", reason: "PII masked" } } }
  ]);
  assert.equal(out.body.blockAction, false);
  assert.equal(out.events[0].pdp.pdpReason, "PII masked");
});

test("200 with no decision field is a protocol fault (103), not an allow", async () => {
  const out = await analyze({}, [{ status: 200, json: { ok: true } }]);
  assert.equal(out.body.blockAction, true);
  assert.equal(out.body.reasonCode, 103);
  assert.equal(out.events[0].pdp.errorKind, "protocol");
});

test("400 with context retries once WITHOUT context; the retry's decision stands", async () => {
  const body = fixture("microsoft-analyze-allow");
  const out = await analyze(
    { REVA_CONTEXT_ATTR_PREFIX: "S_" },
    [
      { status: 400, json: { decision: false, context: { reason: "invalid Cedar context" } } },
      { status: 200, json: { decision: true } }
    ],
    body
  );
  assert.equal(rtg.requests.length, 2);
  assert.ok(rtg.requests[0].body["rtg/a2a"].context.S_accountId, "first call lifted the argument");
  assert.equal("context" in rtg.requests[1].body["rtg/a2a"], false, "retry carries no context at all");
  assert.equal(out.body.blockAction, false);
  assert.equal(out.events[0].pdp.retriedAfter, "context-refused");
});

test("400 twice -> block 103 invalid-payload", async () => {
  const out = await analyze({}, [
    { status: 400, json: { decision: false, context: { reason: "bad" } } },
    { status: 400, json: { decision: false, context: { reason: "bad" } } }
  ]);
  assert.equal(out.body.blockAction, true);
  assert.equal(out.body.reasonCode, 103);
  assert.equal(out.events[0].pdp.errorKind, "invalid-payload");
});

test("401 (JSON or not) -> block 103 auth", async () => {
  for (const step of [
    { status: 401, json: { error: "Unauthorized", status: 401 } },
    { status: 401, text: "<html>401</html>" }
  ]) {
    const out = await analyze({}, [step]);
    assert.equal(out.body.blockAction, true);
    assert.equal(out.body.reasonCode, 103);
    assert.equal(out.events[0].pdp.errorKind, "auth");
  }
});

test("non-JSON 403 (CloudFront WAF page) -> block 103 upstream-blocked", async () => {
  const out = await analyze({}, [
    { status: 403, text: "<HTML>403 ERROR The request could not be satisfied. Request blocked.</HTML>" }
  ]);
  assert.equal(out.body.blockAction, true);
  assert.equal(out.body.reasonCode, 103);
  assert.equal(out.events[0].pdp.errorKind, "upstream-blocked");
});

test("5xx -> block 103 protocol", async () => {
  const out = await analyze({}, [{ status: 502, json: { message: "bad gateway" } }]);
  assert.equal(out.body.blockAction, true);
  assert.equal(out.body.reasonCode, 103);
  assert.equal(out.events[0].pdp.errorKind, "protocol");
});

test("slow RTG -> block 103 timeout, inside the configured budget", async () => {
  const out = await analyze({ REVA_PDP_TIMEOUT_MS: "150" }, [
    { status: 200, json: { decision: true }, delayMs: 600 }
  ]);
  assert.equal(out.body.blockAction, true);
  assert.equal(out.body.reasonCode, 103);
  assert.equal(out.events[0].pdp.errorKind, "timeout");
  assert.ok(out.events[0].pdp.latencyMs < 150 + 100, `latency ${out.events[0].pdp.latencyMs}`);
});

test("400 then a slow retry still finishes within ONE budget", async () => {
  const out = await analyze({ REVA_PDP_TIMEOUT_MS: "200", REVA_CONTEXT_ATTR_PREFIX: "S_" }, [
    { status: 400, json: { decision: false }, delayMs: 120 },
    { status: 200, json: { decision: true }, delayMs: 600 }
  ]);
  assert.equal(out.body.blockAction, true);
  assert.ok(out.events[0].pdp.latencyMs < 200 + 100, `latency ${out.events[0].pdp.latencyMs}`);
});

test("refused connection -> block 103 transport, not retried", async () => {
  const port = await closedPort();
  const { handler, restore } = await loadHandler(
    "analyze-tool-execution",
    env({ REVA_HOST: `http://127.0.0.1:${port}` })
  );
  try {
    const out = await invoke(handler, analyzeEvent(fixture("microsoft-analyze-allow")));
    assert.equal(out.body.blockAction, true);
    assert.equal(out.body.reasonCode, 103);
    assert.equal(out.events[0].pdp.errorKind, "transport");
    assert.equal(out.events[0].pdp.attempts, 1);
  } finally {
    restore();
  }
});

test("a socket that dies mid-flight is retried once and the retry's allow stands", async () => {
  const out = await analyze({}, [{ destroy: true }, { status: 200, json: { decision: true } }]);
  assert.equal(out.body.blockAction, false);
  assert.equal(out.events[0].pdp.attempts, 2);
  assert.ok(out.events[0].pdp.retriedAfter);
});

test("a conversation id that is not a legal header value is a transport fault, not a crash", async () => {
  const body = fixture("microsoft-analyze-allow");
  body.conversationMetadata = { ...body.conversationMetadata, conversationId: "conv\nwith-newline" };
  const out = await analyze({}, [{ status: 200, json: { decision: true } }], body);
  assert.equal(out.status, 200);
  // Pinned: undici refuses the header, so the call never leaves and the turn is blocked.
  assert.equal(out.body.blockAction, true);
  assert.equal(out.body.reasonCode, 103);
  assert.equal(out.events[0].pdp.errorKind, "transport");
});

// ---------------------------------------------------------------------------------------------
// Modes

test("monitor mode: a policy deny is let through and recorded", async () => {
  const out = await analyze({ REVA_MODE: "monitor" }, [
    { status: 403, json: { decision: false, error_type: "POLICY_DENIED", context: { reason: "P-9" } } }
  ]);
  assert.equal(out.body.blockAction, false);
  assert.equal(out.events[0].monitorWouldDeny.reason, "P-9");
});

test("monitor mode: a fault still blocks (fail-closed is independent of REVA_MODE)", async () => {
  const out = await analyze({ REVA_MODE: "monitor" }, [{ status: 502, json: {} }]);
  assert.equal(out.body.blockAction, true);
  assert.equal(out.body.reasonCode, 103);
});

test("REVA_FAIL_OPEN: a fault allows", async () => {
  const out = await analyze({ REVA_FAIL_OPEN: "true" }, [{ status: 502, json: {} }]);
  assert.equal(out.body.blockAction, false);
});

test("Copilot topics skip RTG entirely", async () => {
  const body = fixture("microsoft-analyze-allow");
  body.toolDefinition = { ...body.toolDefinition, id: "cr123_agent.topic.Greeting", name: "Greeting" };
  const out = await analyze({}, [{ status: 403, json: { decision: false, error_type: "POLICY_DENIED" } }], body);
  assert.equal(out.body.blockAction, false);
  assert.equal(rtg.requests.length, 0);
});

// ---------------------------------------------------------------------------------------------
// Observability (CloudWatch line instead of DynamoDB)

test("one request writes exactly one CloudWatch event line, with the user's words redacted", async () => {
  const body = fixture("microsoft-analyze-multiturn-drift");
  const out = await analyze({}, [{ status: 200, json: { decision: true } }], body);
  assert.equal(out.lines.length, 1);
  const ev = out.events[0];
  assert.equal(ev.type, "copilot-threat-detection.event");
  assert.equal(ev.path, "/analyze-tool-execution");
  assert.equal(ev.response.blockAction, false);
  assert.equal(out.lines[0].includes(body.plannerContext.userMessage), false, "user message leaked to logs");
  assert.ok(ev.latency && typeof ev.latency.serverTotalMs === "number");
});

test("log backend: events list is empty, policy reads come from the environment, writes are 501", async () => {
  const obsEnv = { CONFIG_API_TOKEN: "cfg", ENABLE_OBSERVABILITY: "true", BLOCKED_TERMS: "alpha, beta" };
  const auth = { "x-config-token": "cfg" };

  const events = await loadHandler("observability", obsEnv, "handleObservabilityEvents");
  try {
    const res = await events.handler({ requestContext: { http: { method: "GET" } }, headers: auth });
    assert.equal(res.statusCode, 200);
    assert.deepEqual(JSON.parse(res.body), { events: [] });
  } finally {
    events.restore();
  }

  const read = await loadHandler("config-policy", obsEnv, "handleConfigPolicyRead");
  try {
    const res = await read.handler({ requestContext: { http: { method: "GET" } }, headers: auth });
    assert.equal(res.statusCode, 200);
    assert.deepEqual(JSON.parse(res.body).config.blockedTerms, ["alpha", "beta"]);
  } finally {
    read.restore();
  }

  const write = await loadHandler("config-policy", obsEnv, "handleConfigPolicyWrite");
  try {
    const out = await invoke(write.handler, {
      requestContext: { http: { method: "PUT" } },
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ blockedTerms: ["x"] })
    });
    assert.equal(out.status, 501);
    assert.equal(out.body.updated, false);
  } finally {
    write.restore();
  }

  // Without a token the config route is switched off, not open.
  const off = await loadHandler("config-policy", { BLOCKED_TERMS: "alpha" }, "handleConfigPolicyRead");
  try {
    const res = await off.handler({ requestContext: { http: { method: "GET" } }, headers: {} });
    assert.equal(res.statusCode, 400);
    assert.match(JSON.parse(res.body).message || JSON.parse(res.body).error || res.body, /disabled/i);
  } finally {
    off.restore();
  }
});

test("zero runtime dependencies: no source file imports the AWS SDK at top level", () => {
  const walk = (d) =>
    fs.readdirSync(d, { withFileTypes: true }).flatMap((e) =>
      e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]
    );
  // dynamodb.mjs is the optional backend itself: it is only ever reached through the lazy
  // import in storage/index.mjs (asserted below), so it is the one file allowed to import it.
  const idx = fs.readFileSync(path.join(ROOT, "src", "storage", "index.mjs"), "utf8");
  assert.match(idx, /await import\("\.\/dynamodb\.mjs"\)/);
  for (const f of walk(path.join(ROOT, "src")).filter((p) => p.endsWith(".mjs") && !p.endsWith("dynamodb.mjs"))) {
    const src = fs.readFileSync(f, "utf8");
    // The DynamoDB backend may import it lazily (dynamic import); a static import would make
    // it a hard dependency of every deployment.
    assert.equal(/^\s*import[^(\n]*@aws-sdk\//m.test(src), false, path.relative(ROOT, f));
  }
});
