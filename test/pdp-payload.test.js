import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildPdpRequest,
  buildRevaPdpConfigFromEnv,
  evaluateViaRevaPdp,
  isRevaPdpConfigured,
  managedContextBytes,
  MANAGED_CONTEXT_MAX_BYTES,
  revaBaseUrl,
  resolveRtgEvaluateUrl,
  summarizePdpDiagnostics
} from "../src/core/pdp.mjs";
import { buildMappingConfigFromEnv } from "../src/core/mapping.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const NOW = Date.parse("2026-06-20T09:00:00Z");
const RTG_URL = "https://api.example.reva.ai/pdp/ai/access/ai/evaluation";

function fixture(name) {
  const p = JSON.parse(fs.readFileSync(path.join(HERE, "..", "examples", "payloads", `${name}.json`), "utf8"));
  const pc = { ...(p.plannerContext || {}) };
  if (!Array.isArray(pc.previousToolOutputs) && Array.isArray(pc.previousToolsOutputs)) {
    pc.previousToolOutputs = pc.previousToolsOutputs;
  }
  const inputParameters = Object.entries(p.inputValues || {}).map(([name, value]) => ({ name, value }));
  return { ...p, plannerContext: pc, inputParameters };
}

const FIXTURES = ["microsoft-analyze-allow", "microsoft-analyze-block-tool", "microsoft-analyze-multiturn-drift"];

function build(name, envOverrides = {}) {
  const payload = fixture(name);
  const cfg = buildRevaPdpConfigFromEnv(envOverrides);
  return buildPdpRequest(payload, { principal: {} }, "66666666-6666-6666-6666-666666666666", {
    mapping: cfg.mapping,
    contextAttrPrefix: cfg.contextAttrPrefix,
    sendSchemaContext: cfg.sendSchemaContext,
    environmentMap: cfg.environmentMap,
    sendCopilotContext: cfg.sendCopilotContext,
    liftInputValues: cfg.liftInputValues,
    includePlannerThought: cfg.includePlannerThought,
    promptKey: cfg.promptKey,
    nowMs: NOW,
    ...envOverrides.builder
  });
}

function a2a(built) {
  return built.body["rtg/a2a"];
}

// --- RTG envelope -----------------------------------------------------------

test("body is root prompt + rtg/a2a (no v2 conversation/hops)", () => {
  for (const f of FIXTURES) {
    const built = build(f);
    const envelope = a2a(built);
    assert.ok(built.body.content, `${f}: root prompt missing`);
    assert.equal(built.body.content, envelope.transmission.content);
    assert.equal(envelope.action.name, "invokeTool");
    assert.equal(envelope.subject.type, "Agent");
    assert.equal(envelope.resource.type, "Tool");
    assert.equal(envelope.principal.type, "User");
    assert.equal(envelope.transmission.role, "agent");
    assert.equal("conversation" in (envelope.context || {}), false);
    assert.equal("hops" in (envelope.context || {}), false);
    assert.equal(built.shape.envelope, "rtg/a2a");
  }
});

test("threadId comes from Copilot conversationId", () => {
  const envelope = a2a(build("microsoft-analyze-allow"));
  assert.equal(envelope.threadId, "conv-1");
  assert.equal(envelope.session.id, envelope.threadId);
});

test("context never carries onBehalfOf", () => {
  for (const f of FIXTURES) {
    const envelope = a2a(build(f));
    assert.equal("onBehalfOf" in (envelope.context || {}), false);
  }
});

test("environment is sent only when mapped", () => {
  const unmapped = a2a(build("microsoft-analyze-multiturn-drift"));
  assert.equal("environment" in (unmapped.context || {}), false);

  const mapped = a2a(
    build("microsoft-analyze-multiturn-drift", {
      REVA_ENVIRONMENT_MAP: JSON.stringify({ "55555555-5555-5555-5555-555555555555": "PROD" })
    })
  );
  assert.equal(mapped.context.environment, "PROD");
});

test("context scalars stay within the RTG budget", () => {
  for (const f of FIXTURES) {
    const envelope = a2a(build(f, { REVA_CONTEXT_ATTR_PREFIX: "Store_" }));
    const ctx = envelope.context || {};
    assert.ok(Object.keys(ctx).length <= 64);
    assert.ok(managedContextBytes(ctx) <= MANAGED_CONTEXT_MAX_BYTES);
  }
});

test("tool arguments lift under the store prefix when configured", () => {
  const envelope = a2a(
    build("microsoft-analyze-block-tool", { REVA_CONTEXT_ATTR_PREFIX: "Store_" })
  );
  // Scalars only, under the prefix: the block-tool fixture carries to / subject / body.
  assert.equal(typeof envelope.context.Store_to, "string");
  assert.equal(typeof envelope.context.Store_body, "string");
  // `subject` is an RTG request field, so lifting an argument of that name could be read as
  // the request's own. It is refused, and says why — the control must DENY, not only permit.
  assert.equal("Store_subject" in envelope.context, false);
  const built = build("microsoft-analyze-block-tool", { REVA_CONTEXT_ATTR_PREFIX: "Store_" });
  assert.deepEqual(built.shape.argsSkipped, [{ name: "subject", reason: "reserved" }]);
  // And not at all without a prefix, because an unprefixed name could collide with the
  // schema's own attributes.
  const bare = a2a(build("microsoft-analyze-block-tool"));
  assert.equal("to" in (bare.context || {}), false);
});

test("entity maps still resolve ids", () => {
  const envelope = a2a(
    build("microsoft-analyze-allow", {
      REVA_PRINCIPAL_ID_MAP: JSON.stringify({ "user-guid": "alice" }),
      REVA_AGENT_ID_MAP: JSON.stringify({ "agent-guid": "underwriter-copilot" }),
      REVA_TOOL_ID_MAP: JSON.stringify({})
    })
  );
  assert.equal(envelope.principal.id, "alice");
  assert.equal(envelope.subject.id, "underwriter-copilot");
});

test("user groups land on entities", () => {
  const envelope = a2a(
    build("microsoft-analyze-multiturn-drift", {
      REVA_USER_GROUPS_MAP: JSON.stringify({
        "22222222-2222-2222-2222-222222222222": ["Underwriters", "EndUser"]
      })
    })
  );
  assert.deepEqual(envelope.entities, [
    {
      uid: { type: "User", id: "22222222-2222-2222-2222-222222222222" },
      parents: [
        { type: "UserGroup", id: "Underwriters" },
        { type: "UserGroup", id: "EndUser" }
      ]
    }
  ]);
});

// --- transport --------------------------------------------------------------

function stubFetch(impl) {
  const original = globalThis.fetch;
  globalThis.fetch = impl;
  return () => {
    globalThis.fetch = original;
  };
}

const PDP_CONFIG = buildRevaPdpConfigFromEnv({
  REVA_HOST: "api.example.reva.ai",
  REVA_AUTH_TOKEN: "tok",
  REVA_PDP_TIMEOUT_MS: "80"
});

test("REVA_HOST + REVA_AUTH_TOKEN is enough (Kong/LiteLLM parity)", () => {
  assert.equal(revaBaseUrl("api.example.reva.ai"), "https://api.example.reva.ai");
  assert.equal(revaBaseUrl("https://custom.example/"), "https://custom.example");
  assert.equal(resolveRtgEvaluateUrl({ REVA_HOST: "api.example.reva.ai" }), RTG_URL);
  assert.equal(isRevaPdpConfigured(PDP_CONFIG), true);
  assert.equal(isRevaPdpConfigured(buildRevaPdpConfigFromEnv({ REVA_AUTH_TOKEN: "tok" })), true);
  assert.equal(isRevaPdpConfigured(buildRevaPdpConfigFromEnv({})), false);
  assert.equal(
    buildRevaPdpConfigFromEnv({ REVA_PDP_TOKEN: "ignored", REVA_PDP_URL: RTG_URL }).pdpToken,
    ""
  );
});

test("fetch posts rtg/a2a with X-API-Token (no txn or policyStoreId headers)", async () => {
  let seen;
  const restore = stubFetch(async (url, init) => {
    seen = { url, headers: init.headers, body: JSON.parse(init.body) };
    return new Response(JSON.stringify({ decision: true }), { status: 200 });
  });
  try {
    await evaluateViaRevaPdp(fixture("microsoft-analyze-allow"), PDP_CONFIG, { principal: {} }, "cid");
    assert.equal(seen.url, RTG_URL);
    assert.equal(seen.body["rtg/a2a"].action.name, "invokeTool");
    assert.equal(seen.headers["X-API-Token"], "Bearer tok");
    assert.equal(seen.headers.Authorization, undefined);
    assert.equal(seen.headers["X-Reva-Thread-Id"], seen.body["rtg/a2a"].threadId);
    assert.equal(seen.headers["X-Reva-Token-Request"], undefined);
    assert.equal(seen.headers["X-Transaction-Token"], undefined);
    assert.equal(seen.headers.policyStoreId, undefined);
  } finally {
    restore();
  }
});

test("a 403 POLICY_DENIED is a policy DENY", async () => {
  const restore = stubFetch(
    async () =>
      new Response(
        JSON.stringify({ decision: false, error_type: "POLICY_DENIED", context: { reason: "denied" } }),
        { status: 403 }
      )
  );
  try {
    const out = await evaluateViaRevaPdp(fixture("microsoft-analyze-allow"), PDP_CONFIG, { principal: {} }, "cid");
    assert.equal(out.ok, true);
    assert.equal(out.policyResult.blockAction, true);
  } finally {
    restore();
  }
});

test("a 200 with decision true allows", async () => {
  const restore = stubFetch(
    async () => new Response(JSON.stringify({ decision: true, threadId: "t" }), { status: 200 })
  );
  try {
    const out = await evaluateViaRevaPdp(fixture("microsoft-analyze-allow"), PDP_CONFIG, { principal: {} }, "cid");
    assert.equal(out.ok, true);
    assert.equal(out.policyResult.blockAction, false);
  } finally {
    restore();
  }
});

test("a 400 carrying decision:false is not a policy deny", async () => {
  const restore = stubFetch(
    async () =>
      new Response(JSON.stringify({ decision: false, context: { reason: "bad context pair" } }), {
        status: 400
      })
  );
  try {
    const out = await evaluateViaRevaPdp(fixture("microsoft-analyze-allow"), PDP_CONFIG, { principal: {} }, "cid");
    // May retry without context; if both fail as 400, still not ok as decision.
    assert.equal(out.ok, false);
    assert.equal(out.policyResult, null);
  } finally {
    restore();
  }
});

test("400 with context retries once without context", async () => {
  let calls = 0;
  const restore = stubFetch(async (_url, init) => {
    calls += 1;
    const body = JSON.parse(init.body);
    if (calls === 1) {
      assert.ok(body["rtg/a2a"].context);
      return new Response(JSON.stringify({ decision: false, context: { reason: "bad" } }), { status: 400 });
    }
    assert.equal(body["rtg/a2a"].context, undefined);
    return new Response(JSON.stringify({ decision: true }), { status: 200 });
  });
  try {
    const out = await evaluateViaRevaPdp(fixture("microsoft-analyze-allow"), PDP_CONFIG, { principal: {} }, "cid");
    assert.equal(calls, 2);
    assert.equal(out.ok, true);
    assert.equal(out.policyResult.blockAction, false);
  } finally {
    restore();
  }
});

test("a 5xx is a service fault", async () => {
  const restore = stubFetch(async () => new Response(JSON.stringify({ decision: false }), { status: 503 }));
  try {
    const out = await evaluateViaRevaPdp(fixture("microsoft-analyze-allow"), PDP_CONFIG, { principal: {} }, "cid");
    assert.equal(out.ok, false);
    assert.equal(out.diagnostics.errorKind, "protocol");
  } finally {
    restore();
  }
});

test("the end user comes from the body, never from the transport token", () => {
  const p = fixture("microsoft-analyze-allow");
  const built = buildPdpRequest(
    p,
    { principal: { oid: "SERVICE-PRINCIPAL-OID", sub: "sp-sub" } },
    "cid",
    { mapping: buildMappingConfigFromEnv({}), nowMs: NOW }
  );
  assert.equal(built.principalSource, "conversation-metadata");
  assert.notEqual(a2a(built).principal.id, "SERVICE-PRINCIPAL-OID");
});

test("REVA_REQUIRE_BODY_PRINCIPAL refuses before the call", async () => {
  const cfg = buildRevaPdpConfigFromEnv({
    REVA_HOST: "api.example.reva.ai",
    REVA_AUTH_TOKEN: "tok",
    REVA_REQUIRE_BODY_PRINCIPAL: "true"
  });
  const p = fixture("microsoft-analyze-allow");
  delete p.conversationMetadata.user;
  let called = false;
  const restore = stubFetch(async () => {
    called = true;
    return new Response("{}", { status: 200 });
  });
  try {
    const out = await evaluateViaRevaPdp(p, cfg, { principal: { oid: "sp" } }, "cid");
    assert.equal(called, false);
    assert.equal(out.ok, false);
    assert.equal(out.diagnostics.errorKind, "no-principal");
  } finally {
    restore();
  }
});

function socketError(code) {
  const err = new TypeError("fetch failed");
  err.cause = Object.assign(new Error("socket hang up"), { code });
  return err;
}

test("a socket that dies mid-flight is retried once and can succeed", async () => {
  let calls = 0;
  const restore = stubFetch(async () => {
    calls += 1;
    if (calls === 1) throw socketError("ECONNRESET");
    return new Response(JSON.stringify({ decision: true }), { status: 200 });
  });
  try {
    const out = await evaluateViaRevaPdp(fixture("microsoft-analyze-allow"), PDP_CONFIG, { principal: {} }, "cid");
    assert.equal(calls, 2);
    assert.equal(out.ok, true);
    assert.equal(out.diagnostics.retriedAfter, "ECONNRESET");
  } finally {
    restore();
  }
});

test("summarizePdpDiagnostics strips large previews", () => {
  const s = summarizePdpDiagnostics({
    responsePreview: "x".repeat(500),
    latencyMs: 12,
    toolName: "T"
  });
  assert.ok(s.responsePreview.endsWith("…"));
  assert.equal(s.latencyMs, 12);
});
