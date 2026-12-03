/**
 * What the request builder does with Copilot's payload, pinned for the pieces that do not
 * depend on the wire: who the principal is, which context keys travel and under what names,
 * how entity maps and groups resolve, and when the service considers Reva configured.
 *
 * Wire behaviour — headers, status handling, retries, the event line — is in
 * rtg-contract.test.js, which runs the route against a mock Reva over real HTTP.
 */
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
  summarizePdpDiagnostics
} from "../src/core/pdp.mjs";
import { buildMappingConfigFromEnv } from "../src/core/mapping.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const NOW = Date.parse("2026-06-20T09:00:00Z");

function fixture(name) {
  const p = JSON.parse(fs.readFileSync(path.join(HERE, "..", "examples", "payloads", `${name}.json`), "utf8"));
  // Mirrors normalizeAnalyzePayload() in the route.
  const pc = { ...(p.plannerContext || {}) };
  if (!Array.isArray(pc.previousToolOutputs) && Array.isArray(pc.previousToolsOutputs)) {
    pc.previousToolOutputs = pc.previousToolsOutputs;
  }
  const inputParameters = Object.entries(p.inputValues || {}).map(([name, value]) => ({ name, value }));
  return { ...p, plannerContext: pc, inputParameters };
}

const FIXTURES = ["microsoft-analyze-allow", "microsoft-analyze-block-tool", "microsoft-analyze-multiturn-drift"];

/** `body` is the rtg/a2a envelope, which is where every assertion below looks. */
function build(name, envOverrides = {}) {
  const payload = fixture(name);
  // Go through the real env -> config path, so a test can name an actual variable.
  // `builder` stays as a direct-option escape hatch and wins over anything derived.
  const cfg = buildRevaPdpConfigFromEnv(envOverrides);
  const built = buildPdpRequest(payload, { principal: {} }, "99999999-9999-9999-9999-999999999999", {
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
  return { ...built, body: { ...built.body["rtg/a2a"], content: built.body.content } };
}

test("explicit maps drive subject, resource and principal", () => {
  const { body, resolutions } = build("microsoft-analyze-multiturn-drift", {
    REVA_PRINCIPAL_ID_MAP: JSON.stringify({ "22222222-2222-2222-2222-222222222222": "alice" }),
    REVA_AGENT_ID_MAP: JSON.stringify({ "33333333-3333-3333-3333-333333333333": "underwriter-copilot" }),
    REVA_TOOL_ID_MAP: JSON.stringify({
      "pub_UnderwriterCopilot.action.UnderwriterCopilotTools-UnderwriterCopilotTools_nAl": "send-notification-email",
      "pub_UnderwriterCopilot.action.UnderwriterCopilotTools-UnderwriterCopilotTools_ctk": "fetch-risk-score"
    })
  });
  assert.equal(body.principal.id, "alice");
  assert.equal(body.subject.id, "underwriter-copilot");
  assert.equal(body.resource.id, "send-notification-email");
  assert.equal(resolutions.tool.via, "id-map");
});

test("principal is the end user, never the agent", () => {
  for (const f of FIXTURES) {
    const { body } = build(f);
    assert.equal(body.principal.type, "User", f);
  }
});

// --- context flags ----------------------------------------------------------

test("the blocked-term flags are no longer sent", () => {
  // Removed deliberately: no policy referenced them, and they were never declared in the
  // store schema. They are still COMPUTED — the observability event records them, and the
  // no-PDP fallback path still enforces BLOCKED_TERMS locally — just not sent as context.
  const { body } = build("microsoft-analyze-multiturn-drift");
  for (const k of [
    "blockedTermInUserMessage",
    "blockedTermInInput",
    "isBlockedTool",
    "blockedTermInPreviousOutput"
  ]) {
    assert.equal(k in body.context, false, `${k} must not be sent`);
  }
});

test("the prefix applies to OUR attributes and not to the schema's own", () => {
  // The store namespaces attributes an operator ADDS. Prefixing `timestamp` or `sourceIp`
  // would invent a key nobody declared, and the declared one would then be missing.
  const { body } = build("microsoft-analyze-multiturn-drift", {
    REVA_CONTEXT_ATTR_PREFIX: "MyPolicyStore_"
  });
  assert.equal(body.context["MyPolicyStore_channelId"], "pva-studio");
  assert.equal(body.context.channelId, undefined);

  assert.equal(typeof body.context.timestamp, "number");
  assert.equal(body.context["MyPolicyStore_timestamp"], undefined);
});

test("Copilot metadata an open policy can test travels as flat context scalars", () => {
  const { body } = build("microsoft-analyze-multiturn-drift");
  assert.equal(body.context.tenantId, "11111111-1111-1111-1111-111111111111");
  assert.equal(body.context.channelId, "pva-studio");
  assert.equal(body.context.agentEnvironmentId, "55555555-5555-5555-5555-555555555555");
  assert.equal(body.context.agentIsPublished, false); // false must survive, not be dropped
  // Records are refused by the API, so every one of these has to be a scalar. The service
  // sends no `conversation` or `hops` record any more: Reva keeps the thread's history.
  for (const [k, v] of Object.entries(body.context)) {
    const isRecord = v !== null && typeof v === "object" && !Array.isArray(v);
    assert.equal(isRecord, false, `context.${k} must be a scalar or a scalar array`);
  }
});

test("Microsoft's tool type is NOT sent as `toolType`", () => {
  // The schema already has Tool.toolType as an entity attribute, enum MCP | OPENAPI | ...
  // Microsoft's is a different concept with a disjoint value space, so it gets its own name
  // rather than shadowing a declared one.
  const { body } = build("microsoft-analyze-allow");
  assert.equal(body.context.toolType, undefined);
  assert.equal(body.context.copilotToolType, "CustomConnectorToolDefinition");
});

test("the schema's own context attributes are sent under their declared names", () => {
  const { body } = build("microsoft-analyze-multiturn-drift");
  // Long, and declared required. Reva checks `required` when ingesting entity data rather
  // than when evaluating, so this is correctness rather than a precondition.
  assert.equal(body.context.timestamp, NOW);
  assert.equal(body.context.sourceIp, "2001:db8::1");
});

test("REVA_SEND_SCHEMA_CONTEXT=false drops them", () => {
  const { body } = build("microsoft-analyze-multiturn-drift", { REVA_SEND_SCHEMA_CONTEXT: "false" });
  assert.equal("timestamp" in body.context, false);
  assert.equal("sourceIp" in body.context, false);
});

test("REVA_SEND_COPILOT_CONTEXT=false restores the previous payload", () => {
  const { body } = build("microsoft-analyze-multiturn-drift", { REVA_SEND_COPILOT_CONTEXT: "false" });
  assert.equal(body.context.channelId, undefined);
  assert.equal(body.context.tenantId, undefined);
});

test("no entities key at all when no groups are configured", () => {
  // The payload must be byte-identical to before this feature existed.
  const { body } = build("microsoft-analyze-allow");
  assert.equal("entities" in body, false);
});

test("groups can be keyed by the resolved Reva id as well as the raw Microsoft one", () => {
  const { body } = build("microsoft-analyze-multiturn-drift", {
    REVA_PRINCIPAL_ID_MAP: JSON.stringify({ "22222222-2222-2222-2222-222222222222": "alice" }),
    REVA_USER_GROUPS_MAP: JSON.stringify({ alice: ["Underwriters"] })
  });
  assert.equal(body.entities[0].uid.id, "alice");
  assert.deepEqual(body.entities[0].parents, [{ type: "UserGroup", id: "Underwriters" }]);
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
  REVA_HOST: "https://rtg.example",
  REVA_AUTH_TOKEN: "tok",
  REVA_PDP_TIMEOUT_MS: "80"
});

test("isRevaPdpConfigured needs only the token, and the old variables alone do not count", () => {
  // The host defaults to production, so the token is the one thing that decides.
  assert.equal(isRevaPdpConfigured(buildRevaPdpConfigFromEnv({ REVA_AUTH_TOKEN: "tok" })), true);
  assert.equal(isRevaPdpConfigured(buildRevaPdpConfigFromEnv({})), false);
  // A deployment that kept the previous names has no token under the new one. This is the
  // silent-fallback hazard CHANGELOG.md warns about, so it is pinned: the service must read
  // that as "not configured", never as configured with an empty credential.
  const legacy = buildRevaPdpConfigFromEnv({
    REVA_PDP_URL: "https://rtg.example/pdp/v2/ai/evaluation",
    REVA_POLICY_STORE_ID: "store-1",
    REVA_PDP_TOKEN: "tok"
  });
  assert.equal(isRevaPdpConfigured(legacy), false);
});

test("a missing body user falls back to the token, and says so", () => {
  const p = fixture("microsoft-analyze-allow");
  delete p.conversationMetadata.user;
  const built = buildPdpRequest(
    p, { principal: { oid: "SERVICE-PRINCIPAL-OID" } }, "cid",
    { mapping: buildMappingConfigFromEnv({}), nowMs: NOW }
  );
  assert.equal(built.principalSource, "token-oid");
});

test("REVA_REQUIRE_BODY_PRINCIPAL refuses BEFORE the call when the user is not in the body", async () => {
  const cfg = buildRevaPdpConfigFromEnv({
    REVA_HOST: "https://rtg.example",
    REVA_AUTH_TOKEN: "tok",
    REVA_REQUIRE_BODY_PRINCIPAL: "true"
  });
  const p = fixture("microsoft-analyze-allow");
  delete p.conversationMetadata.user;
  let called = false;
  const restore = stubFetch(async () => { called = true; return new Response("{}", { status: 200 }); });
  try {
    const out = await evaluateViaRevaPdp(p, cfg, { principal: { oid: "sp" } }, "cid");
    assert.equal(called, false, "must refuse without asking the PDP");
    assert.equal(out.ok, false);
    assert.equal(out.diagnostics.errorKind, "no-principal");
  } finally {
    restore();
  }
});

test("principal provenance is on every event's entityResolution", async () => {
  const restore = stubFetch(async () => new Response(JSON.stringify({ decision: true }), { status: 200 }));
  try {
    const out = await evaluateViaRevaPdp(fixture("microsoft-analyze-allow"), PDP_CONFIG, { principal: {} }, "cid");
    assert.match(out.diagnostics.entityResolution.user, /^conversation-metadata:/);
  } finally {
    restore();
  }
});

// --- retry (D) --------------------------------------------------------------

function socketError(code) {
  const err = new TypeError("fetch failed");
  err.cause = Object.assign(new Error("socket hang up"), { code });
  return err;
}

test("unmapped entities reach the PDP instead of being refused locally", async () => {
  // The store no longer has to know an entity in advance: ids are free-form and open
  // policies match on type and condition. Refusing here blocked calls a live deployment allows.
  let called = false;
  const restore = stubFetch(async () => {
    called = true;
    return new Response(JSON.stringify({ decision: true }), { status: 200 });
  });
  try {
    const cfg = buildRevaPdpConfigFromEnv({
      REVA_HOST: "https://rtg.example",
      REVA_AUTH_TOKEN: "tok",
      REVA_ON_UNMAPPED_ENTITY: "deny" // removed; must have no effect
    });
    const out = await evaluateViaRevaPdp(fixture("microsoft-analyze-allow"), cfg, { principal: {} }, "cid");
    assert.equal(called, true, "the request must reach the PDP");
    assert.equal(out.ok, true);
    assert.equal(out.policyResult.blockAction, false);
    // Still visible: the event records that the tool resolved by slug, not by a map.
    assert.match(out.diagnostics.entityResolution.tool, /^slug:/);
  } finally {
    restore();
  }
});

test("context carries no record outside the API's allowlist", () => {
  // Reva refuses a context record outright, naming the key, and the retry that follows
  // drops the whole context. So the payload must never grow a record of its own — that is
  // the failure mode this guards, and nothing is allowed through.
  const ALLOWED_RECORDS = new Set();
  for (const name of ["microsoft-analyze-allow", "microsoft-analyze-multiturn-drift"]) {
    const { body } = build(name);
    for (const [key, value] of Object.entries(body.context)) {
      const isRecord = value !== null && typeof value === "object" && !Array.isArray(value);
      if (isRecord) {
        assert.ok(ALLOWED_RECORDS.has(key), `context.${key} is a record the API would reject`);
      }
    }
  }
});

test("diagnostics report payload shape and entity resolution, never prompt text", async () => {
  const restore = stubFetch(async () => new Response(JSON.stringify({ decision: true }), { status: 200 }));
  try {
    const out = await evaluateViaRevaPdp(fixture("microsoft-analyze-multiturn-drift"), PDP_CONFIG, { principal: {} }, "cid");
    assert.equal(out.diagnostics.payloadShape.envelope, "rtg/a2a");
    assert.ok(Array.isArray(out.diagnostics.payloadShape.argsLifted));
    assert.equal("conversation" in out.diagnostics.payloadShape, false);
    assert.ok(out.diagnostics.entityResolution.tool.startsWith("slug:"));
    assert.ok(!JSON.stringify(out.diagnostics.payloadShape).includes("policyholders"));
  } finally {
    restore();
  }
});

