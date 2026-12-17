/**
 * Reva RTG client for Copilot Studio threat detection.
 *
 * Same minimal wiring as Kong / LiteLLM:
 *   REVA_HOST        host or base URL (default api.reva.ai)
 *   REVA_AUTH_TOKEN  gateway credential (required)
 *
 * POST {host}/pdp/ai/access/ai/evaluation with root prompt + rtg/a2a.
 * Auth: X-API-Token: Bearer <REVA_AUTH_TOKEN> (Kong-compatible).
 *
 * No transaction tokens: Copilot cannot forward X-Transaction-Token between tool webhooks.
 * Each call is a standalone eval with threadId = Copilot conversationId, and a traceparent
 * whose trace-id comes from the planId, so each user message is its own trace.
 */

import { REASON_CODE_BLOCKED_REVA_PDP } from "./policy.mjs";
import { hopIntent } from "./hop-intent.mjs";
import {
  buildMappingConfigFromEnv,
  resolveAgent,
  resolveTool,
  resolveUser,
  resolveUserGroups
} from "./mapping.mjs";

export const RTG_EVAL_PATH = "/pdp/ai/access/ai/evaluation";
const DEFAULT_REVA_HOST = "api.reva.ai";

/** Parse a JSON object env var into a plain map; {} on missing/invalid input. */
function parseJsonObjectEnv(raw) {
  if (!raw || typeof raw !== "string") return {};
  try {
    const obj = JSON.parse(raw);
    return obj && typeof obj === "object" && !Array.isArray(obj) ? obj : {};
  } catch {
    return {};
  }
}

function intEnv(raw, fallback) {
  const n = Number.parseInt(String(raw ?? ""), 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

/** Strip an optional Bearer prefix (Kong / LiteLLM do the same). */
export function stripBearer(raw) {
  const s = String(raw || "").trim();
  const m = s.match(/^Bearer\s+(.+)$/i);
  return (m ? m[1] : s).trim();
}

/**
 * REVA_HOST as a base URL. Host-only values use HTTPS (Kong / LiteLLM parity).
 */
export function revaBaseUrl(host) {
  const h = String(host || "").trim().replace(/\/+$/, "") || DEFAULT_REVA_HOST;
  return /^https?:\/\//i.test(h) ? h : `https://${h}`;
}

/** Evaluate URL from REVA_HOST + fixed RTG path (Kong/LiteLLM parity). */
export function resolveRtgEvaluateUrl(env = process.env) {
  return revaBaseUrl(env.REVA_HOST) + RTG_EVAL_PATH;
}

export function buildRevaPdpConfigFromEnv(env = process.env) {
  const t = (k) => env[k] === "true" || env[k] === "1";
  const pdpToken = stripBearer(env.REVA_AUTH_TOKEN || "");
  return {
    pdpUrl: resolveRtgEvaluateUrl(env),
    revaHost: revaBaseUrl(env.REVA_HOST),
    pdpToken,
    /** Optional Origin header for the Reva gateway. Only sent when set. */
    pdpOrigin: env.REVA_PDP_ORIGIN || "",
    /** Kept for backward compatibility; the full map set lives on `mapping`. */
    principalIdMap: parseJsonObjectEnv(env.REVA_PRINCIPAL_ID_MAP),
    mapping: buildMappingConfigFromEnv(env),
    /** When true, enrich reason and embed the PDP's own text in diagnostics. */
    surfacePdpResponse: t("REVA_PDP_SURFACE_RESPONSE") || t("REVA_PDP_PASS_THROUGH"),
    /**
     * Microsoft's budget is ~1s and it fails OPEN on timeout, so this bound is a real
     * policy choice rather than a formality: too tight denies work the PDP was about to
     * allow, too loose lets Copilot proceed unauthorized before we answer.
     *
     * Measured against a live deployment, evaluation returns in ~150-250ms warm with
     * guardrails deferred — the default posture, and comfortably inside the budget. The
     * default here is generous because of the slow cases, not the normal one: a cold
     * container, and inline guardrail evaluation in enforce mode, which costs materially
     * more per call and has been seen at 2.6-3.0s.
     */
    timeoutMs: intEnv(env.REVA_PDP_TIMEOUT_MS, 2500),
    /** Debug only. Fail closed is the default: an unreachable PDP still blocks the turn. */
    failOpen: t("REVA_FAIL_OPEN"),
    /**
     * `monitor` (or `log`) evaluates for real and records the verdict, then lets the call
     * through anyway. It is how a rollout starts: run production Copilot traffic against
     * real policy, read what WOULD have been refused, then switch to `enforce`.
     *
     * Deliberately separate from REVA_FAIL_OPEN, which governs the case where we could not
     * get a decision at all. This one governs a decision we did get and chose not to act on;
     * conflating them would mean you could not watch policy without also disarming the
     * outage path. Spelling matches the LiteLLM (REVA_HOOK_MODE) and TrueFoundry (mode)
     * plugins, which already take enforce | log | monitor.
     */
    monitorMode: ["monitor", "log"].includes(String(env.REVA_MODE || "enforce").toLowerCase()),
    /**
     * Refuse when the end user is not in conversationMetadata, rather than falling back to
     * the transport identity. Off by default: the fallback is the deployed behaviour, and a
     * delegated test token legitimately carries the caller.
     */
    requireBodyPrincipal: t("REVA_REQUIRE_BODY_PRINCIPAL"),
    /**
     * The policy store namespaces run-time attributes with the store name (spaces and
     * underscores stripped, casing kept, "_" appended). Cedar matches context keys by exact
     * name and a missing key is NOT an error — it fails the `has` guard, so a wrong prefix
     * means the policy publishes and never fires.
     */
    contextAttrPrefix: env.REVA_CONTEXT_ATTR_PREFIX || "",
    /**
     * The schema's OWN context attributes (timestamp, sourceIp, environment), sent under
     * their declared names with no prefix. The four blocked-term flags that used to live
     * here were removed: no policy referenced them, and they were never in the schema.
     */
    sendSchemaContext: env.REVA_SEND_SCHEMA_CONTEXT !== "false",
    /** Copilot environment GUID -> the schema enum PROD | STAGING | DEV | SANDBOX. */
    environmentMap: parseJsonObjectEnv(env.REVA_ENVIRONMENT_MAP),
    /**
     * Copilot metadata an open policy can test — tenant, channel, environment, published
     * state, tool type. On by default: they are additive context keys, and Cedar ignores a
     * key no policy mentions, so a store that does not use them is unaffected.
     */
    sendCopilotContext: env.REVA_SEND_COPILOT_CONTEXT !== "false",
    liftInputValues: env.REVA_LIFT_INPUT_VALUES !== "false",
    includePlannerThought: env.REVA_INCLUDE_PLANNER_THOUGHT !== "false",
    promptKey: env.REVA_PROMPT_KEY || "content"
  };
}

/** Like Kong/LiteLLM: REVA_AUTH_TOKEN is enough; host defaults to api.reva.ai. */
export function isRevaPdpConfigured(config) {
  return Boolean(config?.pdpToken);
}

function normalizePlannerContext(payload) {
  const raw =
    payload?.plannerContext && typeof payload.plannerContext === "object" ? payload.plannerContext : {};
  const previousToolOutputs = Array.isArray(raw.previousToolOutputs)
    ? raw.previousToolOutputs
    : Array.isArray(raw.previousToolsOutputs)
      ? raw.previousToolsOutputs
      : [];
  return { ...raw, previousToolOutputs };
}

function buildTraceparent(traceKey, correlationId) {
  const hexOnly = (s) => String(s || "").toLowerCase().replace(/[^0-9a-f]/g, "");
  const traceSrc = hexOnly(traceKey) || hexOnly(correlationId);
  if (traceSrc.length < 8) return null;
  const traceId = traceSrc.slice(0, 32).padEnd(32, "0");
  const spanSrc = hexOnly(correlationId);
  const spanId = (spanSrc.slice(0, 16) || "0000000000000001").padEnd(16, "0");
  return `00-${traceId}-${spanId}-01`;
}

function extractInputValues(payload) {
  if (payload?.inputValues && typeof payload.inputValues === "object" && !Array.isArray(payload.inputValues)) {
    return payload.inputValues;
  }
  return Object.fromEntries(
    (payload?.inputParameters || [])
      .filter((p) => p && typeof p.name === "string")
      .map((p) => [p.name, p.value])
  );
}

/** RTG managed-context budget (same as Kong / interceptor). */
export const MANAGED_CONTEXT_MAX_BYTES = 512;
export const CONTEXT_MAX_PAIRS = 64;

export function managedContextBytes(context) {
  return Buffer.byteLength(JSON.stringify(context || {}), "utf8");
}

const LIFT_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const LIFT_RESERVED = new Set([
  "tenantId",
  "channelId",
  "agentEnvironmentId",
  "agentIsPublished",
  "copilotToolType"
]);

// Fingerprinted reserved / credential names (Kong / interceptor parity).
const CONTEXT_RESERVED = new Set([
  "action",
  "authkey",
  "endpointtype",
  "endpointurl",
  "history",
  "issuer",
  "onbehalfof",
  "originurl",
  "origintype",
  "principal",
  "prompt",
  "promptintent",
  "promptkey",
  "resource",
  "rtga2a",
  "subject",
  "threadid"
]);
const CONTEXT_CREDENTIAL = new Set([
  "accesstoken",
  "apikey",
  "authorization",
  "auth",
  "bearertoken",
  "clientsecret",
  "cookie",
  "credential",
  "idtoken",
  "oauthtoken",
  "password",
  "passwd",
  "privatekey",
  "proxyauthorization",
  "refreshtoken",
  "secret",
  "secretkey",
  "sessiontoken",
  "setcookie",
  "transactiontoken",
  "xapikey",
  "xapitoken",
  "xtransactiontoken"
]);

function fingerprint(name) {
  return String(name || "")
    .toLowerCase()
    .replace(/[^a-z0-9\u0080-\uffff]/g, "");
}

function looksLikeCredential(text) {
  const raw = String(text || "").trim();
  if (raw.slice(0, 7).toLowerCase() === "bearer ") return true;
  const parts = raw.split(".");
  if (parts.length === 3 || parts.length === 5) {
    return parts.every((p) => /^[0-9A-Za-z_-]+={0,2}$/.test(p) && p.length >= 8);
  }
  return false;
}

function liftRefusal(value) {
  if (value === null || value === undefined) return "null";
  if (Array.isArray(value)) {
    if (value.length === 0) return "empty-array";
    const kind = typeof value[0];
    const ok = value.every(
      (x) => x !== null && typeof x !== "object" && typeof x === kind && liftRefusal(x) === null
    );
    return ok ? null : "unsupported-array";
  }
  switch (typeof value) {
    case "boolean":
      return null;
    case "number":
      return Number.isSafeInteger(value) ? null : "not-a-safe-integer";
    case "string":
      return looksLikeCredential(value) ? "credential" : null;
    case "object":
      return "object";
    default:
      return "unsupported";
  }
}

export function liftInputValues(
  inputValues,
  { prefix = "", taken = {}, maxBytes = MANAGED_CONTEXT_MAX_BYTES } = {}
) {
  const attrs = {};
  const lifted = [];
  const skipped = [];

  const candidates = [];
  for (const [name, value] of Object.entries(inputValues || {})) {
    const key = `${prefix}${name}`;
    const fp = fingerprint(name);
    let reason;
    if (!prefix) reason = "no-prefix";
    else if (!LIFT_NAME.test(name)) reason = "name";
    else if (CONTEXT_RESERVED.has(fp) || CONTEXT_CREDENTIAL.has(fp)) reason = "reserved";
    else if (LIFT_RESERVED.has(name) || Object.prototype.hasOwnProperty.call(taken, key)) reason = "reserved";
    else reason = liftRefusal(value);

    if (reason) skipped.push({ name, reason });
    else
      candidates.push({
        name,
        key,
        value,
        cost: Buffer.byteLength(JSON.stringify({ [key]: value }), "utf8")
      });
  }

  candidates.sort((a, b) => a.cost - b.cost || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const c of candidates) {
    const next = { ...taken, ...attrs, [c.key]: c.value };
    if (
      Object.keys(next).length <= CONTEXT_MAX_PAIRS &&
      managedContextBytes(next) <= maxBytes
    ) {
      attrs[c.key] = c.value;
      lifted.push(c.name);
    } else {
      skipped.push({ name: c.name, reason: "budget" });
    }
  }
  return { attrs, lifted, skipped };
}

/**
 * Builds a Reva evaluation request: the prompt at the root, and everything else in `rtg/a2a`
 * (POST /pdp/ai/access/ai/evaluation).
 *
 * What is NOT sent matters as much as what is. There is no `context.conversation`,
 * `context.hops` or `session.messages`: Reva keeps the thread's history itself, keyed by
 * `threadId`, so this service stays stateless and nothing conversational has to be rebuilt
 * from Copilot's chat history on every webhook. Each webhook is a standalone evaluation of
 * ONE hop, described by the sentence `hopIntent()` builds — sending the user's prompt instead
 * would compare the hop against itself, and no amount of drift would ever register.
 *
 * `context` takes flat scalars and scalar arrays within a budget (CONTEXT_MAX_PAIRS pairs,
 * MANAGED_CONTEXT_MAX_BYTES bytes). Tool arguments are lifted into it only when a context
 * prefix is configured, and never when the name collides with an RTG field or looks like a
 * credential — see liftInputValues().
 */
export function buildPdpRequest(payload, authResult, correlationId, options = {}) {
  const plannerContext = normalizePlannerContext(payload);
  const toolDefinition = payload?.toolDefinition || {};
  const principal = authResult?.principal || {};
  const meta =
    payload?.conversationMetadata && typeof payload.conversationMetadata === "object"
      ? payload.conversationMetadata
      : {};
  const agent = meta.agent && typeof meta.agent === "object" ? meta.agent : {};
  const mapping = options.mapping || { users: {}, agents: {}, tools: {}, userGroups: {} };
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const promptKey = options.promptKey || "content";

  // The principal is the originating END USER, never the Entra transport identity and never
  // the agent, however deep the chain.
  //
  // Microsoft's BODY is preferred over the verified token here, which looks backwards and is
  // not. The bearer token authenticates Power Platform calling us, and under the federated
  // credential of INSTALL.md §4.2 that is an app identity: its `oid` is the service
  // principal, not the person who typed. conversationMetadata.user.id is the only place the
  // end user appears, and it arrives over a channel we authenticated. Preferring the token
  // would substitute "Power Platform" for "alice" and authorize the wrong subject — the
  // token's claims are a LAST resort, kept only for a delegated test token.
  //
  // Which source answered is recorded on every event, because "the wrong principal" is
  // otherwise indistinguishable from "the right principal with wrong policies".
  const metaUserId = meta.user?.id;
  const rawUserId = metaUserId || principal.oid || principal.sub || "unknown";
  const principalSource = metaUserId
    ? "conversation-metadata"
    : principal.oid
      ? "token-oid"
      : principal.sub
        ? "token-sub"
        : "none";
  const userRes = resolveUser(rawUserId, mapping);
  const agentRes = resolveAgent(agent, mapping);
  const toolRes = resolveTool(toolDefinition, mapping);

  const agentName = agent.name || agent.id || "unknown-agent";
  const toolName = toolDefinition.name || toolDefinition.id || "unknown-tool";
  const inputValues = extractInputValues(payload);
  const prompt = hopIntent(toolDefinition, inputValues, {
    thought: plannerContext.thought,
    includeThought: options.includePlannerThought !== false
  });

  const context = {};
  const prefix = options.contextAttrPrefix || "";

  // --- schema-declared, therefore UNPREFIXED ---
  if (options.sendSchemaContext !== false) {
    // Long. Declared required, and cheap to satisfy. Milliseconds — see envars.md; a policy
    // comparing against it has to agree about the unit, and the schema does not say.
    context.timestamp = nowMs;
    const sourceIp = meta.incomingClientIp;
    if (typeof sourceIp === "string" && sourceIp !== "") context.sourceIp = sourceIp;

    // The schema's `environment` is the enum PROD | STAGING | DEV | SANDBOX.
    // Copilot only gives us an environment GUID, so the mapping has to be supplied.
    const env = options.environmentMap?.[agent.environmentId];
    if (typeof env === "string" && env !== "") context.environment = env;
  }

  // --- ours, therefore PREFIXED ---
  //
  // A store built on named-entity policies asks "is this alice calling fetch-risk-score?",
  // which needs both registered. A store written openly asks "may any agent call this tool,
  // given the circumstances?" — and the circumstances have to be in the payload or the rule
  // has nothing to test. These are the discriminators Copilot gives us that a reviewer would
  // plausibly write a rule about:
  //
  //   permit(...) when { context.MyStore_agentIsPublished == true };   // no draft agents
  //   forbid(...) when { context.MyStore_channelId == "pva-studio" };  // not from the editor
  //
  // Flat scalars, because context takes records only from a fixed allowlist. Nothing here is
  // prompt text or user content — ids, a channel name and a boolean.
  if (options.sendCopilotContext !== false) {
    const scalars = {
      tenantId: meta.user?.tenantId || meta.agent?.tenantId,
      channelId: meta.channelId,
      agentEnvironmentId: agent.environmentId,
      agentIsPublished: agent.isPublished,
      // NOT `toolType`: the schema already has Tool.toolType as an ENTITY attribute, whose
      // values are MCP | OPENAPI | FUNCTION | ... Microsoft's is a different thing entirely
      // ("CustomConnectorToolDefinition"), and one name for two value spaces is a trap for
      // whoever writes the policy.
      copilotToolType: toolDefinition.type
    };
    for (const [key, value] of Object.entries(scalars)) {
      const full = `${prefix}${key}`;
      if (typeof value === "string" && value !== "") context[full] = value;
      else if (typeof value === "boolean") context[full] = value;
    }
  }

  // Cedar entity data supplied WITH the request, which is how a policy gets to say
  // `principal in UserGroup::"Underwriters"` without every user being registered in the
  // store. The Kong plugin does exactly this and reads the groups off a JWT claim; here they
  // come from configuration, because Copilot's bearer token authenticates Power Platform and
  // says nothing about the person. No groups configured => no `entities` key => the payload
  // is byte-identical to what it was before this existed.
  //
  // Only the User is declared. Sending attributes for the Agent or Tool was tested and
  // accepted, but entity ATTRIBUTES are schema-defined in a way ids are not, and an
  // attribute the schema does not know is the classic silent-drop trap — so that stays out
  // until it can be checked against a store's actual schema.
  let args = { lifted: [], skipped: [] };
  if (options.liftInputValues !== false) {
    args = liftInputValues(inputValues, { prefix, taken: context });
    Object.assign(context, args.attrs);
  }

  // Drop pairs that exceed RTG budget after metadata+args.
  while (
    Object.keys(context).length > CONTEXT_MAX_PAIRS ||
    managedContextBytes(context) > MANAGED_CONTEXT_MAX_BYTES
  ) {
    const keys = Object.keys(context).sort();
    if (!keys.length) break;
    delete context[keys[keys.length - 1]];
  }

  const userGroups = resolveUserGroups(rawUserId, userRes.id, mapping);
  const entities =
    userGroups.length > 0
      ? [
          {
            uid: { type: "User", id: userRes.id },
            parents: userGroups.map((group) => ({ type: "UserGroup", id: group }))
          }
        ]
      : undefined;

  const threadId = meta.conversationId || meta.planId || correlationId || "";

  const a2a = {
    subject: { type: "Agent", id: agentRes.id, name: agentName },
    action: { name: "invokeTool" },
    resource: { type: "Tool", id: toolRes.id, name: toolName },
    principal: { type: "User", id: userRes.id },
    transmission: {
      promptKey,
      [promptKey]: prompt,
      role: "agent",
      contentType: "text/plain"
    }
  };
  if (Object.keys(context).length) a2a.context = context;
  if (threadId) {
    a2a.threadId = threadId;
    a2a.session = { id: threadId };
  }
  if (entities) a2a.entities = entities;

  const body = {
    "rtg/a2a": a2a,
    [promptKey]: prompt
  };

  return {
    body,
    resolutions: { user: userRes, agent: agentRes, tool: toolRes },
    principalSource,
    shape: {
      envelope: "rtg/a2a",
      action: "invokeTool",
      threadId: threadId || null,
      contextPairs: Object.keys(context).length,
      managedContextBytes: managedContextBytes(context),
      argsLifted: args.lifted,
      argsSkipped: args.skipped
    }
  };
}

function extractDecisionField(pdpResponse) {
  if (!pdpResponse || typeof pdpResponse !== "object") return undefined;
  if (Object.prototype.hasOwnProperty.call(pdpResponse, "decision")) return pdpResponse.decision;
  if (typeof pdpResponse.cedarDecision === "boolean") return pdpResponse.cedarDecision;
  if (typeof pdpResponse.isAllowed === "boolean") return pdpResponse.isAllowed;
  return undefined;
}

const PDP_REASON_STRING_KEYS = [
  "reason",
  "message",
  "explanation",
  "denyReason",
  "policyReason",
  "errorMessage",
  "description",
  "userMessage"
];

function firstNonemptyStringFromObject(obj, keys) {
  if (!obj || typeof obj !== "object") return "";
  for (const k of keys) {
    if (!Object.prototype.hasOwnProperty.call(obj, k)) continue;
    const v = obj[k];
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return "";
}

function extractPdpReasonText(pdpResponse) {
  const fromContext = firstNonemptyStringFromObject(pdpResponse?.context, PDP_REASON_STRING_KEYS);
  if (fromContext) return fromContext;
  return firstNonemptyStringFromObject(pdpResponse, PDP_REASON_STRING_KEYS);
}

function extractPdpReasonCode(pdpResponse) {
  const c = pdpResponse?.reasonCode ?? pdpResponse?.code;
  if (typeof c === "number" && Number.isFinite(c)) return Math.trunc(c);
  if (typeof c === "string" && /^\d+$/.test(c.trim())) return parseInt(c.trim(), 10);
  return undefined;
}

function mapPdpResponse(pdpResponse, pdpConfig, toolName) {
  const d = extractDecisionField(pdpResponse);
  const allowed = d === true || d === "true" || d === "allow" || d === "Allow" || d === "ALLOW";

  const surface = Boolean(pdpConfig?.surfacePdpResponse);
  const pdpReason = surface ? extractPdpReasonText(pdpResponse) : "";
  const slimMeta = { source: "reva-rtg", ...(toolName ? { toolName } : {}) };

  if (allowed) {
    const reason = surface && pdpReason ? pdpReason : "Allowed by Reva RTG policy.";
    const out = { blockAction: false, reason };
    const optionalCode = extractPdpReasonCode(pdpResponse);
    if (optionalCode != null) out.reasonCode = optionalCode;
    if (surface) out.details = slimMeta;
    return out;
  }

  const reason =
    surface && pdpReason
      ? pdpReason
      : surface
        ? `Blocked by Reva authorization policy. (${String(d)})`
        : "Blocked by Reva authorization policy.";

  return {
    blockAction: true,
    reason,
    reasonCode: extractPdpReasonCode(pdpResponse) ?? REASON_CODE_BLOCKED_REVA_PDP,
    details: slimMeta
  };
}

const RETRYABLE_SOCKET_CODES = new Set(["ECONNRESET", "EPIPE", "ECONNABORTED", "UND_ERR_SOCKET"]);

function socketErrorCode(err) {
  return err?.cause?.code || err?.code || null;
}

function isRetryableSocketError(err) {
  return RETRYABLE_SOCKET_CODES.has(socketErrorCode(err));
}

function safePdpUrlParts(pdpUrl) {
  try {
    const u = new URL(pdpUrl);
    return { host: u.host, pathname: u.pathname };
  } catch {
    return { host: "", pathname: "" };
  }
}

/** Safe subset for observability (no tokens, no prompt text). */
export function summarizePdpDiagnostics(d) {
  if (!d || typeof d !== "object") return {};
  return {
    pdpHost: d.pdpHost,
    pdpPath: d.pdpPath,
    latencyMs: d.latencyMs,
    httpStatus: d.httpStatus,
    rawDecision: d.rawDecision,
    pdpReason: d.pdpReason,
    error: d.error,
    errorKind: d.errorKind,
    toolName: d.toolName,
    payloadShape: d.payloadShape,
    entityResolution: d.entityResolution,
    attempts: d.attempts,
    retriedAfter: d.retriedAfter,
    responsePreview:
      typeof d.responsePreview === "string" && d.responsePreview.length > 400
        ? `${d.responsePreview.slice(0, 400)}…`
        : d.responsePreview || null
  };
}

/**
 * Calls the Reva PDP and returns a policy mapping plus diagnostics.
 * On transport/HTTP/parse/config failure, ok is false and policyResult is null — the caller
 * decides fail-open vs fail-closed. `errorKind` distinguishes a configuration fault from an
 * outage, because "blocked by policy" sends the reader to Cedar and "cannot reach the
 * authorization service" sends them to their config; the wrong one costs a day.
 */
export async function evaluateViaRevaPdp(payload, pdpConfig, authResult, correlationId) {
  const { pdpUrl, pdpToken, pdpOrigin } = pdpConfig;
  const started = Date.now();
  const urlParts = safePdpUrlParts(pdpUrl);

  const diagnostics = {
    pdpHost: urlParts.host,
    pdpPath: urlParts.pathname,
    latencyMs: 0,
    httpStatus: null,
    responsePreview: null,
    rawDecision: null,
    pdpReason: null,
    error: null,
    errorKind: null,
    toolName: payload?.toolDefinition?.name || null,
    payloadShape: null,
    entityResolution: null,
    attempts: 0,
    retriedAfter: null
  };

  // One trace per user message, one session per chat. Copilot issues a new planId for each
  // user message (tool calls planned in that turn are expected to share it), while the
  // conversationId spans the chat and is already the threadId / session.id. A planId with
  // too few hex digits to be an id falls back to the conversation, as before.
  const meta = payload?.conversationMetadata || {};
  const planHex = String(meta.planId || "").replace(/[^0-9a-fA-F]/g, "");
  const traceKey = planHex.length >= 8 ? meta.planId : meta.conversationId || "";
  const traceparent = buildTraceparent(traceKey, correlationId);

  let built;
  try {
    built = buildPdpRequest(payload, authResult, correlationId, {
      mapping: pdpConfig.mapping,
      contextAttrPrefix: pdpConfig.contextAttrPrefix,
      sendSchemaContext: pdpConfig.sendSchemaContext,
      environmentMap: pdpConfig.environmentMap,
      sendCopilotContext: pdpConfig.sendCopilotContext,
      liftInputValues: pdpConfig.liftInputValues,
      includePlannerThought: pdpConfig.includePlannerThought,
      promptKey: pdpConfig.promptKey
    });
  } catch (err) {
    diagnostics.latencyMs = Date.now() - started;
    diagnostics.error = err instanceof Error ? err.message : String(err);
    diagnostics.errorKind = "payload-build";
    return { ok: false, policyResult: null, diagnostics };
  }

  diagnostics.payloadShape = built.shape;
  diagnostics.entityResolution = {
    user: `${built.principalSource}:${built.resolutions.user.via}`,
    agent: `${built.resolutions.agent.via}:${built.resolutions.agent.id}`,
    tool: `${built.resolutions.tool.via}:${built.resolutions.tool.id}`
  };

  // Anything but conversation-metadata means the end user was not in Microsoft's payload and
  // we fell back to the transport identity, which under the production federated credential
  // is Power Platform's service principal rather than a person. That authorizes the wrong
  // subject while looking entirely healthy, so operators who have seen it once can refuse it.
  if (pdpConfig.requireBodyPrincipal && built.principalSource !== "conversation-metadata") {
    diagnostics.latencyMs = Date.now() - started;
    diagnostics.error = `End user absent from conversationMetadata (principal came from ${built.principalSource})`;
    diagnostics.errorKind = "no-principal";
    return { ok: false, policyResult: null, diagnostics };
  }

  const threadId = built.body["rtg/a2a"]?.threadId || "";
  // Kong / LiteLLM: gateway credential on X-API-Token. No txn request — Copilot
  // cannot forward a minted token on the next webhook.
  const headers = {
    "Content-Type": "application/json",
    "X-API-Token": `Bearer ${pdpToken}`
  };
  if (pdpOrigin) headers.origin = pdpOrigin;
  if (correlationId) headers["x-ms-correlation-id"] = correlationId;
  if (traceparent) headers.traceparent = traceparent;
  if (threadId) headers["X-Reva-Thread-Id"] = threadId;

  const budgetMs = pdpConfig.timeoutMs || 2500;
  // ONE deadline for the whole operation, not one per attempt. Microsoft's budget is about a
  // second and it fails open past its own; a retry that restarts the clock would let two
  // attempts run to 2 × timeoutMs and hand Copilot an unauthorized allow while we were still
  // asking. Whatever we do, we are done by `deadline`.
  const deadline = started + budgetMs;

  async function postOnce(body) {
    let attempts = 0;
    for (;;) {
      attempts += 1;
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        return {
          attempts,
          error: `RTG timed out after ${budgetMs}ms`,
          errorKind: "timeout",
          response: null
        };
      }
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), remaining);
      try {
        const response = await fetch(pdpUrl, {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal: controller.signal
        });
        return { attempts, response, error: null, errorKind: null };
      } catch (err) {
        const aborted = err?.name === "AbortError";
        if (!aborted && attempts === 1 && isRetryableSocketError(err) && Date.now() < deadline) {
          diagnostics.retriedAfter = socketErrorCode(err);
          continue;
        }
        return {
          attempts,
          response: null,
          error: aborted
            ? `RTG timed out after ${budgetMs}ms`
            : err instanceof Error
              ? err.message
              : String(err),
          errorKind: aborted ? "timeout" : "transport"
        };
      } finally {
        clearTimeout(timer);
      }
    }
  }

  let body = built.body;
  let post = await postOnce(body);

  // RTG may refuse the whole request when one context pair is invalid — retry without context.
  if (post.response?.status === 400 && body["rtg/a2a"]?.context) {
    const retryBody = structuredClone(body);
    delete retryBody["rtg/a2a"].context;
    const retry = await postOnce(retryBody);
    if (retry.response) {
      diagnostics.retriedAfter = diagnostics.retriedAfter || "context-refused";
      post = retry;
      body = retryBody;
    }
  }

  diagnostics.attempts = post.attempts;
  if (!post.response) {
    diagnostics.latencyMs = Date.now() - started;
    diagnostics.error = post.error;
    diagnostics.errorKind = post.errorKind;
    return { ok: false, policyResult: null, diagnostics };
  }

  const response = post.response;

  try {
    diagnostics.httpStatus = response.status;
    diagnostics.latencyMs = Date.now() - started;

    const bodyText = await response.text().catch(() => "<unreadable>");
    diagnostics.responsePreview = bodyText.length > 1200 ? `${bodyText.slice(0, 1200)}…` : bodyText;

    let parsed = null;
    try {
      parsed = JSON.parse(bodyText);
    } catch {
      parsed = null;
    }

    const firstResult = Array.isArray(parsed) ? parsed[0] : parsed;
    const decisionField =
      firstResult && typeof firstResult === "object" ? extractDecisionField(firstResult) : undefined;

    // 2xx is an allow and a 403 carrying a decision is a deny. A 2xx whose guardrails report
    // `conditional_allow` is an allow too, because Copilot only understands blockAction
    // true | false.
    //
    // A 403 now counts as a policy deny when it carries ANY `decision` field, not only when
    // `error_type` is POLICY_DENIED. That is deliberate and has a cost: a request Reva
    // rejects for a schema reason (wrong entity type or action) also answers 403 with a
    // decision, and is now reported as a policy block (reasonCode 101) where it used to be
    // an invalid payload. The wrong label is the safe direction to be wrong in — the call is
    // blocked either way — so when a block looks unexplained, read `pdpReason` on the
    // observability event before hunting for a Cedar rule.
    const guardrails = firstResult?.guardrails;
    const conditionalAllow =
      response.ok &&
      guardrails &&
      typeof guardrails === "object" &&
      guardrails.outcome === "conditional_allow";

    const isPolicyDecision =
      response.ok ||
      (response.status === 403 &&
        (firstResult?.error_type === "POLICY_DENIED" || decisionField !== undefined));

    if (!isPolicyDecision) {
      // The PDP answers JSON on every status it owns — allow, deny, and the rejections it
      // issues for a payload it dislikes. A NON-JSON error body therefore did not come from
      // the PDP at all: something in front of it answered instead, and the request never
      // arrived.
      //
      // Observed in a real deployment: an AWS WAF on the CDN in front of the PDP answers
      // with the CDN's own error page —
      //   403  text/html  "403 ERROR ... The request could not be satisfied. Request blocked."
      // carrying `x-cache: Error from cloudfront` and NO `x-amzn-requestid`, i.e. it never
      // reached the gateway — for any body matching its SQLi/XSS/LFI signatures inside the
      // first ~16 KB. `<script>`, `' OR 1=1 --` and `../../../../etc/passwd` each trip it;
      // the same strings past 16 KB do not, so the block is also position-dependent.
      //
      // That is not an edge case for this service, it is the normal case: the payload we
      // forward is attacker-controlled BY DESIGN — user prompts, tool outputs, fetched
      // documents — so content-pattern rules on this path fire on precisely the traffic the
      // guardrails exist to score. Calling it "invalid-payload" blames our own request
      // builder and sends whoever is on the pager to the wrong team, so an upstream block
      // gets a kind of its own that names the intermediary.
      // 401 is excluded on purpose, whatever the body looks like. No content-matching WAF
      // rule answers 401, and per this project's notes the usual cause is a token scoped to
      // the wrong path family or host — "check the credentials" stays the right instruction
      // even if some intermediary is the one saying it. A genuine PDP 401 is JSON
      // ({"error":"Unauthorized","status":401,...}), so in practice
      // the two rules do not overlap; this ordering just makes the tie-break deliberate.
      const upstreamBlocked =
        response.status !== 401 &&
        parsed === null &&
        bodyText.trim() !== "" &&
        bodyText !== "<unreadable>";

      if (upstreamBlocked) {
        const contentType = response.headers.get("content-type") || "no content-type";
        const server = response.headers.get("server");
        diagnostics.error =
          `HTTP ${response.status}: blocked before reaching the RTG — non-JSON body ` +
          `(${contentType}${server ? `, server: ${server}` : ""})`;
        diagnostics.errorKind = "upstream-blocked";
      } else {
        const reason = extractPdpReasonText(firstResult);
        diagnostics.error = reason ? `HTTP ${response.status}: ${reason}` : `HTTP ${response.status}`;
        diagnostics.errorKind =
          response.status === 401 ? "auth" : response.status < 500 ? "invalid-payload" : "protocol";
      }
      // Recorded so the observability event shows what the PDP actually said, even though
      // we are deliberately not treating it as a decision.
      diagnostics.rawDecision = decisionField ?? null;
      return { ok: false, policyResult: null, diagnostics };
    }

    // Only a response we already accepted as a decision reaches here: a 2xx, or a 403 that
    // declared itself POLICY_DENIED. Either way a missing `decision` is the API contradicting
    // itself, which is a protocol fault — 401 and non-policy 403s were classified above.
    if (conditionalAllow) {
      diagnostics.rawDecision = true;
      diagnostics.pdpReason = String(guardrails.reason || "conditional allow").slice(0, 300);
      const toolName = payload?.toolDefinition?.name || "";
      return {
        ok: true,
        policyResult: {
          blockAction: false,
          reason: diagnostics.pdpReason,
          details: { source: "reva-rtg", conditionalAllow: true, ...(toolName ? { toolName } : {}) }
        },
        diagnostics
      };
    }

    if (decisionField === undefined) {
      diagnostics.error = parsed
        ? "Response missing decision field"
        : "Invalid JSON in RTG response";
      diagnostics.errorKind = "protocol";
      return { ok: false, policyResult: null, diagnostics };
    }

    diagnostics.rawDecision = decisionField ?? null;
    // The PDP's own words, recorded whatever REVA_PDP_SURFACE_RESPONSE says. That flag
    // governs what we tell COPILOT, an external surface; this is the internal event, which
    // already carries responsePreview, so there is nothing extra exposed here. Monitor mode
    // depends on it: "something would have been denied" without the reason is not a finding.
    diagnostics.pdpReason = extractPdpReasonText(firstResult) || null;
    const toolName = payload?.toolDefinition?.name || "";
    const policyResult = mapPdpResponse(firstResult, pdpConfig, toolName);
    return { ok: true, policyResult, diagnostics };
  } catch (err) {
    // Reading the response, not making the request — a retry would not help.
    diagnostics.latencyMs = Date.now() - started;
    diagnostics.error = err instanceof Error ? err.message : String(err);
    diagnostics.errorKind = "protocol";
    return { ok: false, policyResult: null, diagnostics };
  }
}
