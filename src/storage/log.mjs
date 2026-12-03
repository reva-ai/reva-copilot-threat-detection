/**
 * Log-line storage: every event is written to stdout as ONE JSON object per line, and nothing
 * is kept in the process.
 *
 * This is the backend for a host that already ships stdout somewhere — AWS Lambda to
 * CloudWatch Logs, a container to whatever collects its logs — and where a database for the
 * event log would be more infrastructure than the question deserves. It needs no dependency
 * and no permissions beyond writing logs, which is the same property the in-memory default
 * has, without the event log dying with the container.
 *
 * What you give up: there is nothing to read back. `listObservabilityEvents` is empty and
 * `clearObservabilityEvents` has nothing to clear, so the dashboard shows no rows. Query the
 * log instead — in CloudWatch Logs Insights, filter on `type = "copilot-threat-detection.event"`.
 *
 * Policy is read from the environment on every call and cannot be written: a write would
 * land in one container and be gone at the next cold start, which is worse than refusing.
 * Change BLOCKED_TERMS / BLOCKED_TOOL_NAMES on the function instead.
 *
 * Events arrive here already redacted by the route; this module adds a timestamp and prints.
 */

export const EVENT_TYPE = "copilot-threat-detection.event";

function parseCsv(value) {
  if (!value) return [];
  return Array.from(
    new Set(
      String(value)
        .split(",")
        .map((entry) => entry.trim())
        .filter(Boolean)
    )
  );
}

export function getObsMaxEvents() {
  return Math.max(10, Number(process.env.OBS_MAX_EVENTS || 200));
}

export function sanitizePolicyConfig(config) {
  return {
    blockedTerms: Array.isArray(config?.blockedTerms) ? config.blockedTerms : [],
    blockedToolNames: Array.isArray(config?.blockedToolNames) ? config.blockedToolNames : []
  };
}

export function normalizeStringList(value, fieldName) {
  if (!Array.isArray(value)) {
    throw new Error(`"${fieldName}" must be an array of strings.`);
  }
  const normalized = value
    .map((entry) => {
      if (typeof entry !== "string") {
        throw new Error(`"${fieldName}" must contain only strings.`);
      }
      return entry.trim();
    })
    .filter(Boolean);
  return Array.from(new Set(normalized));
}

export async function getPolicyConfig() {
  return {
    blockedTerms: parseCsv(process.env.BLOCKED_TERMS),
    blockedToolNames: parseCsv(process.env.BLOCKED_TOOL_NAMES),
    updatedAt: new Date().toISOString()
  };
}

export async function putPolicyConfig() {
  const err = new Error(
    "Policy writes are not supported with STORAGE_BACKEND=log: set BLOCKED_TERMS / " +
      "BLOCKED_TOOL_NAMES in the environment instead."
  );
  err.code = "POLICY_READ_ONLY";
  throw err;
}

export async function appendObservabilityEvent(event) {
  const row = { timestamp: new Date().toISOString(), ...event };
  // `type` is written last so an event field can never overwrite it: it is the one key a log
  // query filters on.
  console.log(JSON.stringify({ ...row, type: EVENT_TYPE }));
  return row;
}

export async function listObservabilityEvents() {
  return [];
}

export async function clearObservabilityEvents() {
  return { cleared: false, reason: "log backend keeps no events" };
}
