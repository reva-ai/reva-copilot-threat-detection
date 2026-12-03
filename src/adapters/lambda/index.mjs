/**
 * AWS Lambda adapter.
 *
 * Translates an API Gateway event into the neutral request the routes take, and the neutral
 * response back into what Lambda expects. Every route is exported as its own handler so a
 * deployment can put each behind its own function and IAM role — which is how the
 * observability routes end up genuinely separable from the authorization path rather than
 * separable in principle.
 *
 * Lambda resolves a handler string as `<path to file, no extension>.<export name>`, relative
 * to the zip root. With the repository root as the zip root:
 *
 *   src/adapters/lambda/index.analyzeToolExecution
 *   src/adapters/lambda/index.validate
 *
 * (zip only `src/` and drop the leading `src/`.) test/lambda-resolution.test.js resolves these
 * strings the way the Lambda Node runtime does, against a copy laid out like the zip.
 */
import { handleValidate } from "../../routes/validate.mjs";
import { handleAnalyzeToolExecution } from "../../routes/analyze-tool-execution.mjs";
import { handleConfigPolicyRead, handleConfigPolicyWrite } from "../../routes/config-policy.mjs";

/** API Gateway (REST and HTTP API) and Function URL events all reduce to this. */
export function toRequest(event) {
  const method = event?.requestContext?.http?.method || event?.httpMethod || "GET";
  const rawPath = event?.rawPath || event?.path || "/";
  const body = event?.isBase64Encoded && event?.body
    ? Buffer.from(event.body, "base64").toString("utf8")
    : event?.body || "";
  // When API Gateway received the request, so a route can measure the part of Copilot's
  // budget that was spent before it was entered — cold-start init and queueing included.
  // HTTP APIs put it in `timeEpoch`, REST APIs in `requestTimeEpoch`; Function URLs have
  // `timeEpoch` too. Anything else yields null, and the route reports null rather than zero.
  const rc = event?.requestContext;
  const receivedAtMs = rc?.timeEpoch ?? rc?.requestTimeEpoch ?? null;
  return { method, path: rawPath, headers: event?.headers || {}, body, receivedAtMs };
}

/** Wrap a route so it presents as a Lambda handler. */
export function lambdaHandler(route) {
  return async (event) => {
    const out = await route(toRequest(event));
    return { statusCode: out.statusCode, headers: out.headers || {}, body: out.body ?? "" };
  };
}

export const validate = lambdaHandler(handleValidate);
export const analyzeToolExecution = lambdaHandler(handleAnalyzeToolExecution);
export const configPolicyRead = lambdaHandler(handleConfigPolicyRead);
export const configPolicyWrite = lambdaHandler(handleConfigPolicyWrite);

/**
 * The observability routes are imported lazily and only when enabled, so a function that
 * does not serve them never loads the dashboard code at all.
 */
export async function observabilityHandlers() {
  if (process.env.ENABLE_OBSERVABILITY !== "true") {
    throw new Error("Observability routes are disabled. Set ENABLE_OBSERVABILITY=true to mount them.");
  }
  const obs = await import("../../routes/observability.mjs");
  return {
    page: lambdaHandler(obs.handleObservabilityPage),
    events: lambdaHandler(obs.handleObservabilityEvents),
    eventsClear: lambdaHandler(obs.handleObservabilityEventsClear)
  };
}
