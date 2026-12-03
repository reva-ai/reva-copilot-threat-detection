/**
 * Proves the Lambda adapter works as AWS will load it, without AWS.
 *
 * Lambda's Node runtime splits the handler string at its LAST dot into a file path (relative
 * to the zip root, extension added) and an export name, imports that file, and calls the
 * export with the invocation event. This test does the same against a copy of the repository
 * laid out like the zip, with API Gateway v1 (REST) and v2 (HTTP API / Function URL) events,
 * so a wrong handler string in the docs or a broken export fails here, not in a deployment.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { cp, mkdtemp } from "node:fs/promises";
import { pathToFileURL, fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

async function resolveHandler(zipRoot, handlerString) {
  const dot = handlerString.lastIndexOf(".");
  const file = path.join(zipRoot, `${handlerString.slice(0, dot)}.mjs`);
  const mod = await import(pathToFileURL(file).href);
  const fn = mod[handlerString.slice(dot + 1)];
  assert.equal(typeof fn, "function", `${handlerString} is not an exported function`);
  return fn;
}

async function zipLayout(includeSrcPrefix) {
  const dir = await mkdtemp(path.join(os.tmpdir(), "ctd-zip-"));
  await cp(path.join(ROOT, "src"), includeSrcPrefix ? path.join(dir, "src") : dir, { recursive: true });
  if (includeSrcPrefix) fs.copyFileSync(path.join(ROOT, "package.json"), path.join(dir, "package.json"));
  return dir;
}

const body = fs.readFileSync(path.join(ROOT, "examples", "payloads", "microsoft-analyze-allow.json"), "utf8");
const headers = { Authorization: "Bearer dev-token", "X-Ms-Correlation-Id": "44444444-4444-4444-4444-444444444444" };

const events = {
  "HTTP API v2": {
    version: "2.0",
    rawPath: "/analyze-tool-execution",
    requestContext: { http: { method: "POST" }, timeEpoch: Date.now() },
    headers: Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])),
    body,
    isBase64Encoded: false
  },
  "REST API v1": {
    httpMethod: "POST",
    path: "/analyze-tool-execution",
    requestContext: { requestTimeEpoch: Date.now() },
    headers,
    body,
    isBase64Encoded: false
  },
  "base64 body": {
    version: "2.0",
    rawPath: "/analyze-tool-execution",
    requestContext: { http: { method: "POST" } },
    headers: { authorization: "Bearer dev-token" },
    body: Buffer.from(body).toString("base64"),
    isBase64Encoded: true
  }
};

const saved = { ...process.env };
test.before(() => {
  for (const k of Object.keys(process.env)) {
    if (/^(REVA_|ENTRA_|BLOCKED_|OBS_|STORAGE_|CONFIG_|DYNAMODB_)/.test(k)) delete process.env[k];
  }
  Object.assign(process.env, { ALLOW_INSECURE_LOCAL_AUTH: "true", AUTH_TOKEN: "dev-token", STORAGE_BACKEND: "log" });
});
test.after(() => {
  for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
  Object.assign(process.env, saved);
});

for (const [label, prefix, handler] of [
  ["whole repository zipped", true, "src/adapters/lambda/index.analyzeToolExecution"],
  ["only src/ zipped", false, "adapters/lambda/index.analyzeToolExecution"]
]) {
  for (const [eventName, event] of Object.entries(events)) {
    test(`${label}: ${handler} answers a ${eventName} event`, async () => {
      const zipRoot = await zipLayout(prefix);
      const fn = await resolveHandler(zipRoot, handler);
      const orig = console.log;
      console.log = () => {};
      let res;
      try {
        res = await fn(event);
      } finally {
        console.log = orig;
      }
      // Exactly the shape API Gateway needs back from a Lambda proxy integration.
      assert.equal(res.statusCode, 200);
      assert.equal(typeof res.body, "string");
      assert.equal(typeof res.headers, "object");
      assert.equal(JSON.parse(res.body).blockAction, false);
    });
  }
}

test("every route the docs name is an exported Lambda handler", async () => {
  const zipRoot = await zipLayout(true);
  for (const name of ["validate", "analyzeToolExecution", "configPolicyRead", "configPolicyWrite"]) {
    await resolveHandler(zipRoot, `src/adapters/lambda/index.${name}`);
  }
});

test("a request without credentials is rejected through the Lambda path", async () => {
  const zipRoot = await zipLayout(true);
  const fn = await resolveHandler(zipRoot, "src/adapters/lambda/index.analyzeToolExecution");
  const res = await fn({ ...events["HTTP API v2"], headers: {} });
  assert.equal(res.statusCode, 401);
});
