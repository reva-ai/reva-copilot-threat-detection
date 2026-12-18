import test from "node:test";
import assert from "node:assert/strict";
import { buildObservabilityHtml } from "../src/core/observability-html.mjs";

/**
 * The dashboard is a browser script built by string interpolation inside a template
 * literal, which makes escaping a live hazard: a `\n` written for the browser's string is
 * consumed by the template literal instead and emitted as a real newline, producing an
 * unterminated string. The whole <script> then fails to parse and the page silently renders
 * nothing — no error server-side, a 200 response, and a blank panel.
 *
 * That happened. These tests exist so it cannot happen twice.
 */
function scriptOf(html) {
  const m = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(m, "the page must contain a script block");
  return m[1];
}

test("the emitted browser script is syntactically valid", () => {
  // new Function compiles without executing, so DOM references are irrelevant here.
  const body = scriptOf(buildObservabilityHtml("", 200));
  assert.doesNotThrow(() => new Function(body), "the dashboard script must parse in a browser");
});

test("no raw newline escapes into a browser string literal", () => {
  // The specific failure: a line ending mid-string, i.e. an odd number of unescaped quotes.
  for (const line of scriptOf(buildObservabilityHtml("https://example.test/prod", 50)).split("\n")) {
    const quotes = (line.match(/(?<!\\)"/g) || []).length;
    assert.equal(quotes % 2, 0, `unbalanced quotes, string runs off the end of: ${line.trim()}`);
  }
});

test("the page asks for the config token and embeds no stored data", () => {
  const html = buildObservabilityHtml("", 200);
  assert.match(html, /x-config-token/, "the page must prompt for and send the token");
  assert.ok(!/requestPayload/.test(html), "the shell must not embed any stored event");
});

test("a PUBLIC_API_BASE with a trailing slash does not produce a double slash", () => {
  const html = buildObservabilityHtml("https://example.test/prod/", 200);
  assert.doesNotThrow(() => new Function(scriptOf(html)));
  assert.ok(!html.includes("prod//"), "base URL joining must not double the slash");
});

/** Run the page script against a stub DOM and return what render() put in #events. */
async function renderWith(events) {
  const { runInNewContext } = await import("node:vm");
  const nodes = {};
  const el = (id) =>
    (nodes[id] ??= { id, innerHTML: "", textContent: "", className: "", addEventListener() {} });
  const ctx = {
    document: { getElementById: el },
    prompt: () => "cfg",
    fetch: async () => ({ status: 200, ok: true, json: async () => ({ events }) }),
    setInterval: () => 0,
    clearInterval: () => {},
    console
  };
  runInNewContext(scriptOf(buildObservabilityHtml("", 200)), ctx);
  await new Promise((r) => setImmediate(r));
  return el("events").innerHTML;
}

test("event content is escaped before it reaches the page", async () => {
  const evil = '<img src=x onerror="alert(1)">';
  const html = await renderWith([
    {
      id: 1,
      timestamp: "2026-11-26T00:00:00Z",
      path: evil,
      statusCode: 200,
      authType: "entra",
      response: { blockAction: false },
      requestPayload: { toolDefinition: { name: evil } }
    }
  ]);
  assert.ok(!html.includes("<img"), "no markup from the event survives");
  assert.ok(html.includes("&lt;img src=x"), "it is shown as text instead");
});
