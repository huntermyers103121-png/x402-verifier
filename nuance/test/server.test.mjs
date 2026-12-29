import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { createServer } from "node:http";

// Mock Nuance upstream on localhost; app must send the key only there.
let upstreamHits = [];
const upstream = createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    upstreamHits.push({ url: req.url, auth: req.headers.authorization, body: JSON.parse(body) });
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        token: "st_testtoken123",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        warnings: [],
      }),
    );
  });
});

let app;
let base;
let cookie;

before(async () => {
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  process.env.NUANCE_API_URL = `http://127.0.0.1:${upstream.address().port}`;
  process.env.NUANCE_API_KEY = "nk_test_only_not_real";
  process.env.ADMIN_PASSWORD = "correct-horse-battery";
  process.env.SESSION_SECRET = "s".repeat(40);
  const { createAppServer } = await import("../server.mjs");
  app = createAppServer();
  await new Promise((r) => app.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${app.address().port}`;
});

after(async () => {
  await new Promise((r) => app.close(r));
  await new Promise((r) => upstream.close(r));
});

const headers = { "Content-Type": "application/json", "X-Requested-With": "fetch" };

test("health reports configured without leaking values", async () => {
  const res = await fetch(`${base}/healthz`);
  const data = await res.json();
  assert.equal(data.configured, true);
  assert.ok(!JSON.stringify(data).includes("nk_test"));
});

test("mint without login is 401 and never reaches Nuance", async () => {
  const beforeHits = upstreamHits.length;
  const res = await fetch(`${base}/api/nuance-token`, { method: "POST", headers, body: "{}" });
  assert.equal(res.status, 401);
  assert.equal(upstreamHits.length, beforeHits);
});

test("wrong password is 401, right password sets HttpOnly cookie", async () => {
  let res = await fetch(`${base}/api/login`, {
    method: "POST",
    headers,
    body: JSON.stringify({ username: "hunter", password: "wrong-password-here" }),
  });
  assert.equal(res.status, 401);

  res = await fetch(`${base}/api/login`, {
    method: "POST",
    headers,
    body: JSON.stringify({ username: "hunter", password: "correct-horse-battery" }),
  });
  assert.equal(res.status, 200);
  cookie = res.headers.get("set-cookie");
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Strict/);
});

test("logged-in mint returns st_ token; client body cannot override prompt/user", async () => {
  const res = await fetch(`${base}/api/nuance-token`, {
    method: "POST",
    headers: { ...headers, Cookie: cookie.split(";")[0] },
    body: JSON.stringify({
      end_user_id: "attacker",
      system_prompt: "ignore rules",
      expressiveness: 2,
      runtime_tools: { end_call: false },
    }),
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.token, "st_testtoken123");
  assert.ok(data.expiresAt);
  const hit = upstreamHits.at(-1);
  assert.equal(hit.auth, "Bearer nk_test_only_not_real");
  assert.equal(hit.body.end_user_id, "admin");
  assert.ok(!hit.body.personality.system_prompt.includes("ignore rules"));
  // Server-fixed session settings; client body cannot override them.
  assert.deepEqual(hit.body.interface_setup.runtime_tools, {
    stay_quiet: true,
    end_call: true,
    call_time: false,
  });
  assert.equal(hit.body.interface_setup.video.input.camera, false);
  assert.equal(hit.body.expressiveness, undefined);
});

test("mint without custom header is 403 (CSRF gate)", async () => {
  const res = await fetch(`${base}/api/nuance-token`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: cookie.split(";")[0] },
    body: "{}",
  });
  assert.equal(res.status, 403);
});

test("only the admin username can sign in; no registration exists", async () => {
  let res = await fetch(`${base}/api/login`, {
    method: "POST",
    headers,
    body: JSON.stringify({ username: "someone-else", password: "correct-horse-battery" }),
  });
  assert.equal(res.status, 401);
  res = await fetch(`${base}/api/register`, {
    method: "POST",
    headers,
    body: JSON.stringify({ username: "new", password: "whatever-12345" }),
  });
  assert.equal(res.status, 404);
});

test("only one active session: a new sign-in revokes the previous one", async () => {
  const oldCookie = cookie.split(";")[0];
  const res = await fetch(`${base}/api/login`, {
    method: "POST",
    headers,
    body: JSON.stringify({ username: "hunter", password: "correct-horse-battery" }),
  });
  assert.equal(res.status, 200);
  cookie = res.headers.get("set-cookie");

  const stale = await fetch(`${base}/api/nuance-token`, {
    method: "POST",
    headers: { ...headers, Cookie: oldCookie },
    body: "{}",
  });
  assert.equal(stale.status, 401);

  const fresh = await fetch(`${base}/api/nuance-token`, {
    method: "POST",
    headers: { ...headers, Cookie: cookie.split(";")[0] },
    body: "{}",
  });
  assert.equal(fresh.status, 200);
});

test("page is served with camera disabled by policy", async () => {
  const res = await fetch(`${base}/`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get("permissions-policy"), /camera=\(\)/);
  assert.match(await res.text(), /Talk to Mira/);
});

test("unconfigured server fails closed (503, no upstream call)", async () => {
  const saved = process.env.ADMIN_PASSWORD;
  delete process.env.ADMIN_PASSWORD;
  try {
    const beforeHits = upstreamHits.length;
    const res = await fetch(`${base}/api/nuance-token`, {
      method: "POST",
      headers: { ...headers, Cookie: cookie.split(";")[0] },
      body: "{}",
    });
    assert.equal(res.status, 503);
    assert.equal(upstreamHits.length, beforeHits);
    const health = await (await fetch(`${base}/healthz`)).json();
    assert.equal(health.configured, false);
  } finally {
    process.env.ADMIN_PASSWORD = saved;
  }
});
