// Nuance voice app server: page + login + POST /api/nuance-token.
// Admin-only: exactly one admin account (ADMIN_USERNAME + ADMIN_PASSWORD),
// no registration, no other users, and only ONE active session at a time:
// a new sign-in revokes the previous session, sign-out revokes it too,
// and a server restart clears it. There is no default or backdoor login.
// Fail-closed: without ADMIN_PASSWORD, SESSION_SECRET and NUANCE_API_KEY
// in server env, login/minting return 503 and nothing can spend credits.
// The API key never leaves this server; the browser only gets a
// short-lived st_ session token, and only after login.
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { mintSession, NuanceError } from "./lib/mint-token.mjs";

const PORT = Number(process.env.PORT ?? 3000);
const ADMIN_USERNAME = process.env.ADMIN_USERNAME?.trim() || "hunter";
const APP_USER_ID = "admin";
const SYSTEM_PROMPT =
  process.env.NUANCE_SYSTEM_PROMPT?.trim() ||
  "You are Mira, a friendly assistant. Keep answers to a sentence or two.";
const PERSONA_ID = process.env.NUANCE_PERSONA_ID?.trim() || undefined;
// Optional, server-side only: 0 (calm) to 2 (expressive). Unset = Nuance
// default (1). A set-but-invalid value fails closed instead of minting.
const EXPRESSIVENESS_RAW = process.env.NUANCE_EXPRESSIVENESS?.trim();
const EXPRESSIVENESS =
  EXPRESSIVENESS_RAW === undefined || EXPRESSIVENESS_RAW === ""
    ? undefined
    : Number(EXPRESSIVENESS_RAW);
const EXPRESSIVENESS_OK =
  EXPRESSIVENESS === undefined ||
  (Number.isFinite(EXPRESSIVENESS) && EXPRESSIVENESS >= 0 && EXPRESSIVENESS <= 2);
// Persona's own tools, fixed server-side: may stay quiet and may hang up
// after its goodbye (stops the $0.10/min meter); no call-time tool.
const RUNTIME_TOOLS = { stay_quiet: true, end_call: true, call_time: false };
const MAX_MINTS_PER_HOUR = positiveInt(process.env.MAX_MINTS_PER_HOUR, 6);
const MAX_MINTS_PER_DAY = positiveInt(process.env.MAX_MINTS_PER_DAY, 20);
const SESSION_MAX_AGE_SECONDS = 4 * 60 * 60;
let activeSessionId = null; // the one and only active admin session

function positiveInt(raw, fallback) {
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 && n <= 10_000 ? n : fallback;
}

function config() {
  const password = process.env.ADMIN_PASSWORD ?? "";
  const secret = process.env.SESSION_SECRET ?? "";
  const apiKey = process.env.NUANCE_API_KEY?.trim() ?? "";
  return {
    passwordOk: password.length >= 12,
    secretOk: secret.length >= 32,
    apiKeyOk: apiKey.length > 0,
    password,
    secret,
  };
}

// --- signed session cookie -------------------------------------------------
function sign(payload, secret) {
  return createHmac("sha256", secret).update(payload).digest("base64url");
}

function makeSessionCookie(secret, secure) {
  activeSessionId = randomUUID(); // revokes any previous session
  const payload = Buffer.from(
    JSON.stringify({
      uid: APP_USER_ID,
      jti: activeSessionId,
      exp: Date.now() + SESSION_MAX_AGE_SECONDS * 1000,
    }),
  ).toString("base64url");
  const value = `${payload}.${sign(payload, secret)}`;
  return (
    `session=${value}; Path=/; HttpOnly; SameSite=Strict; ` +
    `Max-Age=${SESSION_MAX_AGE_SECONDS}${secure ? "; Secure" : ""}`
  );
}

function sessionUserId(request, secret) {
  const cookie = request.headers.cookie ?? "";
  const match = /(?:^|;\s*)session=([^;]+)/.exec(cookie);
  if (!match) return null;
  const [payload, signature] = match[1].split(".");
  if (!payload || !signature) return null;
  const expected = sign(payload, secret);
  const a = Buffer.from(signature);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (
      data.uid !== APP_USER_ID ||
      !activeSessionId ||
      data.jti !== activeSessionId ||
      typeof data.exp !== "number" ||
      data.exp < Date.now()
    ) {
      return null;
    }
    return data.uid;
  } catch {
    return null;
  }
}

function secretMatches(candidate, expected) {
  const a = createHmac("sha256", "cmp").update(String(candidate ?? "")).digest();
  const b = createHmac("sha256", "cmp").update(expected).digest();
  return timingSafeEqual(a, b);
}

// --- rate limits (in-memory; run a single instance) ------------------------
const loginAttempts = new Map(); // ip -> timestamps
const mintLog = []; // timestamps of successful+attempted mints
let mintInFlight = false;

function prune(list, windowMs, now) {
  while (list.length && list[0] <= now - windowMs) list.shift();
}

function loginAllowed(ip) {
  const now = Date.now();
  const list = loginAttempts.get(ip) ?? [];
  prune(list, 15 * 60 * 1000, now);
  loginAttempts.set(ip, list);
  return list.length < 5;
}

function recordLoginFailure(ip) {
  const list = loginAttempts.get(ip) ?? [];
  list.push(Date.now());
  loginAttempts.set(ip, list);
}

/** Spend gate: hourly + daily mint caps, one mint at a time. */
function authorizeMint() {
  const now = Date.now();
  prune(mintLog, 24 * 60 * 60 * 1000, now);
  const lastHour = mintLog.filter((t) => t > now - 60 * 60 * 1000).length;
  if (mintInFlight) return { ok: false, reason: "mint_in_flight", retryAfterSeconds: 5 };
  if (lastHour >= MAX_MINTS_PER_HOUR) return { ok: false, reason: "hourly_cap", retryAfterSeconds: 3600 };
  if (mintLog.length >= MAX_MINTS_PER_DAY) return { ok: false, reason: "daily_cap", retryAfterSeconds: 3600 };
  return { ok: true };
}

// --- http helpers ----------------------------------------------------------
function sendJson(response, status, body, extraHeaders = {}) {
  response.writeHead(status, {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    ...extraHeaders,
  });
  response.end(JSON.stringify(body));
}

async function readJsonBody(request, maxBytes = 4096) {
  const chunks = [];
  let total = 0;
  for await (const chunk of request) {
    total += chunk.length;
    if (total > maxBytes) throw new Error("body_too_large");
    chunks.push(chunk);
  }
  if (total === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function sameOrigin(request) {
  const origin = request.headers.origin;
  if (!origin) return true; // SameSite=Strict cookie + custom header still apply
  try {
    return new URL(origin).host === request.headers.host;
  } catch {
    return false;
  }
}

function isSecure(request) {
  return (
    request.headers["x-forwarded-proto"] === "https" ||
    Boolean(request.socket.encrypted)
  );
}

const FILES = {
  "/": ["public/index.html", "text/html; charset=utf-8"],
  "/page.js": ["public/page.js", "text/javascript; charset=utf-8"],
};

export function createAppServer() {
  return createServer(async (request, response) => {
    const url = new URL(request.url ?? "/", "http://localhost");
    const cfg = config();
    const configured =
      cfg.passwordOk && cfg.secretOk && cfg.apiKeyOk && EXPRESSIVENESS_OK;

    try {
      if (request.method === "GET" && url.pathname === "/healthz") {
        return sendJson(response, 200, {
          ok: true,
          configured,
          missing: [
            ...(cfg.passwordOk ? [] : ["ADMIN_PASSWORD (12+ chars)"]),
            ...(cfg.secretOk ? [] : ["SESSION_SECRET (32+ chars)"]),
            ...(cfg.apiKeyOk ? [] : ["NUANCE_API_KEY"]),
            ...(EXPRESSIVENESS_OK ? [] : ["NUANCE_EXPRESSIVENESS (0-2)"]),
          ],
        });
      }

      if (request.method === "POST" && url.pathname === "/api/login") {
        if (!configured) return sendJson(response, 503, { error: "not_configured" });
        if (!sameOrigin(request) || request.headers["x-requested-with"] !== "fetch") {
          return sendJson(response, 403, { error: "forbidden" });
        }
        const ip = request.socket.remoteAddress ?? "unknown";
        if (!loginAllowed(ip)) {
          return sendJson(response, 429, { error: "too_many_attempts" }, { "Retry-After": "900" });
        }
        const body = await readJsonBody(request).catch(() => null);
        const usernameOk = secretMatches(body?.username, ADMIN_USERNAME);
        const passwordOk = secretMatches(body?.password, cfg.password);
        if (!body || !usernameOk || !passwordOk) {
          recordLoginFailure(ip);
          return sendJson(response, 401, { error: "invalid_credentials" });
        }
        return sendJson(response, 200, { ok: true }, {
          "Set-Cookie": makeSessionCookie(cfg.secret, isSecure(request)),
        });
      }

      if (request.method === "POST" && url.pathname === "/api/logout") {
        if (sessionUserId(request, cfg.secret)) activeSessionId = null;
        return sendJson(response, 200, { ok: true }, {
          "Set-Cookie": "session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0",
        });
      }

      if (request.method === "POST" && url.pathname === "/api/nuance-token") {
        if (!configured) return sendJson(response, 503, { error: "not_configured" });
        if (!sameOrigin(request) || request.headers["x-requested-with"] !== "fetch") {
          return sendJson(response, 403, { error: "forbidden" });
        }
        const userId = sessionUserId(request, cfg.secret);
        if (!userId) return sendJson(response, 401, { error: "sign_in_required" });

        // Client input is never trusted for identity, prompt, or persona:
        // drain and ignore any body.
        await readJsonBody(request).catch(() => ({}));

        const gate = authorizeMint();
        if (!gate.ok) {
          return sendJson(
            response,
            429,
            { error: gate.reason },
            { "Retry-After": String(gate.retryAfterSeconds) },
          );
        }

        mintInFlight = true;
        mintLog.push(Date.now());
        try {
          const { token, expiresAt, warnings } = await mintSession({
            endUserId: userId,
            systemPrompt: SYSTEM_PROMPT,
            personaId: PERSONA_ID,
            expressiveness: EXPRESSIVENESS,
            runtimeTools: RUNTIME_TOOLS,
            cameraEnabled: false,
            authorizeEndUser: async (id) => id === APP_USER_ID,
          });
          if (warnings.length) console.warn("nuance warnings:", warnings);
          return sendJson(response, 200, { token, expiresAt });
        } catch (error) {
          if (error instanceof NuanceError) {
            console.error(
              "mint failed:",
              error.code,
              error.upstreamCode ?? "",
              error.requestId ?? "",
              error.status,
            );
            const status = error.status === 429 ? 429 : 502;
            return sendJson(
              response,
              status,
              { error: "could_not_start" },
              error.retryAfterSeconds
                ? { "Retry-After": String(error.retryAfterSeconds) }
                : {},
            );
          }
          throw error;
        } finally {
          mintInFlight = false;
        }
      }

      const file = FILES[url.pathname];
      if (request.method === "GET" && file) {
        const body = await readFile(new URL(file[0], import.meta.url));
        response.writeHead(200, {
          "Content-Type": file[1],
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "X-Frame-Options": "DENY",
          "Referrer-Policy": "no-referrer",
          "Permissions-Policy": "microphone=(self), camera=()",
        });
        return response.end(body);
      }

      return sendJson(response, 404, { error: "not_found" });
    } catch (error) {
      console.error("request failed:", error?.message ?? error);
      if (!response.headersSent) sendJson(response, 500, { error: "server_error" });
      else response.end();
    }
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  createAppServer().listen(PORT, () => {
    const cfg = config();
    console.log(
      `nuance app on :${PORT} configured=${cfg.passwordOk && cfg.secretOk && cfg.apiKeyOk && EXPRESSIVENESS_OK}`,
    );
  });
}
