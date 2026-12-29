// Server-only Nuance Live session-token minter (plain-JS port of
// ../mint-token.ts, which is the canonical typed version).
// No automatic retry: minting counts against the hourly start limit.
// Mint only at Start tap: token must start a conversation within 60s.

const DEFAULT_API_URL = "https://api.nuancelabs.ai";
const MAX_USER_ID_LENGTH = 128;
const MAX_PROMPT_CHARACTERS = 20_000;
const MAX_RESPONSE_BYTES = 32_768;
const MAX_TOKEN_LENGTH = 8_192;
const MAX_WARNINGS = 32;
const REQUEST_TIMEOUT_MS = 10_000;
const AUTHORIZE_TIMEOUT_MS = 5_000;

export class NuanceError extends Error {
  constructor(message, code, status = 500, extra = {}) {
    super(message);
    this.name = "NuanceError";
    this.code = code;
    this.status = status;
    this.upstreamCode = extra.upstreamCode;
    this.retryAfterSeconds = extra.retryAfterSeconds;
    this.requestId = extra.requestId;
  }
}

function getApiUrl() {
  const raw = process.env.NUANCE_API_URL ?? DEFAULT_API_URL;
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new NuanceError("Invalid Nuance API URL", "INVALID_CONFIGURATION");
  }
  const isLocalhost = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLocalhost)) {
    throw new NuanceError("Nuance API must use HTTPS", "INVALID_CONFIGURATION");
  }
  if (
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (url.pathname !== "/" && url.pathname !== "")
  ) {
    throw new NuanceError("Invalid Nuance API URL configuration", "INVALID_CONFIGURATION");
  }
  return url.origin;
}

function getApiKey() {
  const apiKey = process.env.NUANCE_API_KEY?.trim();
  if (!apiKey || apiKey.length > 512 || /[\s\x00-\x1f\x7f]/.test(apiKey)) {
    throw new NuanceError("Nuance API credentials are not configured", "INVALID_CONFIGURATION");
  }
  return apiKey;
}

function validateInput(endUserId, systemPrompt) {
  if (
    typeof endUserId !== "string" ||
    endUserId !== endUserId.trim() ||
    !endUserId ||
    endUserId.length > MAX_USER_ID_LENGTH ||
    !/^[A-Za-z0-9._:|-]+$/.test(endUserId)
  ) {
    throw new NuanceError("Invalid end-user identity", "INVALID_USER_ID", 400);
  }
  if (typeof systemPrompt !== "string" || !systemPrompt.trim()) {
    throw new NuanceError("Invalid system prompt", "INVALID_SYSTEM_PROMPT", 400);
  }
  const prompt = systemPrompt.trim();
  if ([...prompt].length > MAX_PROMPT_CHARACTERS) {
    throw new NuanceError("System prompt exceeds 20,000 characters", "INVALID_SYSTEM_PROMPT", 400);
  }
  return { userId: endUserId, prompt };
}

function resolvePersonaId(personaId) {
  if (personaId === undefined || personaId === null || personaId === "") return undefined;
  if (typeof personaId !== "string" || !/^[a-z0-9_-]{1,64}$/.test(personaId)) {
    throw new NuanceError("Invalid persona_id", "INVALID_PERSONALITY", 400);
  }
  return personaId;
}

// Documented session settings (docs.nuancelabs.ai/reference/session-settings):
// expressiveness 0 (calm) to 2 (expressive), default 1; runtime_tools are the
// persona's own tools, each true/false. Validated locally, allowlisted keys
// only, so a typo fails here instead of being dropped upstream with a warning.
const RUNTIME_TOOL_KEYS = ["stay_quiet", "end_call", "call_time"];

function resolveExpressiveness(value) {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 2) {
    throw new NuanceError("Invalid expressiveness", "INVALID_EXPRESSIVENESS", 400);
  }
  return value;
}

function resolveRuntimeTools(value) {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "object" || Array.isArray(value)) {
    throw new NuanceError("Invalid runtime_tools", "INVALID_RUNTIME_TOOLS", 400);
  }
  const out = {};
  for (const [key, toolValue] of Object.entries(value)) {
    if (!RUNTIME_TOOL_KEYS.includes(key)) {
      throw new NuanceError(`Unsupported runtime tool: ${key}`, "INVALID_RUNTIME_TOOLS", 400);
    }
    if (toolValue === undefined || toolValue === null) continue;
    if (typeof toolValue !== "boolean") {
      throw new NuanceError("Invalid runtime_tools", "INVALID_RUNTIME_TOOLS", 400);
    }
    out[key] = toolValue;
  }
  return Object.keys(out).length ? out : undefined;
}

function resolveCameraEnabled(value) {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "boolean") {
    throw new NuanceError("Invalid camera setting", "INVALID_INTERFACE_SETUP", 400);
  }
  return value;
}

async function readLimited(response) {
  const reader = response.body?.getReader();
  if (!reader) throw new NuanceError("Empty Nuance response", "EMPTY_RESPONSE", 502);
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_RESPONSE_BYTES) {
        await reader.cancel().catch(() => undefined);
        throw new NuanceError("Nuance response exceeds size limit", "RESPONSE_TOO_LARGE", 502);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new NuanceError("Nuance returned invalid UTF-8", "INVALID_RESPONSE", 502);
  }
}

const SAFE_CODE = /^[a-z0-9_]{1,64}$/;
const SAFE_REQUEST_ID = /^[A-Za-z0-9_-]{1,128}$/;

function parseUpstreamError(raw, status) {
  let upstreamCode;
  let retryAfterSeconds;
  let requestId;
  try {
    const data = JSON.parse(raw);
    if (data && typeof data === "object") {
      const nested =
        data.error && typeof data.error === "object" ? data.error : undefined;
      const code = data.code ?? nested?.code;
      if (typeof code === "string" && SAFE_CODE.test(code)) upstreamCode = code;
      const retry = data.retry_after_seconds ?? nested?.retry_after_seconds;
      if (typeof retry === "number" && Number.isFinite(retry) && retry >= 0 && retry <= 86_400) {
        retryAfterSeconds = Math.ceil(retry);
      }
      if (typeof data.request_id === "string" && SAFE_REQUEST_ID.test(data.request_id)) {
        requestId = data.request_id;
      }
    }
  } catch {
    // Non-JSON upstream error: status alone is authoritative.
  }
  return new NuanceError("Nuance session creation failed", "UPSTREAM_FAILURE", status, {
    upstreamCode,
    retryAfterSeconds,
    requestId,
  });
}

async function authorize(authorizeEndUser, userId) {
  if (typeof authorizeEndUser !== "function") {
    throw new NuanceError("User authorization is required", "AUTHORIZATION_REQUIRED", 500);
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), AUTHORIZE_TIMEOUT_MS);
  try {
    const authorized = await Promise.race([
      authorizeEndUser(userId, controller.signal),
      new Promise((_resolve, reject) => {
        controller.signal.addEventListener(
          "abort",
          () =>
            reject(
              new NuanceError("User authorization timed out", "AUTHORIZATION_TIMEOUT", 503),
            ),
          { once: true },
        );
      }),
    ]);
    if (authorized !== true) {
      throw new NuanceError("User is not authorized", "UNAUTHORIZED", 403);
    }
  } catch (error) {
    if (error instanceof NuanceError) throw error;
    throw new NuanceError("Unable to verify user authorization", "AUTHORIZATION_UNAVAILABLE", 503);
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * @param {{endUserId: string, systemPrompt: string, personaId?: string,
 *          expressiveness?: number, runtimeTools?: object, cameraEnabled?: boolean,
 *          authorizeEndUser: (userId: string, signal: AbortSignal) => Promise<boolean>}} options
 * @returns {Promise<{token: string, expiresAt?: string, warnings: unknown[]}>}
 */
export async function mintSession(options) {
  const { userId, prompt } = validateInput(options.endUserId, options.systemPrompt);
  const personaId = resolvePersonaId(options.personaId);
  const expressiveness = resolveExpressiveness(options.expressiveness);
  const runtimeTools = resolveRuntimeTools(options.runtimeTools);
  const cameraEnabled = resolveCameraEnabled(options.cameraEnabled);
  const interfaceSetup = {
    ...(runtimeTools ? { runtime_tools: runtimeTools } : {}),
    ...(cameraEnabled !== undefined
      ? { video: { input: { camera: cameraEnabled } } }
      : {}),
  };
  const apiUrl = getApiUrl();
  const apiKey = getApiKey();

  await authorize(options.authorizeEndUser, userId);

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const response = await fetch(`${apiUrl}/session-tokens`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({
        end_user_id: userId,
        personality: {
          ...(personaId ? { persona_id: personaId } : {}),
          system_prompt: prompt,
        },
        ...(expressiveness !== undefined ? { expressiveness } : {}),
        ...(Object.keys(interfaceSetup).length
          ? { interface_setup: interfaceSetup }
          : {}),
      }),
      signal: controller.signal,
      redirect: "error",
      cache: "no-store",
    });

    if (!response.ok) {
      let raw = "";
      try {
        raw = await readLimited(response);
      } catch (error) {
        if (controller.signal.aborted) throw error;
      }
      throw parseUpstreamError(raw, response.status);
    }

    const mediaType = (response.headers.get("content-type") ?? "")
      .split(";", 1)[0]
      .trim()
      .toLowerCase();
    if (mediaType !== "application/json" && !mediaType.endsWith("+json")) {
      await response.body?.cancel().catch(() => undefined);
      throw new NuanceError("Unexpected Nuance response format", "INVALID_RESPONSE", 502);
    }

    const raw = await readLimited(response);
    let data;
    try {
      data = JSON.parse(raw);
    } catch {
      throw new NuanceError("Nuance returned invalid JSON", "INVALID_RESPONSE", 502);
    }
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new NuanceError("Nuance response is missing its token", "MISSING_TOKEN", 502);
    }
    const token = data.token;
    if (
      typeof token !== "string" ||
      token.length > MAX_TOKEN_LENGTH ||
      !/^st_[A-Za-z0-9._-]+$/.test(token)
    ) {
      throw new NuanceError("Nuance returned an invalid session token", "INVALID_TOKEN", 502);
    }
    const warnings = Array.isArray(data.warnings) ? data.warnings.slice(0, MAX_WARNINGS) : [];
    const expiresAt =
      typeof data.expires_at === "string" &&
      data.expires_at.length <= 64 &&
      !Number.isNaN(Date.parse(data.expires_at))
        ? data.expires_at
        : undefined;
    return { token, expiresAt, warnings };
  } catch (error) {
    if (error instanceof NuanceError) throw error;
    if (controller.signal.aborted) {
      throw new NuanceError("Nuance request timed out", "UPSTREAM_TIMEOUT", 504);
    }
    throw new NuanceError("Unable to communicate with Nuance", "UPSTREAM_UNAVAILABLE", 502);
  } finally {
    clearTimeout(timeout);
  }
}
