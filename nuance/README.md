# Nuance voice app

Standalone, fail-closed. No existing app of Hunter's has user sign-in
(the LedgerProof proxy is a money service and was deliberately not used),
so this is its own tiny app: login page + `POST /api/nuance-token` +
Nuance JS SDK page, camera off, microphone only.

## Gates

- Without `ADMIN_PASSWORD` (12+ chars), `SESSION_SECRET` (32+ chars) and
  `NUANCE_API_KEY` in server env, login/mint return 503. Nothing can spend.
- Admin only: one account (`ADMIN_USERNAME`, default `hunter`, +
  `ADMIN_PASSWORD`), no registration and no other users, no default or
  backdoor login. Only one active session at a time: a new sign-in revokes
  the previous one, sign-out revokes it, a restart clears it. Sessions last
  4 hours. Signed HttpOnly SameSite=Strict cookie, 5 failed attempts /
  15 min / IP.
- Mint: login required, same-origin + custom header (CSRF), client body
  ignored (identity/prompt/persona are server-side only), max
  `MAX_MINTS_PER_HOUR` (default 6) and `MAX_MINTS_PER_DAY` (default 20),
  one mint at a time. In-memory caps: run a single instance.
- A started conversation costs $0.10/min (60 min max). A token that never
  starts a conversation costs nothing, but minting counts against the
  hourly start limit, so the page mints only on Start tap. No retries.
- Session settings are fixed server-side at mint time: runtime tools
  `stay_quiet: true`, `end_call: true` (Mira may hang up after her goodbye,
  stopping the meter), `call_time: false`, and camera input off
  (`interface_setup.video.input.camera: false`) on top of the page's
  camera-disabled SDK/policy. Optional `NUANCE_EXPRESSIVENESS` (0–2,
  default Nuance's 1); a set-but-invalid value fails closed (503).

## Run locally

```sh
NUANCE_API_KEY=nk_... ADMIN_PASSWORD=... SESSION_SECRET=... node server.mjs
# open http://localhost:3000
```

## Test (mocked Nuance, no key, no spend)

```sh
node --test test/server.test.mjs
```

## Deploy (Render)

`render.yaml` is a blueprint: free plan, single instance, secrets entered
in Render (`sync: false`), `SESSION_SECRET` auto-generated. Free instances
sleep when idle; the page load wakes it before Start is tapped.
