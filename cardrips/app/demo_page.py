"""Phone-friendly demo page served at /. Play money only, clearly labeled."""

DEMO_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CardRips Demo</title>
<style>
  body{font-family:system-ui,sans-serif;margin:0;background:#111827;color:#f9fafb}
  main{max-width:520px;margin:0 auto;padding:20px}
  .badge{display:inline-block;background:#f59e0b;color:#111827;font-weight:700;
    padding:4px 10px;border-radius:999px;font-size:13px}
  .card{background:#1f2937;border-radius:16px;padding:18px;margin:14px 0}
  button{background:#22c55e;color:#052e16;border:0;border-radius:12px;
    padding:16px 20px;font-size:18px;font-weight:700;width:100%;margin:8px 0}
  button.secondary{background:#374151;color:#f9fafb}
  button:disabled{opacity:.5}
  .big{font-size:28px;font-weight:800}
  .muted{color:#9ca3af;font-size:14px}
  .err{color:#f87171}
</style></head><body><main>
  <span class="badge">DEMO — PLAY MONEY — $0 REAL</span>
  <h1>CardRips</h1>
  <p class="muted">Rip a demo pack, see the card land in your 3-day vault,
  sell it back at demo FMV or request shipping. No real cards, no real money.</p>

  <div class="card">
    <div class="muted">Demo balance</div>
    <div class="big" id="balance">—</div>
    <div class="muted" id="status">Tap below to sign in as the demo user.</div>
    <button id="login">Sign in to demo ($100 play money)</button>
  </div>

  <div class="card" id="packCard" hidden>
    <div class="big" id="packName">Demo Pack</div>
    <div class="muted" id="packInfo"></div>
    <button id="rip">Rip pack — $25 demo</button>
    <div id="result"></div>
  </div>

  <div class="card" id="vaultCard" hidden>
    <h2>Your vault</h2>
    <div id="vault"></div>
  </div>
  <p class="muted">API docs: <a href="/docs" style="color:#93c5fd">/docs</a> ·
  Health: <a href="/health" style="color:#93c5fd">/health</a></p>
<script>
let token = null, packId = null;
const $ = id => document.getElementById(id);
const money = c => "$" + (c/100).toFixed(2);
async function api(path, opts={}) {
  const r = await fetch(path, {...opts, headers: {
    "Content-Type": "application/json",
    ...(token ? {Authorization: "Bearer " + token} : {}), ...(opts.headers||{})}});
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.detail || ("HTTP " + r.status));
  return data;
}
async function refresh() {
  const b = await api("/cash/balance");
  $("balance").textContent = money(b.balance_cents) + " demo";
  const packs = await api("/packs");
  if (packs.length) {
    packId = packs[0].id;
    $("packName").textContent = packs[0].name;
    $("packInfo").textContent = money(packs[0].price_cents) +
      " demo · " + packs[0].available_count + " cards in pool";
    $("packCard").hidden = false;
  }
  const vault = await api("/vault");
  $("vaultCard").hidden = vault.length === 0;
  $("vault").innerHTML = vault.map(v =>
    `<div class="card"><b>${v.card.name}</b> ${v.card.grade}<br>
     <span class="muted">FMV ${money(v.card.fmv_cents)} demo · ${v.status}` +
     (v.status === "vaulted" ? ` · auto-sells ${new Date(v.vault_expires_at).toLocaleString()}` : "") +
     `</span>` +
     (v.status === "vaulted"
       ? `<button class="secondary" onclick="sellBack('${v.ownership_id}')">Sell back at FMV</button>` : "") +
     `</div>`).join("");
}
window.sellBack = async id => {
  try {
    const r = await api(`/vault/${id}/sell-back`, {method: "POST"});
    $("status").textContent = "Sold back for " + money(r.buyback_cents) + " demo credit.";
    await refresh();
  } catch (e) { $("status").innerHTML = '<span class="err">' + e.message + "</span>"; }
};
$("login").onclick = async () => {
  try {
    const r = await api("/auth/login", {method: "POST", body: JSON.stringify(
      {email: "demo@cardrips.local", password: "demo-password-change-me"})});
    token = r.access_token;
    $("login").hidden = true;
    $("status").textContent = "Signed in as demo user.";
    await refresh();
  } catch (e) { $("status").innerHTML = '<span class="err">' + e.message + "</span>"; }
};
$("rip").onclick = async () => {
  $("rip").disabled = true;
  try {
    await api("/reveal/commitment");
    const r = await api("/reveal/rip", {method: "POST", body: JSON.stringify({
      pack_id: packId, client_seed: "phone-demo",
      idempotency_key: crypto.randomUUID()})});
    $("result").innerHTML = `<div class="card"><div class="muted">You ripped</div>
      <div class="big">${r.card.name}</div>
      <div>${r.card.grade} · FMV ${money(r.card.fmv_cents)} demo</div>
      <div class="muted">In your vault until ${new Date(r.vault_expires_at).toLocaleString()},
      then it auto-sells back unless you sell or ship it first.</div></div>`;
    await refresh();
  } catch (e) { $("result").innerHTML = '<p class="err">' + e.message + "</p>"; }
  $("rip").disabled = false;
};
</script></main></body></html>
"""
