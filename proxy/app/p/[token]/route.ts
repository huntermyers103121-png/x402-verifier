import { timingSafeEqual } from "node:crypto";

// Private (unlisted) pay page. The link token lives only in the
// PAY_PAGE_TOKEN environment variable on Render -- never in this
// public repo. Without the exact token, or if the env var is unset,
// this route is a plain 404. The page itself contains no secrets:
// it shows a public receiving wallet and hands payment confirmation
// to the payer's own wallet.
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const PAGE_HTML = "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Pay Hunter \u2014 USDC on Base</title>\n<meta name=\"robots\" content=\"noindex,nofollow,noarchive\">\n<meta name=\"referrer\" content=\"no-referrer\">\n<meta name=\"description\" content=\"Send USDC on Base to Hunter's wallet, or pay LedgerProof $0.50 per verification call via x402.\">\n<style>\n*{box-sizing:border-box}body{font-family:-apple-system,system-ui,sans-serif;margin:0;padding:24px 18px 40px;background:#0b0f14;color:#e8eef4}\nmain{max-width:520px;margin:0 auto}h1{font-size:30px;margin:8px 0 4px}h2{font-size:18px;margin:28px 0 8px}\n.sub{color:#b9c6d2;line-height:1.5;margin:0 0 18px}.card{background:#121a23;border:1px solid #243140;border-radius:16px;padding:18px;margin-top:14px}\n.addr{word-break:break-all;font-family:ui-monospace,Menlo,monospace;font-size:16px;line-height:1.5;color:#9fd3ff}\nbutton,.btn{display:block;width:100%;padding:16px;font-size:17px;font-weight:700;border:0;border-radius:14px;background:#2f7cf6;color:#fff;text-align:center;text-decoration:none;cursor:pointer;margin-top:12px}\nbutton.secondary{background:#1d2936;color:#e8eef4;border:1px solid #2c3d50}\n.presets{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-top:12px}\n.presets button{margin:0;padding:13px 4px;font-size:16px;background:#1d2936;border:1px solid #2c3d50;color:#e8eef4}\n.presets button.on{background:#2f7cf6;border-color:#2f7cf6;color:#fff}\ninput{width:100%;padding:15px;font-size:18px;border-radius:14px;border:1px solid #2c3d50;background:#0b0f14;color:#e8eef4;margin-top:12px}\n.qr{display:block;width:230px;max-width:80%;margin:14px auto 6px;border-radius:12px;background:#fff}\nsmall,.note{color:#93a3b3;line-height:1.55}.warn{color:#ffd27d;line-height:1.55}\na{color:#9fd3ff;word-break:break-all}code{word-break:break-all;color:#9fd3ff}\n#copied{color:#7ee2a0;min-height:20px;text-align:center;margin-top:8px}\n</style></head><body><main>\n<h1>Pay Hunter</h1>\n<p class=\"sub\">USDC on <b>Base</b> (mainnet). Pick an amount, open it in your wallet, and confirm there \u2014 this page never asks for keys, passwords, or signatures.</p>\n\n<div class=\"card\">\n<div class=\"addr\" id=\"addr\">0xFc005cd87526Cf0EB058F64eCB4E8c37E7c10e55</div>\n<button class=\"secondary\" id=\"copy\">Copy address</button>\n<div id=\"copied\"></div>\n<div class=\"presets\">\n<button data-amt=\"0.50\">$0.50</button><button data-amt=\"5\">$5</button>\n<button data-amt=\"25\">$25</button><button data-amt=\"100\">$100</button>\n</div>\n<input id=\"amt\" inputmode=\"decimal\" placeholder=\"Or type an amount in USDC, e.g. 10.00\">\n<a class=\"btn\" id=\"open\" href=\"#\">Open in wallet</a>\n<p class=\"note\" id=\"summary\"></p>\n<p class=\"note\">If your wallet doesn't open, copy the address above and send <b>USDC on the Base network</b> manually.</p>\n</div>\n\n<div class=\"card\">\n<h2 style=\"margin-top:0\">Scan to pay</h2>\n<img class=\"qr\" alt=\"QR code for Hunter's Base wallet address\" src=\"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAXIAAAFyAQMAAADS6sNKAAAABlBMVEULDxT///+SNTgHAAACC0lEQVR42u1bSW7EMAwTmgf4Sfn6PMkPCOCJtVjy9DSnlgF9SOtYpxCiSMkj46v1EsYznvH/Kb6Lr/N+cf855muR+6H/HSPO5/ZHvluM/9v4ie9hWN/4XlLw1QPF99TzTnxR8VVUFV8HdOb0qcD3bUt8ofHVNUFuY1Ez8X1S/oq0Kzg7+Zn4PqL+9rmd+WtJvNBn/YXGd+lnq7W/H9TPyPiWpfzsStq3cmx+it8Tkp9fd9U1fjbr25yuLUTlFvEF5+eE0ZSWPbo3Plh/kfnZvFCL/pW9CyVdDogvZP6GYN4bVlF/vfHRyM+Y+Rs0vDc50vW69WX+wvLz1rpy65tyi/ii62dLXS+zVVBpO8uzm/wM7I9kFeFWkzi7W/RHyPrK/W8infpZoslBf4Srr2RZX3PCBmiU3izRxBez/trVjUjiUn/PMkRi/qLys4+OLFevoOvlesu4kN8T0h/ZMlRHnRqdRXORn1HrbwjmxdQBbcz8B/0vtH4ekbBlnFQmhby/Aa6frVel/Y22+LnFdZ2V3cQXVD9nrr5ka3eMvTFNfCH1la/u1jezNi/Jsn+F7I9cUI3t6tW+Zf8Zl58/7k966c1T01zEF7f+Sibs8sQ5OhKh/30Avj3HDVGOPy5REl/o/L2qXSrGKY0xvydw/R3bEGk1Png/9iH6+aMSj3pTh/oZ3//y9++MZzxU/BtpgZ8k03NaZwAAAABJRU5ErkJggg==\">\n<p class=\"note\" style=\"text-align:center\">Scan inside your wallet app. It fills in the recipient on Base \u2014 you choose the amount and confirm in your wallet.</p>\n</div>\n\n<div class=\"card\">\n<h2 style=\"margin-top:0\">For AI agents: LedgerProof</h2>\n<p class=\"sub\">Ledger verification, <b>$0.50 USDC per call</b> on Base via x402 \u2014 same receiving wallet, no API keys. Unpaid calls return HTTP 402 with the payment terms.</p>\n<p><a href=\"https://ledgerproof-proxy.onrender.com/api/verify-ledger\">https://ledgerproof-proxy.onrender.com/api/verify-ledger</a></p>\n<p class=\"note\">Discovery: <a href=\"https://ledgerproof-proxy.onrender.com/.well-known/x402\">/.well-known/x402</a> \u00b7 Docs: <a href=\"https://ledgerproof-proxy.onrender.com/openapi.json\">/openapi.json</a></p>\n</div>\n\n<p class=\"warn\">Check before sending: network <b>Base</b>, token <b>USDC</b> (<code>0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913</code>), recipient starts <b>0xFc00</b> and ends <b>10e55</b>. Crypto sends are final and can't be reversed or refunded from this page. A direct send is just a payment to the wallet \u2014 to buy a LedgerProof verification call, use the x402 endpoint above.</p>\n</main>\n<script>\nconst ADDR=\"0xFc005cd87526Cf0EB058F64eCB4E8c37E7c10e55\",USDC=\"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913\";\nconst amtEl=document.getElementById(\"amt\"),openEl=document.getElementById(\"open\"),sumEl=document.getElementById(\"summary\");\nlet amount=\"0.50\";\nfunction atomic(a){const m=/^(\\d+)(?:\\.(\\d{1,6}))?$/.exec(a.trim());if(!m)return null;\n return (BigInt(m[1])*1000000n+BigInt((m[2]||\"\").padEnd(6,\"0\"))).toString();}\nfunction render(){const at=atomic(amount);\n document.querySelectorAll(\".presets button\").forEach(b=>b.classList.toggle(\"on\",b.dataset.amt===amount));\n if(!at||at===\"0\"){openEl.removeAttribute(\"href\");openEl.style.opacity=\".45\";\n  sumEl.textContent=\"Enter an amount above 0 (up to 6 decimal places).\";return;}\n openEl.style.opacity=\"1\";\n openEl.href=\"ethereum:\"+USDC+\"@8453/transfer?address=\"+ADDR+\"&uint256=\"+at;\n sumEl.textContent=\"Opens your wallet to send \"+amount+\" USDC on Base to \"+ADDR.slice(0,6)+\"\u2026\"+ADDR.slice(-4)+\". You confirm in your wallet.\";}\ndocument.querySelectorAll(\".presets button\").forEach(b=>b.onclick=()=>{amount=b.dataset.amt;amtEl.value=\"\";render();});\namtEl.oninput=()=>{amount=amtEl.value;render();};\ndocument.getElementById(\"copy\").onclick=async()=>{const el=document.getElementById(\"copied\");\n try{await navigator.clipboard.writeText(ADDR);el.textContent=\"Address copied.\";}\n catch(e){const r=document.createRange();r.selectNode(document.getElementById(\"addr\"));\n  const s=getSelection();s.removeAllRanges();s.addRange(r);el.textContent=\"Address selected \u2014 copy it.\";}};\nrender();\n</script></body></html>\n";

function tokenMatches(given: string, expected: string): boolean {
  const a = Buffer.from(given);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function GET(
  _request: Request,
  context: { params: Promise<{ token: string }> },
) {
  const expected = process.env.PAY_PAGE_TOKEN ?? "";
  const { token } = await context.params;
  if (!expected || !tokenMatches(token, expected)) {
    return new Response("Not found", {
      status: 404,
      headers: { "Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow" },
    });
  }
  return new Response(PAGE_HTML, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow, noarchive",
      "Referrer-Policy": "no-referrer",
    },
  });
}
