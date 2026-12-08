/**
 * Evil Twin WIPS — cloud relay.
 * POST /api/push   (X-API-Key header)   -> store the latest snapshot in KV
 * GET  /api/snapshot                     -> public, read-only, returns that snapshot
 * GET  /                                  -> a page that polls /api/snapshot every 3s
 *
 * The Wi-Fi scan itself still only happens on the protected laptop
 * (wips/scanner.py via netsh). This Worker only relays and displays the
 * result, which is why it can run on the public internet.
 */
export default {
  async fetch(req, env) {
    const url = new URL(req.url);

    if (url.pathname === "/api/push" && req.method === "POST") {
      const key = req.headers.get("X-API-Key") || "";
      if (!env.API_KEY || key !== env.API_KEY) {
        return new Response("unauthorized", { status: 401 });
      }
      const body = await req.text();
      await env.WIPS_KV.put("latest", body, { expirationTtl: 120 }); // stale after 2 min offline
      return new Response("ok");
    }

    if (url.pathname === "/api/snapshot" && req.method === "GET") {
      const latest = await env.WIPS_KV.get("latest");
      return new Response(latest || JSON.stringify({ ts: 0, threats: 0, nets: [] }), {
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }

    if (url.pathname === "/") {
      return new Response(PAGE, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }

    return new Response("not found", { status: 404 });
  },
};

const PAGE = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Evil Twin WIPS — Live</title>
<style>
:root{--bg:#0b0f0e;--panel:#121817;--line:#243331;--ink:#e7efed;--mut:#8aa19c;--red:#ef5350;--amb:#e0a93e;--grn:#2e9b6f;color-scheme:dark}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 Georgia,serif}
header{padding:16px 22px;border-bottom:1px solid var(--line)}
main{max-width:1000px;margin:0 auto;padding:20px}
.banner{border-radius:6px;padding:16px 18px;font-size:19px;font-weight:600;color:#fff;margin-bottom:16px}
.banner.threat{background:var(--red)}.banner.clear{background:var(--grn)}.banner.stale{background:var(--mut)}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line)}
.tag{padding:2px 8px;border-radius:9px;font-size:11px;font-weight:700;color:#fff}
.SAFE{background:var(--grn)}.EVIL_TWIN,.BLACKLISTED{background:var(--red)}.SUSPICIOUS{background:var(--amb)}.UNMONITORED{background:var(--mut)}
.mono{font-family:monospace;font-size:12px;color:var(--mut)}
</style></head><body>
<header><h1 style="margin:0;font-size:18px">Evil Twin WIPS — Live</h1>
<span class="mono" id="age">connecting…</span></header>
<main><div id="banner" class="banner">Loading…</div>
<table><thead><tr><th>SSID / BSSID</th><th>Status</th><th>Score</th><th>Signal</th></tr></thead>
<tbody id="rows"></tbody></table></main>
<script>
async function tick(){
  try{
    const r = await fetch('/api/snapshot', {cache:'no-store'});
    const s = await r.json();
    const age = (Date.now()/1000 - s.ts);
    const b = document.getElementById('banner');
    if (!s.ts || age > 15){ b.className='banner stale'; b.textContent='No recent data — agent offline or not yet started'; }
    else if (s.threats){ b.className='banner threat'; b.textContent = s.threats + ' threat(s) detected'; }
    else { b.className='banner clear'; b.textContent='No active threats'; }
    document.getElementById('age').textContent = s.ts ? 'last update ' + Math.round(age) + 's ago' : '';
    document.getElementById('rows').innerHTML = (s.nets||[]).map(n =>
      '<tr><td><b>'+esc(n.ssid)+'</b><div class="mono">'+esc(n.bssid)+'</div></td>' +
      '<td><span class="tag '+n.status+'">'+n.status+'</span></td>' +
      '<td>'+n.score+'/100</td><td>'+n.signal+'%</td></tr>').join('');
  } catch(e) {}
  setTimeout(tick, 3000);
}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
tick();
</script></body></html>`;
