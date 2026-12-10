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
      try {
        await env.WIPS_KV.put("latest", body, { expirationTtl: 120 }); // stale after 2 min offline
      } catch (e) {
        // Most likely cause: the free-tier KV daily write quota (1,000/day) is
        // used up from repeated testing. Surface that clearly instead of a bare 500.
        return new Response("kv_write_failed: " + (e && e.message ? e.message : String(e)), { status: 503 });
      }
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
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Evil Twin WIPS — Live</title>
<style>
:root{
  --bg:#0b0f0e; --panel:#121817; --line:#243331; --ink:#e7efed; --mut:#8aa19c;
  --accent:#28c2a0; --red:#ef5350; --amb:#e0a93e; --grn:#2e9b6f;
  color-scheme: dark;
}
@media (prefers-color-scheme: light){
  :root:not([data-theme="dark"]){
    --bg:#f3f6f5; --panel:#ffffff; --line:#d7e0de; --ink:#10201d; --mut:#5a6d69;
    color-scheme: light;
  }
}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 Georgia,"Iowan Old Style",serif;
  padding-top:env(safe-area-inset-top,0px);padding-bottom:env(safe-area-inset-bottom,0px)}
.mono{font-family:"SFMono-Regular",Consolas,monospace;font-size:12.5px}
header{position:sticky;top:env(safe-area-inset-top,0px);z-index:5;background:var(--bg);
  border-bottom:1px solid var(--line);padding:16px 22px;display:flex;justify-content:space-between;
  align-items:baseline;gap:12px;flex-wrap:wrap}
h1{font-size:19px;margin:0;letter-spacing:.2px}
.tag-live{font-size:11px;font-weight:700;color:#fff;background:var(--accent);border-radius:9px;
  padding:1px 8px;margin-left:8px;vertical-align:1px;letter-spacing:.3px;font-family:system-ui,sans-serif}
.age{font-size:12.5px;color:var(--mut);font-family:system-ui,sans-serif}
main{max-width:1180px;margin:0 auto;padding:22px;display:grid;gap:18px}
.notice{border:1px solid var(--line);border-radius:4px;padding:11px 14px;font-size:13px;
  color:var(--mut);background:var(--panel);font-family:system-ui,sans-serif}
.notice a{color:var(--accent)}
.banner{border-radius:6px;padding:18px 20px;font-size:21px;font-weight:600;color:#fff}
.banner.threat{background:var(--red)}
.banner.clear{background:var(--grn)}
.banner.stale{background:var(--mut);color:var(--bg)}
.banner small{display:block;font-size:13px;font-weight:400;opacity:.9;margin-top:3px;font-family:system-ui,sans-serif}
.card{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:16px;overflow-x:auto}
.card h2{font-size:15px;margin:0 0 10px;font-family:system-ui,sans-serif;font-weight:600}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:8px 9px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600;font-family:system-ui,sans-serif;font-size:12px}
tr:last-child td{border-bottom:none}
.bar{height:6px;background:var(--line);border-radius:3px;width:84px;margin-top:5px}
.bar i{display:block;height:100%;border-radius:3px}
.tag-status{padding:2px 9px;border-radius:10px;font-size:11.5px;font-weight:700;color:#fff;
  white-space:nowrap;font-family:system-ui,sans-serif;letter-spacing:.2px}
.SAFE{background:var(--grn)} .EVIL_TWIN,.BLACKLISTED{background:var(--red)}
.SUSPICIOUS{background:var(--amb)} .UNMONITORED{background:var(--mut)}
.connected{color:var(--accent);font-family:system-ui,sans-serif;font-size:11.5px;font-weight:600}
.empty{color:var(--mut);font-family:system-ui,sans-serif;font-size:13px;padding:6px 0}
footer{max-width:1180px;margin:0 auto;padding:4px 22px 28px;font-size:12px;color:var(--mut);
  font-family:system-ui,sans-serif}
footer a{color:var(--mut)}
@media(prefers-reduced-motion:no-preference){.flash{animation:flash 1.2s 2}}
@keyframes flash{50%{opacity:.6}}
</style>
</head>
<body>
<header>
  <h1>Evil Twin WIPS<span class="tag-live">LIVE</span></h1>
  <span class="age mono" id="age">connecting…</span>
</header>
<main>
  <div class="notice">
    Reported by the agent running on the protected laptop (<span class="mono">wips/cloudsync.py</span>),
    relayed through this Worker. The Wi-Fi scan itself only ever runs on that laptop — see the
    <a href="https://github.com/wad2601kks-cloud/evil-twin-wips" target="_blank" rel="noopener">source</a>.
  </div>

  <div id="banner" class="banner">Loading…</div>

  <div class="card">
    <h2>Access points reported by the agent</h2>
    <table>
      <thead><tr><th>SSID / BSSID</th><th>Status &amp; risk</th><th>Why</th><th>Signal</th><th>Security</th></tr></thead>
      <tbody id="rows"></tbody>
    </table>
  </div>
</main>
<footer>Network Security · President University · Evil Twin WIPS</footer>
<script>
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}

async function tick(){
  try{
    const r = await fetch('/api/snapshot', {cache:'no-store'});
    const s = await r.json();
    const age = (Date.now()/1000 - s.ts);
    const b = document.getElementById('banner');
    if (!s.ts || age > 15){
      b.className = 'banner stale';
      b.innerHTML = 'No recent data<small>The agent is offline, or hasn\\'t pushed a scan in the last 15 seconds.</small>';
    } else if (s.threats){
      b.className = 'banner threat flash';
      b.innerHTML = s.threats + ' threat' + (s.threats > 1 ? 's' : '') + ' detected' +
        '<small>The protected laptop disconnects automatically from a flagged access point.</small>';
    } else {
      b.className = 'banner clear';
      b.innerHTML = 'No active threats<small>' + (s.nets||[]).length + ' access point(s) in range</small>';
    }
    document.getElementById('age').textContent = s.ts ? 'last update ' + Math.round(age) + 's ago' : '';

    const rows = (s.nets||[]).map(function(n){
      const color = n.score >= 60 ? 'var(--red)' : n.score >= 30 ? 'var(--amb)' : 'var(--grn)';
      const reasons = (n.reasons||[]).map(function(r){ return '<li>' + esc(r) + '</li>'; }).join('');
      return '<tr>' +
        '<td><b>' + esc(n.ssid) + '</b>' + (n.connected ? ' <span class="connected">connected</span>' : '') +
          '<div class="mono">' + esc(n.bssid) + '</div></td>' +
        '<td><span class="tag-status ' + n.status + '">' + n.status + '</span>' +
          '<div class="bar"><i style="width:' + n.score + '%;background:' + color + '"></i></div>' + n.score + '/100</td>' +
        '<td><ul style="margin:0;padding-left:16px">' + reasons + '</ul></td>' +
        '<td>' + n.signal + '%<div class="mono">mean ' + n.rssi_mean + ' sd ' + n.rssi_sd + '</div></td>' +
        '<td>' + esc(n.auth) + '<div class="mono">ch ' + n.channel + '</div></td>' +
      '</tr>';
    }).join('');
    document.getElementById('rows').innerHTML = rows ||
      '<tr><td colspan="5"><div class="empty">No access points reported yet.</div></td></tr>';
  } catch(e) {}
  setTimeout(tick, 3000);
}
tick();
</script>
</body>
</html>`;
