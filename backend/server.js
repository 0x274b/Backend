const express = require('express');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.set('trust proxy', true);

const PORT = process.env.PORT || 8080;
const ADMIN_PASS = process.env.ADMIN_PASS || 'changeme';

const dataDir = process.env.DATA_DIR || path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });

let db;
try {
  db = new Database(path.join(dataDir, 'keys.db'));
  db.pragma('journal_mode = WAL');
  db.exec(`CREATE TABLE IF NOT EXISTS keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT UNIQUE NOT NULL,
    active INTEGER DEFAULT 1,
    hwid TEXT,
    session_token TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    activated_at TEXT,
    last_seen TEXT,
    last_ip TEXT
  )`);
  console.log('Database ready at ' + path.join(dataDir, 'keys.db'));
} catch (e) {
  console.error('Database init failed:', e.message);
  process.exit(1);
}

const rates = new Map();
function limited(ip, max, ms) {
  max = max || 5; ms = ms || 60000;
  const now = Date.now();
  let e = rates.get(ip);
  if (!e || now > e.r) { e = { c: 0, r: now + ms }; rates.set(ip, e); }
  return ++e.c > max;
}
setInterval(() => { const n = Date.now(); for (const [k, v] of rates) if (n > v.r) rates.delete(k); }, 60000);

const sessions = new Map();
function tok() { return crypto.randomBytes(32).toString('hex'); }
function genKey() {
  const C = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let k = '';
  for (let g = 0; g < 4; g++) { if (g) k += '-'; for (let i = 0; i < 4; i++) k += C[crypto.randomInt(C.length)]; }
  return k;
}

function auth(req, res, next) {
  const t = req.headers['x-admin-token'];
  if (!t || !sessions.has(t)) return res.status(401).json({ error: 'Unauthorized' });
  if (Date.now() > sessions.get(t).exp) { sessions.delete(t); return res.status(401).json({ error: 'Expired' }); }
  next();
}

// === HEALTH ===
app.get('/api/health', (req, res) => {
  try {
    db.prepare('SELECT 1').get();
    res.json({ status: 'ok', uptime: process.uptime() });
  } catch (e) {
    res.status(500).json({ status: 'error', message: e.message });
  }
});

// === PUBLIC API ===

app.post('/api/verify', (req, res) => {
  try {
    if (limited(req.ip, 5)) return res.status(429).json({ valid: false, message: 'Too many attempts' });
    const { key, hwid } = req.body || {};
    if (!key || !hwid) return res.status(400).json({ valid: false, message: 'Missing fields' });

    const row = db.prepare('SELECT * FROM keys WHERE key = ?').get(key);
    if (!row) return res.json({ valid: false, message: 'Invalid key' });
    if (!row.active) return res.json({ valid: false, message: 'Key revoked' });
    if (row.hwid && row.hwid !== hwid) return res.json({ valid: false, message: 'Key locked to another machine' });

    const token = tok(), now = new Date().toISOString();
    if (!row.hwid) {
      db.prepare('UPDATE keys SET hwid=?,session_token=?,activated_at=?,last_seen=?,last_ip=? WHERE id=?')
        .run(hwid, token, now, now, req.ip, row.id);
    } else {
      db.prepare('UPDATE keys SET session_token=?,last_seen=?,last_ip=? WHERE id=?')
        .run(token, now, req.ip, row.id);
    }
    res.json({ valid: true, token, message: 'Key verified' });
  } catch (e) {
    console.error('verify error:', e.message);
    res.status(500).json({ valid: false, message: 'Server error' });
  }
});

app.post('/api/heartbeat', (req, res) => {
  try {
    if (limited(req.ip, 20)) return res.status(429).json({ valid: false });
    const { key, hwid, token } = req.body || {};
    if (!key || !hwid || !token) return res.status(400).json({ valid: false });

    const row = db.prepare('SELECT * FROM keys WHERE key=?').get(key);
    if (!row || !row.active || row.hwid !== hwid || row.session_token !== token)
      return res.json({ valid: false, message: 'Session invalid' });

    const nt = tok(), now = new Date().toISOString();
    db.prepare('UPDATE keys SET session_token=?,last_seen=?,last_ip=? WHERE id=?')
      .run(nt, now, req.ip, row.id);
    res.json({ valid: true, token: nt });
  } catch (e) {
    console.error('heartbeat error:', e.message);
    res.status(500).json({ valid: false, message: 'Server error' });
  }
});

// === ADMIN API ===

app.post('/api/admin/login', (req, res) => {
  const pw = (req.body || {}).password;
  if (!pw || pw !== ADMIN_PASS) return res.status(401).json({ error: 'Wrong password' });
  const t = tok();
  sessions.set(t, { exp: Date.now() + 86400000 });
  res.json({ token: t });
});

app.get('/api/admin/stats', auth, (req, res) => {
  const total = db.prepare('SELECT COUNT(*) as c FROM keys').get().c;
  const active = db.prepare('SELECT COUNT(*) as c FROM keys WHERE active=1').get().c;
  const activated = db.prepare('SELECT COUNT(*) as c FROM keys WHERE hwid IS NOT NULL').get().c;
  res.json({ total, active, inactive: total - active, activated });
});

app.post('/api/admin/generate', auth, (req, res) => {
  const n = Math.min(parseInt((req.body || {}).count) || 1, 100);
  const keys = [], ins = db.prepare('INSERT INTO keys (key) VALUES (?)');
  for (let i = 0; i < n; i++) {
    for (let a = 0; a < 10; a++) {
      try { const k = genKey(); ins.run(k); keys.push(k); break; } catch(e) {}
    }
  }
  res.json({ keys, count: keys.length });
});

app.get('/api/admin/keys', auth, (req, res) => {
  res.json({ keys: db.prepare('SELECT * FROM keys ORDER BY id DESC').all() });
});

app.post('/api/admin/toggle', auth, (req, res) => {
  const id = (req.body || {}).id;
  const row = db.prepare('SELECT active FROM keys WHERE id=?').get(id);
  if (!row) return res.status(404).json({ error: 'Not found' });
  db.prepare('UPDATE keys SET active=?,session_token=NULL WHERE id=?').run(row.active ? 0 : 1, id);
  res.json({ ok: true });
});

app.post('/api/admin/reset-hwid', auth, (req, res) => {
  db.prepare('UPDATE keys SET hwid=NULL,session_token=NULL,activated_at=NULL WHERE id=?')
    .run((req.body || {}).id);
  res.json({ ok: true });
});

app.delete('/api/admin/key/:id', auth, (req, res) => {
  db.prepare('DELETE FROM keys WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

app.post('/api/admin/delete-all', auth, (req, res) => {
  db.prepare('DELETE FROM keys').run();
  res.json({ ok: true });
});

// === ADMIN HTML ===

const ADMIN_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Elect Admin</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',system-ui,sans-serif;background:#0a0a0f;color:#e0e0e0;min-height:100vh}
.glow{position:fixed;top:-200px;left:50%;transform:translateX(-50%);width:600px;height:600px;background:radial-gradient(circle,rgba(99,102,241,.15) 0%,transparent 70%);pointer-events:none;z-index:0}
.wrap{max-width:960px;margin:0 auto;padding:30px 20px;position:relative;z-index:1}
h1{font-size:1.8rem;font-weight:800;background:linear-gradient(135deg,#818cf8,#6366f1,#4f46e5);-webkit-background-clip:text;-webkit-text-fill-color:transparent;text-align:center;margin-bottom:4px}
.sub{text-align:center;color:#6b7280;font-size:.85rem;margin-bottom:28px}
.login{max-width:340px;margin:100px auto}
.login h2{color:#a5b4fc;font-size:1.2rem;margin-bottom:18px;text-align:center}
input,select{padding:10px 14px;border-radius:8px;background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.1);color:#e0e0e0;font-family:inherit;font-size:.9rem;width:100%}
input:focus{outline:none;border-color:#6366f1}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:22px}
.sc{background:rgba(255,255,255,.03);border:1px solid rgba(255,255,255,.06);border-radius:12px;padding:16px;text-align:center;transition:border-color .3s}
.sc:hover{border-color:rgba(99,102,241,.3)}
.sc .n{font-size:1.7rem;font-weight:700;color:#818cf8}
.sc .l{font-size:.72rem;color:#6b7280;text-transform:uppercase;letter-spacing:1px;margin-top:2px}
.panel{background:rgba(255,255,255,.02);border:1px solid rgba(255,255,255,.06);border-radius:14px;padding:20px;margin-bottom:18px}
.pt{font-size:.95rem;font-weight:600;color:#c7d2fe;margin-bottom:12px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.btn{padding:7px 16px;border:none;border-radius:7px;font-family:inherit;font-size:.8rem;font-weight:600;cursor:pointer;transition:all .2s}
.btn-p{background:linear-gradient(135deg,#6366f1,#4f46e5);color:#fff;box-shadow:0 3px 12px rgba(99,102,241,.3)}
.btn-p:hover{box-shadow:0 5px 20px rgba(99,102,241,.5);transform:translateY(-1px)}
.btn-s{background:rgba(255,255,255,.06);color:#a5b4fc;border:1px solid rgba(255,255,255,.08)}
.btn-s:hover{background:rgba(255,255,255,.1)}
.btn-d{background:rgba(239,68,68,.12);color:#f87171;border:1px solid rgba(239,68,68,.15)}
.btn-d:hover{background:rgba(239,68,68,.22)}
.btn-w{background:rgba(251,191,36,.12);color:#fbbf24;border:1px solid rgba(251,191,36,.15)}
.btn-w:hover{background:rgba(251,191,36,.22)}
.btn-sm{padding:4px 10px;font-size:.72rem}
table{width:100%;border-collapse:collapse;margin-top:8px}
th{text-align:left;padding:8px 10px;font-size:.68rem;text-transform:uppercase;letter-spacing:1px;color:#6b7280;border-bottom:1px solid rgba(255,255,255,.06)}
td{padding:9px 10px;border-bottom:1px solid rgba(255,255,255,.03);font-size:.82rem;vertical-align:middle}
tr:hover td{background:rgba(255,255,255,.015)}
.mono{font-family:Consolas,monospace;color:#a5b4fc;letter-spacing:1px;cursor:pointer;font-size:.85rem}
.mono:hover{color:#c7d2fe}
.badge{display:inline-block;padding:2px 8px;border-radius:12px;font-size:.68rem;font-weight:600;text-transform:uppercase}
.bg{background:rgba(34,197,94,.15);color:#4ade80}
.br{background:rgba(239,68,68,.15);color:#f87171}
.gen-out{margin-top:10px;padding:10px;background:rgba(0,0,0,.3);border:1px solid rgba(255,255,255,.06);border-radius:8px;font-family:monospace;font-size:.82rem;color:#a5b4fc;max-height:180px;overflow-y:auto;display:none;white-space:pre-wrap;word-break:break-all}
.toast{position:fixed;bottom:20px;right:20px;background:rgba(34,197,94,.9);color:#fff;padding:9px 18px;border-radius:8px;font-size:.8rem;font-weight:600;transform:translateY(80px);opacity:0;transition:all .3s;z-index:999}
.toast.show{transform:translateY(0);opacity:1}
.toast.err{background:rgba(239,68,68,.9)}
.hwid{font-size:.7rem;color:#6b7280;font-family:monospace;max-width:140px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:inline-block}
#app{display:none}
@media(max-width:700px){.stats{grid-template-columns:repeat(2,1fr)}}
</style>
</head>
<body>
<div class="glow"></div>
<div class="wrap">
<h1>Elect</h1>
<p class="sub">License Admin Panel</p>

<div class="login" id="loginBox">
<h2>Authentication</h2>
<input type="password" id="pass" placeholder="Admin password" onkeydown="if(event.key==='Enter')login()">
<br><br>
<button class="btn btn-p" style="width:100%" onclick="login()">LOGIN</button>
<p id="loginErr" style="color:#f87171;text-align:center;margin-top:12px;font-size:.82rem;display:none"></p>
</div>

<div id="app">
<div class="stats">
<div class="sc"><div class="n" id="sT">0</div><div class="l">Total</div></div>
<div class="sc"><div class="n" id="sA">0</div><div class="l">Active</div></div>
<div class="sc"><div class="n" id="sU">0</div><div class="l">Activated</div></div>
<div class="sc"><div class="n" id="sI">0</div><div class="l">Inactive</div></div>
</div>

<div class="panel">
<div class="pt">Generate Keys</div>
<div class="row">
<input type="number" id="genN" value="1" min="1" max="100" style="width:70px">
<button class="btn btn-p" onclick="gen()">Generate</button>
<button class="btn btn-s" onclick="copyGen()">Copy</button>
<button class="btn btn-s" onclick="copyAll()">Copy All Active</button>
</div>
<div class="gen-out" id="genOut"></div>
</div>

<div class="panel">
<div class="pt">Keys</div>
<input type="text" id="search" placeholder="Search keys, HWID, IP..." oninput="loadKeys()" style="margin-bottom:10px">
<div id="keyList"><p style="color:#4b5563;text-align:center;padding:30px">Loading...</p></div>
</div>

<div class="panel">
<div class="row">
<button class="btn btn-d" onclick="deleteAll()">Delete All Keys</button>
<button class="btn btn-s" onclick="logout()">Logout</button>
</div>
</div>
</div>
</div>

<div class="toast" id="toast"></div>

<script>
var T='';
function el(id){return document.getElementById(id)}
function toast(m,e){var t=el('toast');t.textContent=m;t.className='toast show'+(e?' err':'');setTimeout(function(){t.className='toast'},2500)}

function api(p,opts){
  opts=opts||{};
  return fetch('/api/admin/'+p,Object.assign({},opts,{
    headers:Object.assign({'Content-Type':'application/json','x-admin-token':T},opts.headers||{})
  })).then(function(r){
    if(r.status===401){el('loginBox').style.display='';el('app').style.display='none';T='';toast('Session expired',1);return null}
    return r.json();
  });
}

function login(){
  var p=el('pass').value;if(!p)return;
  var errEl=el('loginErr');errEl.style.display='none';
  fetch('/api/admin/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:p})})
  .then(function(r){return r.json().then(function(d){return{ok:r.ok,data:d}})})
  .then(function(res){
    if(res.ok&&res.data.token){T=res.data.token;el('loginBox').style.display='none';el('app').style.display='block';loadStats();loadKeys()}
    else{errEl.textContent=res.data.error||'Wrong password';errEl.style.display='block'}
  }).catch(function(e){errEl.textContent='Connection error: '+e.message;errEl.style.display='block'});
}

function loadStats(){
  api('stats').then(function(d){
    if(!d)return;
    el('sT').textContent=d.total;el('sA').textContent=d.active;
    el('sU').textContent=d.activated;el('sI').textContent=d.inactive;
  });
}

function gen(){
  var n=parseInt(el('genN').value)||1;
  api('generate',{method:'POST',body:JSON.stringify({count:n})}).then(function(d){
    if(!d)return;
    var o=el('genOut');o.style.display='block';o.textContent=d.keys.join('\\n');
    toast(d.count+' key(s) generated');loadStats();loadKeys();
  });
}

function copyGen(){var t=el('genOut').textContent;if(t){navigator.clipboard.writeText(t);toast('Copied!')}}

function copyAll(){
  api('keys').then(function(d){
    if(!d)return;
    var t=d.keys.filter(function(k){return k.active}).map(function(k){return k.key}).join('\\n');
    navigator.clipboard.writeText(t);toast('Active keys copied!');
  });
}

function loadKeys(){
  api('keys').then(function(d){
    if(!d)return;
    var q=(el('search').value||'').toUpperCase();
    var keys=d.keys.filter(function(k){
      return !q||k.key.indexOf(q)>=0||(k.hwid||'').toUpperCase().indexOf(q)>=0||(k.last_ip||'').indexOf(q)>=0;
    });
    if(!keys.length){el('keyList').innerHTML='<p style="color:#4b5563;text-align:center;padding:30px">No keys</p>';return}
    var h='<div style="overflow-x:auto"><table><thead><tr><th>Key</th><th>Status</th><th>HWID</th><th>Last Seen</th><th>IP</th><th>Actions</th></tr></thead><tbody>';
    for(var i=0;i<keys.length;i++){
      var k=keys[i];
      var st=k.active?'<span class="badge bg">Active</span>':'<span class="badge br">Revoked</span>';
      var hw=k.hwid?'<span class="hwid" title="'+k.hwid+'">'+k.hwid.substring(0,22)+'</span>':'<span style="color:#4b5563">-</span>';
      var ls=k.last_seen?(k.last_seen+'').replace('T',' ').substring(0,19):'<span style="color:#4b5563">Never</span>';
      var ip=k.last_ip||'<span style="color:#4b5563">-</span>';
      h+='<tr><td><span class="mono" onclick="navigator.clipboard.writeText(\\''+k.key+'\\');toast(\\'Copied\\')">'+k.key+'</span></td>';
      h+='<td>'+st+'</td><td>'+hw+'</td>';
      h+='<td style="font-size:.75rem;color:#6b7280">'+ls+'</td>';
      h+='<td style="font-size:.75rem;color:#6b7280">'+ip+'</td>';
      h+='<td><div class="row">';
      h+='<button class="btn btn-sm btn-s" onclick="toggle('+k.id+')">'+(k.active?'Revoke':'Activate')+'</button>';
      if(k.hwid)h+='<button class="btn btn-sm btn-w" onclick="resetHw('+k.id+')">Reset HWID</button>';
      h+='<button class="btn btn-sm btn-d" onclick="del('+k.id+')">Del</button>';
      h+='</div></td></tr>';
    }
    h+='</tbody></table></div>';el('keyList').innerHTML=h;
  });
}

function toggle(id){api('toggle',{method:'POST',body:JSON.stringify({id:id})}).then(function(){loadStats();loadKeys()})}
function resetHw(id){api('reset-hwid',{method:'POST',body:JSON.stringify({id:id})}).then(function(){toast('HWID reset');loadKeys()})}
function del(id){if(!confirm('Delete this key?'))return;api('key/'+id,{method:'DELETE'}).then(function(){loadStats();loadKeys();toast('Deleted')})}
function deleteAll(){if(!confirm('DELETE ALL KEYS?'))return;api('delete-all',{method:'POST'}).then(function(){loadStats();loadKeys();toast('All deleted')})}
function logout(){T='';el('loginBox').style.display='';el('app').style.display='none';el('pass').value=''}
</script>
</body>
</html>`;

app.get('/admin', (req, res) => res.type('html').send(ADMIN_HTML));
app.get('/', (req, res) => res.redirect('/admin'));

app.listen(PORT, () => {
  console.log('Elect Backend running on port ' + PORT);
  if (ADMIN_PASS === 'changeme') console.log('WARNING: Set ADMIN_PASS env variable!');
  console.log('Admin panel: /admin');
});
