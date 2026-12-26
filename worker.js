const encoder = new TextEncoder();
const SESSION_SECONDS = 30 * 24 * 60 * 60;
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
const unb64 = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4)), c => c.charCodeAt(0));
const hex = bytes => [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, '0')).join('');
const digest = async text => hex(await crypto.subtle.digest('SHA-256', encoder.encode(text)));
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {status, headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers}});
const fail = (status, error) => json({error}, status);
const cookieToken = request => (request.headers.get('Cookie') || '').split(';').map(x => x.trim()).find(x => x.startsWith('cue_session='))?.slice(12) || '';
const cleanName = value => [...String(value || '').replace(/[<>\u0000-\u001f]/g, '').trim()].slice(0, 24).join('') || 'Người chơi';
const cleanUser = value => String(value || '').trim();
const passwordHash = async (password, salt) => {
  const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  return b64(await crypto.subtle.deriveBits({name: 'PBKDF2', hash: 'SHA-256', salt: unb64(salt), iterations: 100000}, key, 256));
};
const same = (a, b) => { if (a.length !== b.length) return false; let diff = 0; for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i); return diff === 0; };
const newId = () => crypto.randomUUID();
const newPlayerId = async db => {
  for (let i = 0; i < 20; i++) {
    const id = String(10000000 + Math.floor(Math.random() * 90000000));
    if (!await db.prepare('SELECT 1 FROM users WHERE player_id=?').bind(id).first()) return id;
  }
  throw new Error('player_id unavailable');
};
async function getUser(request, env) {
  const raw = cookieToken(request); if (!raw || raw.length > 100) return null;
  return env.DB.prepare('SELECT u.user_id,u.username,u.display_name,u.role,u.player_id,u.rank_points,u.wins FROM sessions s JOIN users u ON u.user_id=s.user_id WHERE s.token_hash=? AND s.expires_at>?').bind(await digest(raw), Math.floor(Date.now()/1000)).first();
}
async function issueSession(userId, env) {
  const token = b64(crypto.getRandomValues(new Uint8Array(32))), now = Math.floor(Date.now()/1000);
  await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,created_at,expires_at) VALUES(?,?,?,?)').bind(await digest(token), userId, now, now + SESSION_SECONDS).run();
  return `cue_session=${token}; Path=/; Max-Age=${SESSION_SECONDS}; HttpOnly; Secure; SameSite=Lax`;
}
function publicUser(u) { return {username:u.username, name:u.display_name, role:u.role, pid:u.player_id, rp:u.rank_points, wins:u.wins}; }
async function rateLimit(env, key, limit, seconds) {
  const now = Math.floor(Date.now()/1000), old = await env.DB.prepare('SELECT attempts,window_start FROM login_limits WHERE limit_key=?').bind(key).first();
  if (old && old.window_start + seconds > now && old.attempts >= limit) return false;
  if (!old || old.window_start + seconds <= now) await env.DB.prepare('INSERT INTO login_limits(limit_key,attempts,window_start) VALUES(?,1,?) ON CONFLICT(limit_key) DO UPDATE SET attempts=1,window_start=excluded.window_start').bind(key, now).run();
  else await env.DB.prepare('UPDATE login_limits SET attempts=attempts+1 WHERE limit_key=?').bind(key).run();
  return true;
}
async function handler(request, env) {
  const url = new URL(request.url), path = url.pathname, now = Math.floor(Date.now()/1000);
  if (request.headers.has('Origin') && request.headers.get('Origin') !== url.origin) return fail(403, 'origin');
  if (path === '/api/status' && request.method === 'GET') {
    const admin = await env.DB.prepare("SELECT 1 FROM users WHERE role='admin' LIMIT 1").first();
    return json({setupNeeded: !admin});
  }
  if (path === '/api/register' && request.method === 'POST') {
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    if (!await rateLimit(env, 'register:' + await digest(ip), 8, 3600)) return fail(429, 'too_many');
    let body; try { body = await request.json(); } catch { return fail(400, 'invalid'); }
    const username = cleanUser(body.username), password = String(body.password || ''), name = cleanName(body.name);
    if (!/^[A-Za-z0-9_.-]{3,24}$/.test(username)) return fail(400, 'username');
    if (password.length < 8 || password.length > 128) return fail(400, 'password');
    const legacy = body.legacy || {}, rp = Math.max(0, Math.min(99999, Math.floor(Number(legacy.rp) || 0))), wins = Math.max(0, Math.min(999999, Math.floor(Number(legacy.wins) || 0)));
    const exists = await env.DB.prepare('SELECT 1 FROM users WHERE username=? COLLATE NOCASE').bind(username).first(); if (exists) return fail(409, 'exists');
    const admin = await env.DB.prepare("SELECT 1 FROM users WHERE role='admin' LIMIT 1").first();
    const bootstrap = String(body.bootstrap || ''), isAdmin = !admin && !!env.BOOTSTRAP_TOKEN && same(bootstrap, env.BOOTSTRAP_TOKEN);
    if (!admin && bootstrap && !isAdmin) return fail(403, 'bootstrap');
    const salt = b64(crypto.getRandomValues(new Uint8Array(16))), hash = await passwordHash(password, salt), userId = newId();
    let playerId = /^\d{8}$/.test(String(legacy.pid || '')) ? String(legacy.pid) : '';
    if (playerId && await env.DB.prepare('SELECT 1 FROM users WHERE player_id=?').bind(playerId).first()) playerId = '';
    if (!playerId) playerId = await newPlayerId(env.DB);
    try {
      await env.DB.prepare('INSERT INTO users(user_id,username,display_name,password_salt,password_hash,role,player_id,rank_points,wins,created_at,updated_at,last_seen,game_state) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(userId,username,name,salt,hash,isAdmin?'admin':'player',playerId,rp,wins,now,now,now,'lobby').run();
      const headers = {'set-cookie': await issueSession(userId, env)};
      return json({user:{username,name,role:isAdmin?'admin':'player',pid:playerId,rp,wins}, adminCreated:isAdmin}, 201, headers);
    } catch { return fail(409, 'exists'); }
  }
  if (path === '/api/login' && request.method === 'POST') {
    let body; try { body = await request.json(); } catch { return fail(400, 'invalid'); }
    const username = cleanUser(body.username), ip = request.headers.get('CF-Connecting-IP') || 'unknown', key = 'login:' + await digest(username.toLowerCase() + '|' + ip);
    if (!await rateLimit(env, key, 12, 900)) return fail(429, 'too_many');
    const u = await env.DB.prepare('SELECT * FROM users WHERE username=? COLLATE NOCASE').bind(username).first();
    if (!u || !same(await passwordHash(String(body.password || ''), u.password_salt), u.password_hash)) return fail(401, 'credentials');
    await env.DB.prepare('DELETE FROM login_limits WHERE limit_key=?').bind(key).run();
    await env.DB.prepare('UPDATE users SET last_seen=?,game_state=\'lobby\' WHERE user_id=?').bind(now,u.user_id).run();
    return json({user:publicUser(u)}, 200, {'set-cookie': await issueSession(u.user_id, env)});
  }
  if (path === '/api/me' && request.method === 'GET') {
    const u = await getUser(request, env); return u ? json({user:publicUser(u)}) : fail(401, 'auth');
  }
  if (path === '/api/logout' && request.method === 'POST') {
    const raw = cookieToken(request); if (raw) {
      const session = await env.DB.prepare('SELECT user_id FROM sessions WHERE token_hash=?').bind(await digest(raw)).first();
      if (session) await env.DB.prepare('UPDATE users SET game_state=\'offline\' WHERE user_id=?').bind(session.user_id).run();
      await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await digest(raw)).run();
    }
    return json({ok:true}, 200, {'set-cookie':'cue_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax'});
  }
  const user = await getUser(request, env); if (!user) return fail(401, 'auth');
  if (path === '/api/profile' && request.method === 'PUT') {
    let body; try { body = await request.json(); } catch { return fail(400, 'invalid'); }
    const name = cleanName(body.name), rp = Math.max(0,Math.min(99999,Math.floor(Number(body.rp)||0))), wins = Math.max(0,Math.min(999999,Math.floor(Number(body.wins)||0)));
    await env.DB.prepare('UPDATE users SET display_name=?,rank_points=?,wins=?,updated_at=? WHERE user_id=?').bind(name,rp,wins,now,user.user_id).run();
    return json({ok:true});
  }
  if (path === '/api/presence' && request.method === 'PUT') {
    let body; try { body = await request.json(); } catch { body = {}; }
    const state = body.state === 'playing' ? 'playing' : body.state === 'offline' ? 'offline' : 'lobby';
    await env.DB.prepare('UPDATE users SET game_state=?,last_seen=? WHERE user_id=?').bind(state,now,user.user_id).run(); return json({ok:true});
  }
  if (path === '/api/admin/players' && request.method === 'GET') {
    if (user.role !== 'admin') return fail(403, 'admin');
    const rows = await env.DB.prepare("SELECT username,display_name,player_id,rank_points,wins,game_state,last_seen,created_at FROM users WHERE last_seen>? AND game_state!='offline' ORDER BY last_seen DESC LIMIT 250").bind(now - 90).all();
    const total = await env.DB.prepare('SELECT COUNT(*) AS count FROM users').first();
    return json({total:total.count,active:rows.results.map(row=>({...row,game_state:row.game_state==='playing'?'playing':'lobby'})),serverTime:now});
  }
  return fail(404, 'not_found');
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      try { return await handler(request, env); } catch (error) { console.error('API error', error); return fail(500, 'server'); }
    }
    return env.ASSETS.fetch(request);
  }
};
