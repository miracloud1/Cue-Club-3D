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
  if (path === '/api/game' && request.method === 'GET' && request.headers.get('Upgrade')?.toLowerCase() === 'websocket') {
    const u = await getUser(request, env); if (!u) return fail(401, 'auth');
    const headers = new Headers(request.headers); headers.set('x-cue-user', u.user_id);
    const id = env.GAME_MATCH.idFromName('cue-club-global-matchmaker');
    return env.GAME_MATCH.get(id).fetch(new Request(request, {headers}));
  }
  if (path === '/api/register' && request.method === 'POST') {
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    if (!await rateLimit(env, 'register:' + await digest(ip), 30, 3600)) return fail(429, 'too_many');
    let body; try { body = await request.json(); } catch { return fail(400, 'invalid'); }
    const username = cleanUser(body.username), password = String(body.password || ''), name = cleanName(body.name);
    if (!/^[A-Za-z0-9_.-]{3,24}$/.test(username)) return fail(400, 'username');
    if (password.length < 8 || password.length > 128) return fail(400, 'password');
    const legacy = body.legacy || {}, rp = 0, wins = Math.max(0, Math.min(999999, Math.floor(Number(legacy.wins) || 0)));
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
  if (path === '/api/friends' && request.method === 'GET') {
    const rows = await env.DB.prepare('SELECT u.username,u.display_name,u.player_id,u.rank_points,u.wins,u.last_seen,u.game_state FROM friends f JOIN users u ON u.user_id=f.friend_id WHERE f.user_id=? ORDER BY u.display_name COLLATE NOCASE').bind(user.user_id).all();
    return json({friends:rows.results.map(x=>({username:x.username,name:x.display_name,pid:x.player_id,rp:x.rank_points,wins:x.wins,online:x.last_seen>now-90&&x.game_state!=='offline'}))});
  }
  if (path === '/api/friends/import' && request.method === 'POST') {
    let body;try{body=await request.json()}catch{return fail(400,'invalid')}
    const ids=Array.isArray(body.pids)?body.pids.slice(0,200):[];
    for(const pid of ids){if(!/^\d{8}$/.test(String(pid))||String(pid)===user.player_id)continue;const other=await env.DB.prepare('SELECT user_id FROM users WHERE player_id=?').bind(String(pid)).first();if(!other)continue;await env.DB.prepare('INSERT OR IGNORE INTO friends(user_id,friend_id,created_at) VALUES(?,?,?)').bind(user.user_id,other.user_id,now).run();await env.DB.prepare('INSERT OR IGNORE INTO friends(user_id,friend_id,created_at) VALUES(?,?,?)').bind(other.user_id,user.user_id,now).run();}
    return json({ok:true});
  }
  if (path === '/api/friends/remove' && request.method === 'POST') {
    let body; try { body=await request.json(); } catch { return fail(400,'invalid'); }
    const other=await env.DB.prepare('SELECT user_id FROM users WHERE player_id=?').bind(String(body.pid||'')).first();
    if(other){await env.DB.prepare('DELETE FROM friends WHERE user_id=? AND friend_id=?').bind(user.user_id,other.user_id).run();await env.DB.prepare('DELETE FROM friends WHERE user_id=? AND friend_id=?').bind(other.user_id,user.user_id).run();}
    return json({ok:true});
  }
  if (path === '/api/mail/inbox' && request.method === 'GET') {
    const rows=await env.DB.prepare("SELECT i.id,i.kind,i.room_code,i.created_at,u.username,u.display_name,u.player_id,u.rank_points FROM inbox i JOIN users u ON u.user_id=i.sender_id WHERE i.receiver_id=? AND i.status='pending' AND i.expires_at>? ORDER BY i.created_at DESC LIMIT 50").bind(user.user_id,now).all();
    return json({items:rows.results.map(x=>({id:x.id,kind:x.kind,roomCode:x.room_code,createdAt:x.created_at,username:x.username,name:x.display_name,pid:x.player_id,rp:x.rank_points}))});
  }
  if (path === '/api/mail/send' && request.method === 'POST') {
    if(!await rateLimit(env,'mail:'+user.user_id,20,3600))return fail(429,'too_many');
    let body;try{body=await request.json()}catch{return fail(400,'invalid')}
    const kind=body.kind,toPid=String(body.toPid||''),room=String(body.room||'');
    if(!['friend','invite'].includes(kind)||!/^\d{8}$/.test(toPid))return fail(400,'invalid');
    if(kind==='invite'&&!/^\d{6}$/.test(room))return fail(400,'invalid');
    const target=await env.DB.prepare('SELECT user_id FROM users WHERE player_id=?').bind(toPid).first();if(!target)return fail(404,'player');
    if(target.user_id===user.user_id)return fail(400,'self');
    if(kind==='invite'&&!await env.DB.prepare('SELECT 1 FROM friends WHERE user_id=? AND friend_id=?').bind(user.user_id,target.user_id).first())return fail(403,'friend');
    if(kind==='friend'&&await env.DB.prepare('SELECT 1 FROM friends WHERE user_id=? AND friend_id=?').bind(user.user_id,target.user_id).first())return json({ok:true,existing:true});
    const existing=await env.DB.prepare("SELECT id FROM inbox WHERE sender_id=? AND receiver_id=? AND kind=? AND status='pending' AND expires_at>? LIMIT 1").bind(user.user_id,target.user_id,kind,now).first();
    if(existing)return json({ok:true,id:existing.id,existing:true});
    const inserted=await env.DB.prepare("INSERT INTO inbox(sender_id,receiver_id,kind,room_code,status,created_at,expires_at) VALUES(?,?,?,?, 'pending',?,?)").bind(user.user_id,target.user_id,kind,kind==='invite'?room:null,now,now+180).run();
    return json({ok:true,id:inserted.meta.last_row_id},201);
  }
  if (path === '/api/mail/respond' && request.method === 'POST') {
    let body;try{body=await request.json()}catch{return fail(400,'invalid')}
    const id=Math.floor(Number(body.id)),accept=body.action==='accept';
    if(!id||!['accept','decline'].includes(body.action))return fail(400,'invalid');
    const mail=await env.DB.prepare("SELECT id,sender_id,receiver_id,kind,room_code FROM inbox WHERE id=? AND receiver_id=? AND status='pending' AND expires_at>?").bind(id,user.user_id,now).first();
    if(!mail)return fail(404,'expired');
    await env.DB.prepare('UPDATE inbox SET status=? WHERE id=?').bind(accept?'accepted':'declined',id).run();
    if(accept&&mail.kind==='friend'){
      await env.DB.prepare('INSERT OR IGNORE INTO friends(user_id,friend_id,created_at) VALUES(?,?,?)').bind(mail.sender_id,mail.receiver_id,now).run();
      await env.DB.prepare('INSERT OR IGNORE INTO friends(user_id,friend_id,created_at) VALUES(?,?,?)').bind(mail.receiver_id,mail.sender_id,now).run();
    }
    return json({ok:true,kind:mail.kind,roomCode:mail.room_code});
  }
  if (path === '/api/profile' && request.method === 'PUT') {
    let body; try { body = await request.json(); } catch { return fail(400, 'invalid'); }
    const name = cleanName(body.name), wins = Math.max(0,Math.min(999999,Math.floor(Number(body.wins)||0)));
    await env.DB.prepare('UPDATE users SET display_name=?,wins=?,updated_at=? WHERE user_id=?').bind(name,wins,now,user.user_id).run();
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

export class GameMatch {
  constructor(state, env) { this.state = state; this.env = env; this.queue = []; this.rooms = new Map(); }
  send(rec, data) {
    try { if (rec?.ws?.readyState === 1) rec.ws.send(JSON.stringify(data)); } catch {}
  }
  fetch(request) {
    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') return new Response('WebSocket required', {status:426});
    const pair = new WebSocketPair(), client = pair[0], ws = pair[1]; ws.accept();
    const rec = {ws, room:null, other:null, info:null, closed:false, uid:request.headers.get('x-cue-user'), seen:Date.now()};
    ws.addEventListener('message', event => this.message(rec, event.data));
    ws.addEventListener('close', () => this.remove(rec));
    ws.addEventListener('error', () => this.remove(rec));
    return new Response(null, {status:101, webSocket:client});
  }
  message(rec, raw) {
    if (rec.closed || typeof raw !== 'string' || raw.length > 64000) return;
    let msg; try { msg = JSON.parse(raw); } catch { return; }
    rec.seen = Date.now();
    if (msg.t === 'result') return this.claim(rec, msg.winner);
    if (!rec.room) {
      if (msg.t !== 'join' || rec.info) return;
      rec.info = {
        name:String(msg.info?.name || 'Người chơi').slice(0,40),
        pid:String(msg.info?.pid || '').slice(0,16),
        rp:Math.max(0,Math.min(99999,Number(msg.info?.rp)||0)),
        target:[5,10,20].includes(Number(msg.info?.target))?Number(msg.info.target):10,
        look:String(msg.info?.look || '').slice(0,40), toc:msg.info?.toc || {}, bet:!!msg.info?.bet
      };
      if (msg.mode === 'rank') {
        const i = this.queue.findIndex(w => !w.closed && w.uid !== rec.uid); // không tự ghép với chính mình
        const waiting = i < 0 ? null : this.queue.splice(i, 1)[0];
        if (!waiting) { this.queue.push(rec); this.send(rec,{t:'waiting'}); return; }
        return this.pair(waiting,rec,'rank-'+crypto.randomUUID(),false);
      }
      if (msg.mode === 'create') {
        let code; do { code = String(100000 + Math.floor(Math.random()*900000)); } while (this.rooms.has(code));
        rec.room=code;rec.host=true;this.rooms.set(code,{host:rec,guest:null,privateRoom:true});
        return this.send(rec,{t:'created',code});
      }
      if (msg.mode === 'join' && /^\d{6}$/.test(String(msg.code || ''))) {
        const room=this.rooms.get(String(msg.code));
        if (!room || !room.privateRoom || room.guest) return this.send(rec,{t:'error',error:'room'});
        return this.pair(room.host,rec,String(msg.code),true);
      }
      return this.send(rec,{t:'error',error:'mode'});
    }
    if (rec.other && !rec.other.closed) this.send(rec.other,{t:'game',data:msg});
  }
  pair(a,b,code,privateRoom) {
    a.room=b.room=code;a.other=b;b.other=a;
    const room={host:a,guest:b,privateRoom};this.rooms.set(code,room);
    if (!privateRoom) { a.match=b.match={uids:[a.uid,b.uid],claims:[],done:false}; a.seat=0; b.seat=1; a.seen=b.seen=Date.now(); }
    const target=a.info.target;
    this.send(a,{t:'matched',privateRoom,code:privateRoom?code:null,me:0,target,opponent:b.info});
    this.send(b,{t:'matched',privateRoom,code:privateRoom?code:null,me:1,target,opponent:a.info});
  }
  claim(rec, winner) {
    const m = rec.match; if (!m || m.done || (winner !== 0 && winner !== 1)) return;
    m.claims[rec.seat] = winner;
    if (winner !== rec.seat) return this.settle(m, winner); // tự nhận thua: chốt ngay
    if (m.claims[1 - rec.seat] === 1 - rec.seat) m.done = true; // cả hai cùng nhận thắng: huỷ
  }
  async settle(m, winner) {
    if (m.done) return; m.done = true;
    const now = Math.floor(Date.now()/1000), q = (d, id) => this.env.DB.prepare('UPDATE users SET rank_points=MAX(0,MIN(99999,rank_points+?)),updated_at=? WHERE user_id=?').bind(d, now, id);
    try { await this.env.DB.batch([q(30, m.uids[winner]), q(-15, m.uids[1 - winner])]); } catch (e) { console.error('rank', e); }
  }
  remove(rec) {
    if (rec.closed) return; rec.closed=true;
    this.queue=this.queue.filter(x=>x!==rec);
    if (rec.room) {
      const room=this.rooms.get(rec.room);
      if (room && (room.host===rec || room.guest===rec)) this.rooms.delete(rec.room);
      const other=rec.other;rec.other=null;
      const m=rec.match;
      if (m && !m.done && m.claims[rec.seat]===undefined) { // rời hoặc mất mạng giữa trận
        const loser = other && Date.now()-other.seen > 15000 ? other.seat : rec.seat;
        this.settle(m, 1 - loser);
      }
      if (other && !other.closed) { other.other=null;other.room=null;this.send(other,{t:'bye'}); }
    }
  }
}