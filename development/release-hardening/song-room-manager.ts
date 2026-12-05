const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'content-type, x-master-token',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Content-Type': 'application/json; charset=utf-8',
};

const J = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: cors });
const URL = Deno.env.get('SUPABASE_URL')!;

function getServerKey() {
  const modern = Deno.env.get('SUPABASE_SECRET_KEYS');
  if (modern) {
    try {
      const parsed = JSON.parse(modern);
      if (parsed?.default) return String(parsed.default);
    } catch {}
  }
  return Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
}

const SERVER_KEY = getServerKey();
const BASE_HEADERS: Record<string, string> = { apikey: SERVER_KEY, 'Content-Type': 'application/json' };
if (!SERVER_KEY.startsWith('sb_secret_')) BASE_HEADERS.Authorization = `Bearer ${SERVER_KEY}`;

async function db(path: string, init: RequestInit = {}) {
  return fetch(`${URL}/rest/v1/${path}`, { ...init, headers: { ...BASE_HEADERS, ...(init.headers || {}) } });
}

const b64 = (a: Uint8Array) => btoa(String.fromCharCode(...a));
const fromB64 = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const b64url = (a: Uint8Array) => b64(a).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
async function sha(s: string) { return b64(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))); }
async function derive(password: string, salt: string, iterations: number) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  return b64(new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: fromB64(salt), iterations }, key, 256)));
}
function timingSafeEq(a: string, b: string) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
async function hashPassword(password: string) { const salt = b64(crypto.getRandomValues(new Uint8Array(16))); const iterations = 210000; const hash = await derive(password, salt, iterations); return { salt, iterations, hash }; }

async function masterSession(req: Request) {
  const token = req.headers.get('x-master-token') || '';
  if (!token) return { ok: false, hash: '' };
  const hash = await sha(token);
  const r = await db(`song_request_admin_sessions?token_hash=eq.${encodeURIComponent(hash)}&select=expires_at`);
  const rows = await r.json();
  const row = rows?.[0];
  if (!row) return { ok: false, hash };
  if (new Date(row.expires_at).getTime() <= Date.now()) {
    await db(`song_request_admin_sessions?token_hash=eq.${encodeURIComponent(hash)}`, { method: 'DELETE' });
    return { ok: false, hash };
  }
  return { ok: true, hash };
}

// Phase 7: read only current songs, including private but excluding trash.
async function currentSongs(roomId?:string){
 const all:any[]=[];let cursor='';
 while(true){
  const q=new URLSearchParams({select:'id,streamer_id,title,artist,sort_order',deleted_at:'is.null',order:'id.asc',limit:'201'});
  if(roomId)q.set('streamer_id','eq.'+roomId);
  if(cursor)q.set('id','gt.'+cursor);
  const r=await db('song_request_songs?'+q);
  if(!r.ok)throw new Error('既存曲を取得できません。');
  const rows=await r.json();if(!Array.isArray(rows)||rows.length>201)throw new Error('曲一覧の取得結果が不正です。');
  all.push(...rows.slice(0,200));
  if(all.length>50000||(all.length===50000&&rows.length>200))throw new Error('管理一覧の取得上限を超えました。');
  if(rows.length<=200)return all;
  const next=rows[199]?.id;if(!next||next===cursor)throw new Error('ページ情報が不正です。');cursor=next;
 }
}
function norm(s: unknown) {
  return String(s ?? '').normalize('NFKC').toLowerCase().replace(/\s+/g, '').trim();
}
function bool(v: unknown) {
  if (typeof v === 'boolean') return v;
  const s = norm(v);
  return ['1','true','yes','y','on','○','〇','あり','有','おすすめ','new'].includes(s);
}
function songKey(title: unknown, artist: unknown) { return `${norm(title)}|${norm(artist)}`; }
function cleanKana(v: unknown) {
  const s = String(v ?? '').trim();
  const allowed = new Set(['オリジナル','あ','い','う','え','お','か','き','く','け','こ','さ','し','す','せ','そ','た','ち','つ','て','と','な','に','ぬ','ね','の','は','ひ','ふ','へ','ほ','ま','み','む','め','も','や','ゆ','よ','ら','り','る','れ','ろ','わ','その他']);
  return allowed.has(s) ? s : 'その他';
}
function sanitizeSong(x: any) {
  const title = String(x?.title || '').trim();
  const artist = String(x?.artist || '').trim();
  if (!title || !artist) return null;
  const category = String(x?.category || '').toLowerCase() === 'original' || bool(x?.original) ? 'original' : 'artist';
  return {
    title: title.slice(0, 300),
    artist: artist.slice(0, 300),
    kana_group: category === 'original' ? 'オリジナル' : cleanKana(x?.kana_group),
    category,
    note: String(x?.note || '').trim().slice(0, 1000),
    limited: bool(x?.limited),
    recommend: bool(x?.recommend),
    popular: bool(x?.popular),
    is_new: bool(x?.is_new),
    active: x?.active === false ? false : true,
  };
}
async function getRoom(id: string) {
  const r = await db(`song_request_streamers?id=eq.${encodeURIComponent(id)}&select=id,slug,display_name`);
  if (!r.ok) return null;
  return (await r.json())?.[0] || null;
}
async function analyzeImport(roomId: string, inputRows: any[]) {
  const rows = Array.isArray(inputRows) ? inputRows.slice(0, 1000) : [];
  const valid: any[] = [];
  const invalid: { index: number; reason: string }[] = [];
  const seen = new Set<string>();
  const internalDuplicates: { index: number; title: string; artist: string }[] = [];
  for (let i = 0; i < rows.length; i++) {
    const s = sanitizeSong(rows[i]);
    if (!s) { invalid.push({ index: i, reason: '曲名またはアーティスト名がありません' }); continue; }
    const key = songKey(s.title, s.artist);
    if (seen.has(key)) { internalDuplicates.push({ index: i, title: s.title, artist: s.artist }); continue; }
    seen.add(key); valid.push({ ...s, _index: i, _key: key });
  }
  const existing = await currentSongs(roomId);
  const existingKeys = new Set(existing.map((s: any) => songKey(s.title, s.artist)));
  const existingDuplicates: { index: number; title: string; artist: string }[] = [];
  const insertable: any[] = [];
  for (const s of valid) {
    if (existingKeys.has(s._key)) existingDuplicates.push({ index: s._index, title: s.title, artist: s.artist });
    else insertable.push(s);
  }
  const maxSort = existing.reduce((m: number, s: any) => Math.max(m, Number(s.sort_order || 0)), 0);
  return { total: rows.length, invalid, internalDuplicates, existingDuplicates, insertable, maxSort };
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors });
  if (req.method !== 'POST') return J({ error: 'Method not allowed' }, 405);
  let body: any;
  try { body = await req.json(); } catch { return J({ error: 'Invalid JSON' }, 400); }
  const action = String(body?.action || '');

  if (action === 'login') {
    const password = String(body?.password || '');
    const forwarded = req.headers.get('x-forwarded-for') || req.headers.get('cf-connecting-ip') || 'unknown';
    const ip = forwarded.split(',')[0].trim();
    const ipHash = await sha(ip);
    let r = await db(`song_request_login_attempts?ip_hash=eq.${encodeURIComponent(ipHash)}&select=*`);
    const attempts = await r.json();
    const attempt = attempts?.[0];
    if (attempt?.locked_until && new Date(attempt.locked_until).getTime() > Date.now()) return J({ error: '試行回数が多いため、15分ほどお待ちください。' }, 429);
    r = await db('song_request_admin_settings?id=eq.1&select=password_salt,password_hash,password_iterations');
    const settings = (await r.json())?.[0];
    if (!settings) return J({ error: '管理設定を取得できません。' }, 500);
    const candidate = await derive(password, settings.password_salt, settings.password_iterations);
    if (!timingSafeEq(candidate, settings.password_hash)) {
      const next = (attempt?.fail_count || 0) + 1;
      const lockedUntil = next >= 5 ? new Date(Date.now() + 15 * 60 * 1000).toISOString() : null;
      await db('song_request_login_attempts?on_conflict=ip_hash', { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates' }, body: JSON.stringify({ ip_hash: ipHash, fail_count: next >= 5 ? 0 : next, locked_until: lockedUntil, updated_at: new Date().toISOString() }) });
      return J({ error: 'パスワードが違います。' }, 401);
    }
    await db(`song_request_login_attempts?ip_hash=eq.${encodeURIComponent(ipHash)}`, { method: 'DELETE' });
    const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
    const tokenHash = await sha(token);
    const expiresAt = new Date(Date.now() + 12 * 60 * 60 * 1000).toISOString();
    r = await db('song_request_admin_sessions', { method: 'POST', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ token_hash: tokenHash, expires_at: expiresAt }) });
    if (!r.ok) return J({ error: 'ログインセッションを作成できません。' }, 500);
    return J({ ok: true, token, expires_at: expiresAt });
  }

  const session = await masterSession(req);
  if (!session.ok) return J({ error: '管理ログインが必要です。' }, 401);

  if (action === 'logout') {
    await db(`song_request_admin_sessions?token_hash=eq.${encodeURIComponent(session.hash)}`, { method: 'DELETE' });
    return J({ ok: true });
  }

  if (action === 'list_rooms') {
    const rr = await db('song_request_streamers?select=id,slug,display_name,page_title,hero_message,active,created_at,updated_at&order=created_at.asc');
    if (!rr.ok) return J({ error: 'ルーム一覧を取得できません。' }, 500);
    const rooms = await rr.json();
    let songs;try{songs=await currentSongs();}catch{return J({error:'登録曲数を取得できません。'},503);}
    const counts: Record<string, number> = {};
    for (const s of songs) counts[s.streamer_id] = (counts[s.streamer_id] || 0) + 1;
    return J({ ok: true, rooms: rooms.map((r: any) => ({ ...r, song_count: counts[r.id] || 0 })) });
  }

  if (action === 'create_room') {
    const displayName = String(body?.display_name || '').trim();
    const slug = String(body?.slug || '').trim().toLowerCase();
    const password = String(body?.password || '');
    const pageTitle = String(body?.page_title || 'SONG REQUEST').trim() || 'SONG REQUEST';
    const heroMessage = String(body?.hero_message || 'あなたのリクエストが、この夜のステージをつくる。').trim();
    if (!displayName) return J({ error: '配信者名を入力してください。' }, 400);
    if (!/^[a-z0-9][a-z0-9-]{1,49}$/.test(slug)) return J({ error: 'URL用IDは英小文字・数字・ハイフンで2〜50文字にしてください。' }, 400);
    if (password.length < 6) return J({ error: '初期PWは6文字以上にしてください。' }, 400);
    let r = await db(`song_request_streamers?slug=eq.${encodeURIComponent(slug)}&select=id`);
    if ((await r.json())?.length) return J({ error: 'そのURL用IDはすでに使用されています。' }, 409);
    r = await db('song_request_streamers', { method: 'POST', headers: { Prefer: 'return=representation' }, body: JSON.stringify({ slug, display_name: displayName, page_title: pageTitle, hero_message: heroMessage, active: true }) });
    if (!r.ok) return J({ error: 'ルームを作成できません。' }, 500);
    const room = (await r.json())?.[0];
    if (!room?.id) return J({ error: 'ルームIDを取得できません。' }, 500);
    const hp = await hashPassword(password);
    r = await db('song_request_room_admin', { method: 'POST', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ streamer_id: room.id, password_salt: hp.salt, password_hash: hp.hash, password_iterations: hp.iterations }) });
    if (!r.ok) { await db(`song_request_streamers?id=eq.${room.id}`, { method: 'DELETE' }); return J({ error: '管理PWを設定できませんでした。' }, 500); }
    return J({ ok: true, room: { ...room, song_count: 0 } });
  }

  if (action === 'update_room') {
    const id = String(body?.id || '');
    if (!id) return J({ error: 'ルームIDがありません。' }, 400);
    const patch: Record<string, unknown> = {};
    if (Object.hasOwn(body, 'display_name')) patch.display_name = String(body.display_name || '').trim();
    if (Object.hasOwn(body, 'page_title')) patch.page_title = String(body.page_title || '').trim() || 'SONG REQUEST';
    if (Object.hasOwn(body, 'hero_message')) patch.hero_message = String(body.hero_message || '').trim();
    if (Object.hasOwn(body, 'active')) patch.active = !!body.active;
    patch.updated_at = new Date().toISOString();
    if (!patch.display_name && Object.hasOwn(body, 'display_name')) return J({ error: '配信者名は空にできません。' }, 400);
    const r = await db(`song_request_streamers?id=eq.${encodeURIComponent(id)}`, { method: 'PATCH', headers: { Prefer: 'return=representation' }, body: JSON.stringify(patch) });
    if (!r.ok) return J({ error: 'ルーム情報を更新できません。' }, 500);
    return J({ ok: true, room: (await r.json())?.[0] });
  }

  if (action === 'preview_import') {
    const id = String(body?.id || '');
    if (!id) return J({ error: 'ルームIDがありません。' }, 400);
    const room = await getRoom(id); if (!room) return J({ error: 'ルームが見つかりません。' }, 404);
    const rows = Array.isArray(body?.rows) ? body.rows : [];
    if (!rows.length) return J({ error: 'インポートする曲がありません。' }, 400);
    if (rows.length > 1000) return J({ error: '一度に登録できるのは1000曲までです。' }, 400);
    try {
      const a = await analyzeImport(id, rows);
      return J({ ok: true, room, summary: { total: a.total, insertable: a.insertable.length, existing_duplicates: a.existingDuplicates.length, internal_duplicates: a.internalDuplicates.length, invalid: a.invalid.length }, existing_duplicates: a.existingDuplicates.slice(0,100), internal_duplicates: a.internalDuplicates.slice(0,100), invalid: a.invalid.slice(0,100) });
    } catch (e) { return J({ error: e instanceof Error ? e.message : '確認できませんでした。' }, 500); }
  }

  if (action === 'bulk_import') {
    const id = String(body?.id || '');
    if (!id) return J({ error: 'ルームIDがありません。' }, 400);
    const room = await getRoom(id); if (!room) return J({ error: 'ルームが見つかりません。' }, 404);
    const rows = Array.isArray(body?.rows) ? body.rows : [];
    if (!rows.length) return J({ error: 'インポートする曲がありません。' }, 400);
    if (rows.length > 1000) return J({ error: '一度に登録できるのは1000曲までです。' }, 400);
    try {
      const a = await analyzeImport(id, rows);
      if (!a.insertable.length) return J({ ok: true, imported: 0, skipped: a.existingDuplicates.length + a.internalDuplicates.length, invalid: a.invalid.length, room });
      const payload = a.insertable.map((s: any, i: number) => ({ streamer_id: id, title: s.title, artist: s.artist, kana_group: s.kana_group, category: s.category, note: s.note, limited: s.limited, recommend: s.recommend, popular: s.popular, is_new: s.is_new, active: s.active, sort_order: a.maxSort + (i + 1) * 10 }));
      const r = await db('song_request_songs', { method: 'POST', headers: { Prefer: 'return=minimal' }, body: JSON.stringify(payload) });
      if (!r.ok) return J({ error: '一括登録に失敗しました。' }, 500);
      return J({ ok: true, imported: payload.length, skipped: a.existingDuplicates.length + a.internalDuplicates.length, invalid: a.invalid.length, room });
    } catch (e) { return J({ error: e instanceof Error ? e.message : '一括登録できませんでした。' }, 500); }
  }

  if (action === 'reset_room_password') {
    const id = String(body?.id || ''); const password = String(body?.password || '');
    if (!id) return J({ error: 'ルームIDがありません。' }, 400);
    if (password.length < 6) return J({ error: 'PWは6文字以上にしてください。' }, 400);
    const hp = await hashPassword(password);
    const r = await db(`song_request_room_admin?streamer_id=eq.${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ password_salt: hp.salt, password_hash: hp.hash, password_iterations: hp.iterations, updated_at: new Date().toISOString() }) });
    if (!r.ok) return J({ error: 'ルームPWを変更できません。' }, 500);
    await db(`song_request_room_sessions?streamer_id=eq.${encodeURIComponent(id)}`, { method: 'DELETE' });
    return J({ ok: true });
  }

  if (action === 'delete_room') {
    const id = String(body?.id || ''); const confirmSlug = String(body?.confirm_slug || '').trim().toLowerCase();
    if (!id) return J({ error: 'ルームIDがありません。' }, 400);
    let r = await db(`song_request_streamers?id=eq.${encodeURIComponent(id)}&select=id,slug,display_name`);
    const room = (await r.json())?.[0];
    if (!room) return J({ error: 'ルームが見つかりません。' }, 404);
    if (confirmSlug !== room.slug) return J({ error: '削除確認のURL用IDが一致しません。' }, 400);
    await db(`song_request_songs?streamer_id=eq.${encodeURIComponent(id)}`, { method: 'DELETE' });
    await db(`song_request_room_login_attempts?streamer_id=eq.${encodeURIComponent(id)}`, { method: 'DELETE' });
    await db(`song_request_room_sessions?streamer_id=eq.${encodeURIComponent(id)}`, { method: 'DELETE' });
    await db(`song_request_room_admin?streamer_id=eq.${encodeURIComponent(id)}`, { method: 'DELETE' });
    r = await db(`song_request_streamers?id=eq.${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (!r.ok) return J({ error: 'ルームを削除できません。' }, 500);
    return J({ ok: true });
  }

  if (action === 'change_master_password') {
    const password = String(body?.password || '');
    if (password.length < 6) return J({ error: '新しい管理PWは6文字以上にしてください。' }, 400);
    const hp = await hashPassword(password);
    const r = await db('song_request_admin_settings?id=eq.1', { method: 'PATCH', body: JSON.stringify({ password_salt: hp.salt, password_hash: hp.hash, password_iterations: hp.iterations, updated_at: new Date().toISOString() }) });
    if (!r.ok) return J({ error: '管理PWを変更できません。' }, 500);
    return J({ ok: true });
  }

  return J({ error: 'Unknown action' }, 400);
});