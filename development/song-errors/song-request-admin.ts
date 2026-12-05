const cors={
'Access-Control-Allow-Origin':'*',
'Access-Control-Allow-Headers':'content-type, x-admin-token',
'Access-Control-Allow-Methods':'POST, OPTIONS',
'Content-Type':'application/json; charset=utf-8'};
const J=(b:any,s=200)=>new Response(JSON.stringify(b),{status:s,headers:cors});
const URL=Deno.env.get('SUPABASE_URL')!;
const secretMap=JSON.parse(Deno.env.get('SUPABASE_SECRET_KEYS')||'{}');
const SERVICE=secretMap.default||Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
const baseHeaders:any={apikey:SERVICE,'Content-Type':'application/json'};
if(!String(SERVICE).startsWith('sb_secret_')) baseHeaders.Authorization=`Bearer ${SERVICE}`;
const b64=(a:Uint8Array)=>btoa(String.fromCharCode(...a));
const fromB64=(s:string)=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const b64url=(a:Uint8Array)=>b64(a).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
async function sha(s:string){return b64(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s))))}
async function derive(p:string,salt:string,it:number){const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(p),'PBKDF2',false,['deriveBits']);return b64(new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:fromB64(salt),iterations:it},k,256)))}
function eq(a:string,b:string){if(a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0}
async function db(path:string,init:RequestInit={}){return fetch(`${URL}/rest/v1/${path}`,{...init,headers:{...baseHeaders,...(init.headers||{})}})}
async function roomBySlug(slug:string){const r=await db(`song_request_streamers?slug=eq.${encodeURIComponent(slug)}&active=eq.true&select=id,slug,display_name,request_accepting`);if(!r.ok)return null;return (await r.json())?.[0]||null}
async function session(req:Request){const t=req.headers.get('x-admin-token')||'';if(!t)return {ok:false,hash:'',streamer_id:''};const h=await sha(t);const r=await db(`song_request_room_sessions?token_hash=eq.${encodeURIComponent(h)}&select=streamer_id,expires_at`);if(!r.ok)return {ok:false,hash:h,streamer_id:''};const a=await r.json();if(!Array.isArray(a)||!a[0]||!UUID_RE.test(String(a[0].streamer_id)))return {ok:false,hash:h,streamer_id:''};if(!Number.isFinite(Date.parse(a[0].expires_at))||Date.parse(a[0].expires_at)<=Date.now()){await db(`song_request_room_sessions?token_hash=eq.${encodeURIComponent(h)}`,{method:'DELETE'});return {ok:false,hash:h,streamer_id:''}}return {ok:true,hash:h,streamer_id:a[0].streamer_id}}
function isHex(v:any){return /^#[0-9a-fA-F]{6}$/.test(String(v||''))}
const UUID_RE=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const songOps=['add','update','delete','restore'];
function songDuplicateKey(value:unknown){return String(value??'').normalize('NFKC').toLowerCase().replace(/\s+/gu,'');}
async function findSongDuplicates(roomId:string,title:string,artist:string,excludeId:string){
  const t=songDuplicateKey(title),a=songDuplicateKey(artist);
  const matches:any[]=[];let cursor='',seen=0;
  while(true){
    const q=new URLSearchParams({streamer_id:'eq.'+roomId,deleted_at:'is.null',select:'id,title,artist,active',order:'id.asc',limit:'201'});
    if(cursor)q.set('id','gt.'+cursor);
    const r=await db('song_request_songs?'+q,{signal:AbortSignal.timeout(10000)});
    if(!r.ok)throw Error('duplicate lookup failed');
    const rows=await r.json();
    if(!Array.isArray(rows)||rows.length>201)throw Error('invalid duplicate lookup');
    const page=rows.slice(0,200);
    seen+=page.length;
    if(seen>10000||(seen===10000&&rows.length>200))throw Error('duplicate lookup limit');
    for(const row of page){
      if(row.id!==excludeId&&songDuplicateKey(row.title)===t&&songDuplicateKey(row.artist)===a)matches.push(row);
    }
    if(rows.length<=200)break;
    const next=page[page.length-1]?.id;if(!next||next===cursor)throw Error('invalid duplicate cursor');cursor=next;
  }
  return matches;
}
const clientStages=['authentication','network','response','refresh','visibility','unexpected'];
async function recordSongError(room:string,trace:string,source:string,operation:string,stage:string,status:number|null=null,code:string|null=null){
  const event={p_room:room,p_trace:trace,p_source:source,p_operation:operation,p_stage:stage,p_status:status,p_code:code};
  // Do not allow a failure in diagnostics to change the original operation result.
  try{
    const r=await db('rpc/song_request_record_error',{
      method:'POST',body:JSON.stringify(event),signal:AbortSignal.timeout(3000)
    });
    if(r.ok&&await r.json()===true)return true;
  }catch{}
  console.warn(JSON.stringify({type:'song_error_log_unavailable',trace_id:trace,source,operation,stage}));
  return false;
}

Deno.serve(async(req)=>{
 if(req.method==='OPTIONS')return new Response('ok',{headers:cors});
 if(req.method!=='POST')return J({error:'Method not allowed'},405);
 let body:any;try{body=await req.json()}catch{return J({error:'Invalid JSON'},400)}
 const action=String(body?.action||'');
 if(action==='login'){
   const slug=String(body?.room||'').trim().toLowerCase();
   const password=String(body?.password||'');
   if(!slug||!password)return J({error:'ルームとPWを入力してください。'},400);
   const room=await roomBySlug(slug);if(!room)return J({error:'このルームは利用できません。'},404);
   const forwarded=req.headers.get('x-forwarded-for')||req.headers.get('cf-connecting-ip')||'unknown';
   const ip=forwarded.split(',')[0].trim(), iph=await sha(ip);
   let r=await db(`song_request_room_login_attempts?streamer_id=eq.${encodeURIComponent(room.id)}&ip_hash=eq.${encodeURIComponent(iph)}&select=*`);let attempts=await r.json();const at=attempts?.[0];
   if(at?.locked_until&&new Date(at.locked_until).getTime()>Date.now())return J({error:'試行回数が多いため、しばらくしてからお試しください。'},429);
   r=await db(`song_request_room_admin?streamer_id=eq.${encodeURIComponent(room.id)}&select=password_salt,password_hash,password_iterations`);const st=(await r.json())?.[0];if(!st)return J({error:'管理設定を取得できません。'},500);
   const ph=await derive(password,st.password_salt,st.password_iterations);
   if(!eq(ph,st.password_hash)){
     const next=(at?.fail_count||0)+1, lock=next>=5?new Date(Date.now()+15*60*1000).toISOString():null;
     await db('song_request_room_login_attempts?on_conflict=streamer_id,ip_hash',{method:'POST',headers:{Prefer:'resolution=merge-duplicates'},body:JSON.stringify({streamer_id:room.id,ip_hash:iph,fail_count:next>=5?0:next,locked_until:lock,updated_at:new Date().toISOString()})});
     return J({error:'パスワードが違います。'},401);
   }
   await db(`song_request_room_login_attempts?streamer_id=eq.${encodeURIComponent(room.id)}&ip_hash=eq.${encodeURIComponent(iph)}`,{method:'DELETE'});
   const token=b64url(crypto.getRandomValues(new Uint8Array(32))), th=await sha(token), exp=new Date(Date.now()+12*60*60*1000).toISOString();
   r=await db('song_request_room_sessions',{method:'POST',headers:{Prefer:'return=minimal'},body:JSON.stringify({token_hash:th,streamer_id:room.id,expires_at:exp})});if(!r.ok)return J({error:'ログインセッションを作成できません。'},500);
   return J({ok:true,token,expires_at:exp,room:{slug:room.slug,display_name:room.display_name}});
 }
 if(action==='submit_request'){
   const slug=String(body?.room||'').trim().toLowerCase();
   const songId=String(body?.song_id||'').trim();
   const requesterName=String(body?.requester_name||'').trim().slice(0,40);
   if(!slug||!songId)return J({error:'曲を選択してください。'},400);
   if(!requesterName)return J({error:'TikTok名を入力してください。'},400);
   const room=await roomBySlug(slug);if(!room)return J({error:'このルームは利用できません。'},404);
   if(room.request_accepting===false)return J({error:'現在リクエスト受付を停止しています。'},409);

   let r=await db(`song_request_songs?id=eq.${encodeURIComponent(songId)}&streamer_id=eq.${encodeURIComponent(room.id)}&active=eq.true&select=id,title,artist`);
   if(!r.ok)return J({error:'曲情報を確認できませんでした。'},500);
   const song=(await r.json())?.[0];if(!song)return J({error:'この曲は現在リクエストできません。'},404);

   const forwarded=req.headers.get('x-forwarded-for')||req.headers.get('cf-connecting-ip')||'unknown';
   const ip=forwarded.split(',')[0].trim(), requesterHash=await sha('request:'+ip);
   const since5=new Date(Date.now()-5000).toISOString();
   r=await db(`song_request_queue?streamer_id=eq.${encodeURIComponent(room.id)}&requester_hash=eq.${encodeURIComponent(requesterHash)}&created_at=gte.${encodeURIComponent(since5)}&select=id&limit=1`);
   if(r.ok&&(await r.json())?.[0])return J({error:'連続送信を防ぐため、少し待ってからリクエストしてください。'},429);

   const since30=new Date(Date.now()-30000).toISOString();
   r=await db(`song_request_queue?streamer_id=eq.${encodeURIComponent(room.id)}&requester_hash=eq.${encodeURIComponent(requesterHash)}&song_id=eq.${encodeURIComponent(song.id)}&created_at=gte.${encodeURIComponent(since30)}&select=id&limit=1`);
   if(r.ok&&(await r.json())?.[0])return J({error:'同じ曲は少し時間を空けてからリクエストしてください。'},429);

   const row={streamer_id:room.id,song_id:song.id,song_title:song.title,artist:song.artist,requester_name:requesterName,requester_hash:requesterHash,status:'new'};
   r=await db('song_request_queue',{method:'POST',headers:{Prefer:'return=representation'},body:JSON.stringify(row)});
   if(!r.ok)return J({error:'リクエストを送信できませんでした。'},500);
   const created=(await r.json())?.[0];
   return J({ok:true,request:{id:created?.id,song_title:song.title,artist:song.artist,requester_name:requesterName,created_at:created?.created_at}});
 }
 const s=await session(req);if(!s.ok){
 if(songOps.includes(action)){const trace=UUID_RE.test(String(body?.trace_id||''))?String(body.trace_id):crypto.randomUUID();console.warn(JSON.stringify({type:'song_error',trace_id:trace,operation:action,stage:'authentication'}));return J({error:'管理ログインが必要です。',trace_id:trace},401);}
 return J({error:'管理ログインが必要です。'},401);
}
// New clients bind every admin request to their loaded room. Legacy clients omit the field.
if(body?.expected_room_id!==undefined&&body.expected_room_id!==s.streamer_id)
 return J({error:'管理ルームが一致しません。再ログインしてください。'},403);
// Phase 4: session determines room; client cannot override it.
if(action==='list_admin_songs'||action==='get_admin_song'){
  const single=action==='get_admin_song';
  const id=String(body?.id||''),after=String(body?.after||'');
  if((single&&!UUID_RE.test(id))||(!single&&after&&!UUID_RE.test(after)))return J({error:'曲IDが不正です。'},400);
  const q=new URLSearchParams({
    streamer_id:'eq.'+s.streamer_id,deleted_at:'is.null',
    select:'id,streamer_id,title,artist,kana_group,category,note,limited,recommend,popular,is_new,active,sort_order,created_at,updated_at',
    order:'id.asc',limit:single?'1':'201'
  });
  if(single)q.set('id','eq.'+id);
  else if(after)q.set('id','gt.'+after);
  try{
    const r=await db('song_request_songs?'+q,{signal:AbortSignal.timeout(10000)});
    if(!r.ok)return J({error:'管理用歌リストを取得できませんでした。'},503);
    const rows=await r.json();
    if(!Array.isArray(rows))return J({error:'取得結果が不正です。'},500);
    if(single)return J({ok:true,streamer_id:s.streamer_id,song:rows[0]??null});
    const page=rows.slice(0,200);
    return J({ok:true,streamer_id:s.streamer_id,songs:page,next:rows.length>200?page[page.length-1].id:null});
  }catch{return J({error:'管理用歌リストの通信に失敗しました。'},503);}
}

if(action==='list_trash'||action==='get_trash_song'){
  const single=action==='get_trash_song',id=String(body?.id||''),offset=Number(body?.offset??0);
  if((single&&!UUID_RE.test(id))||!Number.isSafeInteger(offset)||offset<0||offset>1000000)return J({error:'指定が不正です。'},400);
  const q=new URLSearchParams({streamer_id:'eq.'+s.streamer_id,deleted_at:'not.is.null',select:'id,streamer_id,title,artist,kana_group,category,note,limited,recommend,popular,is_new,active,sort_order,created_at,updated_at,deleted_at,deleted_was_active',order:'deleted_at.desc,id.desc',limit:single?'1':'51',offset:single?'0':String(offset)});
  if(single)q.set('id','eq.'+id);
  try{
    const r=await db('song_request_songs?'+q,{signal:AbortSignal.timeout(10000)});
    if(!r.ok)return J({error:'ゴミ箱を取得できませんでした。'},503);
    const rows=await r.json();if(!Array.isArray(rows))return J({error:'取得結果が不正です。'},500);
    return single?J({ok:true,streamer_id:s.streamer_id,song:rows[0]??null}):J({ok:true,streamer_id:s.streamer_id,songs:rows.slice(0,50),has_more:rows.length>50});
  }catch{return J({error:'ゴミ箱の取得に失敗しました。'},503);}
}
if(action==='list_song_history'){
  const offset=Number(body?.offset??0);
  if(!Number.isSafeInteger(offset)||offset<0||offset>1000000)
    return J({error:'ページ指定が不正です。'},400);
  const q=new URLSearchParams({
    streamer_id:'eq.'+s.streamer_id,
    select:'id,song_id,operation,occurred_at,result,before_song,after_song',
    order:'occurred_at.desc,id.desc',
    limit:'51',offset:String(offset)
  });
  const r=await db('song_request_song_history?'+q);
  if(!r.ok)return J({error:'操作履歴を取得できませんでした。'},500);
  const rows=await r.json();
  if(!Array.isArray(rows))return J({error:'操作履歴の取得結果が不正です。'},500);
  return J({ok:true,history:rows.slice(0,50),has_more:rows.length>50});
}

if(action==='report_song_error'){
  const trace=String(body?.trace_id||''),op=String(body?.operation||''),stage=String(body?.stage||'');
  if(!UUID_RE.test(trace)||!songOps.includes(op)||!clientStages.includes(stage))return J({error:'診断情報が不正です。'},400);
  const status=Number.isInteger(body?.http_status)&&body.http_status>=100&&body.http_status<=599?body.http_status:null;
  const stored=await recordSongError(s.streamer_id,trace,'client',op,stage,status);
  return stored?J({ok:true}):J({error:'診断記録を保存できませんでした。'},503);
}
if(action==='list_song_errors'){
  const offset=Number(body?.offset??0);
  if(!Number.isSafeInteger(offset)||offset<0||offset>1000000)return J({error:'ページ指定が不正です。'},400);
  const q=new URLSearchParams({streamer_id:'eq.'+s.streamer_id,select:'trace_id,source,operation,stage,http_status,database_code,occurred_at',order:'occurred_at.desc,id.desc',limit:'51',offset:String(offset)});
  const r=await db('song_request_song_errors?'+q);
  if(!r.ok)return J({error:'エラー履歴を取得できませんでした。'},500);
  const rows=await r.json();
  if(!Array.isArray(rows))return J({error:'取得結果が不正です。'},500);
  return J({ok:true,errors:rows.slice(0,50),has_more:rows.length>50});
}

 if(action==='get_request_board_link'){
   const r=await db(`song_request_board_access?streamer_id=eq.${encodeURIComponent(s.streamer_id)}&select=access_key`);
   if(!r.ok)return J({error:'受付ボードURLを取得できませんでした。'},500);
   const row=(await r.json())?.[0];
   if(!row)return J({error:'受付ボードURLが準備されていません。'},404);
   return J({ok:true,access_key:row.access_key});
 }
 if(action==='list_requests'){
   const limit=Math.min(Math.max(Number(body?.limit)||100,1),200);
   const r=await db(`song_request_queue?streamer_id=eq.${encodeURIComponent(s.streamer_id)}&select=id,song_id,song_title,artist,requester_name,status,created_at,updated_at,handled_at&order=created_at.desc&limit=${limit}`);
   if(!r.ok)return J({error:'リクエスト一覧を取得できませんでした。'},500);
   const rr=await db(`song_request_streamers?id=eq.${encodeURIComponent(s.streamer_id)}&select=request_accepting`);
   const roomState=rr.ok?(await rr.json())?.[0]:null;
   return J({ok:true,requests:await r.json(),request_accepting:roomState?.request_accepting!==false});
 }
 if(action==='update_request_accepting'){
   const enabled=!!body?.enabled;
   const r=await db(`song_request_streamers?id=eq.${encodeURIComponent(s.streamer_id)}`,{method:'PATCH',headers:{Prefer:'return=representation'},body:JSON.stringify({request_accepting:enabled,updated_at:new Date().toISOString()})});
   if(!r.ok)return J({error:'受付状態を変更できませんでした。'},500);
   const row=(await r.json())?.[0];if(!row)return J({error:'ルーム情報を更新できませんでした。'},404);
   return J({ok:true,request_accepting:row.request_accepting!==false});
 }
 if(action==='update_request'){
   const id=String(body?.id||'').trim();
   const status=String(body?.status||'').trim();
   if(!id||!['new','next','done','skipped'].includes(status))return J({error:'更新内容が正しくありません。'},400);
   const patch:any={status,updated_at:new Date().toISOString(),handled_at:['done','skipped'].includes(status)?new Date().toISOString():null};
   const r=await db(`song_request_queue?id=eq.${encodeURIComponent(id)}&streamer_id=eq.${encodeURIComponent(s.streamer_id)}`,{method:'PATCH',headers:{Prefer:'return=representation'},body:JSON.stringify(patch)});
   if(!r.ok)return J({error:'リクエストを更新できませんでした。'},500);
   const row=(await r.json())?.[0];if(!row)return J({error:'このリクエストは見つかりません。'},404);
   return J({ok:true,request:row});
 }
 if(action==='delete_request_history'){
   const id=String(body?.id||'').trim();
   if(!id)return J({error:'削除対象がありません。'},400);
   const r=await db(`song_request_queue?id=eq.${encodeURIComponent(id)}&streamer_id=eq.${encodeURIComponent(s.streamer_id)}&status=in.(done,skipped)`,{method:'DELETE',headers:{Prefer:'return=representation'}});
   if(!r.ok)return J({error:'履歴を削除できませんでした。'},500);
   const rows=await r.json();
   if(!rows?.length)return J({error:'削除できる履歴が見つかりません。'},404);
   return J({ok:true,deleted:rows.length});
 }
 if(action==='clear_request_history'){
   const r=await db(`song_request_queue?streamer_id=eq.${encodeURIComponent(s.streamer_id)}&status=in.(done,skipped)`,{method:'DELETE',headers:{Prefer:'return=representation'}});
   if(!r.ok)return J({error:'対応履歴を削除できませんでした。'},500);
   const rows=await r.json();
   return J({ok:true,deleted:rows?.length||0});
 }
 if(action==='logout'){await db(`song_request_room_sessions?token_hash=eq.${encodeURIComponent(s.hash)}`,{method:'DELETE'});return J({ok:true})}
 if(songOps.includes(action)){
  const trace=UUID_RE.test(String(body?.trace_id||''))?String(body.trace_id):crypto.randomUUID();
  async function songDbFailure(r:Response){
    let code:string|null=null;
    try{const d=await r.json();if(typeof d?.code==='string'&&/^[A-Z0-9]{5}$/.test(d.code))code=d.code;}catch{}
    await recordSongError(s.streamer_id,trace,'server',action,'database',r.status,code);
    return J({error:'データベース処理に失敗しました。',trace_id:trace},r.status>=500?503:400);
  }
  async function duplicateGuard(title:string,artist:string,excludeId=''):Promise<Response|null>{
    const candidates=await findSongDuplicates(s.streamer_id,title,artist,excludeId);
    if(!candidates.length)return null;
    const confirmation=await sha(JSON.stringify([s.streamer_id,excludeId,title,artist,candidates.map(r=>r.id).sort()]));
    if(body?.duplicate_confirmation===confirmation)return null;
    return J({ok:false,code:'DUPLICATE_CONFIRMATION_REQUIRED',error:'同じ曲名・アーティスト名の登録候補があります。',duplicate_count:candidates.length,duplicates:candidates.slice(0,10),duplicate_confirmation:confirmation},409);
  }
  async function runSongMutation():Promise<Response>{
if(action==='add'){
   const x=body?.song||{},title=String(x.title||'').trim(),artist=String(x.artist||'').trim();if(!songDuplicateKey(title)||!songDuplicateKey(artist))return J({error:'曲名とアーティスト名は必須です。'},400);
   const warning=await duplicateGuard(title,artist);if(warning)return warning;
   let r=await db(`song_request_songs?streamer_id=eq.${encodeURIComponent(s.streamer_id)}&select=sort_order&order=sort_order.desc&limit=1`);if(!r.ok)return await songDbFailure(r);const mx=(await r.json())?.[0]?.sort_order||0;
   const row={streamer_id:s.streamer_id,title,artist,kana_group:String(x.kana_group||'その他'),category:String(x.category||'artist'),note:String(x.note||''),limited:!!x.limited,recommend:!!x.recommend,popular:!!x.popular,is_new:!!x.is_new,active:x.active!==false,sort_order:mx+10};
   r=await db('song_request_songs',{method:'POST',headers:{Prefer:'return=representation'},body:JSON.stringify(row)});if(!r.ok)return await songDbFailure(r);return J({ok:true,song:(await r.json())?.[0]});
 }
 if(action==='update'){
   const id=String(body?.id||'');if(!id)return J({error:'IDがありません。'},400);const x=body?.song||{},allow=['title','artist','kana_group','category','note','limited','recommend','popular','is_new','active','sort_order'],p:any={};for(const k of allow)if(Object.hasOwn(x,k))p[k]=x[k];if('title'in p)p.title=String(p.title).trim();if('artist'in p)p.artist=String(p.artist).trim();
   if('title'in p||'artist'in p){
     if(!UUID_RE.test(id))return J({error:'曲IDが不正です。'},400);
     const q=new URLSearchParams({streamer_id:'eq.'+s.streamer_id,id:'eq.'+id,deleted_at:'is.null',select:'title,artist',limit:'1'});
     const oldResponse=await db('song_request_songs?'+q);if(!oldResponse.ok)return await songDbFailure(oldResponse);
     const current=(await oldResponse.json())?.[0];if(!current)return J({error:'このルームの曲ではありません。'},404);
     const title=String(p.title??current.title),artist=String(p.artist??current.artist);
     if(!songDuplicateKey(title)||!songDuplicateKey(artist))return J({error:'曲名とアーティスト名は必須です。'},400);
     if(songDuplicateKey(title)!==songDuplicateKey(current.title)||songDuplicateKey(artist)!==songDuplicateKey(current.artist)){
       const warning=await duplicateGuard(title,artist,id);if(warning)return warning;
     }
   }
   const r=await db(`song_request_songs?id=eq.${encodeURIComponent(id)}&streamer_id=eq.${encodeURIComponent(s.streamer_id)}&deleted_at=is.null`,{method:'PATCH',headers:{Prefer:'return=representation'},body:JSON.stringify(p)});if(!r.ok)return await songDbFailure(r);const rows=await r.json();if(!rows?.[0])return J({error:'このルームの曲ではありません。'},404);return J({ok:true,song:rows[0]});
 }
 if(action==='delete'||action==='restore'){
   const id=String(body?.id||'');if(!UUID_RE.test(id))return J({error:'曲IDが不正です。'},400);
   const restore=action==='restore';
   const q=new URLSearchParams({id:'eq.'+id,streamer_id:'eq.'+s.streamer_id,deleted_at:restore?'not.is.null':'is.null',select:'*',limit:'1'});
   const old=await db('song_request_songs?'+q);if(!old.ok)return await songDbFailure(old);
   const row=(await old.json())?.[0];if(!row)return J({error:'対象曲が見つかりません。'},404);
   if(restore){
     const warning=await duplicateGuard(row.title,row.artist,id);if(warning)return warning;
   }
   q.delete('select');q.delete('limit');q.set('updated_at','eq.'+row.updated_at);
   const patch=restore?{deleted_at:null,deleted_was_active:null,active:row.deleted_was_active===true&&body?.restore_public===true}:{deleted_at:new Date().toISOString(),deleted_was_active:row.active,active:false};
   const r=await db('song_request_songs?'+q,{method:'PATCH',headers:{Prefer:'return=representation'},body:JSON.stringify(patch)});
   if(!r.ok)return await songDbFailure(r);
   const rows=await r.json();if(!rows?.[0])return J({error:'他の操作で曲の状態が変わりました。再取得してください。'},409);
   return J({ok:true,song:rows[0]});
 }
    return J({error:'操作が不正です。'},400);
  }
  try{
    const response=await runSongMutation();
    if(!response.ok){
      const d=await response.json();
      if(response.status===409&&d.code==='DUPLICATE_CONFIRMATION_REQUIRED')return J(d,409);
      if(!d.trace_id)await recordSongError(s.streamer_id,trace,'server',action,response.status===404?'not_found':'validation',response.status);
      return J({error:d.error||'操作に失敗しました。',trace_id:trace},response.status);
    }
    return response;
  }catch{
    await recordSongError(s.streamer_id,trace,'server',action,'unexpected',500);
    return J({error:'処理結果を確認できませんでした。',trace_id:trace},500);
  }
}

 if(action==='change_password'){
   const p=String(body?.new_password||'');if(p.length<6)return J({error:'新しいPWは6文字以上にしてください。'},400);const salt=b64(crypto.getRandomValues(new Uint8Array(16))),it=210000,hash=await derive(p,salt,it);
   const r=await db(`song_request_room_admin?streamer_id=eq.${encodeURIComponent(s.streamer_id)}`,{method:'PATCH',body:JSON.stringify({password_salt:salt,password_hash:hash,password_iterations:it,updated_at:new Date().toISOString()})});if(!r.ok)return J({error:'PWを変更できませんでした。'},500);return J({ok:true});
 }
 if(action==='update_header'){
   const x=body?.header||{};
   const eyebrow_text=String(x.eyebrow_text??'').trim();
   const page_title=String(x.page_title??'').trim();
   const display_name=String(x.display_name??'').trim();
   const hero_message=String(x.hero_message??'').trim();
   const count_label=String(x.count_label??'').trim();
   if(eyebrow_text.length>40)return J({error:'上段小見出しは40文字以内にしてください。'},400);
   if(page_title.length>60)return J({error:'メインタイトルは60文字以内にしてください。'},400);
   if(display_name.length>50)return J({error:'配信者名は50文字以内にしてください。'},400);
   if(hero_message.length>200)return J({error:'紹介文は200文字以内にしてください。'},400);
   if(count_label.length>20)return J({error:'曲数横の文字は20文字以内にしてください。'},400);
   const patch={eyebrow_text,page_title,display_name,hero_message,count_label,updated_at:new Date().toISOString()};
   const r=await db(`song_request_streamers?id=eq.${encodeURIComponent(s.streamer_id)}`,{method:'PATCH',headers:{Prefer:'return=representation'},body:JSON.stringify(patch)});
   if(!r.ok)return J({error:'ヘッダー文字を保存できませんでした。'},500);
   const row=(await r.json())?.[0];
   if(!row)return J({error:'ルーム情報を更新できませんでした。'},404);
   return J({ok:true,header:{eyebrow_text:row.eyebrow_text,page_title:row.page_title,display_name:row.display_name,hero_message:row.hero_message,count_label:row.count_label}});
 }
 if(action==='update_theme'){
   const x=body?.theme||{};
   const presets=['neon_pink','midnight_blue','sunset','emerald','monochrome'];
   const heroes=['glow','minimal','solid'];
   const cards=['glass','solid','outline'];
   const theme:any={};
   if(presets.includes(String(x.preset)))theme.preset=String(x.preset);
   for(const k of ['accent','accent2','background','panel']){if(Object.hasOwn(x,k)){if(!isHex(x[k]))return J({error:'色は #RRGGBB 形式で指定してください。'},400);theme[k]=String(x[k])}}
   if(heroes.includes(String(x.hero)))theme.hero=String(x.hero);
   if(cards.includes(String(x.card)))theme.card=String(x.card);
   if(Object.hasOwn(x,'show_mic'))theme.show_mic=!!x.show_mic;
   const r=await db(`song_request_streamers?id=eq.${encodeURIComponent(s.streamer_id)}`,{method:'PATCH',headers:{Prefer:'return=representation'},body:JSON.stringify({theme,updated_at:new Date().toISOString()})});
   if(!r.ok)return J({error:'デザイン設定を保存できませんでした。'},500);
   return J({ok:true,theme:(await r.json())?.[0]?.theme||theme});
 }
 return J({error:'Unknown action'},400);
});