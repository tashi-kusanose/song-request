// Development only. Set a verified isolated test backend URL + its publishable/anon key in a local/test copy.
window.SONG_LIST_TEST_BACKEND = null;
window.songListTestBackend = function(){
 const c=window.SONG_LIST_TEST_BACKEND;
 try{
  const u=new window.URL(c?.url||'');
  const local=['localhost','127.0.0.1','[::1]'].includes(u.hostname);
  const key=c?.publishableKey;
  let publicKey=typeof key==='string'&&key.startsWith('sb_publishable_');
  if(!publicKey&&typeof key==='string'&&key.startsWith('eyJ')){
    try{publicKey=JSON.parse(atob(key.split('.')[1].replace(/-/g,'+').replace(/_/g,'/'))).role==='anon';}catch{}
  }
  if(publicKey&&(local?['http:','https:'].includes(u.protocol):u.protocol==='https:')&&
    !['esfgrykcvdctnvdqipbj.supabase.co','gsyddnwcpjzflnvtjmgy.supabase.co'].includes(u.hostname)&&
    !u.username&&!u.password&&!u.search&&!u.hash&&u.pathname==='/'&&(local||u.hostname.endsWith('.supabase.co')))
    return {url:u.origin,publishableKey:key};
 }catch{}
 document.body.replaceChildren();
 const notice=document.createElement('main');notice.style.cssText='max-width:560px;margin:12vh auto;padding:24px;color:#eee;font:16px/1.7 sans-serif';
 notice.textContent='開発環境：分離テスト用の接続設定が未登録です。本番データ保護のため、この画面からの通信・編集を停止しています。';
 document.body.append(notice);throw Error('ISOLATED_TEST_BACKEND_REQUIRED');
};
