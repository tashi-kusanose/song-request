-- ISOLATED DEVELOPMENT DATABASE ONLY. Never run against production.
-- Prerequisites: install.sql applied and at least one disposable test room.
begin;
set local role service_role;
do $$
declare
  rid uuid; sid uuid := gen_random_uuid(); ops text[]; n integer;
begin
  select id into rid from public.song_request_streamers where slug='audit-test' limit 1;
  if rid is null then raise exception 'Create a disposable audit-test room first'; end if;
  if has_table_privilege('anon','public.song_request_song_history','SELECT,INSERT,UPDATE,DELETE')
    or has_table_privilege('authenticated','public.song_request_song_history','SELECT,INSERT,UPDATE,DELETE')
    or has_table_privilege('service_role','public.song_request_song_history','UPDATE,DELETE')
  then raise exception 'Unexpected audit privileges'; end if;
  insert into public.song_request_songs(id,streamer_id,title,artist) values(sid,rid,'Audit test','Test artist');
  update public.song_request_songs set title='Audit test edited' where id=sid;
  update public.song_request_songs set title=title where id=sid;
  update public.song_request_songs set active=false where id=sid;
  update public.song_request_songs set active=true where id=sid;
  delete from public.song_request_songs where id=sid;
  select array_agg(operation order by occurred_at,id),count(*) into ops,n
    from public.song_request_song_history where song_id=sid and streamer_id=rid;
  if n<>5 or ops<>array['add','edit','unpublish','publish','delete'] then
    raise exception 'Unexpected operation history: %',ops;
  end if;
  if not exists (select 1 from public.song_request_song_history where song_id=sid and operation='edit'
    and before_song->>'title'='Audit test' and after_song->>'title'='Audit test edited') then
    raise exception 'Snapshot mismatch';
  end if;
  if not exists (select 1 from public.song_request_song_history where song_id=sid and operation='delete'
    and before_song->>'title'='Audit test edited' and after_song is null) then raise exception 'Deleted snapshot missing'; end if;
  raise notice 'PASS: 5 operations, no-op exclusion, snapshots, permissions';
end;
$$;
rollback;
