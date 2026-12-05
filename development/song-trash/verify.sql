-- Isolated development DB only, after Phase 2, 3 and 6 installations.
begin;
set local role service_role;
do $$
declare rid uuid; sid uuid:=gen_random_uuid(); events text[]; stamp timestamptz; row_data public.song_request_songs%rowtype;
begin
 select id into rid from public.song_request_streamers where slug='audit-test' limit 1;
 if rid is null then raise exception 'Create disposable audit-test room'; end if;
 insert into public.song_request_songs(id,streamer_id,title,artist,note,active) values(sid,rid,'Trash test','Test artist','Keep note',true) returning created_at into stamp;
 update public.song_request_songs set active=false,deleted_at=clock_timestamp(),deleted_was_active=true where id=sid;
 begin
   update public.song_request_songs set active=true where id=sid;
   raise exception 'Trash state check failed to prevent publishing';
 exception when check_violation then null;
 end;
 update public.song_request_songs set active=true,deleted_at=null,deleted_was_active=null where id=sid;
 select * into row_data from public.song_request_songs where id=sid;
 if row_data.id<>sid or row_data.note<>'Keep note' or row_data.created_at<>stamp or row_data.active is distinct from true then raise exception 'Restore did not preserve values'; end if;
 select array_agg(operation order by occurred_at,id) into events from public.song_request_song_history where song_id=sid;
 if events is distinct from array['add','trash','restore'] then raise exception 'History mismatch: %',events; end if;
 update public.song_request_songs set active=false where id=sid;
 update public.song_request_songs set deleted_at=clock_timestamp(),deleted_was_active=false where id=sid;
 update public.song_request_songs set deleted_at=null,deleted_was_active=null,active=false where id=sid;
 if not exists(select 1 from public.song_request_songs where id=sid and not active and deleted_at is null) then raise exception 'Private restore failed'; end if;
 raise notice 'PASS: soft delete, original ID and fields, history, private restore, state constraint';
end;
$$;
rollback;
