-- Isolated test DB only, after Phase 7 install. All inserts roll back.
begin;
set local role service_role;
do $$
declare rid uuid:=gen_random_uuid(); tid uuid:=gen_random_uuid(); i integer; n integer;
begin
 if not public.song_request_record_error(rid,tid,'client','add','network',null,null) then raise exception 'first event failed'; end if;
 if not public.song_request_record_error(rid,tid,'client','add','network',null,null) then raise exception 'duplicate trace not idempotent'; end if;
 for i in 1..29 loop
   if not public.song_request_record_error(rid,gen_random_uuid(),'client','add','network',null,null) then raise exception 'unexpected quota at %',i; end if;
 end loop;
 if public.song_request_record_error(rid,gen_random_uuid(),'client','add','network',null,null) then raise exception 'minute quota failed'; end if;
 if not public.song_request_record_error(rid,gen_random_uuid(),'server','add','database',400,'23505') then raise exception 'source isolation failed'; end if;
 select count(*) into n from public.song_request_song_errors where streamer_id=rid;
 if n<>31 then raise exception 'unexpected count %',n; end if;
 if has_function_privilege('anon','public.song_request_record_error(uuid,uuid,text,text,text,integer,text)','EXECUTE') or has_function_privilege('authenticated','public.song_request_record_error(uuid,uuid,text,text,text,integer,text)','EXECUTE') then raise exception 'public privilege leak'; end if;
 raise notice 'PASS: quota, deduplication, source separation and access grants';
end;
$$;
rollback;
