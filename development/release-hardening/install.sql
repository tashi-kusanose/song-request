-- Phase 7 safety hardening. Isolated DB first; apply after Phases 2, 3, 6.
begin;
-- Atomic quota, scoped to each room and source. Never expose to browser roles.
create function public.song_request_record_error(p_room uuid,p_trace uuid,p_source text,p_operation text,p_stage text,p_status integer,p_code text)
returns boolean language plpgsql security invoker set search_path=''
as $$
declare n_min bigint; n_day bigint;
begin
 if p_source not in ('client','server') then return false; end if;
 perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_room::text || ':' || p_source, 0));
 if exists(select 1 from public.song_request_song_errors where streamer_id=p_room and trace_id=p_trace and source=p_source) then return true; end if;
 select count(*) filter(where occurred_at>=clock_timestamp()-interval '1 minute'),count(*)
 into n_min,n_day from public.song_request_song_errors
 where streamer_id=p_room and source=p_source and occurred_at>=clock_timestamp()-interval '24 hours';
 if n_min>=30 or n_day>=200 then return false; end if;
 insert into public.song_request_song_errors(streamer_id,trace_id,source,operation,stage,http_status,database_code)
 values(p_room,p_trace,p_source,p_operation,p_stage,p_status,p_code);
 return true;
end;
$$;
revoke all on function public.song_request_record_error(uuid,uuid,text,text,text,integer,text) from public,anon,authenticated;
grant execute on function public.song_request_record_error(uuid,uuid,text,text,text,integer,text) to service_role;
commit;
