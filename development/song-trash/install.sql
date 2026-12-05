-- Phase 6: isolated development only. Apply after Phase 2 and 3.
begin;
alter table public.song_request_songs
  add column deleted_at timestamptz,
  add column deleted_was_active boolean,
  add constraint song_request_songs_trash_state_check check (
    (deleted_at is null and deleted_was_active is null) or
    (deleted_at is not null and deleted_was_active is not null and active=false)
  );
create index song_request_songs_trash_idx on public.song_request_songs(streamer_id,deleted_at desc,id desc) where deleted_at is not null;
-- Existing public RLS and request submission both require active=true; constraint forbids trashed active rows.
-- Phase 2 constraints were originally unnamed. Drop only the expected checks, identified by definition.
do $$
declare c record; n integer := 0;
begin
  for c in select conname from pg_constraint
    where conrelid='public.song_request_song_history'::regclass and contype='c'
      and pg_get_constraintdef(oid) like '%operation%' loop
    execute format('alter table public.song_request_song_history drop constraint %I',c.conname);
    n := n+1;
  end loop;
  if n<>2 then raise exception 'Unexpected history operation constraints: %',n; end if;
end;
$$;
alter table public.song_request_song_history
 add constraint song_history_operation_v6 check(operation in ('add','edit','publish','unpublish','delete','trash','restore')),
 add constraint song_history_snapshot_v6 check(
   (operation='add' and before_song is null and after_song is not null)
   or (operation='delete' and before_song is not null and after_song is null)
   or (operation in ('edit','publish','unpublish','trash','restore') and before_song is not null and after_song is not null)
 );
alter table public.song_request_song_errors drop constraint song_request_song_errors_operation_check,
 add constraint song_errors_operation_v6 check(operation in ('add','update','delete','restore'));
create or replace function song_audit.capture_song_change() returns trigger
language plpgsql security invoker set search_path = ''
as $$
declare
  op text;
  old_data jsonb;
  new_data jsonb;
  room_id uuid;
  target_id uuid;
begin
  if tg_op = 'INSERT' then
    op := 'add'; new_data := to_jsonb(new);
    room_id := new.streamer_id; target_id := new.id;
  elsif tg_op = 'DELETE' then
    op := 'delete'; old_data := to_jsonb(old);
    room_id := old.streamer_id; target_id := old.id;
  else
    if new.streamer_id is distinct from old.streamer_id or new.id is distinct from old.id then
      raise exception 'Song ID and room cannot be reassigned';
    end if;
    old_data := to_jsonb(old); new_data := to_jsonb(new);
    if (old_data - 'updated_at') = (new_data - 'updated_at') then return new; end if;
    op := case when old.deleted_at is null and new.deleted_at is not null then 'trash'
      when old.deleted_at is not null and new.deleted_at is null then 'restore'
      when new.active is distinct from old.active
      then case when new.active then 'publish' else 'unpublish' end
      else 'edit' end;
    room_id := new.streamer_id; target_id := new.id;
  end if;
  insert into public.song_request_song_history
    (streamer_id,song_id,operation,database_role,before_song,after_song)
    values (room_id,target_id,op,current_user,old_data,new_data);
  if tg_op='DELETE' then return old; end if;
  return new;
end;
$$;

commit;
