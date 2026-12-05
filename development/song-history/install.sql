-- Phase 2: deploy only after isolated development verification.
-- Run as database owner. Do not run on production until approved.
begin;
create schema if not exists song_audit;
revoke all on schema song_audit from public, anon, authenticated;
create table public.song_request_song_history (
  id uuid primary key default gen_random_uuid(),
  streamer_id uuid not null,
  song_id uuid not null,
  operation text not null check (operation in ('add','edit','publish','unpublish','delete')),
  occurred_at timestamptz not null default clock_timestamp(),
  result text not null default 'committed' check (result='committed'),
  database_role text not null,
  before_song jsonb,
  after_song jsonb,
  check ((operation='add' and before_song is null and after_song is not null)
      or (operation='delete' and before_song is not null and after_song is null)
      or (operation in ('edit','publish','unpublish') and before_song is not null and after_song is not null))
);
-- No FK to songs: history must survive deletion.
create index song_history_room_time_idx on public.song_request_song_history(streamer_id,occurred_at desc,id desc);
create index song_history_song_time_idx on public.song_request_song_history(song_id,occurred_at desc);
alter table public.song_request_song_history enable row level security;
revoke all on public.song_request_song_history from public, anon, authenticated, service_role;
grant select, insert on public.song_request_song_history to service_role;
-- Existing writes use the service role. No SECURITY DEFINER escalation.
create function song_audit.capture_song_change() returns trigger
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
    op := case when new.active is distinct from old.active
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
revoke all on function song_audit.capture_song_change() from public, anon, authenticated;
grant usage on schema song_audit to service_role;
grant execute on function song_audit.capture_song_change() to service_role;
create trigger song_request_songs_audit
after insert or update or delete on public.song_request_songs
for each row execute function song_audit.capture_song_change();
commit;
