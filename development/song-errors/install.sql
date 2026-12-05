-- Isolated development only; production installation requires approval.
begin;
create table public.song_request_song_errors (
  id uuid primary key default gen_random_uuid(),
  streamer_id uuid not null,
  trace_id uuid not null,
  source text not null check(source in ('server','client')),
  operation text not null check(operation in ('add','update','delete')),
  stage text not null check(stage in ('validation','authentication','database','not_found','network','response','refresh','visibility','unexpected')),
  http_status integer check(http_status between 100 and 599),
  database_code text check(database_code ~ '^[A-Z0-9]{5}$'),
  occurred_at timestamptz not null default clock_timestamp(),
  unique(streamer_id,trace_id,source)
);
create index song_errors_room_time_idx on public.song_request_song_errors(streamer_id,occurred_at desc,id desc);
alter table public.song_request_song_errors enable row level security;
revoke all on public.song_request_song_errors from public,anon,authenticated,service_role;
grant insert,select on public.song_request_song_errors to service_role;
commit;
