alter table skill_square.collections
  add column if not exists revision integer not null default 1;

alter table skill_square.collections
  drop constraint if exists collections_revision_check;
alter table skill_square.collections
  add constraint collections_revision_check check (revision > 0);

create table if not exists skill_square.collection_events (
  id bigint generated always as identity primary key,
  collection_id bigint not null references skill_square.collections(id) on delete cascade,
  actor_id bigint references skill_square.app_users(id),
  event_type text not null,
  from_status text,
  to_status text,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  constraint collection_events_type_check check (
    event_type in ('created', 'updated', 'items_reordered', 'published', 'archived', 'restored')
  )
);

create index if not exists collection_events_collection_created_idx
  on skill_square.collection_events (collection_id, created_at desc, id desc);
