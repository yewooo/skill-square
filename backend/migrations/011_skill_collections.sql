create table if not exists skill_square.collections (
  id bigint generated always as identity primary key,
  public_id text not null unique,
  slug text not null unique,
  title text not null,
  description text not null default '',
  curator_id bigint not null references skill_square.app_users(id),
  status text not null default 'draft',
  theme text not null default 'violet',
  icon text not null default 'workflow',
  sort_order integer not null default 0,
  published_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint collections_slug_check check (slug ~ '^[a-z0-9]+(?:-[a-z0-9]+)*$'),
  constraint collections_status_check check (status in ('draft', 'published', 'archived')),
  constraint collections_theme_check check (theme in ('violet', 'cyan', 'orange', 'green')),
  constraint collections_publication_check check (
    (status = 'published' and published_at is not null) or status <> 'published'
  )
);

create table if not exists skill_square.collection_items (
  collection_id bigint not null references skill_square.collections(id) on delete cascade,
  skill_id bigint not null references skill_square.skills(id) on delete cascade,
  position integer not null,
  note text not null default '',
  created_at timestamptz not null default now(),
  primary key (collection_id, skill_id),
  constraint collection_items_position_key unique (collection_id, position),
  constraint collection_items_position_check check (position > 0)
);

create index if not exists collections_curator_idx
  on skill_square.collections (curator_id);

create index if not exists collections_public_catalog_idx
  on skill_square.collections (sort_order, published_at desc, id)
  where status = 'published';

create index if not exists collection_items_skill_idx
  on skill_square.collection_items (skill_id, collection_id);

drop trigger if exists collections_touch_updated_at on skill_square.collections;
create trigger collections_touch_updated_at before update on skill_square.collections
for each row execute function skill_square.touch_updated_at();
