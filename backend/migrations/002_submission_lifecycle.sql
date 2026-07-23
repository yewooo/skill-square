alter table skill_square.submissions
  add column if not exists revision integer not null default 1,
  add column if not exists unpublished_at timestamptz;

alter table skill_square.submissions
  drop constraint if exists submissions_status_check;

alter table skill_square.submissions
  add constraint submissions_status_check check (
    status in (
      'draft', 'pending_review', 'changes_requested', 'approved',
      'rejected', 'withdrawn', 'unpublished'
    )
  );

create table if not exists skill_square.submission_events (
  id bigint generated always as identity primary key,
  submission_id bigint references skill_square.submissions(id) on delete set null,
  submission_public_id text not null,
  actor_id bigint references skill_square.app_users(id) on delete set null,
  event_type text not null,
  from_status text,
  to_status text,
  comment text not null default '',
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  constraint submission_events_type_check check (
    event_type in (
      'imported', 'created', 'draft_saved', 'updated', 'archive_replaced',
      'submitted', 'resubmitted', 'withdrawn', 'approved', 'rejected',
      'changes_requested', 'unpublished', 'restored', 'deleted'
    )
  )
);

create index if not exists submission_events_submission_created_idx
  on skill_square.submission_events (submission_id, created_at desc);

create index if not exists submission_events_public_id_created_idx
  on skill_square.submission_events (submission_public_id, created_at desc);

create index if not exists submission_events_actor_id_idx
  on skill_square.submission_events (actor_id);

create index if not exists submissions_submitter_status_updated_idx
  on skill_square.submissions (submitter_id, status, updated_at desc);

insert into skill_square.submission_events (
  submission_id, submission_public_id, actor_id, event_type,
  from_status, to_status, comment, created_at
)
select
  s.id, s.public_id, s.submitter_id, 'imported', null, s.status,
  '由 v0.3 数据迁移生成的初始事件', s.created_at
from skill_square.submissions s
where not exists (
  select 1
  from skill_square.submission_events e
  where e.submission_id = s.id
);
