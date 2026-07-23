create table if not exists skill_square.admin_submission_reads (
  admin_id bigint not null references skill_square.app_users(id) on delete cascade,
  submission_id bigint not null references skill_square.submissions(id) on delete cascade,
  seen_updated_at timestamptz not null,
  seen_at timestamptz not null default now(),
  primary key (admin_id, submission_id)
);

create index if not exists admin_submission_reads_submission_idx
  on skill_square.admin_submission_reads (submission_id, admin_id);

-- 上线时把已有记录作为基线，避免历史总数被误显示成“新请求”。
insert into skill_square.admin_submission_reads (admin_id, submission_id, seen_updated_at)
select u.id, s.id, s.updated_at
from skill_square.app_users u
cross join skill_square.submissions s
where u.role = 'admin'
on conflict (admin_id, submission_id) do nothing;
