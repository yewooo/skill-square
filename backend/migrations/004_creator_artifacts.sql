alter table skill_square.creator_files
  add column if not exists binary_content bytea;

alter table skill_square.creator_projects
  add column if not exists submitted_at timestamptz,
  add column if not exists latest_submission_id bigint;

alter table skill_square.submissions
  add column if not exists creator_project_id bigint;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'creator_files_content_check'
      and conrelid = 'skill_square.creator_files'::regclass
  ) then
    alter table skill_square.creator_files
      add constraint creator_files_content_check
      check (text_content is not null or binary_content is not null);
  end if;
end $$;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'creator_projects_latest_submission_id_fkey'
      and conrelid = 'skill_square.creator_projects'::regclass
  ) then
    alter table skill_square.creator_projects
      add constraint creator_projects_latest_submission_id_fkey
      foreign key (latest_submission_id) references skill_square.submissions(id) on delete set null;
  end if;
end $$;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'submissions_creator_project_id_fkey'
      and conrelid = 'skill_square.submissions'::regclass
  ) then
    alter table skill_square.submissions
      add constraint submissions_creator_project_id_fkey
      foreign key (creator_project_id) references skill_square.creator_projects(id) on delete set null;
  end if;
end $$;

create index if not exists creator_projects_latest_submission_id_idx
  on skill_square.creator_projects (latest_submission_id);

create index if not exists submissions_creator_project_id_idx
  on skill_square.submissions (creator_project_id, created_at desc);
