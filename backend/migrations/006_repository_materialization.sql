alter table skill_square.submissions
  add column if not exists source_commit_sha text,
  add column if not exists source_ref text,
  add column if not exists repository_sync_status text not null default 'not_required',
  add column if not exists repository_sync_error text,
  add column if not exists repository_synced_at timestamptz;

update skill_square.submissions
set repository_sync_status = case
  when archive_path is not null then 'synced'
  else 'pending'
end
where source_type = 'repository' and repository_sync_status = 'not_required';

alter table skill_square.submissions
  drop constraint if exists submissions_repository_sync_status_check;

alter table skill_square.submissions
  add constraint submissions_repository_sync_status_check check (
    repository_sync_status in ('not_required', 'pending', 'syncing', 'synced', 'failed')
  );

alter table skill_square.submission_events
  drop constraint if exists submission_events_type_check;

alter table skill_square.submission_events
  add constraint submission_events_type_check check (
    event_type in (
      'imported', 'created', 'draft_saved', 'updated', 'archive_replaced',
      'submitted', 'resubmitted', 'withdrawn', 'approved', 'rejected',
      'changes_requested', 'unpublished', 'restored', 'deleted',
      'repository_sync_started', 'repository_synced', 'repository_sync_failed'
    )
  );

create index if not exists submissions_repository_sync_queue_idx
  on skill_square.submissions (repository_sync_status, updated_at desc)
  where source_type = 'repository';
