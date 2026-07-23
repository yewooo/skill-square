-- The initial UI seed referenced a ZIP that never existed and used a non-SHA
-- placeholder digest. Remove only that exact deterministic seed before object
-- storage migration; real submissions are not matched by these conditions.
delete from skill_square.submissions s
using skill_square.app_users u
where s.submitter_id = u.id
  and s.public_id = 'SUB-20260716-001'
  and s.artifact_sha256 = 'demo-research-toolkit-sha256'
  and s.archive_path = 'storage/submissions/SUB-20260716-001/research-toolkit.zip'
  and u.identity_source = 'demo'
  and u.external_user_id = 'demo-user';
