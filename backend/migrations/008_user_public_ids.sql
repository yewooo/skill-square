alter table skill_square.app_users
  add column if not exists public_id text;

update skill_square.app_users
set public_id = 'sq_usr_' || substr(md5(
  id::text || ':' || created_at::text || ':' || external_user_id
), 1, 20)
where public_id is null;

alter table skill_square.app_users
  alter column public_id set default (
    'sq_usr_' || substr(md5(random()::text || ':' || clock_timestamp()::text), 1, 20)
  ),
  alter column public_id set not null;

create unique index if not exists app_users_public_id_key
  on skill_square.app_users (public_id);
