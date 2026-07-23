create table if not exists skill_square.creator_projects (
  id bigint generated always as identity primary key,
  public_id text not null unique,
  owner_id bigint not null references skill_square.app_users(id) on delete cascade,
  slug text not null,
  display_name text not null,
  description text not null,
  category text not null default '其他',
  license text not null default 'MIT',
  compatibility text not null default '',
  template_type text not null,
  status text not null default 'draft',
  revision integer not null default 1,
  metadata jsonb not null default '{}'::jsonb,
  validation_summary jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint creator_projects_owner_slug_key unique (owner_id, slug),
  constraint creator_projects_slug_check check (
    slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$' and length(slug) <= 64
  ),
  constraint creator_projects_template_check check (
    template_type in ('instruction_only', 'reference_workflow', 'scripted_tool', 'enterprise_process')
  ),
  constraint creator_projects_status_check check (
    status in ('draft', 'ready', 'submitted', 'archived')
  ),
  constraint creator_projects_revision_check check (revision > 0),
  constraint creator_projects_display_name_check check (length(btrim(display_name)) between 1 and 120),
  constraint creator_projects_description_check check (length(btrim(description)) between 1 and 1024)
);

create table if not exists skill_square.creator_files (
  id bigint generated always as identity primary key,
  project_id bigint not null references skill_square.creator_projects(id) on delete cascade,
  path text not null,
  file_kind text not null default 'other',
  mime_type text not null default 'text/plain',
  size_bytes bigint not null default 0,
  sha256 text,
  text_content text,
  source text not null default 'user',
  revision integer not null default 1,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint creator_files_project_path_key unique (project_id, path),
  constraint creator_files_kind_check check (file_kind in ('skill', 'script', 'reference', 'asset', 'other')),
  constraint creator_files_source_check check (source in ('template', 'user', 'generated')),
  constraint creator_files_size_check check (size_bytes >= 0),
  constraint creator_files_revision_check check (revision > 0),
  constraint creator_files_path_check check (
    length(path) between 1 and 500
    and left(path, 1) <> '/'
    and path !~ '(^|/)\.\.(/|$)'
  )
);

create index if not exists creator_projects_owner_status_updated_idx
  on skill_square.creator_projects (owner_id, status, updated_at desc);

create index if not exists creator_files_project_id_idx
  on skill_square.creator_files (project_id);

drop trigger if exists creator_projects_touch_updated_at on skill_square.creator_projects;
create trigger creator_projects_touch_updated_at before update on skill_square.creator_projects
for each row execute function skill_square.touch_updated_at();

drop trigger if exists creator_files_touch_updated_at on skill_square.creator_files;
create trigger creator_files_touch_updated_at before update on skill_square.creator_files
for each row execute function skill_square.touch_updated_at();

insert into skill_square.creator_projects (
  public_id, owner_id, slug, display_name, description, category, license,
  compatibility, template_type, status, metadata, validation_summary
)
select
  'CRT-20260717-DEMO', u.id, 'customer-feedback-insight', '客户反馈洞察',
  '聚合并归纳多渠道客户反馈，适用于需要识别高频问题、情绪趋势和产品改进机会的分析任务。',
  '企业服务', 'MIT', '支持文本、Markdown 与 CSV 格式的反馈摘要',
  'reference_workflow', 'ready',
  '{"task_goal":"把零散客户反馈整理为可追溯的洞察报告","trigger_examples":["分析这批用户反馈，找出最常见的问题","把客服记录整理成产品改进建议"],"non_trigger_examples":["直接替用户回复投诉"]}'::jsonb,
  '{"valid":true,"errors":[],"warnings":[],"checks":[{"label":"名称符合 kebab-case","passed":true},{"label":"描述包含适用场景","passed":true},{"label":"已生成 SKILL.md","passed":true}],"file_count":2}'::jsonb
from skill_square.app_users u
where u.identity_source = 'demo' and u.external_user_id = 'demo-user'
on conflict (public_id) do nothing;

insert into skill_square.creator_files (
  project_id, path, file_kind, mime_type, size_bytes, sha256, text_content, source
)
select p.id, f.path, f.file_kind, 'text/markdown', octet_length(f.content), null, f.content, 'template'
from skill_square.creator_projects p
cross join (values
  ('SKILL.md', 'skill', E'---\nname: customer-feedback-insight\ndescription: "聚合并归纳多渠道客户反馈，适用于需要识别高频问题、情绪趋势和产品改进机会的分析任务。"\nlicense: "MIT"\ncompatibility: "支持文本、Markdown 与 CSV 格式的反馈摘要"\n---\n\n# 客户反馈洞察\n\n## 目标\n\n把零散客户反馈整理为可追溯的洞察报告。\n\n## 工作流程\n\n1. 确认反馈来源、时间范围与分析目标。\n2. 阅读 `references/GUIDE.md` 中的分类口径。\n3. 归并相似问题，区分事实、情绪与推测。\n4. 输出问题频次、代表性证据与建议优先级。\n5. 检查结论是否能回溯到原始反馈。\n\n## 输入示例\n\n- 分析这批用户反馈，找出最常见的问题\n- 把客服记录整理成产品改进建议\n\n## 边界\n\n- 不虚构不存在的反馈或数字。\n- 不替代客服直接向用户作出承诺。\n'),
  ('references/GUIDE.md', 'reference', E'# 反馈分类口径\n\n按功能问题、体验问题、价格问题与服务问题分类。保留每项结论对应的原始证据，并将推测明确标注为推测。\n')
) as f(path, file_kind, content)
where p.public_id = 'CRT-20260717-DEMO'
on conflict (project_id, path) do nothing;
