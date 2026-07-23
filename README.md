# Skill Square

开源 Agent Skill 的聚合、搜索、创建、上传、人工审核、合集、下载与 Agent 应用平台。

- 前端：React + Vite，固定端口 `15188`
- 后端：FastAPI，固定端口 `18188`
- 数据库：平台 PostgreSQL 的独立 `skill_square` schema，持久卷 `platform-postgres-data`
- 文件存储：平台 MinIO，持久卷 `platform-minio-data`，API `19000`、控制台 `19001`
- Agent：本地默认 `8000`，负责账号、安装关系和实际 Skill Runtime

## 当前能力

### 游客

- 搜索、分类、高级筛选、排序和分页
- 查看 Skill 详情、`SKILL.md`、文件、版本与使用要求
- 浏览场景合集并下载公开不可变 ZIP

### Agent 登录用户

- 用 Agent 账号通过 OIDC Authorization Code + PKCE 登录 Square
- 已登录 Agent 时可直接单点登录；“我的 → 切换 Agent 账号”会强制重新输入另一账号
- 在线创建 Skill，或上传 ZIP/登记公开 GitHub 仓库
- 查看自己的提交、审核意见、状态时间线并修改/重提/撤回
- 从 Square 发起安装，在 Agent 当前账号中确认、启用、停用和卸载
- 在 Agent 对话中自动选择合适 Skill，或用 `/skill square:<portable_name>` 明确调用

### 管理员

- 按状态、关键词、来源、类型和风险筛选审核队列
- 只在出现新请求时显示状态气泡
- 同步并固定 GitHub commit，检查文件树和风险，批准、拒绝或退回
- 下架/恢复发布版本，创建、排序、发布和归档合集
- 对脚本型 Skill 选择只发布或批准固定 OpenSandbox 入口，并绑定不可变运行镜像摘要

Square 的管理员角色默认由 Square 自己管理。如果 Agent 是同一安全域内的角色权威，可显式设置
`SKILL_SQUARE_TRUST_AGENT_ADMIN_ROLE=1`，此时只接受 Agent 签名 ID Token 中的
`agent_role`，同步 `admin/user`；浏览器参数和请求头不能赋予管理员权限。

## 启动

### 1. 环境与依赖

```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
cp .env.example .env
# 填写 OIDC、Integration 与 MinIO 的独立随机密钥
# 正式环境必须设置 SKILL_SQUARE_ENV=production
```

### 2. 本机对象存储

```bash
docker compose -f compose.minio.yml up -d --build
```

初始化任务会创建并启用版本控制：`skill-square-submissions`、
`skill-square-artifacts`、`agent-user-files`、`agent-runtime-artifacts`。Square 与 Agent
使用不同应用账号，不能跨 Bucket 读取。

首次部署或需要更新生命周期策略时显式执行一次：

```bash
MINIO_APPLY_LIFECYCLE=1 docker compose -f compose.minio.yml up --no-deps --force-recreate minio-init
```

正式制品不自动过期；待审核包与用户文件的非当前版本保留 30 天，Runtime 当前版本保留
30 天、非当前版本保留 7 天。

`minio-maintenance` 会每天清理四个 Bucket 中超过 1 天仍未完成的 multipart upload，
并在容器日志输出 JSON 审计结果；它不会删除任何已完成对象。

### 3. 数据库迁移

迁移只新增/更新 `skill_square` schema，不修改 Agent 用户表。新环境与升级环境都按文件名顺序执行：

```bash
for migration in backend/migrations/*.sql; do
  docker exec -i platform-postgres psql -v ON_ERROR_STOP=1 -U agent -d agent < "$migration"
done
```

已有本地 Skill 文件的升级环境，在 SQL 迁移后执行：

```bash
.venv/bin/python -m backend.migrate_object_storage --dry-run --fail-on-warning
.venv/bin/python -m backend.migrate_object_storage --fail-on-warning
```

迁移会逐项上传、回读并校验 SHA-256，再更新数据库对象引用；可重复执行，且不会删除原本地文件。

迁移后或日常巡检对象状态：

```bash
.venv/bin/python -m backend.reconcile_object_storage --summary
# 确认后登记孤儿对象并执行到期重试
.venv/bin/python -m backend.reconcile_object_storage --apply --summary
```

### 4. Skill Square API

```bash
.venv/bin/uvicorn backend.main:app --reload --port 18188 --env-file .env
```

API 启动时会检查 Square 的两个 Bucket及其 versioning 状态，不可访问时直接停止启动。
`SKILL_SQUARE_ENV=production` 时若对象存储不是 `minio/s3` 也会拒绝启动，避免漏配后静默写回容器本地目录。

### 5. Skill Square Web

```bash
npm install
npm run dev
```

Agent 互通还需要 Agent `8000` 正常启动，并配置双方 OIDC 与 Integration 密钥。

## 页面入口

| 页面 | 地址 |
| --- | --- |
| Skill 广场 | <http://127.0.0.1:15188/> |
| 合集 | <http://127.0.0.1:15188/collections> |
| 在线创建 | <http://127.0.0.1:15188/create> |
| 新建 Skill | <http://127.0.0.1:15188/create/new> |
| 提交中心 | <http://127.0.0.1:15188/submit> |
| 个人中心 | <http://127.0.0.1:15188/me> |
| 管理员审核 | <http://127.0.0.1:15188/admin> |
| 合集管理 | <http://127.0.0.1:15188/admin/collections> |
| FastAPI 文档 | <http://127.0.0.1:18188/docs> |

Vite 开启 `strictPort`。如果 `15188` 被占用会直接报错，不会静默换端口。

## 关键 API

### 公开目录

```text
GET /api/v1/skills/search
GET /api/v1/skills/{skill_id_or_slug}
GET /api/v1/skill-artifact-versions/{artifact_version_id}
GET /api/v1/skill-artifact-versions/{artifact_version_id}/files/{path}
GET /api/v1/skill-artifact-versions/{artifact_version_id}/download
GET /api/v1/collections
GET /api/v1/collections/{collection_id_or_slug}
```

搜索支持关键词、分类、许可证、Skill 类型、发布者、Runtime 策略、来源、脚本/网络/Secret 风险、分页和 `recommended/newest/downloads/name` 排序。

### 用户创建与提交

```text
GET/POST       /api/creator/projects
GET/PATCH/DELETE /api/creator/projects/{project_id}
PUT/POST/PATCH/DELETE /api/creator/projects/{project_id}/files...
POST           /api/creator/projects/{project_id}/validate
GET            /api/creator/projects/{project_id}/download
POST           /api/creator/projects/{project_id}/submit

POST /api/submissions/repository
POST /api/submissions/upload
GET  /api/me/submissions
GET  /api/me/submissions/{submission_id}
PATCH/DELETE /api/submissions/{submission_id}
POST /api/submissions/{submission_id}/resubmit
POST /api/submissions/{submission_id}/withdraw
PUT  /api/submissions/{submission_id}/archive
```

### 管理员

```text
GET  /api/admin/submissions
GET  /api/admin/submissions/stats
GET  /api/admin/submissions/notifications
POST /api/admin/submissions/{status}/mark-read
POST /api/admin/submissions/{submission_id}/sync-repository
POST /api/admin/submissions/{submission_id}/review
POST /api/admin/submissions/{submission_id}/unpublish
POST /api/admin/submissions/{submission_id}/restore

GET/POST       /api/admin/collections
GET/PATCH/DELETE /api/admin/collections/{collection_id_or_slug}
POST           /api/admin/collections/{collection_id_or_slug}/status
```

### Agent 互通

```text
GET  /auth/agent/start
GET  /auth/agent/callback
GET  /api/v1/me
POST /auth/logout

POST /api/v1/install-intents
POST /api/v1/integration/token
POST /api/v1/integration/install-intents/resolve
POST /api/v1/integration/install-intents/{resolution_id}/consume
POST /api/v1/integration/install-resolutions/{resolution_id}/download-grants
GET  /api/v1/integration/artifacts/{artifact_version_id}/download
POST /api/v1/integration/install-intents/{resolution_id}/cancel
```

OIDC 只负责身份，安装归属与最终授权由 Agent 当前 Session 决定；Square 不持有替用户修改 Agent 安装关系的长期凭据。

## 安全边界

- OIDC 只证明身份；安装必须由 Agent 当前用户确认。
- Square 用户使用 `(issuer, subject)` 唯一映射，不使用邮箱作为身份键。
- 发布版本不可变，ZIP、normalized manifest 和能力请求分别记录摘要。
- Square 发布时与 Agent 下载后各校验一次 ZIP。
- 脚本型 Skill 默认不可运行；只有人工批准固定入口、Agent 用户逐次确认、摘要链一致且 OpenSandbox 返回可信隔离/镜像证明时才执行。
- v1 不允许市场脚本联网、读取 Secret、启动子进程、运行通用 Shell 或在首次运行时安装依赖。
- Skill 声明的 Tool 只是请求，最终权限由 Agent 策略、用户授权、Tool Registry 与 Sandbox 共同决定。
- 生产环境关闭 Demo 身份，启用 Secure Cookie、HTTPS、最小数据库权限和独立密钥。

当前 ZIP 上限：20 MiB 压缩包、25 MiB 解压量、200 文件、单文件 10 MiB、12 层目录、100:1 压缩比；拒绝路径穿越、绝对路径、特殊文件、加密 ZIP、归一化重复路径和文件/目录冲突。

## 精选目录与合集

```bash
PYTHONPATH=. python -m backend.seed_curated_catalog
PYTHONPATH=. python -m backend.seed_collections
```

精选导入固定来源 commit 和许可证；commit 变化或许可证不明确时不会静默发布。合集只建立策展关系，不修改已经哈希的制品。

## 文档策略

公开仓库保留启动、配置、接口和安全边界所需的 README。内部架构、平台联动细节、运营记录与迭代历史保留在本地，不随公开仓库发布。
