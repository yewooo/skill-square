# Skill Square

面向 Agent Skills 的聚合、搜索、创建、上传、人工审核、合集与分发平台。

> 当前处于持续开发阶段，适合本地体验与架构验证。生产部署前请补齐域名、HTTPS、密钥管理、备份和运行环境隔离。

## 主要功能

- 搜索、分类、筛选和浏览开源 Skills
- 查看 `SKILL.md`、文件结构、版本和使用要求
- 在线创建 Skill，或上传 ZIP、登记公开 GitHub 仓库
- 提交记录、人工审核、退回修改、发布、下架和恢复
- 创建主题合集并维护 Skill 顺序与推荐理由
- 通过 Agent 账号登录，并从 Square 发起安装确认
- 支持纯指令、参考资料和受控脚本型 Skill

## 技术栈

| 模块 | 技术 |
| --- | --- |
| Web | React + Vite |
| API | FastAPI |
| 数据库 | PostgreSQL，独立 `skill_square` schema |
| 文件存储 | S3 兼容对象存储，本地使用 MinIO |
| 身份连接 | OIDC Authorization Code + PKCE |
| 隔离执行 | OpenSandbox，由 Agent 负责运行时治理 |

Skill Square 管理市场内容、版本和审核；Agent 管理用户账号、安装关系、最终权限和实际运行。

## 快速开始

### 1. 安装依赖

```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
npm install
cp .env.example .env
```

根据 `.env.example` 配置 PostgreSQL、OIDC、Agent Integration 和对象存储。不要提交本地 `.env` 或任何真实密钥。

### 2. 启动对象存储

```bash
docker compose -f compose.minio.yml up -d --build
```

### 3. 执行数据库迁移

按文件名顺序执行 `backend/migrations/` 中的 SQL。迁移只维护 `skill_square` schema，不应修改 Agent 用户表。

### 4. 启动 API

```bash
.venv/bin/uvicorn backend.main:app --reload --port 18188 --env-file .env
```

### 5. 启动 Web

```bash
npm run dev
```

默认访问地址：

- Web：<http://127.0.0.1:15188>
- API 文档：<http://127.0.0.1:18188/docs>

Agent 登录和安装联动需要另行启动 Agent 服务并完成双方配置。

## 安全原则

- OIDC 只负责确认身份，安装必须由 Agent 当前用户确认
- 用户身份使用稳定的 `(issuer, subject)` 映射，不依赖邮箱
- 已发布 Skill 制品按版本和摘要固定，不原地覆盖
- ZIP 在发布端和安装端分别校验
- Skill 声明的 Tool 和能力只是请求，最终权限由 Agent 策略与用户授权决定
- 第三方脚本默认拒绝执行，只能进入受治理的隔离运行链路
- 生产环境应关闭 Demo 身份并启用 HTTPS、Secure Cookie、最小权限和独立密钥

## 项目结构

```text
backend/
  auth.py             OIDC 登录、Session 与身份映射
  catalog.py          Skill 搜索、详情、预览与下载接口
  collections.py      公开合集与管理员合集接口
  dependencies.py     共享权限依赖
  migrations/         PostgreSQL schema 迁移
  tests/              API、审核、制品和安全边界测试
  main.py             FastAPI 入口与提交、创建、审核流程
infra/
  minio/              本地对象存储镜像与权限策略
public/               示例 Skill 和静态资源
src/
  components/         通用界面组件
  data/               页面数据整理
  lib/                浏览器请求封装
  pages/              页面级组件
  App.jsx             首页与前端路由入口
```

## 验证

```bash
npm run build
.venv/bin/python -m unittest discover -s backend/tests
```

内部部署、详细接口协议、平台联动设计和运营记录不随公开仓库发布。
