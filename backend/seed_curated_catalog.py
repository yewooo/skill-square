from __future__ import annotations

from dataclasses import dataclass

from backend.auth import Identity
from backend.db import close_pool, connection, open_pool
from backend.main import (
    RepositorySubmission,
    ReviewRequest,
    review_submission,
    submit_repository,
    sync_repository_submission,
)


@dataclass(frozen=True)
class CuratedSkill:
    repository_url: str
    source_subpath: str
    expected_commit: str
    title: str
    description: str
    category: str
    license: str
    version: str


CURATED_SKILLS = (
    CuratedSkill(
        "https://github.com/openai/skills",
        "skills/.curated/pdf",
        "49f948faa9258a0c61caceaf225e179651397431",
        "PDF 文档处理",
        "读取、创建和审阅 PDF，并通过页面渲染检查排版与视觉结果。",
        "内容创作",
        "Apache-2.0",
        "0.0.0+git.49f948faa925",
    ),
    CuratedSkill(
        "https://github.com/openai/skills",
        "skills/.curated/notion-research-documentation",
        "49f948faa9258a0c61caceaf225e179651397431",
        "Notion 研究与报告整理",
        "从多个 Notion 来源收集资料，整理为带引用的简报、对比分析或完整报告。",
        "内容创作",
        "MIT",
        "0.0.0+git.49f948faa925",
    ),
    CuratedSkill(
        "https://github.com/openai/skills",
        "skills/.curated/jupyter-notebook",
        "49f948faa9258a0c61caceaf225e179651397431",
        "Jupyter 分析笔记",
        "把实验、探索分析和教程整理成结构清晰、可复现的 Jupyter Notebook。",
        "数据分析",
        "Apache-2.0",
        "0.0.0+git.49f948faa925",
    ),
    CuratedSkill(
        "https://github.com/openai/skills",
        "skills/.curated/transcribe",
        "49f948faa9258a0c61caceaf225e179651397431",
        "会议与访谈转写",
        "将音频或视频中的语音转成文本，并可按说话人整理会议和访谈记录。",
        "效率工具",
        "Apache-2.0",
        "0.0.0+git.49f948faa925",
    ),
    CuratedSkill(
        "https://github.com/openai/plugins",
        "plugins/openai-developers/skills/build-chatgpt-app",
        "11c74d6ba24d3a6d48f54a194cd00ef3beea18f9",
        "构建 ChatGPT App",
        "使用 Codex 把现有 MCP 服务或产品想法搭建为可运行、可验证的 ChatGPT App。",
        "开发工具",
        "Apache-2.0",
        "1.2.3+git.11c74d6ba24d",
    ),
    CuratedSkill(
        "https://github.com/openai/plugins",
        "plugins/openai-developers/skills/chatgpt-app-submission",
        "11c74d6ba24d3a6d48f54a194cd00ef3beea18f9",
        "ChatGPT App 上架检查",
        "检查 ChatGPT App 的代码、元数据、隐私和提交流程，整理可执行的上架准备清单。",
        "开发工具",
        "Apache-2.0",
        "1.2.3+git.11c74d6ba24d",
    ),
    CuratedSkill(
        "https://github.com/github/awesome-copilot",
        "skills/architecture-blueprint-generator",
        "26fe2d126bf79aafb38f43344d450b69632200f8",
        "系统架构蓝图",
        "分析现有代码库的技术栈、架构模式与实现约定，生成包含图表和扩展点的系统架构蓝图。",
        "开发工具",
        "MIT",
        "0.0.0+git.26fe2d126bf7",
    ),
    CuratedSkill(
        "https://github.com/github/awesome-copilot",
        "skills/cloud-design-patterns",
        "26fe2d126bf79aafb38f43344d450b69632200f8",
        "分布式系统设计模式",
        "用 42 种通用模式指导可靠性、性能、消息、安全和部署等分布式系统设计决策。",
        "开发工具",
        "MIT",
        "0.0.0+git.26fe2d126bf7",
    ),
    CuratedSkill(
        "https://github.com/github/awesome-copilot",
        "skills/create-architectural-decision-record",
        "26fe2d126bf79aafb38f43344d450b69632200f8",
        "架构决策记录",
        "把技术背景、备选方案、最终选择和正负影响整理成可追溯的架构决策记录。",
        "效率工具",
        "MIT",
        "0.0.0+git.26fe2d126bf7",
    ),
    CuratedSkill(
        "https://github.com/github/awesome-copilot",
        "skills/openapi-to-application-code",
        "26fe2d126bf79aafb38f43344d450b69632200f8",
        "OpenAPI 应用代码生成",
        "根据 OpenAPI 规范和目标框架约定，规划并生成包含认证、校验、错误处理与测试的应用代码。",
        "开发工具",
        "MIT",
        "0.0.0+git.26fe2d126bf7",
    ),
    CuratedSkill(
        "https://github.com/github/awesome-copilot",
        "skills/sql-optimization",
        "26fe2d126bf79aafb38f43344d450b69632200f8",
        "SQL 性能优化",
        "跨 PostgreSQL、MySQL、SQL Server 和 Oracle 分析执行计划、索引、分页与批处理性能。",
        "数据分析",
        "MIT",
        "0.0.0+git.26fe2d126bf7",
    ),
    CuratedSkill(
        "https://github.com/github/awesome-copilot",
        "skills/postgresql-code-review",
        "26fe2d126bf79aafb38f43344d450b69632200f8",
        "PostgreSQL 代码审查",
        "审查 PostgreSQL 的 JSONB、数组、类型、Schema、函数、索引和行级安全策略等实现细节。",
        "数据分析",
        "MIT",
        "0.0.0+git.26fe2d126bf7",
    ),
    CuratedSkill(
        "https://github.com/github/awesome-copilot",
        "skills/security-review",
        "26fe2d126bf79aafb38f43344d450b69632200f8",
        "代码安全审查",
        "沿数据流检查注入、认证授权、密钥泄漏、依赖风险、弱加密和业务逻辑安全问题。",
        "开发工具",
        "MIT",
        "0.0.0+git.26fe2d126bf7",
    ),
    CuratedSkill(
        "https://github.com/anthropics/skills",
        "skills/frontend-design",
        "fa0fa64bdc967915dc8399e803be67759e1e62b8",
        "前端设计指南",
        "帮助 Agent 做出有明确视觉方向的界面设计，覆盖版式、字体、色彩与审美决策。",
        "内容创作",
        "Apache-2.0",
        "0.0.0+git.fa0fa64bdc96",
    ),
    CuratedSkill(
        "https://github.com/anthropics/skills",
        "skills/mcp-builder",
        "fa0fa64bdc967915dc8399e803be67759e1e62b8",
        "MCP 服务构建指南",
        "从工具设计、Python/TypeScript 实现到评测，指导 Agent 构建高质量 MCP 服务。",
        "开发工具",
        "Apache-2.0",
        "0.0.0+git.fa0fa64bdc96",
    ),
    CuratedSkill(
        "https://github.com/supabase/agent-skills",
        "skills/supabase-postgres-best-practices",
        "1ad9aaeb49caafd9e95c0a91116f71890eebbc53",
        "Supabase Postgres 最佳实践",
        "面向查询、索引、连接、Schema、锁与安全策略的 Postgres 性能优化知识库。",
        "数据分析",
        "MIT",
        "1.1.1+git.1ad9aaeb49ca",
    ),
    CuratedSkill(
        "https://github.com/obra/superpowers",
        "skills/brainstorming",
        "d884ae04edebef577e82ff7c4e143debd0bbec99",
        "创意需求梳理",
        "在动手实现前澄清目标、约束与方案，把模糊想法整理成可确认的设计。",
        "效率工具",
        "MIT",
        "6.1.1+git.d884ae04edeb",
    ),
    CuratedSkill(
        "https://github.com/obra/superpowers",
        "skills/systematic-debugging",
        "d884ae04edebef577e82ff7c4e143debd0bbec99",
        "系统化调试",
        "通过根因定位、证据验证和分层排查解决测试失败与异常行为。",
        "开发工具",
        "MIT",
        "6.1.1+git.d884ae04edeb",
    ),
    CuratedSkill(
        "https://github.com/obra/superpowers",
        "skills/test-driven-development",
        "d884ae04edebef577e82ff7c4e143debd0bbec99",
        "测试驱动开发",
        "用先失败、再最小实现、最后重构的循环指导功能开发和缺陷修复。",
        "开发工具",
        "MIT",
        "6.1.1+git.d884ae04edeb",
    ),
    CuratedSkill(
        "https://github.com/obra/superpowers",
        "skills/writing-plans",
        "d884ae04edebef577e82ff7c4e143debd0bbec99",
        "实施计划编写",
        "把需求拆成可执行的文件改动、验证步骤和小任务，形成工程实施计划。",
        "效率工具",
        "MIT",
        "6.1.1+git.d884ae04edeb",
    ),
    CuratedSkill(
        "https://github.com/obra/superpowers",
        "skills/verification-before-completion",
        "d884ae04edebef577e82ff7c4e143debd0bbec99",
        "完成前验证",
        "要求在宣布完成前运行验证并检查证据，减少未经验证的成功结论。",
        "开发工具",
        "MIT",
        "6.1.1+git.d884ae04edeb",
    ),
)


def _curator_identity() -> Identity:
    with connection() as conn:
        row = conn.execute(
            """
            insert into skill_square.app_users
              (external_user_id, identity_source, issuer, subject, email, display_name, role)
            values
              ('skill-square-curator', 'curated', 'urn:skill-square:curation', 'official-seed',
               'curator@skillsquare.local', 'Skill Square 精选', 'admin')
            on conflict (issuer, subject) do update
            set display_name = excluded.display_name, role = excluded.role
            returning id, public_id, external_user_id, issuer, subject, email,
                      display_name, avatar_url, role
            """
        ).fetchone()
        conn.commit()
    return Identity(**row)


def _published(slug: str) -> bool:
    with connection() as conn:
        return conn.execute(
            """
            select exists (
              select 1 from skill_square.skills s
              join skill_square.skill_artifact_versions v on v.skill_id = s.id
              where s.slug = %s and v.distribution_status = 'published'
                and v.revocation_status = 'active'
            ) as published
            """,
            (slug,),
        ).fetchone()["published"]


def _existing_submission(item: CuratedSkill) -> dict | None:
    with connection() as conn:
        row = conn.execute(
            """
            select public_id, status from skill_square.submissions
            where source_type = 'repository' and source_url = %s
              and coalesce(source_subpath, '') = %s
            order by id desc limit 1
            """,
            (item.repository_url, item.source_subpath),
        ).fetchone()
    return dict(row) if row else None


def seed() -> None:
    curator = _curator_identity()
    for item in CURATED_SKILLS:
        slug = item.source_subpath.rsplit("/", 1)[-1]
        if _published(slug):
            print(f"skip {slug}: already published")
            continue

        existing = _existing_submission(item)
        if existing and existing["status"] != "pending_review":
            raise RuntimeError(f"{slug} has non-resumable submission state: {existing['status']}")
        if existing:
            public_id = existing["public_id"]
        else:
            submission = submit_repository(
                RepositorySubmission(
                    repository_url=item.repository_url,
                    source_subpath=item.source_subpath,
                    title=item.title,
                    description=item.description,
                    category=item.category,
                    license=item.license,
                    version=item.version,
                    save_as_draft=False,
                ),
                curator,
            )
            public_id = submission["public_id"]

        synced = sync_repository_submission(public_id, curator)
        if synced.get("source_commit_sha") != item.expected_commit:
            raise RuntimeError(
                f"{slug} moved: expected {item.expected_commit}, got {synced.get('source_commit_sha')}"
            )
        review_submission(
            public_id,
            ReviewRequest(
                decision="approve",
                comment=(
                    "Skill Square 官方精选：已核对公开来源、固定 commit、许可证、文件结构与安全扫描。"
                    "脚本和执行权限仍以详情页 runtime policy 为准。"
                ),
            ),
            curator,
        )
        print(f"published {slug} from {item.expected_commit[:12]}")


if __name__ == "__main__":
    open_pool()
    try:
        seed()
    finally:
        close_pool()
