from __future__ import annotations

import hashlib
from dataclasses import dataclass

from backend.db import close_pool, connection, open_pool


@dataclass(frozen=True)
class CollectionSeed:
    slug: str
    title: str
    description: str
    theme: str
    icon: str
    sort_order: int
    skills: tuple[tuple[str, str], ...]


COLLECTIONS = (
    CollectionSeed(
        slug="codex-daily-development",
        title="Codex 常用开发 Skills",
        description="面向日常 Coding Agent 工作：先澄清需求、写实施计划，再完成界面、调试、测试和交付前验证。",
        theme="green",
        icon="sparkles",
        sort_order=5,
        skills=(
            ("brainstorming", "先把模糊需求整理成明确目标、约束和可确认方案。"),
            ("writing-plans", "把确认后的方案拆成文件级修改和可验证步骤。"),
            ("frontend-design", "涉及页面时建立清晰的视觉方向、层级与交互细节。"),
            ("systematic-debugging", "遇到异常先收集证据并定位根因，避免试错式改代码。"),
            ("test-driven-development", "用失败测试约束实现范围，形成可重复验证的开发循环。"),
            ("verification-before-completion", "完成前重新检查构建、测试和真实交互证据。"),
        ),
    ),
    CollectionSeed(
        slug="idea-to-delivery",
        title="从想法到可靠交付",
        description="把需求澄清、实施计划、测试驱动和完成前验证串成一条可复用的交付工作流。",
        theme="violet",
        icon="route",
        sort_order=10,
        skills=(
            ("brainstorming", "先澄清目标、约束和可选方案，减少带着误解直接开发。"),
            ("writing-plans", "把确认后的方向拆成文件级改动与可验证的小任务。"),
            ("test-driven-development", "用失败测试约束实现范围，并在通过后整理代码。"),
            ("verification-before-completion", "交付前重新运行证据检查，不用主观判断替代验证。"),
        ),
    ),
    CollectionSeed(
        slug="backend-and-system-development",
        title="后端与系统开发工具箱",
        description="从现状架构分析、系统设计和 API 实现，到数据库优化与安全审查，覆盖常见后端开发链路。",
        theme="cyan",
        icon="blocks",
        sort_order=8,
        skills=(
            ("architecture-blueprint-generator", "先分析代码库现状，建立技术栈、边界、数据流与扩展点的共同认知。"),
            ("cloud-design-patterns", "根据可靠性、性能、消息和部署约束选择分布式系统模式。"),
            ("create-architectural-decision-record", "把关键取舍、备选方案和影响写成可追溯的 ADR。"),
            ("openapi-to-application-code", "以 OpenAPI 契约驱动接口、认证、校验、错误处理和测试实现。"),
            ("sql-optimization", "使用执行计划、索引和访问模式优化通用 SQL 性能。"),
            ("postgresql-code-review", "针对 PostgreSQL 特性审查 Schema、JSONB、函数、索引和 RLS。"),
            ("security-review", "交付前沿数据流检查注入、授权、密钥、依赖与业务逻辑风险。"),
        ),
    ),
    CollectionSeed(
        slug="daily-docs-and-reports",
        title="日常文档与报告工具箱",
        description="从会议转写、资料研究和数据分析，到最终 PDF 输出，覆盖常见的文档与报告整理流程。",
        theme="violet",
        icon="workflow",
        sort_order=15,
        skills=(
            ("transcribe", "先把会议、访谈或视频录音转换为可整理的文字记录。"),
            ("notion-research-documentation", "汇总多份资料，形成带引用的简报、对比分析或完整报告。"),
            ("jupyter-notebook", "需要数据分析时，用可复现 Notebook 保存过程、图表和结论。"),
            ("pdf", "最终生成或审阅 PDF，并通过渲染结果检查页面排版。"),
        ),
    ),
    CollectionSeed(
        slug="agent-product-builder",
        title="Agent 产品开发工具箱",
        description="覆盖界面设计、MCP 服务、数据层和系统调试，适合搭建完整的 Agent 产品能力。",
        theme="cyan",
        icon="blocks",
        sort_order=20,
        skills=(
            ("frontend-design", "为 Agent 产品建立清晰的视觉方向、层级和交互细节。"),
            ("mcp-builder", "设计并实现可评测的 MCP 服务，把外部能力接入 Agent。"),
            ("supabase-postgres-best-practices", "为数据模型、索引、查询和权限策略提供工程基线。"),
            ("systematic-debugging", "发生异常时按证据逐层定位根因，避免试错式修改。"),
        ),
    ),
    CollectionSeed(
        slug="engineering-quality-loop",
        title="工程质量闭环",
        description="围绕计划、测试、调试与验证建立一套适合 Coding Agent 的稳定质量流程。",
        theme="orange",
        icon="shield",
        sort_order=30,
        skills=(
            ("writing-plans", "先把实现边界和验证方式写清楚，再开始修改代码。"),
            ("test-driven-development", "以可复现的失败测试驱动最小实现。"),
            ("systematic-debugging", "测试异常时优先定位根因，不用补丁掩盖问题。"),
            ("verification-before-completion", "完成声明前检查测试、构建和真实交互证据。"),
        ),
    ),
)


def _public_id(slug: str) -> str:
    return f"col_{hashlib.sha256(slug.encode('utf-8')).hexdigest()[:20]}"


def seed() -> None:
    with connection() as conn:
        with conn.transaction():
            curator = conn.execute(
                """
                insert into skill_square.app_users
                  (external_user_id, identity_source, issuer, subject, email, display_name, role)
                values
                  ('skill-square-curator', 'curated', 'urn:skill-square:curation', 'official-seed',
                   'curator@skillsquare.local', 'Skill Square 精选', 'admin')
                on conflict (issuer, subject) do update
                set display_name = excluded.display_name, role = excluded.role
                returning id
                """
            ).fetchone()
            conn.execute(
                """
                update skill_square.collections
                set slug = 'codex-daily-development', public_id = %s
                where slug = 'codex-open-source-starter'
                  and not exists (
                    select 1 from skill_square.collections
                    where slug = 'codex-daily-development'
                  )
                """,
                (_public_id("codex-daily-development"),),
            )
            requested_slugs = sorted({slug for item in COLLECTIONS for slug, _ in item.skills})
            skill_rows = conn.execute(
                "select id, slug from skill_square.skills where slug = any(%s)",
                (requested_slugs,),
            ).fetchall()
            skill_ids = {row["slug"]: row["id"] for row in skill_rows}
            missing = sorted(set(requested_slugs) - set(skill_ids))
            if missing:
                raise RuntimeError(f"collections require published catalog skills: {', '.join(missing)}")

            for item in COLLECTIONS:
                collection = conn.execute(
                    """
                    insert into skill_square.collections
                      (public_id, slug, title, description, curator_id, status, theme, icon,
                       sort_order, published_at)
                    values (%s, %s, %s, %s, %s, 'published', %s, %s, %s, now())
                    on conflict (slug) do update
                    set title = excluded.title,
                        description = excluded.description,
                        curator_id = excluded.curator_id,
                        status = 'published',
                        theme = excluded.theme,
                        icon = excluded.icon,
                        sort_order = excluded.sort_order,
                        published_at = coalesce(skill_square.collections.published_at, now())
                    returning id
                    """,
                    (
                        _public_id(item.slug), item.slug, item.title, item.description,
                        curator["id"], item.theme, item.icon, item.sort_order,
                    ),
                ).fetchone()
                conn.execute(
                    "delete from skill_square.collection_items where collection_id = %s",
                    (collection["id"],),
                )
                with conn.cursor() as cursor:
                    cursor.executemany(
                        """
                        insert into skill_square.collection_items
                          (collection_id, skill_id, position, note)
                        values (%s, %s, %s, %s)
                        """,
                        [
                            (collection["id"], skill_ids[slug], position, note)
                            for position, (slug, note) in enumerate(item.skills, start=1)
                        ],
                    )
                print(f"seeded {item.slug}: {len(item.skills)} skills")


if __name__ == "__main__":
    open_pool()
    try:
        seed()
    finally:
        close_pool()
