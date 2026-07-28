import { lazy, Suspense, useEffect, useMemo, useState } from 'react'
import {
  ArrowLeft,
  BarChart3,
  BookOpenText,
  Bot,
  CheckCircle2,
  Clock3,
  Code2,
  Download,
  File,
  FileText,
  Github,
  KeyRound,
  Network,
  PackageCheck,
  ScrollText,
  ShieldCheck,
  Sparkles,
  Terminal,
  X,
} from 'lucide-react'
import SiteHeader from '../components/SiteHeader'
import { api } from '../lib/api'
import {
  executionPolicyLabel,
  fileRoleLabel,
  formatBytes,
  formatDay,
  installPolicyLabel,
  policyLabel,
} from '../lib/format'

const categoryIcons = {
  '内容创作': FileText,
  '数据分析': BarChart3,
  '开发工具': Code2,
}

const ReactMarkdown = lazy(() => import('react-markdown'))

const detailTabs = [
  { value: 'introduction', label: '介绍', icon: BookOpenText },
  { value: 'files', label: '文件', icon: File },
  { value: 'versions', label: '版本记录', icon: Clock3 },
  { value: 'requirements', label: '使用要求', icon: ShieldCheck },
]

const previewExtensions = new Set(['md', 'markdown', 'txt', 'json', 'yaml', 'yml', 'toml', 'py', 'js', 'jsx', 'ts', 'tsx', 'sh', 'bash', 'csv', 'xml'])

function sourceHref(skill) {
  const { url, commit_sha: commit, subpath } = skill.source || {}
  if (!url) return ''
  if (!commit || !subpath || !url.startsWith('https://github.com/')) return url
  return `${url.replace(/\.git\/?$/, '').replace(/\/$/, '')}/tree/${commit}/${subpath}`
}

function stripFrontmatter(content = '') {
  if (!content.startsWith('---')) return content
  const end = content.indexOf('\n---', 3)
  return end === -1 ? content : content.slice(end + 4).trimStart()
}

function isPreviewable(file) {
  const extension = file.path.split('.').pop()?.toLowerCase()
  return file.size_bytes <= 256 * 1024 && (file.media_type?.startsWith('text/') || previewExtensions.has(extension))
}

function SkillHeader() {
  return <SiteHeader active="discover" />
}

function MarkdownDocument({ content }) {
  if (!content.trim()) return <div className="standalone-preview-empty"><FileText size={25} /><b>没有可展示的说明正文</b><span>仍可查看文件列表或下载完整 ZIP。</span></div>
  return (
    <article className="standalone-markdown">
      <Suspense fallback={<div className="standalone-markdown-loading">正在排版说明文档…</div>}>
        <ReactMarkdown skipHtml components={{
          a: ({ node: _, children, ...props }) => <a {...props} target="_blank" rel="noreferrer">{children}</a>,
        }}>{stripFrontmatter(content)}</ReactMarkdown>
      </Suspense>
    </article>
  )
}

function RequirementsPanel({ skill, installable }) {
  const manifest = skill.normalized_manifest || {}
  const classification = manifest.classification || {}
  const capabilities = skill.requested_capabilities || {}
  const dependencies = classification.dependencies || []
  const toolHints = manifest.declared_tool_hints_raw || []
  const providerHints = capabilities.mcp_provider_hints || []
  const secrets = capabilities.secret_names || []
  const requirementRows = [
    { icon: Terminal, label: 'Shell 执行', value: capabilities.shell_execution ? '请求使用，当前阻止' : '未请求', risk: capabilities.shell_execution },
    { icon: Network, label: '直接网络出口', value: capabilities.direct_network_egress ? '请求使用，需授权' : '未请求', risk: capabilities.direct_network_egress },
    { icon: KeyRound, label: 'Secret', value: secrets.length ? secrets.join('、') : '未声明', risk: secrets.length > 0 },
    { icon: Bot, label: 'MCP Provider', value: providerHints.length ? providerHints.join('、') : '未声明', risk: providerHints.length > 0 },
  ]
  return (
    <section className="standalone-panel standalone-requirements">
      <div className="standalone-panel-heading"><div><h2>运行与外部要求</h2><p>声明只代表 Skill 的请求，不等于平台已经授权。</p></div><ShieldCheck size={22} /></div>
      <div className="standalone-policy-stack">
        <div className={`standalone-policy ${installable ? 'allowed' : 'blocked'}`}>
          <PackageCheck size={20} />
          <span><b>{installPolicyLabel(skill.latest_version.install_policy)}</b><small>安装只加载说明和允许的只读资料，不自动授权 Python。</small></span>
        </div>
        <div className={`standalone-policy ${skill.latest_version.execution_policy === 'sandboxed_allowed' ? 'allowed' : 'pending'}`}>
          <ShieldCheck size={20} />
          <span><b>{executionPolicyLabel(skill.latest_version.execution_policy)}</b><small>最终执行仍由 Agent 策略、当前用户授权和 OpenSandbox 共同决定。</small></span>
        </div>
      </div>
      <div className="standalone-requirement-grid">
        {requirementRows.map(({ icon: Icon, label, value, risk }) => <div key={label} className={risk ? 'risk' : ''}><Icon size={18} /><span><b>{label}</b><small>{value}</small></span></div>)}
      </div>
      <div className="standalone-dependency-block"><h3>依赖与工具提示</h3><div>{dependencies.length ? dependencies.map((item) => <code key={item}>{item}</code>) : <span>未从制品中识别到额外依赖</span>}</div><div>{toolHints.length ? toolHints.map((item) => <code key={item}>{item}</code>) : <span>未声明实现相关的工具提示</span>}</div></div>
    </section>
  )
}

export default function SkillDetailPage() {
  const path = window.location.pathname.replace(/^\/skills\/?/, '')
  const slug = decodeURIComponent(path.split('/')[0] || '')
  const requestedReturn = new URLSearchParams(window.location.search).get('from') || ''
  const returnPath = requestedReturn.startsWith('/collections/') ? requestedReturn : '/'
  const returnLabel = returnPath.startsWith('/collections/') ? '返回来源合集' : '返回 Skill 广场'
  const [skill, setSkill] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [installing, setInstalling] = useState(false)
  const [tab, setTab] = useState('introduction')
  const [preview, setPreview] = useState(null)
  const [previewing, setPreviewing] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    fetch(`/api/v1/skills/${encodeURIComponent(slug)}`, { signal: controller.signal })
      .then((response) => response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`)))
      .then((payload) => {
        setSkill(payload)
        setPreview({ path: payload.normalized_manifest?.entrypoint || 'SKILL.md', content: payload.skill_md_content || '', media_type: 'text/markdown' })
      })
      .catch((fetchError) => {
        if (fetchError.name !== 'AbortError') setError(fetchError.message.includes('404') ? '这个 Skill 不存在或当前不可公开访问。' : 'Skill 详情暂时无法加载。')
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [slug])

  const install = async () => {
    if (!skill || installing) return
    setInstalling(true)
    try {
      const intent = await api('/api/v1/install-intents', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({
          artifact_version_id: skill.latest_version.artifact_version_id,
          agent_client_id: 'agent-primary',
          square_return_path: `/skills/${encodeURIComponent(skill.slug)}?from=${encodeURIComponent(returnPath)}`,
        }),
      })
      window.location.assign(intent.launch_url)
    } catch (installError) {
      setError(installError.message || '暂时无法创建安装请求')
      setInstalling(false)
    }
  }

  const openFile = async (file) => {
    setTab('files')
    if (!isPreviewable(file)) {
      setPreview({ path: file.path, content: '', unsupported: true, media_type: file.media_type })
      return
    }
    if (file.path === (skill.normalized_manifest?.entrypoint || 'SKILL.md')) {
      setPreview({ path: file.path, content: skill.skill_md_content || '', media_type: file.media_type })
      return
    }
    setPreviewing(true)
    try {
      const payload = await api(`/api/v1/skill-artifact-versions/${skill.latest_version.artifact_version_id}/files/${file.path.split('/').map(encodeURIComponent).join('/')}`)
      setPreview(payload)
    } catch (previewError) {
      setPreview({ path: file.path, content: '', error: previewError.message, media_type: file.media_type })
    } finally {
      setPreviewing(false)
    }
  }

  const installable = skill && (
    skill.latest_version.install_policy
      ? skill.latest_version.install_policy === 'install_allowed'
      : ['instruction_only_allowed', 'resources_read_only_allowed', 'sandboxed_script_allowed'].includes(skill.latest_version.runtime_policy)
  )
  const SkillIcon = skill ? (categoryIcons[skill.category] || Sparkles) : Sparkles
  const fileCounts = useMemo(() => {
    if (!skill) return { scripts: 0, resources: 0 }
    return skill.files.reduce((counts, file) => ({
      scripts: counts.scripts + (['entrypoint_candidate', 'helper_module'].includes(file.file_role) ? 1 : 0),
      resources: counts.resources + (['reference', 'asset', 'test_data'].includes(file.file_role) ? 1 : 0),
    }), { scripts: 0, resources: 0 })
  }, [skill])

  return (
    <div className="skill-detail-shell">
      <SkillHeader />
      <main className="standalone-skill-page">
        <a className="collection-back" href={returnPath}><ArrowLeft size={17} />{returnLabel}</a>
        {loading ? (
          <div className="empty-state standalone-skill-state"><Sparkles size={28} /><h3>正在读取 Skill 详情</h3><p>正在核对当前发布版本和制品信息。</p></div>
        ) : error && !skill ? (
          <div className="empty-state standalone-skill-state"><X size={28} /><h3>无法打开 Skill</h3><p>{error}</p><a className="primary-button" href={returnPath}>返回上一页</a></div>
        ) : (
          <>
            <section className="standalone-skill-hero">
              <div className="standalone-skill-icon"><SkillIcon size={35} /></div>
              <div className="standalone-skill-heading">
                <span className="standalone-verified"><CheckCircle2 size={15} />已验证的开源来源</span>
                <h1>{skill.display_name}</h1>
                <p>{skill.description}</p>
                <div className="standalone-skill-meta"><span>{skill.category}</span><span>{skill.license}</span><span>v{skill.latest_version.version}</span><span>{skill.latest_version.download_count} 次本站下载</span></div>
              </div>
              <div className="standalone-skill-actions">
                <a className="primary-button" href={`/api/v1/skill-artifact-versions/${skill.latest_version.artifact_version_id}/download`} download={`${skill.slug}.zip`}><Download size={18} />下载 ZIP</a>
                <button className="agent-button" onClick={install} disabled={!installable || installing}><Bot size={18} />{installing ? '正在跳转…' : '应用到 Agent'}</button>
                <small>{installable
                  ? skill.latest_version.execution_policy === 'review_required'
                    ? '可以先安装说明和参考资料；Python 待审核，当前不可运行'
                    : skill.latest_version.execution_policy === 'sandboxed_allowed'
                      ? '固定入口仍需在 Agent 内逐次确认，并且只能通过 OpenSandbox 运行'
                      : '在 Agent 内确认版本和只读权限后启用'
                  : '当前制品因完整性、安全撤销或平台策略禁止安装'}</small>
              </div>
            </section>

            {error && <div className="standalone-inline-error"><X size={16} />{error}</div>}

            <nav className="standalone-detail-tabs" aria-label="Skill 详情栏目">
              {detailTabs.map(({ value, label, icon: Icon }) => <button key={value} className={tab === value ? 'active' : ''} onClick={() => setTab(value)}><Icon size={16} />{label}{value === 'files' && <span>{skill.files.length}</span>}</button>)}
            </nav>

            <div className="standalone-skill-layout">
              <div className="standalone-skill-main">
                {tab === 'introduction' && <section className="standalone-panel"><div className="standalone-panel-heading"><div><h2>完整 Skill 说明</h2><p>正文来自当前不可变制品中的 {skill.normalized_manifest?.entrypoint || 'SKILL.md'}。</p></div><ScrollText size={22} /></div><MarkdownDocument content={skill.skill_md_content || ''} /></section>}

                {tab === 'files' && <section className="standalone-panel standalone-files-panel"><div className="standalone-panel-heading"><div><h2>制品文件</h2><p>{skill.latest_version.file_count} 个文件 · {formatBytes(skill.latest_version.artifact_size_bytes)}</p></div><PackageCheck size={22} /></div><div className="standalone-file-browser"><div className="standalone-file-list">{skill.files.map((item) => <button key={item.path} className={preview?.path === item.path ? 'active' : ''} onClick={() => openFile(item)}><File size={16} /><span><b>{item.path}</b><small>{fileRoleLabel(item.file_role)} · {formatBytes(item.size_bytes)}</small></span>{item.file_role === 'entrypoint_candidate' ? <em>{skill.latest_version.execution_policy === 'sandboxed_allowed' ? '已审核入口' : '入口待审核'}</em> : isPreviewable(item) ? <small className="preview-tag">预览</small> : null}</button>)}</div><div className="standalone-file-preview"><header><span><FileText size={15} />{preview?.path || '选择文件'}</span>{previewing && <small>正在读取…</small>}</header>{preview?.unsupported ? <div className="standalone-preview-empty"><File size={25} /><b>该文件不支持在线预览</b><span>请下载 ZIP 后在本地安全查看。</span></div> : preview?.error ? <div className="standalone-preview-empty error"><X size={25} /><b>文件读取失败</b><span>{preview.error}</span></div> : preview?.media_type?.includes('markdown') || preview?.path?.toLowerCase().endsWith('.md') ? <MarkdownDocument content={preview?.content || ''} /> : <pre>{preview?.content || '从左侧选择一个可预览的文本文件。'}</pre>}</div></div></section>}

                {tab === 'versions' && <section className="standalone-panel"><div className="standalone-panel-heading"><div><h2>版本记录</h2><p>每个版本均固定摘要，不会覆盖原始制品。</p></div><Clock3 size={22} /></div><div className="standalone-version-list">{skill.versions.map((version, index) => <article key={version.artifact_version_id}><span className={version.revocation_status === 'active' ? 'active' : 'revoked'}>{index === 0 ? '当前版本' : version.revocation_status}</span><div><h3>v{version.version}</h3><p>{formatDay(version.published_at)} · {formatBytes(version.artifact_size_bytes)} · {version.download_count} 次下载</p><code>{version.published_artifact_digest}</code></div><a href={`/api/v1/skill-artifact-versions/${version.artifact_version_id}/download`} aria-label={`下载 ${version.version}`}><Download size={17} /></a></article>)}</div></section>}

                {tab === 'requirements' && <RequirementsPanel skill={skill} installable={installable} />}
              </div>

              <aside className="standalone-skill-sidebar">
                <section className="standalone-panel"><h2>版本概览</h2><dl className="standalone-source-facts"><div><dt>文件</dt><dd>{skill.files.length}</dd></div><div><dt>资源</dt><dd>{fileCounts.resources}</dd></div><div><dt>脚本代码</dt><dd>{fileCounts.scripts}</dd></div><div><dt>安装状态</dt><dd>{installPolicyLabel(skill.latest_version.install_policy)}</dd></div><div><dt>Python 状态</dt><dd>{executionPolicyLabel(skill.latest_version.execution_policy)}</dd></div><div><dt>兼容策略</dt><dd>{policyLabel(skill.latest_version.runtime_policy)}</dd></div></dl></section>
                <section className="standalone-panel"><h2>来源与发布</h2><dl className="standalone-source-facts"><div><dt>发布者</dt><dd>{skill.publisher.display_name}</dd></div><div><dt>许可证</dt><dd>{skill.license}</dd></div><div><dt>来源类型</dt><dd>{skill.source.type === 'repository' ? '公开仓库' : '平台制品'}</dd></div>{skill.source.commit_sha && <div><dt>固定 commit</dt><dd><code>{skill.source.commit_sha.slice(0, 12)}</code></dd></div>}</dl>{skill.source.url && <a className="standalone-source-link" href={sourceHref(skill)} target="_blank" rel="noreferrer"><Github size={16} />查看固定版本源码</a>}</section>
                <section className="standalone-panel standalone-digests"><h2>完整性摘要</h2><span><b>Artifact</b><code>{skill.latest_version.published_artifact_digest}</code></span><span><b>Manifest</b><code>{skill.latest_version.normalized_manifest_digest}</code></span><span><b>Capabilities</b><code>{skill.latest_version.requested_capabilities_digest}</code></span></section>
              </aside>
            </div>
          </>
        )}
      </main>
    </div>
  )
}
