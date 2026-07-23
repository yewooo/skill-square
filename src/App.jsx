import { useDeferredValue, useEffect, useState } from 'react'
import {
  ArrowRight,
  BarChart3,
  BookOpenText,
  Bot,
  Boxes,
  Building2,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Code2,
  Download,
  File,
  FileArchive,
  FileText,
  Filter,
  Folder,
  GitBranch,
  Github,
  Globe2,
  Grid2X2,
  Layers3,
  MessageCircleMore,
  PackageCheck,
  PenLine,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  X,
  Zap,
} from 'lucide-react'
import SiteHeader from './components/SiteHeader'
import { api } from './lib/api'
import AdminCollectionsPage from './pages/AdminCollectionsPage'
import AdminPage from './pages/AdminPage'
import CollectionsPage, { HomeCollections } from './pages/CollectionsPage'
import CreatorPage from './pages/CreatorPage'
import MePage from './pages/MePage'
import SkillDetailPage from './pages/SkillDetailPage'
import SubmitPage from './pages/SubmitPage'

const iconMap = { Globe2, BarChart3, PenLine, GitBranch, FileText, MessageCircleMore }

const categoryStyle = {
  '效率工具': ['violet', 'Globe2'],
  '数据分析': ['green', 'BarChart3'],
  '内容创作': ['blue', 'PenLine'],
  '开发工具': ['orange', 'GitBranch'],
  '企业服务': ['cyan', 'MessageCircleMore'],
}

function compactNumber(value = 0) {
  return new Intl.NumberFormat('zh-CN', { notation: 'compact', maximumFractionDigits: 1 }).format(value)
}

function formatPublishedAt(value) {
  if (!value) return '—'
  return new Intl.DateTimeFormat('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(value))
}

function catalogItemToCard(item) {
  const [accent, icon] = categoryStyle[item.category] || ['violet', 'PackageCheck']
  return {
    id: item.slug,
    skillId: item.skill_id,
    title: item.display_name,
    description: item.description,
    owner: item.publisher.display_name,
    repo: item.source.url || (item.source.type === 'creator' ? 'Skill Square 创建器' : '上传的 ZIP'),
    license: item.license,
    updated: formatPublishedAt(item.latest_version.published_at),
    downloads: compactNumber(item.latest_version.download_count),
    version: `v${item.latest_version.version}`,
    category: item.category,
    accent,
    icon,
    artifactVersionId: item.latest_version.artifact_version_id,
    runtimePolicy: item.latest_version.runtime_policy,
    skillType: item.latest_version.skill_type,
    fileCount: item.latest_version.file_count,
  }
}

function downloadHref(skill) {
  return `/api/v1/skill-artifact-versions/${skill.artifactVersionId}/download`
}

const categories = [
  { name: '全部', icon: Grid2X2 },
  { name: '效率工具', icon: Zap },
  { name: '数据分析', icon: BarChart3 },
  { name: '内容创作', icon: PenLine },
  { name: '开发工具', icon: Code2 },
  { name: '企业服务', icon: Building2 },
]

const sortOptions = [
  { value: 'recommended', label: '综合排序' },
  { value: 'newest', label: '最新发布' },
  { value: 'downloads', label: '下载最多' },
  { value: 'name', label: '名称排序' },
]

const defaultCatalogFilters = {
  license: '',
  skillType: '',
  runtimePolicy: '',
  sourceType: '',
  hasScripts: '',
  requiresNetwork: '',
  requiresSecrets: '',
}

const skillTypeOptions = [
  { value: 'instruction_only', label: '仅指令' },
  { value: 'resource_enhanced', label: '含参考资料' },
  { value: 'scripted', label: '含脚本' },
]

const runtimePolicyOptions = [
  { value: 'instruction_only_allowed', label: '仅指令可用' },
  { value: 'resources_read_only_allowed', label: '资源只读可用' },
  { value: 'sandboxed_script_allowed', label: '隔离脚本可用' },
  { value: 'script_execution_blocked', label: '脚本禁止执行' },
  { value: 'artifact_blocked', label: '制品已阻止' },
]

const sourceTypeOptions = [
  { value: 'repository', label: '公开仓库' },
  { value: 'zip', label: 'ZIP 上传' },
  { value: 'creator', label: '平台创建' },
]

function optionLabel(options, value) {
  return options.find((option) => option.value === value)?.label || value
}

function buildCatalogSearchParams({ query, category, sort, filters, page }) {
  const params = new URLSearchParams({ page: String(page), page_size: '12', sort })
  if (query.trim()) params.set('q', query.trim())
  if (category !== '全部') params.set('category', category)
  if (filters.license) params.set('license', filters.license)
  if (filters.skillType) params.set('skill_type', filters.skillType)
  if (filters.runtimePolicy) params.set('runtime_policy', filters.runtimePolicy)
  if (filters.sourceType) params.set('source_type', filters.sourceType)
  if (filters.hasScripts) params.set('has_scripts', filters.hasScripts)
  if (filters.requiresNetwork) params.set('requires_network', filters.requiresNetwork)
  if (filters.requiresSecrets) params.set('requires_secrets', filters.requiresSecrets)
  return params
}

function buildPageItems(currentPage, totalPages) {
  if (totalPages <= 7) return Array.from({ length: totalPages }, (_, index) => index + 1)
  const pages = new Set([1, totalPages, currentPage - 1, currentPage, currentPage + 1])
  const visiblePages = [...pages].filter((item) => item >= 1 && item <= totalPages).sort((a, b) => a - b)
  return visiblePages.flatMap((item, index) => {
    const previous = visiblePages[index - 1]
    return previous && item - previous > 1 ? ['ellipsis', item] : [item]
  })
}

function useDebouncedValue(value, delay = 250) {
  const [debounced, setDebounced] = useState(value)
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), delay)
    return () => window.clearTimeout(timer)
  }, [value, delay])
  return debounced
}

function readCatalogState() {
  const params = new URLSearchParams(window.location.search)
  const requestedPage = Number.parseInt(params.get('page') || '1', 10)
  return {
    query: params.get('q') || '',
    category: params.get('category') || '全部',
    sort: sortOptions.some((option) => option.value === params.get('sort')) ? params.get('sort') : 'recommended',
    page: Number.isInteger(requestedPage) && requestedPage > 0 ? requestedPage : 1,
    filters: {
      license: params.get('license') || '',
      skillType: params.get('skill_type') || '',
      runtimePolicy: params.get('runtime_policy') || '',
      sourceType: params.get('source_type') || '',
      hasScripts: params.get('has_scripts') || '',
      requiresNetwork: params.get('requires_network') || '',
      requiresSecrets: params.get('requires_secrets') || '',
    },
  }
}

function FacetSelect({ label, value, onChange, options, counts = [] }) {
  const countByValue = new Map(counts.map((item) => [item.value, item.count]))
  return (
    <label>
      <span>{label}</span>
      <select value={value} onChange={(event) => onChange(event.target.value)}>
        <option value="">全部</option>
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}{countByValue.has(option.value) ? ` (${countByValue.get(option.value)})` : ''}
          </option>
        ))}
      </select>
      <ChevronDown size={14} aria-hidden="true" />
    </label>
  )
}

function CatalogFilterPanel({ filters, facets, setFilter, clearFilters }) {
  const licenseOptions = (facets.licenses || []).map((item) => ({ value: item.value, label: item.value }))
  return (
    <div className="catalog-filter-panel" aria-label="Skill 高级筛选">
      <div className="catalog-filter-heading">
        <div><Filter size={17} /><span><b>进一步筛选</b><small>条件由后端检索整个已发布目录</small></span></div>
        <button type="button" onClick={clearFilters}>清除高级筛选</button>
      </div>
      <div className="catalog-filter-grid">
        <FacetSelect label="许可证" value={filters.license} onChange={(value) => setFilter('license', value)} options={licenseOptions} counts={facets.licenses} />
        <FacetSelect label="Skill 类型" value={filters.skillType} onChange={(value) => setFilter('skillType', value)} options={skillTypeOptions} counts={facets.skill_types} />
        <FacetSelect label="运行策略" value={filters.runtimePolicy} onChange={(value) => setFilter('runtimePolicy', value)} options={runtimePolicyOptions} counts={facets.runtime_policies} />
        <FacetSelect label="来源方式" value={filters.sourceType} onChange={(value) => setFilter('sourceType', value)} options={sourceTypeOptions} counts={facets.source_types} />
        <FacetSelect label="脚本文件" value={filters.hasScripts} onChange={(value) => setFilter('hasScripts', value)} options={[{ value: 'false', label: '无脚本' }, { value: 'true', label: '含脚本' }]} />
        <FacetSelect label="直接联网" value={filters.requiresNetwork} onChange={(value) => setFilter('requiresNetwork', value)} options={[{ value: 'false', label: '不需要' }, { value: 'true', label: '需要联网' }]} />
        <FacetSelect label="Secret 请求" value={filters.requiresSecrets} onChange={(value) => setFilter('requiresSecrets', value)} options={[{ value: 'false', label: '不需要' }, { value: 'true', label: '需要 Secret' }]} />
      </div>
      <p className="catalog-filter-note">Skill 声明的能力仅用于风险筛选，不代表平台或 Agent 已授予对应权限。</p>
    </div>
  )
}

function CatalogFilterChips({ items, onRemove, onClear }) {
  if (!items.length) return null
  return (
    <div className="catalog-filter-chips" aria-label="当前目录条件">
      <span>当前条件</span>
      {items.map((item) => (
        <button key={item.key} type="button" onClick={() => onRemove(item.key)} aria-label={`移除条件：${item.label}`}>
          {item.label}<X size={13} />
        </button>
      ))}
      {items.length > 1 ? <button className="clear-all" type="button" onClick={onClear}>全部清除</button> : null}
    </div>
  )
}

function RepositoryFlow() {
  return (
    <div className="repository-flow" aria-label="从 GitHub 仓库提取 Skill 并打包为 ZIP 的流程示意">
      <span className="float-square square-one" />
      <span className="float-square square-two" />
      <div className="repo-window">
        <div className="repo-top"><span>GitHub 仓库</span><Github size={18} /></div>
        <div className="repo-tree">
          <span>agent-skills/</span>
          <strong>└─ SKILL.md</strong>
          <span>└─ scripts/</span>
          <span>　└─ search.py</span>
          <span>└─ references/</span>
          <span>　└─ method.md</span>
        </div>
      </div>
      <div className="connector"><i /><span>提取</span><i /></div>
      <div className="skill-file"><FileText size={37} /><b>SKILL.md</b><span /><span /><span /></div>
      <div className="connector compact"><i /><span>打包</span><i /></div>
      <div className="zip-file"><FileArchive size={38} /><b>ZIP</b></div>
    </div>
  )
}

function Hero() {
  return (
    <section className="hero">
      <div className="hero-copy">
        <h1>发现值得信赖的开源 Skills</h1>
        <p>从公开仓库精选、整理并持续同步，让每一项能力都可追溯、可下载。</p>
        <div className="hero-actions">
          <a className="primary-button" href="#skills">浏览全部</a>
          <a className="text-link" href="#about">查看收录标准 <ArrowRight size={17} /></a>
        </div>
      </div>
      <RepositoryFlow />
    </section>
  )
}

function CategoryRail({ active, onChange }) {
  return (
    <div className="category-rail" role="tablist" aria-label="Skill 分类">
      {categories.map(({ name, icon: Icon }) => (
        <button
          key={name}
          className={active === name ? 'active' : ''}
          onClick={() => onChange(name)}
          role="tab"
          aria-selected={active === name}
        >
          <Icon size={19} />
          {name}
        </button>
      ))}
    </div>
  )
}

function SkillCard({ skill, selected, onOpen }) {
  const Icon = typeof skill.icon === 'string' ? iconMap[skill.icon] || Boxes : skill.icon
  return (
    <article className={`skill-card ${selected ? 'selected' : ''}`} onClick={() => onOpen(skill)}>
      {selected && <span className="selected-check"><Check size={13} strokeWidth={3} /></span>}
      <div className="card-main">
        <div className={`skill-icon ${skill.accent}`}><Icon size={29} /></div>
        <div>
          <h3>{skill.title}</h3>
          <p>{skill.description}</p>
        </div>
      </div>
      <div className="card-meta">
        <span><Github size={14} />{skill.owner}</span>
        <span><ShieldCheck size={14} />{skill.license}</span>
      </div>
      <div className="card-footer">
        <span>同步于 {skill.updated}</span>
        <span><Download size={14} /> {skill.downloads}</span>
        <button onClick={(event) => { event.stopPropagation(); onOpen(skill) }}>查看详情</button>
        <a
          className="icon-button"
          href={downloadHref(skill)}
          download={`${skill.id}.zip`}
          onClick={(event) => event.stopPropagation()}
          aria-label={`下载 ${skill.title}`}
        ><Download size={18} /></a>
      </div>
    </article>
  )
}

function FileTree({ files = [] }) {
  if (!files.length) return <div className="detail-empty">当前版本没有可展示的文件记录。</div>
  return (
    <div className="file-tree">
      <div><ChevronDown size={14} /><Folder size={17} /><strong>{skillRoot(files)}</strong></div>
      {files.map((item) => (
        <div className="depth-1" key={item.path} title={item.digest}>
          {item.file_kind === 'script' ? <Code2 size={16} /> : item.file_kind === 'reference' ? <BookOpenText size={16} /> : <File size={16} />}
          <span>{item.path}</span><small>{formatFileSize(item.size_bytes)}</small>
        </div>
      ))}
    </div>
  )
}

function skillRoot(files) {
  const entrypoint = files.find((item) => item.file_kind === 'skill')?.path || 'SKILL.md'
  return entrypoint.includes('/') ? `${entrypoint.split('/')[0]}/` : 'skill-package/'
}

function formatFileSize(value = 0) {
  if (value < 1024) return `${value} B`
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`
  return `${(value / 1024 / 1024).toFixed(1)} MB`
}

function DetailContent({ tab, skill }) {
  if (tab === '文件') return <FileTree files={skill.files} />
  if (tab === '版本') {
    return (
      <div className="versions">
        {(skill.versions || [{ version: skill.version.replace(/^v/, ''), published_at: skill.updated, runtime_policy: skill.runtimePolicy }]).map((version, index) => (
          <div key={version.artifact_version_id || version.version}>
            {index === 0 ? <PackageCheck size={19} /> : <Layers3 size={19} />}
            <span><b>v{version.version}</b><small>{index === 0 ? '当前版本' : '历史版本'} · {formatPublishedAt(version.published_at)} · {policyLabel(version.runtime_policy)}</small></span>
          </div>
        ))}
      </div>
    )
  }
  const manifestDescription = skill.normalized_manifest?.skill_md?.description
  return (
    <div className="intro-content">
      <h4>它能做什么</h4>
      <p>{manifestDescription || skill.description}</p>
      <h4>当前执行策略</h4>
      <p>{policyLabel(skill.runtimePolicy)}。Skill 中声明的能力只作为请求提示，最终权限仍由 Agent、管理员策略和用户授权共同决定。</p>
      <div className="trust-note"><ShieldCheck size={18} /><span><b>制品可校验</b>当前版本文件、manifest 与 ZIP 均保存独立 SHA-256 摘要；下载仍不等于安全背书。</span></div>
    </div>
  )
}

function policyLabel(policy) {
  return {
    instruction_only_allowed: '仅指令，可直接读取',
    resources_read_only_allowed: '参考资料与资源只读',
    sandboxed_script_allowed: '固定入口将在 OpenSandbox 强隔离中执行',
    script_execution_blocked: '包含脚本，当前禁止执行',
    artifact_blocked: '制品已阻止',
  }[policy] || '等待策略判定'
}

function DetailDrawer({ skill, onClose, notify }) {
  const [tab, setTab] = useState('介绍')
  const [installing, setInstalling] = useState(false)
  if (!skill) return null
  const Icon = typeof skill.icon === 'string' ? iconMap[skill.icon] || Boxes : skill.icon
  const installable = ['instruction_only_allowed', 'resources_read_only_allowed', 'sandboxed_script_allowed'].includes(skill.runtimePolicy)
  const install = async () => {
    if (!installable || installing) return
    setInstalling(true)
    try {
      const intent = await api('/api/v1/install-intents', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Idempotency-Key': crypto.randomUUID(),
        },
        body: JSON.stringify({
          artifact_version_id: skill.artifactVersionId,
          agent_client_id: 'agent-primary',
          square_return_path: `/?skill=${encodeURIComponent(skill.id)}`,
        }),
      })
      window.location.assign(intent.launch_url)
    } catch (error) {
      notify(error.message || '暂时无法创建安装请求')
      setInstalling(false)
    }
  }
  return (
    <>
      <button className="drawer-backdrop" aria-label="关闭详情" onClick={onClose} />
      <aside className="detail-drawer" role="dialog" aria-modal="true" aria-label={`${skill.title}详情`}>
        <button className="drawer-close" onClick={onClose} aria-label="关闭详情"><X size={22} /></button>
        <div className="drawer-heading">
          <div className={`skill-icon large ${skill.accent}`}><Icon size={36} /></div>
          <div>
            <h2>{skill.title}</h2>
            <span className="verified"><i /> 已验证的开源来源</span>
          </div>
        </div>
        <p className="drawer-description">{skill.description}</p>
        <dl className="skill-facts">
          <div><dt><Github size={16} />来源</dt><dd>{skill.repo}</dd></div>
          <div><dt><ShieldCheck size={16} />许可证</dt><dd>{skill.license}</dd></div>
          <div><dt><PackageCheck size={16} />版本</dt><dd>{skill.version}</dd></div>
          {skill.source?.commit_sha && <div><dt><GitBranch size={16} />固定 commit</dt><dd title={skill.source.commit_sha}>{skill.source.commit_sha.slice(0, 12)}</dd></div>}
          <div><dt><Sparkles size={16} />最后同步</dt><dd>{skill.updated}</dd></div>
        </dl>
        <div className="drawer-tabs" role="tablist">
          {['介绍', '文件', '版本'].map((item) => (
            <button key={item} className={tab === item ? 'active' : ''} onClick={() => setTab(item)}>{item}</button>
          ))}
        </div>
        <div className="drawer-body"><DetailContent tab={tab} skill={skill} /></div>
        <div className="drawer-actions">
          <a className="primary-button" href={downloadHref(skill)} download onClick={() => notify(`开始下载 ${skill.version} 不可变制品`)}>
            <Download size={18} />下载 ZIP
          </a>
          <button className="agent-button" onClick={install} disabled={!installable || installing}>
            <Bot size={18} />{installing ? '正在跳转…' : '应用到 Agent'} <small>安全确认</small>
          </button>
          <p>{installable ? '将在 Agent 内确认版本、权限与执行环境；脚本入口只会在 OpenSandbox 中运行' : '当前版本未获得脚本运行批准或已被策略阻止'}</p>
        </div>
      </aside>
    </>
  )
}

export default function App() {
  if (window.location.pathname.startsWith('/skills/')) return <SkillDetailPage />
  if (window.location.pathname.startsWith('/collections')) return <CollectionsPage />
  if (window.location.pathname.startsWith('/create')) return <CreatorPage />
  if (window.location.pathname.startsWith('/submit')) return <SubmitPage />
  if (window.location.pathname.startsWith('/me')) return <MePage />
  if (window.location.pathname.startsWith('/admin/collections')) return <AdminCollectionsPage />
  if (window.location.pathname.startsWith('/admin')) return <AdminPage />
  const initialCatalogState = useState(readCatalogState)[0]
  const [catalog, setCatalog] = useState([])
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [query, setQuery] = useState(initialCatalogState.query)
  const deferredQuery = useDeferredValue(query)
  const debouncedQuery = useDebouncedValue(deferredQuery)
  const [category, setCategory] = useState(initialCatalogState.category)
  const [sort, setSort] = useState(initialCatalogState.sort)
  const [filters, setFilters] = useState(initialCatalogState.filters)
  const [facets, setFacets] = useState({ licenses: [], skill_types: [], runtime_policies: [], source_types: [], security_signals: {} })
  const [resultCount, setResultCount] = useState(0)
  const [page, setPage] = useState(initialCatalogState.page)
  const [totalPages, setTotalPages] = useState(1)
  const [filtersOpen, setFiltersOpen] = useState(false)
  const [selected, setSelected] = useState(null)
  const [toast, setToast] = useState('')

  useEffect(() => {
    const controller = new AbortController()
    setLoading(true)
    setLoadError('')
    setCatalog([])
    const params = buildCatalogSearchParams({ query: debouncedQuery, category, sort, filters, page })
    fetch(`/api/v1/skills/search?${params}`, { signal: controller.signal })
      .then((response) => response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`)))
      .then((payload) => {
        const incoming = payload.items.map(catalogItemToCard)
        const pages = Math.max(payload.pagination.pages, 1)
        if (page > pages) {
          setPage(pages)
          return
        }
        setCatalog(incoming)
        setResultCount(payload.pagination.total)
        setTotalPages(pages)
        setFacets(payload.facets)
      })
      .catch((error) => {
        if (error.name !== 'AbortError') setLoadError('暂时无法读取 Skill 目录，请稍后重试。')
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [debouncedQuery, category, sort, filters, page])

  useEffect(() => {
    const params = new URLSearchParams()
    const linkedSkill = new URLSearchParams(window.location.search).get('skill')
    if (linkedSkill) params.set('skill', linkedSkill)
    if (query.trim()) params.set('q', query.trim())
    if (category !== '全部') params.set('category', category)
    if (sort !== 'recommended') params.set('sort', sort)
    if (page > 1) params.set('page', String(page))
    if (filters.license) params.set('license', filters.license)
    if (filters.skillType) params.set('skill_type', filters.skillType)
    if (filters.runtimePolicy) params.set('runtime_policy', filters.runtimePolicy)
    if (filters.sourceType) params.set('source_type', filters.sourceType)
    if (filters.hasScripts) params.set('has_scripts', filters.hasScripts)
    if (filters.requiresNetwork) params.set('requires_network', filters.requiresNetwork)
    if (filters.requiresSecrets) params.set('requires_secrets', filters.requiresSecrets)
    const search = params.toString()
    window.history.replaceState(null, '', `${window.location.pathname}${search ? `?${search}` : ''}${window.location.hash}`)
  }, [query, category, sort, filters, page])

  useEffect(() => {
    const skillId = new URLSearchParams(window.location.search).get('skill')
    if (skillId) {
      const linkedSkill = catalog.find((skill) => skill.id === skillId)
      if (linkedSkill) openSkill(linkedSkill)
    }
  }, [catalog])

  const openSkill = (skill) => {
    setSelected(skill)
    if (skill.files) return
    fetch(`/api/v1/skills/${encodeURIComponent(skill.id)}`)
      .then((response) => response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`)))
      .then((detail) => setSelected((current) => current?.id === skill.id ? { ...current, ...detail, runtimePolicy: detail.latest_version.runtime_policy } : current))
      .catch(() => notify('详情暂时无法加载，仍可下载当前版本'))
  }

  const activeAdvancedFilterCount = Object.values(filters).filter(Boolean).length
  const hasCatalogConditions = Boolean(query.trim() || category !== '全部' || activeAdvancedFilterCount)
  const setFilter = (name, value) => {
    setFilters((current) => ({ ...current, [name]: value }))
    setPage(1)
  }
  const updateQuery = (value) => {
    setQuery(value)
    setPage(1)
  }
  const updateCategory = (value) => {
    setCategory(value)
    setPage(1)
  }
  const updateSort = (value) => {
    setSort(value)
    setPage(1)
  }
  const clearAdvancedFilters = () => {
    setFilters(defaultCatalogFilters)
    setPage(1)
  }
  const clearCatalogConditions = () => {
    setQuery('')
    setCategory('全部')
    setFilters(defaultCatalogFilters)
    setPage(1)
  }
  const activeFilterChips = [
    query.trim() ? { key: 'query', label: `关键词：${query.trim()}` } : null,
    category !== '全部' ? { key: 'category', label: `分类：${category}` } : null,
    filters.license ? { key: 'license', label: `许可证：${filters.license}` } : null,
    filters.skillType ? { key: 'skillType', label: `类型：${optionLabel(skillTypeOptions, filters.skillType)}` } : null,
    filters.runtimePolicy ? { key: 'runtimePolicy', label: `策略：${optionLabel(runtimePolicyOptions, filters.runtimePolicy)}` } : null,
    filters.sourceType ? { key: 'sourceType', label: `来源：${optionLabel(sourceTypeOptions, filters.sourceType)}` } : null,
    filters.hasScripts ? { key: 'hasScripts', label: `脚本：${filters.hasScripts === 'true' ? '含脚本' : '无脚本'}` } : null,
    filters.requiresNetwork ? { key: 'requiresNetwork', label: `联网：${filters.requiresNetwork === 'true' ? '需要' : '不需要'}` } : null,
    filters.requiresSecrets ? { key: 'requiresSecrets', label: `Secret：${filters.requiresSecrets === 'true' ? '需要' : '不需要'}` } : null,
  ].filter(Boolean)
  const removeCatalogCondition = (key) => {
    if (key === 'query') updateQuery('')
    else if (key === 'category') updateCategory('全部')
    else setFilter(key, '')
  }
  const goToCatalogPage = (nextPage) => {
    if (nextPage === page || nextPage < 1 || nextPage > totalPages) return
    setPage(nextPage)
    document.getElementById('skills')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  const notify = (message) => {
    setToast(message)
    window.setTimeout(() => setToast(''), 2600)
  }

  return (
    <div className="app-shell">
      <SiteHeader active="discover" searchValue={query} onSearchChange={updateQuery} />
      <main>
        <Hero />
        <CategoryRail active={category} onChange={updateCategory} />
        <section className="skills-section" id="skills">
          <div className="section-heading">
            <div><h2>精选 Skills</h2><span>{loading ? '检索中…' : `${resultCount} 个结果`}</span></div>
            <div className="catalog-toolbar">
              <button className={`filter-toggle ${activeAdvancedFilterCount ? 'active' : ''}`} type="button" onClick={() => setFiltersOpen((current) => !current)} aria-expanded={filtersOpen}>
                <Filter size={16} aria-hidden="true" />筛选
                {activeAdvancedFilterCount ? <em>{activeAdvancedFilterCount}</em> : null}
              </button>
              <label className="sort-control">
                <SlidersHorizontal size={16} aria-hidden="true" />
                <span className="visually-hidden">Skill 排序方式</span>
                <select value={sort} onChange={(event) => updateSort(event.target.value)} aria-label="Skill 排序方式">
                  {sortOptions.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
                </select>
                <ChevronDown size={15} aria-hidden="true" />
              </label>
            </div>
          </div>
          {filtersOpen ? <CatalogFilterPanel filters={filters} facets={facets} setFilter={setFilter} clearFilters={clearAdvancedFilters} /> : null}
          <CatalogFilterChips items={activeFilterChips} onRemove={removeCatalogCondition} onClear={clearCatalogConditions} />
          {loading ? (
            <div className="empty-state"><Sparkles size={28} /><h3>正在读取已发布 Skills</h3><p>目录只展示通过人工审核的不可变版本。</p></div>
          ) : loadError ? (
            <div className="empty-state"><X size={28} /><h3>目录加载失败</h3><p>{loadError}</p><button onClick={() => window.location.reload()}>重新加载</button></div>
          ) : catalog.length ? (
            <>
              <div className="skill-grid">
                {catalog.map((skill) => <SkillCard key={skill.id} skill={skill} selected={selected?.id === skill.id} onOpen={openSkill} />)}
              </div>
              <div className="catalog-pagination" aria-live="polite">
                <span>第 {page} / {totalPages} 页 · 共 {resultCount} 个 Skill</span>
                {totalPages > 1 ? (
                  <nav aria-label="Skill 目录分页">
                    <button className="page-direction" type="button" onClick={() => goToCatalogPage(page - 1)} disabled={page === 1}>
                      <ChevronLeft size={15} />上一页
                    </button>
                    {buildPageItems(page, totalPages).map((item, index) => item === 'ellipsis' ? (
                      <span className="page-ellipsis" key={`ellipsis-${index}`} aria-hidden="true">…</span>
                    ) : (
                      <button className="page-number" type="button" key={item} onClick={() => goToCatalogPage(item)} aria-current={item === page ? 'page' : undefined}>
                        {item}
                      </button>
                    ))}
                    <button className="page-direction" type="button" onClick={() => goToCatalogPage(page + 1)} disabled={page === totalPages}>
                      下一页<ChevronRight size={15} />
                    </button>
                  </nav>
                ) : <em>共 1 页</em>}
              </div>
            </>
          ) : (
            <div className="empty-state"><Search size={28} /><h3>{hasCatalogConditions ? '没有找到匹配的 Skill' : '还没有已发布的 Skill'}</h3><p>{hasCatalogConditions ? '试试更短的关键词，或减少分类与风险条件。' : '上传或创建一个 Skill，通过人工审核后会显示在这里。'}</p>{hasCatalogConditions ? <button onClick={clearCatalogConditions}>清除全部条件</button> : <a className="primary-button" href="/submit">提交第一个 Skill</a>}</div>
          )}
        </section>
        <HomeCollections />
        <section className="about-strip" id="about">
          <ShieldCheck size={28} />
          <div><h2>只收录来源明确的开源 Skill</h2><p>展示原始仓库、许可证、同步时间与版本信息；不修改作者代码，不把下载量等同于安全背书。</p></div>
        </section>
      </main>
      <DetailDrawer skill={selected} onClose={() => setSelected(null)} notify={notify} />
      {toast && <div className="toast"><Check size={17} />{toast}</div>}
    </div>
  )
}
