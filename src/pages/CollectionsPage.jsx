import { useEffect, useMemo, useState } from 'react'
import {
  ArrowLeft,
  ArrowRight,
  Blocks,
  Download,
  Github,
  Route,
  Search,
  ShieldCheck,
  Sparkles,
  Workflow,
  X,
} from 'lucide-react'
import SiteHeader from '../components/SiteHeader'

const collectionIcons = {
  blocks: Blocks,
  route: Route,
  shield: ShieldCheck,
  sparkles: Sparkles,
  workflow: Workflow,
}

function compactNumber(value = 0) {
  return new Intl.NumberFormat('zh-CN', {
    notation: 'compact',
    maximumFractionDigits: 1,
  }).format(value)
}

function skillSourceHref(skill) {
  const { url, commit_sha: commit, subpath } = skill.source || {}
  if (!url) return ''
  if (!commit || !subpath || !url.startsWith('https://github.com/')) return url
  return `${url.replace(/\.git\/?$/, '').replace(/\/$/, '')}/tree/${commit}/${subpath}`
}

function CollectionIcon({ name, size = 24 }) {
  const Icon = collectionIcons[name] || Workflow
  return <Icon size={size} aria-hidden="true" />
}

function CollectionsHeader({ query, onQueryChange, searchable }) {
  return <SiteHeader active="collections" searchValue={searchable ? query : undefined} onSearchChange={searchable ? onQueryChange : undefined} searchPlaceholder={searchable ? '搜索合集或其中的 Skill' : undefined} />
}

function useCollections() {
  const [state, setState] = useState({ items: [], loading: true, error: '' })

  useEffect(() => {
    const controller = new AbortController()
    fetch('/api/v1/collections', { signal: controller.signal })
      .then((response) => response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`)))
      .then((payload) => setState({ items: payload.items || [], loading: false, error: '' }))
      .catch((error) => {
        if (error.name !== 'AbortError') setState({ items: [], loading: false, error: '合集暂时无法加载，请稍后重试。' })
      })
    return () => controller.abort()
  }, [])

  return state
}

function CollectionCard({ collection, compact = false }) {
  return (
    <article className={`collection-card collection-theme-${collection.theme} ${compact ? 'compact' : ''}`}>
      <div className="collection-card-head">
        <span className="collection-icon"><CollectionIcon name={collection.icon} size={compact ? 21 : 25} /></span>
        <span className="collection-count">{collection.skill_count} 个 Skills</span>
      </div>
      <h3>{collection.title}</h3>
      <p>{collection.description}</p>
      <div className="collection-skill-preview" aria-label="合集包含的 Skills">
        {collection.skills.map((skill, index) => (
          <span key={skill.skill_id}>
            <i>{index + 1}</i>
            <b>{skill.display_name}</b>
          </span>
        ))}
      </div>
      <footer>
        <span>由 {collection.curator.display_name} 策展</span>
        <a href={`/collections/${encodeURIComponent(collection.slug)}`}>
          查看合集 <ArrowRight size={16} />
        </a>
      </footer>
    </article>
  )
}

export function HomeCollections() {
  const { items, loading, error } = useCollections()

  return (
    <section className="home-collections" id="collections">
      <div className="home-collections-heading">
        <div>
          <h2>精选 Skill 合集</h2>
          <p>按真实工作流策展，快速找到一组相互配合、来源可追溯的 Skills。</p>
        </div>
        <a href="/collections">查看全部合集 <ArrowRight size={17} /></a>
      </div>
      {loading ? (
        <div className="home-collections-message">正在读取精选合集…</div>
      ) : error ? (
        <div className="home-collections-message">{error}</div>
      ) : (
        <div className="home-collection-grid">
          {items.slice(0, 3).map((collection) => (
            <CollectionCard key={collection.collection_id} collection={collection} compact />
          ))}
        </div>
      )}
    </section>
  )
}

function CollectionsDirectory() {
  const [query, setQuery] = useState('')
  const { items, loading, error } = useCollections()
  const filtered = useMemo(() => {
    const keyword = query.trim().toLowerCase()
    if (!keyword) return items
    return items.filter((collection) => {
      const skillNames = collection.skills.map((skill) => skill.display_name).join(' ')
      return `${collection.title} ${collection.description} ${skillNames}`.toLowerCase().includes(keyword)
    })
  }, [items, query])

  return (
    <div className="collections-shell">
      <CollectionsHeader query={query} onQueryChange={setQuery} searchable />
      <main className="collections-page">
        <section className="collections-hero">
          <div>
            <h1>把好用的 Skills<br />组合成完整工作流</h1>
            <p>每个合集都说明为什么选择、按什么顺序使用，并保留原始仓库、许可证和独立下载入口。</p>
          </div>
          <div className="collection-orbit" aria-label="Skill 组合成工作流的示意">
            <span><Sparkles size={25} /></span>
            <i />
            <span><Blocks size={25} /></span>
            <i />
            <span><ShieldCheck size={25} /></span>
          </div>
        </section>
        <section className="collection-directory">
          <div className="section-heading">
            <div><h2>全部合集</h2><span>{filtered.length} 个结果</span></div>
          </div>
          {loading ? (
            <div className="empty-state"><Sparkles size={28} /><h3>正在读取合集</h3><p>只展示已发布合集与当前有效的 Skill 版本。</p></div>
          ) : error ? (
            <div className="empty-state"><X size={28} /><h3>合集加载失败</h3><p>{error}</p></div>
          ) : filtered.length ? (
            <div className="collection-grid">
              {filtered.map((collection) => <CollectionCard key={collection.collection_id} collection={collection} />)}
            </div>
          ) : (
            <div className="empty-state"><Search size={28} /><h3>没有找到匹配的合集</h3><p>试试 Skill 名称、工作流或更短的关键词。</p><button onClick={() => setQuery('')}>清除搜索</button></div>
          )}
        </section>
      </main>
    </div>
  )
}

function CollectionDetail({ slug }) {
  const [collection, setCollection] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    const controller = new AbortController()
    fetch(`/api/v1/collections/${encodeURIComponent(slug)}`, { signal: controller.signal })
      .then((response) => response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`)))
      .then((payload) => setCollection(payload))
      .catch((fetchError) => {
        if (fetchError.name !== 'AbortError') setError(fetchError.message.includes('404') ? '这个合集不存在或尚未发布。' : '合集暂时无法加载，请稍后重试。')
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [slug])

  return (
    <div className="collections-shell">
      <CollectionsHeader query="" onQueryChange={() => {}} searchable={false} />
      <main className="collection-detail-page">
        <a className="collection-back" href="/collections"><ArrowLeft size={17} />返回全部合集</a>
        {loading ? (
          <div className="empty-state collection-detail-state"><Sparkles size={28} /><h3>正在读取合集</h3></div>
        ) : error ? (
          <div className="empty-state collection-detail-state"><X size={28} /><h3>无法打开合集</h3><p>{error}</p><a className="primary-button" href="/collections">查看其他合集</a></div>
        ) : (
          <>
            <section className={`collection-detail-hero collection-theme-${collection.theme}`}>
              <div className="collection-detail-icon"><CollectionIcon name={collection.icon} size={31} /></div>
              <div>
                <h1>{collection.title}</h1>
                <p>{collection.description}</p>
                <div className="collection-detail-facts">
                  <span>{collection.skill_count} 个 Skills</span>
                  <span>{compactNumber(collection.total_downloads)} 次累计下载</span>
                  <span>由 {collection.curator.display_name} 策展</span>
                </div>
              </div>
            </section>
            <section className="collection-workflow">
              <div className="collection-workflow-heading">
                <div><h2>推荐使用顺序</h2><p>合集只负责策展，不会把多个 Skill 重新打成一个不透明的包。</p></div>
                <span><ShieldCheck size={18} />每项可独立核对与下载</span>
              </div>
              <div className="collection-step-list">
                {collection.skills.map((skill) => (
                  <article className="collection-step" key={skill.skill_id}>
                    <span className="collection-step-number">{String(skill.position).padStart(2, '0')}</span>
                    <div className="collection-step-main">
                      <div>
                        <h3>{skill.display_name}</h3>
                        <span>{skill.category} · {skill.license} · v{skill.latest_version.version}</span>
                      </div>
                      <p>{skill.collection_note}</p>
                      <div className="collection-step-source">
                        <Github size={15} />
                        {skill.source.url ? <a href={skillSourceHref(skill)} target="_blank" rel="noreferrer">查看固定版本源码</a> : <span>平台上传制品</span>}
                        <code>{skill.latest_version.published_artifact_digest.slice(0, 19)}</code>
                      </div>
                    </div>
                    <div className="collection-step-actions">
                      <a href={`/skills/${encodeURIComponent(skill.slug)}?from=${encodeURIComponent(window.location.pathname)}`}>查看 Skill</a>
                      <a
                        className="primary-button"
                        href={`/api/v1/skill-artifact-versions/${skill.latest_version.artifact_version_id}/download`}
                        download={`${skill.slug}.zip`}
                      ><Download size={17} />下载</a>
                    </div>
                  </article>
                ))}
              </div>
            </section>
          </>
        )}
      </main>
    </div>
  )
}

export default function CollectionsPage() {
  const path = window.location.pathname.replace(/^\/collections\/?/, '')
  const slug = decodeURIComponent(path.split('/')[0] || '')
  if (slug === 'codex-open-source-starter') {
    window.location.replace('/collections/codex-daily-development')
    return null
  }
  return slug ? <CollectionDetail slug={slug} /> : <CollectionsDirectory />
}
