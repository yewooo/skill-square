import { useEffect, useState } from 'react'
import {
  ArrowRight,
  CheckCircle2,
  Clock3,
  FilePenLine,
  FolderKanban,
  LoaderCircle,
  LogIn,
  PackageCheck,
  Plus,
  Send,
  ShieldCheck,
  Sparkles,
  UploadCloud,
} from 'lucide-react'
import SiteHeader from '../components/SiteHeader'
import {
  accountAvatarLabel,
  identitySourceLabel,
  loadAccountWorkspace,
  projectStatusMeta,
  submissionStatusMeta,
} from '../data/accountData'
import { formatDate } from '../lib/api'

function EmptyList({ icon: Icon, title, description, href, action }) {
  return (
    <div className="me-empty-list">
      <Icon size={23} />
      <div><b>{title}</b><span>{description}</span></div>
      <a href={href}>{action}<ArrowRight size={14} /></a>
    </div>
  )
}

function LoadingState() {
  return <div className="me-loading"><LoaderCircle className="spin" size={23} />正在同步你的广场内容</div>
}

export default function MePage() {
  const [identity, setIdentity] = useState(null)
  const [workspace, setWorkspace] = useState(null)
  const [loading, setLoading] = useState(true)
  const [needsLogin, setNeedsLogin] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    Promise.all([
      fetch('/api/v1/me').then((response) => {
        if (response.status === 401) return null
        if (!response.ok) throw new Error('身份读取失败')
        return response.json()
      }),
      loadAccountWorkspace(),
    ])
      .then(([nextIdentity, nextWorkspace]) => {
        if (!active) return
        if (!nextIdentity) setNeedsLogin(true)
        setIdentity(nextIdentity)
        setWorkspace(nextWorkspace)
      })
      .catch((reason) => {
        if (active) setError(reason.message || '个人中心读取失败')
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => { active = false }
  }, [])

  if (loading) {
    return <div className="app-shell me-shell"><SiteHeader active="me" /><main className="me-page"><LoadingState /></main></div>
  }

  if (needsLogin || !identity) {
    return (
      <div className="app-shell me-shell">
        <SiteHeader active="me" />
        <main className="me-page">
          <section className="me-login-state">
            <span><LogIn size={27} /></span>
            <h1>使用 Agent 账号进入个人中心</h1>
            <p>登录后可以查看自己的创建项目、审核进度和已发布 Skills。账号密码仍只保存在 Agent。</p>
            <a className="primary-button" href="/auth/agent/start?return_to=%2Fme"><LogIn size={17} />Agent 登录</a>
          </section>
        </main>
      </div>
    )
  }

  const stats = workspace?.stats || { creating: 0, pending: 0, published: 0, changes: 0 }
  const submissions = workspace?.submissions || []
  const projects = workspace?.projects || []
  const recentSubmissions = submissions.slice(0, 4)
  const recentProjects = projects.slice(0, 4)
  const published = submissions.filter((item) => item.status === 'approved')
  const statCards = [
    { label: '创建中', value: stats.creating, note: '待完善或规范通过', tone: 'blue', icon: FilePenLine, href: '/create' },
    { label: '待审核', value: stats.pending, note: '正在等待人工审核', tone: 'amber', icon: Clock3, href: '/submit?status=pending_review#my-submissions' },
    { label: '已发布', value: stats.published, note: '当前公开的 Skills', tone: 'green', icon: CheckCircle2, href: '/submit?status=approved#my-submissions' },
    { label: '待修改', value: stats.changes, note: '按审核意见再完善', tone: 'violet', icon: FilePenLine, href: '/submit?status=changes_requested#my-submissions' },
  ]

  return (
    <div className="app-shell me-shell">
      <SiteHeader active="me" />
      <main className="me-page">
        <section className="me-profile-card">
          <span className="me-profile-avatar">{identity.avatar_url ? <img src={identity.avatar_url} alt="" /> : accountAvatarLabel(identity)}</span>
          <div className="me-profile-copy">
            <div><h1>{identity.display_name}</h1><em>{identitySourceLabel(identity)}</em><small>{identity.role === 'admin' ? '广场管理员' : '普通用户'}</small></div>
            <p>身份由 Agent 提供，Skill Square 只管理广场内容与操作记录，不保存你的 Agent 密码。</p>
          </div>
        </section>

        {error ? <div className="me-error">{error}</div> : null}

        <section className="me-stat-grid" aria-label="我的内容概览">
          {statCards.map(({ label, value, note, tone, icon: Icon, href }) => (
            <a className="me-stat-card" href={href} key={label}>
              <span className={`me-stat-icon ${tone}`}><Icon size={22} /></span>
              <span><small>{label}</small><strong>{value}</strong><em>{note}</em></span>
              <ArrowRight size={15} />
            </a>
          ))}
        </section>

        <section className="me-content-grid">
          <article className="me-list-panel" id="recent-submissions">
            <header><div><Send size={18} /><span><h2>最近提交</h2><p>审核状态和最近结论</p></span></div><a href="/submit#my-submissions">查看全部<ArrowRight size={14} /></a></header>
            {recentSubmissions.length ? (
              <div className="me-list-rows">
                {recentSubmissions.map((item) => {
                  const status = submissionStatusMeta[item.status] || { label: item.status, tone: 'neutral' }
                  return (
                    <a href="/submit#my-submissions" key={item.public_id}>
                      <span className="me-row-icon"><PackageCheck size={18} /></span>
                      <span className="me-row-copy"><b>{item.title}</b><small>{item.source_type === 'repository' ? '公开仓库' : item.source_type === 'creator' ? '平台创建' : 'ZIP 上传'} · v{item.version}</small></span>
                      <span className="me-row-meta"><em className={`status-pill ${status.tone}`}>{status.label}</em><small>{formatDate(item.updated_at)}</small></span>
                      <ArrowRight size={15} />
                    </a>
                  )
                })}
              </div>
            ) : <EmptyList icon={UploadCloud} title="还没有提交记录" description="上传 ZIP 或公开仓库后，审核进度会显示在这里。" href="/submit" action="提交 Skill" />}
          </article>

          <article className="me-list-panel">
            <header><div><Sparkles size={18} /><span><h2>最近创建</h2><p>继续完善尚未发布的项目</p></span></div><a href="/create">查看全部<ArrowRight size={14} /></a></header>
            {recentProjects.length ? (
              <div className="me-list-rows">
                {recentProjects.map((item) => {
                  const status = projectStatusMeta[item.status] || { label: item.status, tone: 'neutral' }
                  return (
                    <a href={`/create/${item.public_id}`} key={item.public_id}>
                      <span className="me-row-icon creation"><FolderKanban size={18} /></span>
                      <span className="me-row-copy"><b>{item.display_name}</b><small>{item.file_count} 个文件 · {item.slug}</small></span>
                      <span className="me-row-meta"><em className={`status-pill ${status.tone}`}>{status.label}</em><small>{formatDate(item.updated_at)}</small></span>
                      <ArrowRight size={15} />
                    </a>
                  )
                })}
              </div>
            ) : <EmptyList icon={Plus} title="还没有创建项目" description="从模板开始，逐步生成规范的 Skill 目录。" href="/create/new" action="创建 Skill" />}
          </article>
        </section>

        <section className="me-published-panel" id="published-skills">
          <header><div><ShieldCheck size={19} /><span><h2>我发布的 Skills</h2><p>只统计当前仍在广场公开的版本</p></span></div><b>{published.length} 个</b></header>
          {published.length ? (
            <div className="me-published-grid">
              {published.map((item) => <a href="/submit?status=approved#my-submissions" key={item.public_id}><PackageCheck size={20} /><span><b>{item.title}</b><small>v{item.version} · {item.category}</small></span><ArrowRight size={15} /></a>)}
            </div>
          ) : <EmptyList icon={PackageCheck} title="暂时没有公开 Skill" description="提交通过人工审核后，会自动出现在这里。" href="/submit" action="查看提交方式" />}
        </section>
      </main>
    </div>
  )
}
