import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  Archive,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  CircleUserRound,
  File,
  FileArchive,
  FileCode2,
  FileText,
  Filter,
  Folder,
  Gauge,
  History,
  Inbox,
  Layers3,
  GitCommit,
  LoaderCircle,
  Package,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Users,
  X,
  XCircle,
} from 'lucide-react'
import { api, formatBytes, formatDate } from '../lib/api'

const fallback = {
  public_id: 'SUB-20260716-001', title: '深度研究工具包', description: '自动化网页检索、抓取与分析，生成可追溯研究报告的工具包。', category: '数据分析', license: 'MIT', version: '0.9.0', source_type: 'zip', original_filename: 'research-toolkit.zip', file_size_bytes: 1887436, skill_type: 'scripted', status: 'pending_review', submitter_name: '演示用户', submitter_email: 'demo.user@skillsquare.local', submitted_at: '2026-07-16T07:20:00Z', metadata: { name: 'deep-research-toolkit', declared_permissions: ['network', 'file_read', 'shell'] }, scan_summary: { skill_md: true, file_count: 12, script_count: 3, reference_count: 4, asset_count: 2, network_access: 'review', shell_access: true, env_vars: 1, dangerous_commands: 0, dependencies: ['Python >=3.10', 'requests', 'beautifulsoup4'] }, files: [
    { path: 'SKILL.md', size_bytes: 4860, file_kind: 'skill' }, { path: 'scripts/search.py', size_bytes: 9120, file_kind: 'script' }, { path: 'scripts/report.py', size_bytes: 7420, file_kind: 'script' }, { path: 'scripts/validate.py', size_bytes: 3220, file_kind: 'script' }, { path: 'references/method.md', size_bytes: 8120, file_kind: 'reference' }, { path: 'references/sources.md', size_bytes: 3200, file_kind: 'reference' }, { path: 'assets/schema.json', size_bytes: 2230, file_kind: 'asset' }, { path: 'requirements.txt', size_bytes: 48, file_kind: 'dependency' },
  ], reviews: [],
}

const fileIcon = (kind) => kind === 'script' ? <FileCode2 size={16} /> : kind === 'skill' ? <FileText size={16} /> : <File size={16} />

const adminStatuses = [
  { value: 'pending_review', label: '待审核', icon: Inbox },
  { value: 'approved', label: '已发布', icon: CheckCircle2 },
  { value: 'changes_requested', label: '待修改', icon: RotateCcw },
  { value: 'rejected', label: '未通过', icon: XCircle },
  { value: 'unpublished', label: '已下架', icon: Archive },
]

const adminStatusLabels = {
  pending_review: ['等待审核', 'warning'],
  approved: ['已发布', 'success'],
  changes_requested: ['待用户修改', 'orange'],
  rejected: ['未通过', 'danger'],
  unpublished: ['已下架', 'neutral'],
  draft: ['草稿', 'neutral'],
  withdrawn: ['已撤回', 'neutral'],
}

const adminEventLabels = {
  imported: '导入历史记录',
  created: '创建提交',
  updated: '更新提交信息',
  archive_replaced: '替换 ZIP 制品',
  repository_sync_started: '开始同步仓库',
  repository_synced: '仓库同步完成',
  repository_sync_failed: '仓库同步失败',
  resubmitted: '提交人工审核',
  withdrawn: '用户撤回',
  approved: '批准发布',
  rejected: '拒绝提交',
  changes_requested: '退回修改',
  unpublished: '下架 Skill',
  restored: '恢复发布',
  security_scan_queued: '进入安全扫描队列',
  security_scan_completed: '安全扫描完成',
  security_scan_failed: '安全扫描失败',
  security_rescan_requested: '请求重新扫描',
  security_revoked: '安全撤销发布',
}

const securityStatusMeta = {
  not_scanned: ['尚未扫描', 'neutral'],
  queued: ['排队中', 'warning'],
  running: ['扫描中', 'warning'],
  passed: ['自动扫描通过', 'success'],
  review_required: ['需要人工确认', 'orange'],
  blocked: ['存在阻断风险', 'danger'],
  failed: ['扫描失败', 'danger'],
  stale: ['报告已失效', 'neutral'],
}

const emptyFilters = {
  sourceType: '',
  skillType: '',
  repositorySyncStatus: '',
}

function AdminSidebar({ activeStatus, unread, onChange }) {
  return <aside className="admin-sidebar">
    <a className="admin-brand" href="/"><span className="brand-mark"><i /><i /></span><span><b>Skill Square</b><small>管理控制台</small></span></a>
    <nav><span>提交管理</span>{adminStatuses.map(({ value, label, icon: Icon }) => <button key={value} className={activeStatus === value ? 'active' : ''} onClick={() => onChange(value)}><Icon size={18} />{label}{unread[value] > 0 ? <em title={`${unread[value]} 条新记录`} aria-label={`${unread[value]} 条新记录`}>{unread[value]}</em> : null}</button>)}<span>管理</span><a href="/admin/collections"><Layers3 size={18} />合集管理</a><button><Users size={18} />用户</button><button><History size={18} />审核记录</button></nav>
    <div className="admin-profile"><CircleUserRound size={31} /><span><b>审核管理员</b><small>admin@skillsquare.local</small></span></div>
  </aside>
}

function QueueFilters({ filters, onChange, onReset }) {
  const activeCount = Object.values(filters).filter(Boolean).length
  return <div className="admin-queue-filters">
    <div className="admin-filter-heading"><Filter size={15} /><b>筛选</b>{activeCount > 0 ? <span>{activeCount} 项</span> : <small>全部来源与类型</small>}{activeCount > 0 ? <button type="button" onClick={onReset}><X size={13} />清除</button> : null}</div>
    <div className="admin-filter-grid">
      <label>来源<select value={filters.sourceType} onChange={(event) => onChange('sourceType', event.target.value)}><option value="">全部来源</option><option value="zip">ZIP 上传</option><option value="repository">公开仓库</option></select></label>
      <label>类型<select value={filters.skillType} onChange={(event) => onChange('skillType', event.target.value)}><option value="">全部类型</option><option value="instruction_only">纯指令</option><option value="resource_enhanced">含参考资料</option><option value="scripted">含脚本</option></select></label>
      <label className="wide">仓库同步<select value={filters.repositorySyncStatus} onChange={(event) => onChange('repositorySyncStatus', event.target.value)}><option value="">全部同步状态</option><option value="pending">待同步</option><option value="syncing">同步中</option><option value="synced">已固定 commit</option><option value="failed">同步失败</option></select></label>
    </div>
  </div>
}

function QueueCard({ item, selected, onClick }) {
  const [securityLabel] = securityStatusMeta[item.security_status] || ['尚未扫描']
  const risk = item.source_type === 'repository' && item.repository_sync_status !== 'synced'
    ? item.repository_sync_status === 'failed' ? '同步失败' : '待同步仓库'
    : securityLabel
  return <button className={`queue-card ${selected ? 'active' : ''}`} onClick={onClick}>
    <span className="queue-card-top"><i><FileArchive size={19} /></i><span><b>{item.title}</b><small>{item.public_id}</small></span><ChevronRight size={17} /></span>
    <p>{item.description || '暂无描述'}</p>
    <span className="queue-meta"><em>{item.category}</em><em className={['blocked', 'failed'].includes(item.security_status) ? 'risk' : ''}>{risk}</em><small>{formatDate(item.submitted_at)}</small></span>
  </button>
}

const repositorySyncCopy = {
  pending: ['尚未生成审核制品', '先同步仓库并固定 commit，之后才能批准发布。'],
  syncing: ['正在同步仓库', '正在读取 Git tree、固定 commit 并生成安全 ZIP。'],
  synced: ['仓库制品已固定', '文件树、风险扫描和制品摘要均来自下方 commit。'],
  failed: ['仓库同步失败', '修正仓库地址或子目录后重试。'],
}

function RepositorySyncBanner({ detail }) {
  if (detail.source_type !== 'repository') return null
  const state = detail.repository_sync_status || 'pending'
  const [title, description] = repositorySyncCopy[state] || repositorySyncCopy.pending
  return <div className={`repository-sync-banner ${state}`}>
    <span>{state === 'syncing' ? <LoaderCircle className="spin" size={18} /> : state === 'synced' ? <GitCommit size={18} /> : <RefreshCw size={18} />}</span>
    <div><b>{title}</b><p>{state === 'failed' ? detail.repository_sync_error || description : description}</p></div>
    {state === 'synced' && <code title={detail.source_commit_sha}>{detail.source_ref || 'HEAD'}@{detail.source_commit_sha?.slice(0, 12)}</code>}
  </div>
}

function FileList({ files }) {
  const groups = useMemo(() => {
    const result = {}
    files.forEach((file) => {
      const [first, ...rest] = file.path.split('/')
      if (rest.length) (result[first] ||= []).push({ ...file, label: rest.join('/') })
      else (result._root ||= []).push({ ...file, label: first })
    })
    return result
  }, [files])
  return <div className="admin-file-tree">
    {(groups._root || []).map((file) => <div key={file.path}>{fileIcon(file.file_kind)}<span>{file.label}</span><small>{formatBytes(file.size_bytes)}</small></div>)}
    {Object.entries(groups).filter(([name]) => name !== '_root').map(([folder, children]) => <section key={folder}><header><ChevronDown size={14} /><Folder size={16} /><b>{folder}/</b><small>{children.length}</small></header>{children.map((file) => <div className="tree-child" key={file.path}>{fileIcon(file.file_kind)}<span>{file.label}</span><small>{formatBytes(file.size_bytes)}</small></div>)}</section>)}
  </div>
}

function RiskPanel({ detail, report, onRescan, onDynamicAnalysis, busy }) {
  const scan = detail.scan_summary || {}
  const permissions = detail.metadata?.declared_permissions || []
  const findings = report?.findings || []
  const stages = report?.summary?.stages || {}
  const sbom = report?.scan_artifacts?.find((item) => item.artifact_type === 'cyclonedx_sbom')
  const [securityLabel, securityTone] = securityStatusMeta[detail.security_status] || ['尚未扫描', 'neutral']
  return <>
    <section className={`security-report-banner ${securityTone}`}>
      <span>{['queued', 'running'].includes(detail.security_status) ? <LoaderCircle className="spin" size={20} /> : detail.security_status === 'passed' ? <ShieldCheck size={20} /> : <ShieldAlert size={20} />}</span>
      <div><b>{securityLabel}</b><p>{report?.scan_run_id ? `策略 ${report.policy_version} · 风险等级 ${report.risk_level}` : '还没有与当前制品摘要绑定的安全报告。'}</p></div>
      <div className="security-report-actions"><button type="button" disabled={busy || ['queued', 'running'].includes(detail.security_status)} onClick={onRescan}><RefreshCw size={15} />重新扫描</button><button type="button" disabled={busy || !detail.artifact_sha256} onClick={onDynamicAnalysis}><ShieldCheck size={15} />动态分析</button></div>
    </section>
    <div className="security-stage-grid">
      {[
        ['structural', '结构检查'],
        ['malware', '恶意文件'],
        ['secrets', '密钥泄漏'],
        ['static_analysis', '代码分析'],
        ['dependencies', '依赖漏洞'],
        ['sbom', 'SBOM 清单'],
      ].map(([key, label]) => <span key={key}><small>{label}</small><b>{stages[key] || '等待接入'}</b></span>)}
      <span><small>来源证明</small><b>{report?.attestations?.some((item) => item.verification_status === 'verified') ? 'verified' : 'not_provided'}</b></span>
      <span><small>隔离动态分析</small><b>{report?.dynamic_analysis?.status || 'not_requested'}</b></span>
    </div>
    {sbom ? <div className="security-artifact-row"><Package size={15} /><span><b>CycloneDX SBOM</b><small>{sbom.digest} · {formatBytes(sbom.size_bytes)}</small></span><a href={`/api/admin/submissions/${detail.public_id}/security-artifacts/${sbom.artifact_type}`}>下载</a></div> : null}
    <div className="risk-layout">
    <section className="risk-block"><h3><Gauge size={18} />结构扫描摘要</h3><div className="scan-list">
      <span><CheckCircle2 />SKILL.md 可解析<em>通过</em></span>
      <span><CheckCircle2 />危险命令特征<em>{scan.dangerous_commands || 0} 项</em></span>
      <span className={scan.network_access === 'review' ? 'needs-review' : ''}><AlertTriangle />网络访问<em>{scan.network_access === 'review' ? '需确认' : '未检出'}</em></span>
      <span className={scan.shell_access ? 'needs-review' : ''}><ShieldAlert />Shell 调用<em>{scan.shell_access ? '需确认' : '未检出'}</em></span>
      <span><CheckCircle2 />环境变量读取<em>{scan.env_vars || 0} 项</em></span>
    </div></section>
    <section className="risk-block"><h3><ShieldCheck size={18} />声明权限</h3><div className="tag-cloud">{permissions.length ? permissions.map((item) => <span key={item}>{item}</span>) : <small>未声明权限</small>}</div><h3 className="dependency-title"><Package size={18} />检测到的依赖</h3><div className="dependency-list">{(scan.dependencies || []).map((item) => <code key={item}>{item}</code>)}</div></section>
    </div>
    <section className="security-findings">
      <header><ShieldAlert size={17} /><b>安全发现</b><span>{findings.length}</span></header>
      {findings.length ? findings.map((finding) => <article key={finding.fingerprint} className={`severity-${finding.severity}`}>
        <em>{finding.severity}</em><div><b>{finding.title}</b><p>{finding.evidence_redacted}</p><small>{finding.remediation}</small></div>{finding.is_blocking ? <strong>阻断</strong> : null}
      </article>) : <div className="security-findings-empty"><ShieldCheck size={20} />当前报告没有发现结构扫描风险</div>}
    </section>
  </>
}

function ScriptRuntimeApproval({ detail, enabled, onEnabledChange, selectedIds, onSelectedIdsChange, environmentDigest, onEnvironmentDigestChange }) {
  const scan = detail.scan_summary || {}
  const entrypoints = scan.script_entrypoints || []
  if (detail.skill_type !== 'scripted' || detail.status !== 'pending_review') return null
  const blocked = scan.network_access === 'review' || scan.shell_access || scan.script_network_requested || (scan.script_secret_names || []).length > 0
  const toggleEntrypoint = (entrypointId) => {
    onSelectedIdsChange(selectedIds.includes(entrypointId)
      ? selectedIds.filter((item) => item !== entrypointId)
      : [...selectedIds, entrypointId])
  }
  return <section className={`script-approval-block ${blocked ? 'blocked' : ''}`}>
    <header><span><ShieldCheck size={18} /><b>OpenSandbox 脚本运行授权</b></span><label className="script-runtime-toggle"><input type="checkbox" checked={enabled} disabled={blocked || !entrypoints.length} onChange={(event) => onEnabledChange(event.target.checked)} /><i />允许 Agent 调用已审核入口</label></header>
    <p>{blocked ? '检测到网络、子进程或 Secret 请求。v1 可发布该 Skill，但脚本必须保持不可运行。' : '关闭时只发布内容；开启后仍需用户在 Agent 中逐次确认，且只允许 OpenSandbox 执行下方固定入口。'}</p>
    {enabled ? <div className="script-approval-fields">
      <div className="script-entrypoint-list"><span>批准入口</span>{entrypoints.map((entrypoint) => <label key={entrypoint.id}><input type="checkbox" checked={selectedIds.includes(entrypoint.id)} onChange={() => toggleEntrypoint(entrypoint.id)} /><span><b>{entrypoint.id}</b><code>{entrypoint.runtime} · {entrypoint.path}</code><small>{entrypoint.description}</small></span></label>)}</div>
      <label className="environment-digest-field">不可变运行镜像摘要<input value={environmentDigest} onChange={(event) => onEnvironmentDigestChange(event.target.value.trim())} spellCheck="false" placeholder="sha256:64 位十六进制摘要" /><small>必须与 Agent 的 AGENT_OPENSANDBOX_IMAGE_DIGEST 完全一致。</small></label>
    </div> : null}
  </section>
}

export default function AdminPage() {
  const [queue, setQueue] = useState([fallback])
  const [selected, setSelected] = useState(fallback.public_id)
  const [detail, setDetail] = useState(fallback)
  const [securityReport, setSecurityReport] = useState(null)
  const [tab, setTab] = useState('files')
  const [status, setStatus] = useState('pending_review')
  const [unread, setUnread] = useState({})
  const [search, setSearch] = useState('')
  const [filters, setFilters] = useState(emptyFilters)
  const [comment, setComment] = useState('文件结构完整，来源与许可证已核对；网络及 Shell 权限需在详情页明确提示。')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [scriptRuntimeEnabled, setScriptRuntimeEnabled] = useState(false)
  const [approvedEntrypointIds, setApprovedEntrypointIds] = useState([])
  const [environmentDigest, setEnvironmentDigest] = useState('')
  const [securityHealth, setSecurityHealth] = useState(null)

  const loadNotifications = useCallback(() => api('/api/admin/submissions/notifications', {}, 'admin')
    .then((payload) => setUnread(payload.unread || {}))
    .catch(() => {}), [])

  const markRowsRead = useCallback(async (queueStatus, rows) => {
    if (!rows.length) return
    await api(`/api/admin/submissions/${queueStatus}/mark-read`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ items: rows.map((item) => ({ public_id: item.public_id, updated_at: item.updated_at })) }),
    }, 'admin')
    await loadNotifications()
  }, [loadNotifications])

  const loadQueue = useCallback(async (queueStatus = status) => {
    try {
      const query = new URLSearchParams({ status: queueStatus })
      if (search.trim()) query.set('q', search.trim())
      if (filters.sourceType) query.set('source_type', filters.sourceType)
      if (filters.skillType) query.set('skill_type', filters.skillType)
      if (filters.repositorySyncStatus) query.set('repository_sync_status', filters.repositorySyncStatus)
      const rows = await api(`/api/admin/submissions?${query}`, {}, 'admin')
      setQueue(rows)
      setSelected((current) => rows.length ? (rows.some((item) => item.public_id === current) ? current : rows[0].public_id) : null)
      if (!rows.length) setDetail(null)
      await markRowsRead(queueStatus, rows)
    } catch { /* Keep the local preview available when the API is stopped. */ }
  }, [filters.repositorySyncStatus, filters.skillType, filters.sourceType, markRowsRead, search, status])

  useEffect(() => {
    const timer = window.setTimeout(loadQueue, 220)
    return () => window.clearTimeout(timer)
  }, [loadQueue])
  useEffect(() => {
    loadNotifications()
    const timer = window.setInterval(loadNotifications, 15000)
    return () => window.clearInterval(timer)
  }, [loadNotifications])
  useEffect(() => {
    const loadHealth = () => api('/api/admin/security/health', {}, 'admin')
      .then(setSecurityHealth)
      .catch(() => setSecurityHealth(null))
    loadHealth()
    const timer = window.setInterval(loadHealth, 30000)
    return () => window.clearInterval(timer)
  }, [])
  useEffect(() => {
    if (!selected) return
    Promise.all([
      api(`/api/admin/submissions/${selected}`, {}, 'admin'),
      api(`/api/admin/submissions/${selected}/security-report`, {}, 'admin'),
    ]).then(([nextDetail, nextReport]) => {
      setDetail(nextDetail)
      setSecurityReport(nextReport)
    }).catch(() => {
      setSecurityReport(null)
      if (selected === fallback.public_id) setDetail(fallback)
    })
  }, [selected])
  useEffect(() => {
    if (!selected || !['queued', 'running'].includes(detail?.security_status)) return undefined
    const timer = window.setInterval(() => {
      Promise.all([
        api(`/api/admin/submissions/${selected}`, {}, 'admin'),
        api(`/api/admin/submissions/${selected}/security-report`, {}, 'admin'),
      ]).then(([nextDetail, nextReport]) => {
        setDetail(nextDetail)
        setSecurityReport(nextReport)
      }).catch(() => {})
    }, 2500)
    return () => window.clearInterval(timer)
  }, [detail?.security_status, selected])
  useEffect(() => {
    setScriptRuntimeEnabled(false)
    setApprovedEntrypointIds([])
    setEnvironmentDigest('')
  }, [detail?.public_id])

  const refreshAll = async () => {
    await Promise.all([loadQueue(), loadNotifications()])
  }

  const changeStatus = (nextStatus) => {
    setTab('files')
    if (nextStatus === status) loadQueue(nextStatus)
    else setStatus(nextStatus)
  }

  const changeFilter = (name, value) => setFilters((current) => ({ ...current, [name]: value }))

  const syncRepository = async () => {
    setBusy(true)
    try {
      const synced = await api(`/api/admin/submissions/${detail.public_id}/sync-repository`, { method: 'POST' }, 'admin')
      setDetail(synced)
      api(`/api/admin/submissions/${detail.public_id}/security-report`, {}, 'admin').then(setSecurityReport).catch(() => {})
      setNotice(`仓库已固定到 ${synced.source_commit_sha?.slice(0, 12)}`)
      await refreshAll()
    } catch (error) {
      setNotice(`error:${error.message}`)
      api(`/api/admin/submissions/${detail.public_id}`, {}, 'admin').then(setDetail).catch(() => {})
    } finally {
      setBusy(false)
      window.setTimeout(() => setNotice(''), 4500)
    }
  }

  const rescanSecurity = async () => {
    setBusy(true)
    try {
      const report = await api(`/api/admin/submissions/${detail.public_id}/security-rescan`, { method: 'POST' }, 'admin')
      setSecurityReport(report)
      const refreshed = await api(`/api/admin/submissions/${detail.public_id}`, {}, 'admin')
      setDetail(refreshed)
      setNotice('已进入安全扫描队列')
    } catch (error) {
      setNotice(`error:${error.message}`)
    } finally {
      setBusy(false)
      window.setTimeout(() => setNotice(''), 3500)
    }
  }

  const requestDynamicAnalysis = async () => {
    setBusy(true)
    try {
      const result = await api(`/api/admin/submissions/${detail.public_id}/dynamic-analysis`, { method: 'POST' }, 'admin')
      setNotice(result.status === 'requested' ? '已进入 OpenSandbox 动态分析队列' : `动态分析状态：${result.status}`)
      const report = await api(`/api/admin/submissions/${detail.public_id}/security-report`, {}, 'admin')
      setSecurityReport(report)
    } catch (error) {
      setNotice(`error:${error.message}`)
    } finally {
      setBusy(false)
      window.setTimeout(() => setNotice(''), 3500)
    }
  }

  const decide = async (decision) => {
    if (!comment.trim()) { setNotice('error:请填写审核意见'); return }
    if (decision === 'approve' && detail.source_type === 'repository' && detail.repository_sync_status !== 'synced') {
      setNotice('error:请先同步仓库并固定 commit，再批准发布')
      return
    }
    if (decision === 'approve' && scriptRuntimeEnabled) {
      if (!approvedEntrypointIds.length) { setNotice('error:请至少选择一个允许运行的固定入口'); return }
      if (!/^sha256:[0-9a-f]{64}$/.test(environmentDigest)) { setNotice('error:请填写有效的不可变运行镜像摘要'); return }
    }
    setBusy(true)
    try {
      const reviewPayload = { decision, comment }
      if (decision === 'approve' && scriptRuntimeEnabled) reviewPayload.script_runtime_approval = { approved_entrypoint_ids: approvedEntrypointIds, environment_digest: environmentDigest }
      const updated = await api(`/api/admin/submissions/${detail.public_id}/review`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(reviewPayload) }, 'admin')
      await markRowsRead(updated.status, [updated])
      setNotice(decision === 'approve' ? '已批准并发布' : decision === 'reject' ? '已拒绝该提交' : '已退回修改')
      await refreshAll()
    } catch (error) { setNotice(`error:${error.message}`) }
    finally { setBusy(false); window.setTimeout(() => setNotice(''), 3500) }
  }

  const publicationAction = async (action) => {
    if (action === 'unpublish' && !comment.trim()) { setNotice('error:请填写下架原因'); return }
    setBusy(true)
    try {
      const updated = await api(`/api/admin/submissions/${detail.public_id}/${action}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ comment }),
      }, 'admin')
      await markRowsRead(updated.status, [updated])
      setNotice(action === 'unpublish' ? 'Skill 已下架' : 'Skill 已恢复发布')
      await refreshAll()
    } catch (error) { setNotice(`error:${error.message}`) }
    finally { setBusy(false); window.setTimeout(() => setNotice(''), 3500) }
  }

  const [statusLabel, statusTone] = adminStatusLabels[detail?.status] || ['未知状态', 'neutral']
  const activeLabel = adminStatuses.find((item) => item.value === status)?.label || '提交'
  const securityReady = ['passed', 'review_required'].includes(detail?.security_status)
  const findingCount = securityReport?.findings?.length || 0

  return <div className="admin-shell">
    <AdminSidebar activeStatus={status} unread={unread} onChange={changeStatus} />
    <main className="admin-main">
      <header className="admin-topbar"><div><h1>人工审核</h1><p>检查来源、文件、权限与许可证后再决定是否公开。</p></div><div className="admin-topbar-actions">{securityHealth ? <span className={`scanner-health ${securityHealth.status}`} title={securityHealth.unavailable_required_scanners?.length ? `不可用：${securityHealth.unavailable_required_scanners.join('、')}` : `策略 ${securityHealth.policy_version}`}><ShieldCheck size={15} />扫描服务{securityHealth.status === 'ready' ? '正常' : '降级'}</span> : null}<label><Search size={17} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="搜索提交编号或名称" /></label></div></header>
      <div className="admin-workspace">
        <section className="review-queue"><header><div><h2>{activeLabel}</h2><span>{queue.length}</span></div><button><Archive size={16} />按更新时间</button></header><QueueFilters filters={filters} onChange={changeFilter} onReset={() => setFilters(emptyFilters)} /><div className="queue-scroll">{queue.length ? queue.map((item) => <QueueCard key={item.public_id} item={item} selected={selected === item.public_id} onClick={() => setSelected(item.public_id)} />) : <div className="queue-empty"><CheckCircle2 size={26} /><b>当前列表为空</b><small>切换状态或清除搜索、筛选条件后再试。</small></div>}</div></section>
        <section className="review-inspector">
          {!detail ? <div className="admin-empty-detail"><CheckCircle2 size={32} /><h2>没有可查看的提交</h2><p>从左侧切换状态，或等待新的用户提交。</p></div> : <>
            <header className="inspector-header"><div className="inspector-title"><span><FileArchive size={24} /></span><div><p>{detail.public_id}</p><h2>{detail.title}</h2></div></div><em className={`status-pill ${statusTone}`}>{statusLabel}</em></header>
            <div className="inspector-summary"><p>{detail.description}</p><dl><div><dt>提交人</dt><dd>{detail.submitter_name}<small>{detail.submitter_email}</small></dd></div><div><dt>版本 / 许可</dt><dd>v{detail.version}<small>{detail.license}</small></dd></div><div><dt>来源</dt><dd>{detail.source_type === 'zip' ? detail.original_filename : '公开仓库'}<small>{detail.source_type === 'zip' ? formatBytes(detail.file_size_bytes) : detail.source_subpath || detail.source_url}</small></dd></div><div><dt>类型</dt><dd>{detail.skill_type}<small>{detail.category}</small></dd></div></dl></div>
            <RepositorySyncBanner detail={detail} />
            <div className="inspector-tabs"><button className={tab === 'files' ? 'active' : ''} onClick={() => setTab('files')}>文件结构 <span>{detail.scan_summary?.file_count || detail.files?.length || 0}</span></button><button className={tab === 'risk' ? 'active' : ''} onClick={() => setTab('risk')}>安全报告 {findingCount > 0 ? <span className="attention">{findingCount}</span> : <span>0</span>}</button><button className={tab === 'history' ? 'active' : ''} onClick={() => setTab('history')}>审核记录 <span>{detail.events?.length || 0}</span></button></div>
            <div className="inspector-body">{tab === 'files' ? <FileList files={detail.files || []} /> : tab === 'risk' ? <><RiskPanel detail={detail} report={securityReport} onRescan={rescanSecurity} onDynamicAnalysis={requestDynamicAnalysis} busy={busy} /><ScriptRuntimeApproval detail={detail} enabled={scriptRuntimeEnabled} onEnabledChange={setScriptRuntimeEnabled} selectedIds={approvedEntrypointIds} onSelectedIdsChange={setApprovedEntrypointIds} environmentDigest={environmentDigest} onEnvironmentDigestChange={setEnvironmentDigest} /></> : <div className="review-history">{detail.events?.length ? detail.events.map((item, index) => <div key={`${item.created_at}-${index}`}><History size={18} /><span><b>{item.actor_name} · {adminEventLabels[item.event_type] || item.event_type}</b><p>{item.comment || `${item.from_status || '创建'} → ${item.to_status || '结束'}`}</p><small>{formatDate(item.created_at)}</small></span></div>) : <div className="queue-empty"><History size={24} /><b>暂无审核记录</b></div>}</div>}</div>
            {['pending_review', 'approved', 'unpublished'].includes(detail.status) ? <footer className="review-footer"><label>{detail.status === 'approved' ? '下架原因' : detail.status === 'unpublished' ? '恢复说明' : '审核意见'}<textarea rows="2" value={comment} onChange={(e) => setComment(e.target.value)} placeholder={detail.status === 'pending_review' ? '必填：说明批准、拒绝或退回修改的依据' : '填写本次操作说明'} /></label><div>
              {detail.status === 'pending_review' && <>
                {detail.source_type === 'repository' && detail.repository_sync_status !== 'synced' && <button className="review-button sync" disabled={busy} onClick={syncRepository}>{busy ? <LoaderCircle className="spin" size={17} /> : <RefreshCw size={17} />}同步并固定 commit</button>}
                <button className="review-button reject" disabled={busy} onClick={() => decide('reject')}><XCircle size={17} />拒绝</button>
                <button className="review-button changes" disabled={busy} onClick={() => decide('request_changes')}><RotateCcw size={17} />退回修改</button>
                <button className="review-button approve" disabled={busy || !securityReady || (detail.source_type === 'repository' && detail.repository_sync_status !== 'synced')} onClick={() => decide('approve')} title={!securityReady ? '请先完成安全扫描并处理阻断风险' : detail.source_type === 'repository' && detail.repository_sync_status !== 'synced' ? '请先同步仓库' : ''}>{busy ? <LoaderCircle className="spin" size={17} /> : <Check size={17} />}批准发布</button>
              </>}
              {detail.status === 'approved' && <button className="review-button reject" disabled={busy} onClick={() => publicationAction('unpublish')}><Archive size={17} />下架 Skill</button>}
              {detail.status === 'unpublished' && <button className="review-button approve" disabled={busy || !securityReady} title={!securityReady ? '请先重新完成安全扫描' : ''} onClick={() => publicationAction('restore')}><RotateCcw size={17} />恢复发布</button>}
            </div></footer> : <footer className="review-status-note"><CheckCircle2 size={19} /><span><b>当前记录已完成处理</b><p>{detail.reviews?.[0]?.comment || '查看审核记录可了解完整状态变化。'}</p></span></footer>}
          </>}
        </section>
      </div>
    </main>
    {notice && <div className={`toast ${notice.startsWith('error:') ? 'toast-error' : ''}`}>{notice.startsWith('error:') ? <AlertTriangle size={17} /> : <Check size={17} />}{notice.replace('error:', '')}</div>}
  </div>
}
