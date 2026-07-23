import { useEffect, useRef, useState } from 'react'
import {
  AlertCircle,
  Check,
  CheckCircle2,
  ChevronDown,
  FileArchive,
  FileCode2,
  FileText,
  GitBranch,
  Github,
  Info,
  LayoutGrid,
  LoaderCircle,
  PackageCheck,
  Send,
  ShieldCheck,
  UploadCloud,
  UserRound,
  X,
} from 'lucide-react'
import { api, formatBytes, formatDate } from '../lib/api'
import SubmissionDetailModal from '../components/SubmissionDetailModal'
import SiteHeader from '../components/SiteHeader'

const statusLabels = {
  draft: ['草稿', 'neutral'],
  pending_review: ['审核中', 'warning'],
  changes_requested: ['待修改', 'orange'],
  approved: ['已发布', 'success'],
  rejected: ['未通过', 'danger'],
  withdrawn: ['已撤回', 'neutral'],
  unpublished: ['已下架', 'neutral'],
}

function SubmitHeader() {
  return <SiteHeader active="submit" />
}

function UploadPanel({ file, onFile, busy, onSubmit, onDraft, form, setForm, accepted, setAccepted }) {
  const input = useRef(null)
  const [dragging, setDragging] = useState(false)
  const checkFile = (next) => {
    if (next?.name.toLowerCase().endsWith('.zip')) onFile(next)
  }
  return (
    <form onSubmit={(event) => { event.preventDefault(); onSubmit() }}>
      <div
        className={`drop-zone ${dragging ? 'dragging' : ''}`}
        onDragOver={(event) => { event.preventDefault(); setDragging(true) }}
        onDragLeave={() => setDragging(false)}
        onDrop={(event) => { event.preventDefault(); setDragging(false); checkFile(event.dataTransfer.files[0]) }}
      >
        <input ref={input} hidden type="file" accept=".zip,application/zip" onChange={(event) => checkFile(event.target.files[0])} />
        <span className="drop-icon"><UploadCloud size={28} /></span>
        <h3>拖拽 Skill ZIP 到这里</h3>
        <p>或 <button type="button" onClick={() => input.current?.click()}>选择文件</button>，单个文件最大 20 MB</p>
        <small>压缩包内必须包含 SKILL.md；可以同时包含 scripts、references 与 assets。</small>
      </div>

      {file && (
        <div className="uploaded-file">
          <FileArchive size={25} />
          <span><b>{file.name}</b><small>{formatBytes(file.size)} · ZIP 归档</small></span>
          <span className="upload-complete"><CheckCircle2 size={17} />已就绪</span>
          <button type="button" aria-label="移除文件" onClick={() => onFile(null)}><X size={18} /></button>
        </div>
      )}

      <div className="auto-checks">
        <div className="subsection-title"><ShieldCheck size={18} /><span><b>提交后自动检查</b><small>实际扫描结果会进入管理员审核页，不会自动公开。</small></span></div>
        <div className="check-grid">
          <span><Check size={15} />SKILL.md 与元数据</span>
          <span><Check size={15} />目录与文件摘要</span>
          <span><Check size={15} />脚本、网络与 Shell 风险</span>
          <span><Check size={15} />依赖与环境变量</span>
        </div>
      </div>

      <SkillFields form={form} setForm={setForm} />
      <label className="declaration"><input type="checkbox" checked={accepted} onChange={(e) => setAccepted(e.target.checked)} /><span>我确认拥有提交该开源内容的权利，并同意平台展示来源、许可证与安全扫描结果。</span></label>
      <div className="form-actions"><button type="button" className="secondary-button" disabled={busy || !file} onClick={onDraft}>保存草稿</button><button className="primary-button" disabled={busy || !file || !accepted}>{busy ? <LoaderCircle className="spin" size={18} /> : <Send size={18} />}提交人工审核</button></div>
    </form>
  )
}

function SkillFields({ form, setForm, repository = false }) {
  const field = (key) => (event) => setForm((current) => ({ ...current, [key]: event.target.value }))
  return (
    <div className="skill-fields">
      {repository && <label className="full">公开仓库地址<input required type="url" value={form.repository_url} onChange={field('repository_url')} placeholder="https://github.com/owner/repository" /></label>}
      {repository && <label className="full">Skill 所在目录（可选）<input value={form.source_subpath} onChange={field('source_subpath')} placeholder="例如 skills/deep-research" /></label>}
      <label>Skill 名称<input required value={form.title} onChange={field('title')} placeholder="例如：深度研究工具包" /></label>
      <label>版本<input required value={form.version} onChange={field('version')} placeholder="0.1.0" /></label>
      <label className="full">一句话介绍<textarea value={form.description} onChange={field('description')} rows="3" placeholder="说明这个 Skill 能做什么、适合什么场景" /></label>
      <label>分类<select value={form.category} onChange={field('category')}><option>效率工具</option><option>数据分析</option><option>内容创作</option><option>开发工具</option><option>企业服务</option><option>其他</option></select></label>
      <label>许可证<select value={form.license} onChange={field('license')}><option>MIT</option><option>Apache-2.0</option><option>BSD-3-Clause</option><option>GPL-3.0</option><option>未声明</option></select></label>
    </div>
  )
}

function RepoPanel({ busy, form, setForm, accepted, setAccepted, onSubmit, onDraft }) {
  return (
    <form onSubmit={(event) => { event.preventDefault(); onSubmit() }}>
      <div className="repo-explainer"><Github size={24} /><div><b>提交公开 Git 仓库</b><p>平台记录仓库和子目录，审核通过后再由同步任务生成固定版本的下载包。</p></div></div>
      <SkillFields repository form={form} setForm={setForm} />
      <label className="declaration"><input type="checkbox" checked={accepted} onChange={(e) => setAccepted(e.target.checked)} /><span>我确认仓库是公开的，并同意平台读取其中的 Skill 文件用于审核。</span></label>
      <div className="form-actions"><button type="button" className="secondary-button" disabled={busy} onClick={onDraft}>保存草稿</button><button className="primary-button" disabled={busy || !accepted}>{busy ? <LoaderCircle className="spin" size={18} /> : <Send size={18} />}提交人工审核</button></div>
    </form>
  )
}

function SubmissionTable({ rows, onOpen, loading, error, onRetry, activeStatus, onClearStatus }) {
  const activeLabel = activeStatus ? statusLabels[activeStatus]?.[0] : ''
  return (
    <section className="submission-history" id="my-submissions">
      <div className="history-heading">
        <div><h2>我的提交{activeLabel ? ` · ${activeLabel}` : ''}</h2><p>{activeLabel ? `当前只显示“${activeLabel}”记录。` : '草稿、审核进度和历史结论都集中在这里。'}</p></div>
        <span>{loading ? '正在同步' : `${rows.length} 条记录`}{activeLabel ? <button className="history-filter-clear" type="button" onClick={onClearStatus}>清除筛选</button> : null}</span>
      </div>
      <div className="submission-table">
        <div className="table-row table-head"><span>Skill</span><span>来源</span><span>版本</span><span>更新时间</span><span>状态</span><span>操作</span></div>
        {loading && <div className="submission-table-state"><LoaderCircle className="spin" size={22} /><b>正在同步提交记录</b><span>审核状态会从服务器重新读取。</span></div>}
        {!loading && error && <div className="submission-table-state error"><AlertCircle size={22} /><b>提交记录加载失败</b><span>{error}</span><button type="button" onClick={onRetry}>重新加载</button></div>}
        {!loading && !error && rows.length === 0 && <div className="submission-table-state"><FileArchive size={22} /><b>还没有提交记录</b><span>上传 ZIP、登记仓库或从创建器送审后会显示在这里。</span></div>}
        {!loading && !error && rows.map((row) => {
          const [label, tone] = statusLabels[row.status] || [row.status, 'neutral']
          return <div className="table-row" key={row.public_id}>
            <span className="table-skill"><i>{row.source_type === 'zip' ? <FileArchive size={17} /> : <GitBranch size={17} />}</i><span><b>{row.title}</b><small>{row.creator_project_public_id ? `来自创建器 · ${row.creator_project_public_id}` : row.public_id}</small>{row.latest_review_comment && <small className="row-review-note">审核：{row.latest_review_comment}</small>}</span></span>
            <span className="source-cell">{row.source}</span><span>v{row.version}</span><span>{formatDate(row.updated_at)}</span><span><em className={`status-pill ${tone}`}>{label}</em></span><span><button className="table-action" onClick={() => onOpen(row.public_id)}>{['draft', 'changes_requested', 'pending_review'].includes(row.status) ? '查看并处理' : '查看详情'}</button></span>
          </div>
        })}
      </div>
    </section>
  )
}

export default function SubmitPage() {
  const requestedStatus = new URLSearchParams(window.location.search).get('status')
  const [submissionStatus, setSubmissionStatus] = useState(statusLabels[requestedStatus] ? requestedStatus : '')
  const [mode, setMode] = useState('zip')
  const [file, setFile] = useState(null)
  const [accepted, setAccepted] = useState(true)
  const [busy, setBusy] = useState(false)
  const [rows, setRows] = useState([])
  const [rowsLoading, setRowsLoading] = useState(true)
  const [rowsError, setRowsError] = useState('')
  const [notice, setNotice] = useState('')
  const [activeSubmission, setActiveSubmission] = useState(null)
  const [form, setForm] = useState({ title: '深度研究工具包', description: '自动化网页检索、抓取与分析，生成可追溯的研究报告。', category: '数据分析', license: 'MIT', version: '0.9.0', repository_url: 'https://github.com/open-research/agent-skills', source_subpath: 'skills/deep-research' })

  const refresh = () => {
    setRowsLoading(true)
    setRowsError('')
    return api('/api/me/submissions')
      .then(setRows)
      .catch((error) => {
        setRows([])
        setRowsError(error.message)
      })
      .finally(() => setRowsLoading(false))
  }
  useEffect(() => {
    refresh()
    fetch('/sample-skill.zip').then((response) => response.blob()).then((blob) => setFile(new File([blob], 'research-toolkit.zip', { type: 'application/zip' }))).catch(() => {})
  }, [])
  useEffect(() => {
    if (rowsLoading || window.location.hash !== '#my-submissions') return undefined
    const frame = window.requestAnimationFrame(() => {
      document.getElementById('my-submissions')?.scrollIntoView({ block: 'start' })
    })
    return () => window.cancelAnimationFrame(frame)
  }, [rowsLoading])

  const flash = (message, error = false) => {
    setNotice(`${error ? 'error:' : ''}${message}`)
    window.setTimeout(() => setNotice(''), 3600)
  }

  const clearSubmissionStatus = () => {
    setSubmissionStatus('')
    const nextUrl = new URL(window.location.href)
    nextUrl.searchParams.delete('status')
    window.history.replaceState({}, '', `${nextUrl.pathname}${nextUrl.search}#my-submissions`)
  }

  const visibleRows = submissionStatus ? rows.filter((row) => row.status === submissionStatus) : rows

  const submit = async (draft = false) => {
    setBusy(true)
    try {
      if (mode === 'zip') {
        const body = new FormData()
        body.append('archive', file)
        for (const key of ['title', 'description', 'category', 'license', 'version']) body.append(key, form[key])
        body.append('save_as_draft', String(draft))
        await api('/api/submissions/upload', { method: 'POST', body })
      } else {
        await api('/api/submissions/repository', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...form, save_as_draft: draft }) })
      }
      flash(draft ? '草稿已保存，安全扫描已排队' : '安全扫描已排队，通过后进入人工审核')
      refresh()
    } catch (error) {
      flash(error.message, true)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="app-shell portal-shell">
      <SubmitHeader />
      <main className="submit-page">
        <section className="page-intro"><span className="eyebrow"><PackageCheck size={15} />安全发布中心</span><h1>提交一个开源 Skill</h1><p>上传完整 ZIP 或登记公开仓库。制品先进入隔离扫描，通过安全策略和人工审核后才会公开。</p></section>
        <div className="submit-layout">
          <section className="submit-card">
            <div className="mode-tabs"><button className={mode === 'zip' ? 'active' : ''} onClick={() => setMode('zip')}><FileArchive size={18} />上传 ZIP</button><button className={mode === 'repository' ? 'active' : ''} onClick={() => setMode('repository')}><Github size={18} />公开仓库</button></div>
            <div className="submit-card-body">
              {mode === 'zip' ? <UploadPanel file={file} onFile={setFile} busy={busy} form={form} setForm={setForm} accepted={accepted} setAccepted={setAccepted} onSubmit={() => submit(false)} onDraft={() => submit(true)} /> : <RepoPanel busy={busy} form={form} setForm={setForm} accepted={accepted} setAccepted={setAccepted} onSubmit={() => submit(false)} onDraft={() => submit(true)} />}
            </div>
          </section>
          <aside className="submit-aside">
            <div><Info size={20} /><span><b>提交不会立即公开</b><p>所有新内容先进入隔离扫描，再由管理员审核；未完善的 Skill 可以先存草稿。</p></span></div>
            <div><FileText size={20} /><span><b>Skill 不只是 MD</b><p>我们同时接收脚本、依赖、参考资料和静态资源，并逐项展示。</p></span></div>
            <div><ShieldCheck size={20} /><span><b>来源与风险透明</b><p>公开来源、许可证、文件摘要和扫描结果都会保留。</p></span></div>
            <a href="/admin"><LayoutGrid size={17} />查看管理员审核 Demo</a>
          </aside>
        </div>
        <SubmissionTable rows={visibleRows} onOpen={setActiveSubmission} loading={rowsLoading} error={rowsError} onRetry={refresh} activeStatus={submissionStatus} onClearStatus={clearSubmissionStatus} />
      </main>
      {activeSubmission && <SubmissionDetailModal publicId={activeSubmission} onClose={() => setActiveSubmission(null)} onChanged={refresh} flash={flash} />}
      {notice && <div className={`toast ${notice.startsWith('error:') ? 'toast-error' : ''}`}>{notice.startsWith('error:') ? <AlertCircle size={17} /> : <Check size={17} />}{notice.replace('error:', '')}</div>}
    </div>
  )
}
