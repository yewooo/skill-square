import { useEffect, useState } from 'react'
import {
  AlertCircle,
  Clock3,
  FileArchive,
  GitBranch,
  History,
  LoaderCircle,
  RotateCcw,
  Save,
  Send,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UploadCloud,
  X,
} from 'lucide-react'
import { api, formatBytes, formatDate } from '../lib/api'

const statusLabels = {
  draft: '草稿',
  pending_review: '审核中',
  changes_requested: '待修改',
  approved: '已发布',
  rejected: '未通过',
  withdrawn: '已撤回',
  unpublished: '已下架',
}

const eventLabels = {
  imported: '导入历史记录',
  created: '创建提交',
  draft_saved: '保存草稿',
  updated: '更新提交信息',
  archive_replaced: '替换 ZIP 文件',
  submitted: '提交人工审核',
  resubmitted: '修改后重新提交',
  withdrawn: '撤回提交',
  approved: '审核通过并发布',
  rejected: '审核未通过',
  changes_requested: '管理员退回修改',
  unpublished: '管理员下架',
  restored: '恢复发布',
  security_scan_queued: '进入安全扫描队列',
  security_scan_completed: '安全扫描完成',
  security_scan_failed: '安全扫描失败',
  security_rescan_requested: '请求重新扫描',
}

const securityLabels = {
  not_scanned: ['尚未扫描', '上传制品还没有生成安全报告。'],
  queued: ['正在等待安全扫描', '任务已持久保存，页面关闭后仍会继续。'],
  running: ['正在进行安全扫描', '平台正在核验与当前制品摘要绑定的内容。'],
  passed: ['自动扫描通过', '当前规则范围内没有发现阻断风险，仍需人工审核。'],
  review_required: ['需要人工确认', '扫描发现需要审核员确认的能力或内容。'],
  blocked: ['存在阻断风险', '当前制品不能批准发布，请根据报告修改后重新上传。'],
  failed: ['安全扫描失败', '平台不会把扫描失败当作安全通过。'],
  stale: ['安全报告已失效', '制品已经变化，需要重新扫描。'],
}

const emptyForm = {
  title: '', description: '', category: '其他', license: '未声明', version: '0.1.0',
  repository_url: '', source_subpath: '',
}

export default function SubmissionDetailModal({ publicId, onClose, onChanged, flash }) {
  const [detail, setDetail] = useState(null)
  const [securityReport, setSecurityReport] = useState(null)
  const [form, setForm] = useState(emptyForm)
  const [archive, setArchive] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const load = async () => {
    try {
      const [data, report] = await Promise.all([
        api(`/api/me/submissions/${publicId}`),
        api(`/api/me/submissions/${publicId}/security-report`),
      ])
      setDetail(data)
      setSecurityReport(report)
      setForm({
        title: data.title || '', description: data.description || '', category: data.category || '其他',
        license: data.license || '未声明', version: data.version || '0.1.0',
        repository_url: data.source_url || '', source_subpath: data.source_subpath || '',
      })
      setError('')
    } catch (requestError) {
      setError(requestError.message)
    }
  }

  useEffect(() => { load() }, [publicId])
  useEffect(() => {
    if (!['queued', 'running'].includes(detail?.security_status)) return undefined
    const timer = window.setInterval(load, 2500)
    return () => window.clearInterval(timer)
  }, [detail?.security_status, publicId])

  const editable = detail && ['draft', 'changes_requested'].includes(detail.status)
  const field = (key) => (event) => setForm((current) => ({ ...current, [key]: event.target.value }))

  const save = async ({ silent = false } = {}) => {
    const payload = {
      title: form.title, description: form.description, category: form.category,
      license: form.license, version: form.version,
    }
    if (detail.source_type === 'repository') {
      payload.repository_url = form.repository_url
      payload.source_subpath = form.source_subpath || null
    }
    await api(`/api/submissions/${publicId}`, {
      method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
    })
    if (archive) {
      const body = new FormData()
      body.append('archive', archive)
      await api(`/api/submissions/${publicId}/archive`, { method: 'PUT', body })
      setArchive(null)
    }
    if (!silent) flash('修改已保存')
  }

  const run = async (action) => {
    setBusy(true)
    setError('')
    try {
      if (action === 'save') {
        await save()
      } else if (action === 'resubmit') {
        await save({ silent: true })
        await api(`/api/submissions/${publicId}/resubmit`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ comment: detail.status === 'changes_requested' ? '已按审核意见修改并重新提交' : '提交人工审核' }),
        })
        flash('已重新进入安全扫描队列')
      } else if (action === 'withdraw') {
        await api(`/api/submissions/${publicId}/withdraw`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ comment: '用户从提交中心主动撤回' }),
        })
        flash('提交已撤回')
      } else if (action === 'delete') {
        if (!window.confirm('确定删除这个草稿吗？删除后无法恢复。')) return
        await api(`/api/submissions/${publicId}`, { method: 'DELETE' })
        flash('草稿已删除')
        onChanged()
        onClose()
        return
      }
      await load()
      onChanged()
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  return <div className="submission-dialog-layer" role="dialog" aria-modal="true" aria-label="提交详情">
    <button className="submission-dialog-backdrop" onClick={onClose} aria-label="关闭提交详情" />
    <section className={`submission-detail-dialog has-security ${detail && (detail.latest_review_comment || detail.reviews?.[0]?.comment) ? 'has-review' : ''}`}>
      <header>
        <div className="submission-dialog-title">
          <span>{detail?.source_type === 'repository' ? <GitBranch size={23} /> : <FileArchive size={23} />}</span>
          <div><small>{publicId}</small><h2>{detail?.title || '加载提交详情…'}</h2></div>
        </div>
        {detail && <em className={`status-pill status-${detail.status}`}>{statusLabels[detail.status] || detail.status}</em>}
        <button className="modal-close" onClick={onClose} aria-label="关闭"><X size={20} /></button>
      </header>

      {!detail ? <div className="modal-loading">{error ? <><AlertCircle size={22} />{error}</> : <><LoaderCircle className="spin" size={22} />正在加载…</>}</div> : <>
        {detail.latest_review_comment || detail.reviews?.[0]?.comment ? <div className="review-callout">
          <AlertCircle size={19} /><span><b>最新审核意见</b><p>{detail.latest_review_comment || detail.reviews[0].comment}</p></span>
        </div> : null}
        {(() => {
          const [label, copy] = securityLabels[detail.security_status] || securityLabels.not_scanned
          const active = ['queued', 'running'].includes(detail.security_status)
          return <div className={`submission-security-callout security-${detail.security_status || 'not_scanned'}`}>
            {active ? <LoaderCircle className="spin" size={19} /> : detail.security_status === 'passed' ? <ShieldCheck size={19} /> : <ShieldAlert size={19} />}
            <span><b>{label}</b><p>{copy}{securityReport?.completed_at ? ` · ${formatDate(securityReport.completed_at)}` : ''}</p></span>
            {securityReport?.findings?.length ? <em>{securityReport.findings.length} 项</em> : null}
          </div>
        })()}

        <div className="submission-detail-grid">
          <div className="submission-edit-panel">
            <div className="detail-section-heading"><h3>{editable ? '编辑提交' : '提交信息'}</h3><span>修订 #{detail.revision}</span></div>
            <div className="skill-fields modal-fields">
              {detail.source_type === 'repository' && <label className="full">公开仓库地址<input disabled={!editable} type="url" value={form.repository_url} onChange={field('repository_url')} /></label>}
              {detail.source_type === 'repository' && <label className="full">Skill 所在目录<input disabled={!editable} value={form.source_subpath} onChange={field('source_subpath')} placeholder="仓库根目录可留空" /></label>}
              <label>Skill 名称<input disabled={!editable} value={form.title} onChange={field('title')} /></label>
              <label>版本<input disabled={!editable} value={form.version} onChange={field('version')} /></label>
              <label className="full">一句话介绍<textarea disabled={!editable} rows="3" value={form.description} onChange={field('description')} /></label>
              <label>分类<select disabled={!editable} value={form.category} onChange={field('category')}><option>效率工具</option><option>数据分析</option><option>内容创作</option><option>开发工具</option><option>企业服务</option><option>其他</option></select></label>
              <label>许可证<select disabled={!editable} value={form.license} onChange={field('license')}><option>MIT</option><option>Apache-2.0</option><option>BSD-3-Clause</option><option>GPL-3.0</option><option>未声明</option></select></label>
            </div>
            {detail.source_type === 'zip' && <div className="archive-replace">
              <span><FileArchive size={20} /><span><b>{detail.original_filename}</b><small>{formatBytes(detail.file_size_bytes)} · 当前 ZIP</small></span></span>
              {editable && <label><UploadCloud size={16} />{archive ? archive.name : '替换 ZIP'}<input hidden type="file" accept=".zip" onChange={(event) => setArchive(event.target.files[0] || null)} /></label>}
            </div>}
            {error && <div className="modal-error"><AlertCircle size={16} />{error}</div>}
          </div>

          <aside className="submission-history-panel">
            <div className="detail-section-heading"><h3>状态记录</h3><History size={17} /></div>
            <div className="event-timeline">{detail.events?.map((event, index) => <div key={`${event.created_at}-${index}`}>
              <i><Clock3 size={13} /></i><span><b>{eventLabels[event.event_type] || event.event_type}</b><small>{event.actor_name} · {formatDate(event.created_at)}</small>{event.comment && <p>{event.comment}</p>}</span>
            </div>)}</div>
          </aside>
        </div>

        <footer className="submission-modal-actions">
          <span>{editable ? '保存修改后可重新进入人工审核。' : `当前状态：${statusLabels[detail.status] || detail.status}`}</span>
          <div>
            {detail.status === 'draft' && <button className="danger-text-button" disabled={busy} onClick={() => run('delete')}><Trash2 size={16} />删除草稿</button>}
            {detail.status === 'pending_review' && <button className="secondary-button" disabled={busy} onClick={() => run('withdraw')}><RotateCcw size={16} />撤回</button>}
            {editable && <button className="secondary-button" disabled={busy} onClick={() => run('save')}><Save size={16} />保存修改</button>}
            {editable && <button className="primary-button" disabled={busy || !form.title.trim()} onClick={() => run('resubmit')}>{busy ? <LoaderCircle className="spin" size={17} /> : <Send size={17} />}提交审核</button>}
          </div>
        </footer>
      </>}
    </section>
  </div>
}
