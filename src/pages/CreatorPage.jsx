import { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  BookOpenText,
  Check,
  CheckCircle2,
  ChevronDown,
  Clock3,
  Code2,
  FileCode2,
  FileImage,
  FilePlus2,
  FileText,
  FolderTree,
  LayoutTemplate,
  LoaderCircle,
  PackageCheck,
  PencilLine,
  Plus,
  RotateCw,
  Save,
  Send,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
  UserRound,
  WandSparkles,
  X,
  Download,
} from 'lucide-react'
import { api, formatDate } from '../lib/api'
import SiteHeader from '../components/SiteHeader'

const templateOptions = [
  {
    id: 'instruction_only',
    icon: FileText,
    title: '纯指令型',
    description: '用清晰步骤和边界完成写作、分析、整理等任务。',
    files: 'SKILL.md',
  },
  {
    id: 'reference_workflow',
    icon: BookOpenText,
    title: '参考资料型',
    description: '执行前查阅领域规则、口径或方法文档。',
    files: 'SKILL.md + references/',
  },
  {
    id: 'scripted_tool',
    icon: Code2,
    title: '脚本工具型',
    description: '用脚本完成确定性处理，适合转换、校验和批处理。',
    files: 'SKILL.md + scripts/',
  },
  {
    id: 'enterprise_process',
    icon: ShieldCheck,
    title: '企业流程型',
    description: '强调审批节点、权限边界和过程留痕。',
    files: 'SKILL.md + references/POLICY.md',
  },
]

const templateLabels = Object.fromEntries(templateOptions.map((item) => [item.id, item.title]))
const statusLabels = {
  draft: ['待完善', 'neutral'],
  ready: ['规范通过', 'success'],
  submitted: ['已送审', 'warning'],
  archived: ['已归档', 'neutral'],
}
const encodeFilePath = (path) => path.split('/').map((segment) => encodeURIComponent(segment)).join('/')

function CreatorHeader() {
  return <SiteHeader active="create" />
}

function LoadingPanel({ label = '正在读取创建项目' }) {
  return <div className="creator-loading"><LoaderCircle className="spin" size={22} />{label}</div>
}

function ProjectList() {
  const [projects, setProjects] = useState([])
  const [status, setStatus] = useState('all')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    const suffix = status === 'all' ? '' : `?status=${status}`
    setLoading(true)
    api(`/api/creator/projects${suffix}`)
      .then(setProjects)
      .catch((reason) => setError(reason.message))
      .finally(() => setLoading(false))
  }, [status])

  return (
    <main className="creator-page">
      <section className="creator-hero">
        <div>
          <span className="eyebrow"><WandSparkles size={15} />Skill 创建工作台</span>
          <h1>把一个想法变成可安装的 Skill</h1>
          <p>选择模板、补充使用场景，平台会生成规范的目录和 `SKILL.md`。先在这里完善，再决定是否提交人工审核。</p>
          <div className="creator-hero-actions">
            <a className="primary-button" href="/create/new"><Plus size={18} />新建 Skill</a>
            <a className="secondary-button creator-secondary-link" href="/submit">提交已有 Skill</a>
          </div>
        </div>
        <div className="creator-flow-card" aria-label="创建流程">
          <span><i>1</i><b>描述任务</b><small>目标与触发示例</small></span>
          <ArrowRight size={18} />
          <span><i>2</i><b>生成结构</b><small>模板与文件目录</small></span>
          <ArrowRight size={18} />
          <span><i>3</i><b>校验完善</b><small>规范、质量与边界</small></span>
        </div>
      </section>

      <section className="creator-projects">
        <div className="creator-section-heading">
          <div><h2>我的创建</h2><p>继续编辑草稿，或打开已经通过基础规范校验的项目。</p></div>
          <div className="creator-filters">
            {[['all', '全部'], ['draft', '待完善'], ['ready', '规范通过'], ['submitted', '已送审']].map(([value, label]) => (
              <button key={value} className={status === value ? 'active' : ''} onClick={() => setStatus(value)}>{label}</button>
            ))}
          </div>
        </div>
        {loading ? <LoadingPanel /> : error ? (
          <div className="creator-empty error"><AlertCircle size={25} /><h3>项目读取失败</h3><p>{error}</p></div>
        ) : projects.length ? (
          <div className="creator-project-grid">
            {projects.map((project) => {
              const [label, tone] = statusLabels[project.status] || [project.status, 'neutral']
              return (
                <a className="creator-project-card" href={`/create/${project.public_id}`} key={project.public_id}>
                  <div className="creator-project-top">
                    <span className="creator-project-icon"><Sparkles size={21} /></span>
                    <em className={`status-pill ${tone}`}>{label}</em>
                  </div>
                  <h3>{project.display_name}</h3>
                  <code>{project.slug}</code>
                  <p>{project.description}</p>
                  <div className="creator-project-meta">
                    <span><LayoutTemplate size={14} />{templateLabels[project.template_type]}</span>
                    <span><FolderTree size={14} />{project.file_count} 个文件</span>
                  </div>
                  <footer><span><Clock3 size={13} />{formatDate(project.updated_at)} 更新</span><b>打开项目 <ArrowRight size={15} /></b></footer>
                </a>
              )
            })}
            <a className="creator-new-card" href="/create/new"><span><Plus size={22} /></span><b>创建另一个 Skill</b><small>从四种模板中选择</small></a>
          </div>
        ) : (
          <div className="creator-empty"><WandSparkles size={28} /><h3>这里还没有创建项目</h3><p>从一个目标和几个真实示例开始，几分钟内生成第一版结构。</p><a className="primary-button" href="/create/new"><Plus size={17} />新建 Skill</a></div>
        )}
      </section>
    </main>
  )
}

const initialForm = {
  task_goal: '',
  trigger_examples: ['', ''],
  non_trigger_examples: [''],
  template_type: 'instruction_only',
  display_name: '',
  slug: '',
  description: '',
  category: '效率工具',
  license: 'MIT',
  compatibility: '',
}

function DirectoryPreview({ form }) {
  const template = templateOptions.find((item) => item.id === form.template_type)
  return (
    <aside className="creator-preview">
      <div className="preview-heading"><span><FolderTree size={18} /></span><div><b>项目结构预览</b><small>创建后可以继续编辑文件</small></div></div>
      <div className="preview-tree">
        <div><strong>{form.slug || 'your-skill'}/</strong></div>
        <div className="tree-indent"><FileText size={15} /><b>SKILL.md</b><em>自动生成</em></div>
        {form.template_type === 'reference_workflow' && <><div className="tree-indent"><FolderTree size={15} />references/</div><div className="tree-indent-2"><BookOpenText size={15} />GUIDE.md</div></>}
        {form.template_type === 'scripted_tool' && <><div className="tree-indent"><FolderTree size={15} />scripts/</div><div className="tree-indent-2"><FileCode2 size={15} />main.py</div></>}
        {form.template_type === 'enterprise_process' && <><div className="tree-indent"><FolderTree size={15} />references/</div><div className="tree-indent-2"><ShieldCheck size={15} />POLICY.md</div></>}
      </div>
      <div className="preview-note"><Sparkles size={16} /><span><b>{template?.title}</b><small>{template?.files}</small></span></div>
      <div className="preview-checks">
        <b>创建前检查</b>
        <span className={form.task_goal.trim() ? 'done' : ''}><Check size={14} />任务目标明确</span>
        <span className={form.trigger_examples.some((item) => item.trim()) ? 'done' : ''}><Check size={14} />至少一个使用示例</span>
        <span className={/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(form.slug) ? 'done' : ''}><Check size={14} />标识符合 kebab-case</span>
        <span className={form.description.trim() ? 'done' : ''}><Check size={14} />能力与适用场景已说明</span>
      </div>
    </aside>
  )
}

function CreateWizard() {
  const [step, setStep] = useState(1)
  const [form, setForm] = useState(initialForm)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const update = (key) => (event) => setForm((current) => ({ ...current, [key]: event.target.value }))
  const updateExample = (key, index) => (event) => setForm((current) => ({
    ...current,
    [key]: current[key].map((value, itemIndex) => itemIndex === index ? event.target.value : value),
  }))
  const canContinue = step === 1
    ? form.task_goal.trim() && form.trigger_examples.some((item) => item.trim())
    : step === 2
      ? Boolean(form.template_type)
      : form.display_name.trim() && /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(form.slug) && form.description.trim()

  const create = async () => {
    setBusy(true)
    setError('')
    try {
      const project = await api('/api/creator/projects', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(form),
      })
      window.location.assign(`/create/${project.public_id}`)
    } catch (reason) {
      setError(reason.message)
      setBusy(false)
    }
  }

  return (
    <main className="creator-page wizard-page">
      <a className="creator-back" href="/create"><ArrowLeft size={17} />返回我的创建</a>
      <section className="wizard-heading">
        <div><span className="eyebrow"><Sparkles size={15} />新建 Skill</span><h1>{step === 1 ? '先说清楚它要解决什么问题' : step === 2 ? '选择最接近的项目结构' : '补齐名称与发布信息'}</h1><p>{step === 1 ? '真实示例比抽象功能列表更容易生成可用的工作流。' : step === 2 ? '模板只决定初始目录，创建后仍可以继续调整内容。' : '描述需要同时告诉 Agent“能做什么”和“什么时候应该使用”。'}</p></div>
        <div className="wizard-steps">
          {[1, 2, 3].map((value) => <span key={value} className={step >= value ? 'active' : ''}><i>{step > value ? <Check size={13} /> : value}</i><b>{['任务定义', '选择模板', '基本信息'][value - 1]}</b></span>)}
        </div>
      </section>
      <div className="wizard-layout">
        <section className="wizard-card">
          {step === 1 && (
            <div className="wizard-form">
              <label>核心任务目标 <small>必填</small><textarea autoFocus rows="4" value={form.task_goal} onChange={update('task_goal')} placeholder="例如：把多来源网页资料整理为带出处的事实核验报告" /></label>
              <div className="example-group"><div><b>哪些请求应该触发它？</b><small>至少填写一个用户可能真实输入的句子</small></div>{form.trigger_examples.map((value, index) => <label key={index}><span>示例 {index + 1}</span><input value={value} onChange={updateExample('trigger_examples', index)} placeholder={index ? '例如：给这些结论找到可靠的原始出处' : '例如：核验这条产品声明是否可靠'} /></label>)}</div>
              <div className="example-group optional"><div><b>哪些事情明确不要做？</b><small>可选，用来建立能力边界</small></div><label><span>边界示例</span><input value={form.non_trigger_examples[0]} onChange={updateExample('non_trigger_examples', 0)} placeholder="例如：不要绕过付费墙或登录限制" /></label></div>
            </div>
          )}
          {step === 2 && (
            <div className="template-grid">
              {templateOptions.map(({ id, icon: Icon, title, description, files }) => (
                <button key={id} className={form.template_type === id ? 'active' : ''} onClick={() => setForm((current) => ({ ...current, template_type: id }))}>
                  <span><Icon size={22} /></span><i>{form.template_type === id && <Check size={14} />}</i><h3>{title}</h3><p>{description}</p><small>{files}</small>
                </button>
              ))}
            </div>
          )}
          {step === 3 && (
            <div className="wizard-form final-fields">
              <div className="field-row"><label>展示名称 <small>必填</small><input autoFocus value={form.display_name} onChange={update('display_name')} placeholder="例如：网页事实核验" /></label><label>英文标识 <small>必填</small><input value={form.slug} onChange={update('slug')} placeholder="web-fact-check" /><em>只使用小写字母、数字和连字符</em></label></div>
              <label>能力描述与适用场景 <small>必填</small><textarea rows="4" value={form.description} onChange={update('description')} placeholder="例如：检索并交叉验证网页来源，适用于需要给结论附上可靠出处的研究任务。" /></label>
              <div className="field-row"><label>分类<select value={form.category} onChange={update('category')}><option>效率工具</option><option>数据分析</option><option>内容创作</option><option>开发工具</option><option>企业服务</option><option>其他</option></select></label><label>许可证<select value={form.license} onChange={update('license')}><option>MIT</option><option>Apache-2.0</option><option>BSD-3-Clause</option><option>GPL-3.0</option><option>未声明</option></select></label></div>
              <label>运行环境或兼容性 <small>可选</small><input value={form.compatibility} onChange={update('compatibility')} placeholder="例如：需要联网检索能力；Python 3.10+" /></label>
              <div className="generated-callout"><WandSparkles size={20} /><span><b>创建时会生成可编辑初稿</b><p>平台会根据任务、示例和模板生成 `SKILL.md`；脚本型模板还会明确标记尚未实现的脚本，避免误以为可以直接发布。</p></span></div>
            </div>
          )}
          {error && <div className="wizard-error"><AlertCircle size={17} />{error}</div>}
          <footer className="wizard-actions">
            <button className="secondary-button" disabled={step === 1 || busy} onClick={() => setStep((value) => value - 1)}><ArrowLeft size={16} />上一步</button>
            {step < 3 ? <button className="primary-button" disabled={!canContinue} onClick={() => setStep((value) => value + 1)}>继续 <ArrowRight size={17} /></button> : <button className="primary-button" disabled={!canContinue || busy} onClick={create}>{busy ? <LoaderCircle className="spin" size={18} /> : <WandSparkles size={18} />}创建并打开项目</button>}
          </footer>
        </section>
        <DirectoryPreview form={form} />
      </div>
    </main>
  )
}

function ProjectWorkbench({ publicId }) {
  const [project, setProject] = useState(null)
  const [selectedPath, setSelectedPath] = useState('SKILL.md')
  const [content, setContent] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [dialog, setDialog] = useState(null)
  const [fileForm, setFileForm] = useState({ path: 'references/NOTES.md', file_kind: 'reference', text_content: '' })
  const [renamePath, setRenamePath] = useState('')
  const [submitForm, setSubmitForm] = useState({ version: '0.1.0', comment: '' })
  const assetInput = useRef(null)

  const load = () => {
    setLoading(true)
    api(`/api/creator/projects/${publicId}`)
      .then((next) => { setProject(next); setContent((next.files.find((file) => file.path === selectedPath) || next.files[0])?.text_content || '') })
      .catch((error) => setNotice(`error:${error.message}`))
      .finally(() => setLoading(false))
  }
  useEffect(load, [publicId])
  const selectedFile = useMemo(() => project?.files.find((file) => file.path === selectedPath), [project, selectedPath])
  const chooseFile = (file) => { setSelectedPath(file.path); setContent(file.text_content || '') }
  const flash = (message, error = false) => { setNotice(`${error ? 'error:' : ''}${message}`); window.setTimeout(() => setNotice(''), 3000) }
  const editable = project && !['submitted', 'archived'].includes(project.status)

  const applyProject = (next, nextPath = selectedPath) => {
    setProject(next)
    const file = next.files.find((item) => item.path === nextPath) || next.files[0]
    setSelectedPath(file?.path || '')
    setContent(file?.text_content || '')
  }

  const saveFile = async () => {
    if (!selectedFile) return
    setBusy(true)
    try {
      const next = await api(`/api/creator/projects/${publicId}/files/${encodeFilePath(selectedFile.path)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ revision: selectedFile.revision, text_content: content }),
      })
      applyProject(next)
      flash('文件已保存并重新校验')
    } catch (error) { flash(error.message, true) } finally { setBusy(false) }
  }
  const validate = async () => {
    setBusy(true)
    try { const next = await api(`/api/creator/projects/${publicId}/validate`, { method: 'POST' }); setProject(next); flash('规范检查已更新') }
    catch (error) { flash(error.message, true) } finally { setBusy(false) }
  }

  const createFile = async (event) => {
    event.preventDefault()
    setBusy(true)
    try {
      const next = await api(`/api/creator/projects/${publicId}/files`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(fileForm),
      })
      applyProject(next, fileForm.path)
      setDialog(null)
      setFileForm({ path: 'references/NOTES.md', file_kind: 'reference', text_content: '' })
      flash('文件已创建')
    } catch (error) { flash(error.message, true) } finally { setBusy(false) }
  }

  const renameFile = async (event) => {
    event.preventDefault()
    if (!selectedFile) return
    setBusy(true)
    try {
      const next = await api(`/api/creator/projects/${publicId}/files/${encodeFilePath(selectedFile.path)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ revision: selectedFile.revision, new_path: renamePath }),
      })
      applyProject(next, renamePath)
      setDialog(null)
      flash('文件已重命名')
    } catch (error) { flash(error.message, true) } finally { setBusy(false) }
  }

  const deleteFile = async () => {
    if (!selectedFile || selectedFile.path === 'SKILL.md') return
    setBusy(true)
    try {
      const next = await api(`/api/creator/projects/${publicId}/files/${encodeFilePath(selectedFile.path)}?revision=${selectedFile.revision}`, { method: 'DELETE' })
      applyProject(next, 'SKILL.md')
      flash('文件已删除')
    } catch (error) { flash(error.message, true) } finally { setBusy(false) }
  }

  const uploadAsset = async (event) => {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    setBusy(true)
    const body = new FormData()
    body.append('asset', file)
    try {
      const next = await api(`/api/creator/projects/${publicId}/uploads`, { method: 'POST', body })
      applyProject(next, `assets/${file.name}`)
      flash('资源已上传到 assets/')
    } catch (error) { flash(error.message, true) } finally { setBusy(false) }
  }

  const submitProject = async (event) => {
    event.preventDefault()
    setBusy(true)
    try {
      const result = await api(`/api/creator/projects/${publicId}/submit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ revision: project.revision, ...submitForm }),
      })
      applyProject(result.project)
      setDialog(null)
      flash(`已提交审核：${result.submission.public_id}`)
    } catch (error) { flash(error.message, true) } finally { setBusy(false) }
  }

  if (loading) return <main className="creator-page"><LoadingPanel /></main>
  if (!project) return <main className="creator-page"><div className="creator-empty error"><AlertCircle size={26} /><h3>项目无法打开</h3><p>{notice.replace('error:', '')}</p><a href="/create">返回我的创建</a></div></main>
  const validation = project.validation_summary || { checks: [], errors: [], warnings: [] }
  const [statusLabel, statusTone] = statusLabels[project.status] || [project.status, 'neutral']
  return (
    <main className="creator-page workbench-page">
      <div className="workbench-topline"><a className="creator-back" href="/create"><ArrowLeft size={17} />返回我的创建</a><div><a className="secondary-button download-button" href={`/api/creator/projects/${publicId}/download`}><Download size={16} />下载 ZIP</a><button className="primary-button" disabled={busy || !editable || !validation.valid} onClick={() => setDialog('submit')}>{busy ? <LoaderCircle className="spin" size={17} /> : <Send size={16} />}{project.status === 'submitted' ? '已提交审核' : '提交审核'}</button></div></div>
      <section className="workbench-heading"><div><span className="creator-project-icon"><Sparkles size={22} /></span><span><small>{project.public_id}</small><h1>{project.display_name}</h1><code>{project.slug}</code></span></div><em className={`status-pill ${statusTone}`}>{statusLabel}</em></section>
      <div className="workbench-grid">
        <aside className="workbench-files">
          <header><FolderTree size={17} /><b>项目文件</b><span>{project.file_count}</span><div className="file-toolbar"><button title="新建文本文件" disabled={!editable || busy} onClick={() => setDialog('new')}><FilePlus2 size={15} /></button><button title="上传资源" disabled={!editable || busy} onClick={() => assetInput.current?.click()}><Upload size={15} /></button></div></header>
          <input ref={assetInput} className="visually-hidden" type="file" onChange={uploadAsset} />
          <div>{project.files.map((file) => <button key={file.path} className={selectedPath === file.path ? 'active' : ''} onClick={() => chooseFile(file)}>{file.file_kind === 'script' ? <FileCode2 size={16} /> : file.file_kind === 'reference' ? <BookOpenText size={16} /> : file.file_kind === 'asset' ? <FileImage size={16} /> : <FileText size={16} />}<span><b>{file.path}</b><small>{file.is_binary ? `${Math.max(1, Math.round(file.size_bytes / 1024))} KB 资源` : file.source === 'user' ? '已编辑' : '模板生成'} · r{file.revision}</small></span></button>)}</div>
        </aside>
        <section className="workbench-editor">
          <header><div><PencilLine size={17} /><span><b>{selectedPath}</b><small>{selectedFile?.mime_type}</small></span></div><div className="editor-tools">{selectedFile?.path !== 'SKILL.md' && editable && <><button title="重命名" onClick={() => { setRenamePath(selectedFile.path); setDialog('rename') }}><PencilLine size={14} /></button><button className="danger" title="删除文件" disabled={busy} onClick={deleteFile}><Trash2 size={14} /></button></>}{!selectedFile?.is_binary && editable && <button className="save" disabled={busy || content === (selectedFile?.text_content || '')} onClick={saveFile}><Save size={14} />保存</button>}</div></header>
          {selectedFile?.is_binary ? <div className="binary-preview"><FileImage size={38} /><h3>二进制资源</h3><p>{selectedFile.path}</p><small>{selectedFile.mime_type} · {Math.max(1, Math.round(selectedFile.size_bytes / 1024))} KB</small><span>资源会原样写入下载与送审 ZIP，不在浏览器中执行。</span></div> : <textarea disabled={!editable} value={content} onChange={(event) => setContent(event.target.value)} spellCheck="false" aria-label={`编辑 ${selectedPath}`} />}
          <footer><span>{selectedFile?.is_binary ? <><CheckCircle2 size={15} />资源已保存</> : content === (selectedFile?.text_content || '') ? <><CheckCircle2 size={15} />内容已保存</> : <><AlertCircle size={15} />有尚未保存的修改</>}</span><small>{editable ? '保存时会重新计算摘要和规范状态' : '已送审修订已锁定，如需修改请创建新修订'}</small></footer>
        </section>
        <aside className="workbench-review">
          <header><ShieldCheck size={18} /><span><b>规范检查</b><small>revision {project.revision}</small></span>{editable && <button className="review-refresh" disabled={busy} onClick={validate}><RotateCw size={14} />校验</button>}</header>
          <div className={`validation-overview ${validation.valid ? 'valid' : ''}`}>{validation.valid ? <CheckCircle2 size={22} /> : <AlertCircle size={22} />}<span><b>{validation.valid ? '基础规范已通过' : '仍有阻断问题'}</b><small>{validation.errors?.length || 0} 个错误 · {validation.warnings?.length || 0} 个提醒</small></span></div>
          <div className="validation-checks">{validation.checks?.map((check) => <span key={check.label} className={check.passed ? 'passed' : ''}>{check.passed ? <Check size={14} /> : <AlertCircle size={14} />}{check.label}</span>)}</div>
          {validation.errors?.map((message) => <p className="validation-message error" key={message}>{message}</p>)}
          {validation.warnings?.map((message) => <p className="validation-message" key={message}>{message}</p>)}
          <div className="project-facts"><span><b>模板</b>{templateLabels[project.template_type]}</span><span><b>分类</b>{project.category}</span><span><b>许可证</b>{project.license}</span><span><b>兼容性</b>{project.compatibility || '未声明'}</span></div>
          <div className="next-stage-note"><PackageCheck size={17} /><span><b>{project.status === 'submitted' ? '已进入人工审核' : validation.valid ? '可以打包与送审' : '完善后即可送审'}</b><p>{project.status === 'submitted' ? `审核单 ${project.latest_submission?.public_id || ''} 已生成，可在“我的提交”中查看进度。` : validation.valid ? '下载 ZIP 可用于本地安装；提交审核会生成不可变制品并进入管理员审核队列。' : '先处理上方阻断问题，再提交当前修订。'}</p></span></div>
        </aside>
      </div>
      {dialog && <div className="creator-dialog-layer"><button className="creator-dialog-backdrop" aria-label="关闭弹窗" onClick={() => !busy && setDialog(null)} /><section className="creator-dialog" role="dialog" aria-modal="true">
        <header><span>{dialog === 'submit' ? <Send size={18} /> : dialog === 'rename' ? <PencilLine size={18} /> : <FilePlus2 size={18} />}</span><div><h2>{dialog === 'submit' ? '提交人工审核' : dialog === 'rename' ? '重命名文件' : '新建文本文件'}</h2><p>{dialog === 'submit' ? '为当前修订生成不可变 ZIP 制品' : '路径必须位于项目目录内'}</p></div><button onClick={() => !busy && setDialog(null)}><X size={17} /></button></header>
        {dialog === 'new' && <form onSubmit={createFile}><label>文件路径<input autoFocus required value={fileForm.path} onChange={(event) => setFileForm({ ...fileForm, path: event.target.value })} placeholder="references/NOTES.md" /></label><label>文件类型<select value={fileForm.file_kind} onChange={(event) => setFileForm({ ...fileForm, file_kind: event.target.value })}><option value="reference">参考资料</option><option value="script">脚本</option><option value="other">其他文本</option></select></label><label>初始内容<textarea rows="7" value={fileForm.text_content} onChange={(event) => setFileForm({ ...fileForm, text_content: event.target.value })} placeholder="可留空，创建后继续编辑" /></label><footer><button type="button" className="secondary-button" onClick={() => setDialog(null)}>取消</button><button className="primary-button" disabled={busy}>{busy ? <LoaderCircle className="spin" size={16} /> : <Plus size={16} />}创建文件</button></footer></form>}
        {dialog === 'rename' && <form onSubmit={renameFile}><label>新文件路径<input autoFocus required value={renamePath} onChange={(event) => setRenamePath(event.target.value)} /></label><div className="dialog-hint"><ShieldCheck size={16} />文件内容与历史摘要保持不变，只更新项目内路径。</div><footer><button type="button" className="secondary-button" onClick={() => setDialog(null)}>取消</button><button className="primary-button" disabled={busy}>确认重命名</button></footer></form>}
        {dialog === 'submit' && <form onSubmit={submitProject}><div className="submit-summary"><PackageCheck size={23} /><span><b>{project.display_name}</b><code>{project.file_count} 个文件 · revision {project.revision}</code></span><em>规范通过</em></div><label>版本号<input autoFocus required pattern="[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?" value={submitForm.version} onChange={(event) => setSubmitForm({ ...submitForm, version: event.target.value })} placeholder="0.1.0" /></label><label>送审说明<textarea rows="4" value={submitForm.comment} onChange={(event) => setSubmitForm({ ...submitForm, comment: event.target.value })} placeholder="向审核员说明本次能力、依赖和安全边界（可选）" /></label><div className="dialog-hint warning"><ShieldCheck size={16} />提交后当前修订将锁定，并进入管理员人工审核；不会自动公开。</div><footer><button type="button" className="secondary-button" onClick={() => setDialog(null)}>暂不提交</button><button className="primary-button" disabled={busy}>{busy ? <LoaderCircle className="spin" size={16} /> : <Send size={16} />}生成制品并提交</button></footer></form>}
      </section></div>}
      {notice && <div className={`toast ${notice.startsWith('error:') ? 'toast-error' : ''}`}>{notice.startsWith('error:') ? <AlertCircle size={17} /> : <Check size={17} />}{notice.replace('error:', '')}</div>}
    </main>
  )
}

export default function CreatorPage() {
  const path = window.location.pathname.replace(/\/+$/, '') || '/create'
  let content = <ProjectList />
  if (path === '/create/new') content = <CreateWizard />
  else if (path.startsWith('/create/')) content = <ProjectWorkbench publicId={decodeURIComponent(path.slice('/create/'.length))} />
  return <div className="app-shell portal-shell"><CreatorHeader />{content}</div>
}
