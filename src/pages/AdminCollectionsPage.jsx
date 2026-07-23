import { useEffect, useMemo, useState } from 'react'
import {
  Archive,
  ArrowDown,
  ArrowUp,
  Check,
  CircleUserRound,
  FileCheck2,
  GripVertical,
  Layers3,
  LoaderCircle,
  Plus,
  Save,
  Search,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react'
import { api } from '../lib/api'

const emptyForm = {
  slug: '', title: '', description: '', theme: 'violet', icon: 'workflow', sort_order: 0, revision: 1, status: 'draft', skills: [],
}

const statusLabels = { draft: '草稿', published: '已发布', archived: '已归档' }

function AdminCollectionsSidebar() {
  return <aside className="admin-sidebar">
    <a className="admin-brand" href="/"><span className="brand-mark"><i /><i /></span><span><b>Skill Square</b><small>管理控制台</small></span></a>
    <nav>
      <span>内容管理</span>
      <a href="/admin"><FileCheck2 size={18} />提交审核</a>
      <a className="active" href="/admin/collections"><Layers3 size={18} />合集管理</a>
    </nav>
    <div className="admin-profile"><CircleUserRound size={31} /><span><b>审核管理员</b><small>admin@skillsquare.local</small></span></div>
  </aside>
}

function toForm(collection) {
  if (!collection) return { ...emptyForm, skills: [] }
  return {
    slug: collection.slug,
    title: collection.title,
    description: collection.description || '',
    theme: collection.theme,
    icon: collection.icon,
    sort_order: collection.sort_order || 0,
    revision: collection.revision,
    status: collection.status,
    skills: (collection.skills || []).map((skill) => ({ ...skill, note: skill.collection_note || '' })),
  }
}

export default function AdminCollectionsPage() {
  const [collections, setCollections] = useState([])
  const [catalog, setCatalog] = useState([])
  const [selectedId, setSelectedId] = useState('')
  const [form, setForm] = useState(emptyForm)
  const [query, setQuery] = useState('')
  const [catalogQuery, setCatalogQuery] = useState('')
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(true)
  const [notice, setNotice] = useState('')
  const [dragIndex, setDragIndex] = useState(null)

  const loadData = async (preferredId = selectedId) => {
    setLoading(true)
    try {
      const [collectionPayload, catalogPayload] = await Promise.all([
        api('/api/admin/collections', {}, 'admin'),
        api('/api/v1/skills/search?page_size=100&sort=name'),
      ])
      const rows = collectionPayload.items || []
      setCollections(rows)
      setCatalog(catalogPayload.items || [])
      const next = rows.find((item) => item.collection_id === preferredId) || rows[0]
      if (next) {
        setSelectedId(next.collection_id)
        setForm(toForm(next))
      } else {
        setSelectedId('new')
        setForm({ ...emptyForm, skills: [] })
      }
    } catch (error) {
      setNotice(`error:${error.message}`)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { loadData() }, [])

  const filteredCollections = useMemo(() => {
    const keyword = query.trim().toLowerCase()
    return keyword ? collections.filter((item) => `${item.title} ${item.slug}`.toLowerCase().includes(keyword)) : collections
  }, [collections, query])

  const availableSkills = useMemo(() => {
    const selected = new Set(form.skills.map((item) => item.skill_id))
    const keyword = catalogQuery.trim().toLowerCase()
    return catalog.filter((item) => !selected.has(item.skill_id) && (!keyword || `${item.display_name} ${item.slug} ${item.category}`.toLowerCase().includes(keyword))).slice(0, 12)
  }, [catalog, catalogQuery, form.skills])

  const selectCollection = (collection) => {
    setSelectedId(collection.collection_id)
    setForm(toForm(collection))
    setNotice('')
  }

  const startNew = () => {
    setSelectedId('new')
    setForm({ ...emptyForm, skills: [] })
    setNotice('')
  }

  const setField = (name, value) => setForm((current) => ({ ...current, [name]: value }))

  const addSkill = (skill) => setForm((current) => ({ ...current, skills: [...current.skills, { ...skill, note: '' }] }))

  const removeSkill = (skillId) => setForm((current) => ({ ...current, skills: current.skills.filter((item) => item.skill_id !== skillId) }))

  const setNote = (skillId, note) => setForm((current) => ({ ...current, skills: current.skills.map((item) => item.skill_id === skillId ? { ...item, note } : item) }))

  const moveSkill = (index, offset) => setForm((current) => {
    const nextIndex = index + offset
    if (nextIndex < 0 || nextIndex >= current.skills.length) return current
    const skills = [...current.skills]
    const [moved] = skills.splice(index, 1)
    skills.splice(nextIndex, 0, moved)
    return { ...current, skills }
  })

  const dropSkill = (targetIndex) => {
    if (dragIndex === null || dragIndex === targetIndex) return
    setForm((current) => {
      const skills = [...current.skills]
      const [moved] = skills.splice(dragIndex, 1)
      skills.splice(targetIndex, 0, moved)
      return { ...current, skills }
    })
    setDragIndex(null)
  }

  const payload = () => ({
    slug: form.slug.trim(), title: form.title.trim(), description: form.description.trim(),
    theme: form.theme, icon: form.icon, sort_order: Number(form.sort_order) || 0,
    skills: form.skills.map((item) => ({ skill_id: item.skill_id, note: item.note.trim() })),
  })

  const save = async () => {
    if (!form.slug.trim() || !form.title.trim()) { setNotice('error:请填写合集名称和 slug'); return }
    setBusy(true)
    try {
      const result = selectedId === 'new'
        ? await api('/api/admin/collections', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload()) }, 'admin')
        : await api(`/api/admin/collections/${selectedId}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ revision: form.revision, ...payload() }) }, 'admin')
      setNotice(selectedId === 'new' ? '合集草稿已创建' : '合集内容与顺序已保存')
      await loadData(result.collection_id)
    } catch (error) {
      setNotice(`error:${error.message}`)
    } finally {
      setBusy(false)
    }
  }

  const changeStatus = async (status) => {
    if (selectedId === 'new') { setNotice('error:请先保存合集草稿'); return }
    setBusy(true)
    try {
      const result = await api(`/api/admin/collections/${selectedId}/status`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ revision: form.revision, status }) }, 'admin')
      setNotice(status === 'published' ? '合集已发布到广场' : status === 'archived' ? '合集已从广场归档' : '合集已恢复为草稿')
      await loadData(result.collection_id)
    } catch (error) {
      setNotice(`error:${error.message}`)
    } finally {
      setBusy(false)
    }
  }

  const deleteCollection = async () => {
    if (selectedId === 'new') { startNew(); return }
    if (!window.confirm(`确定删除合集“${form.title}”吗？`)) return
    setBusy(true)
    try {
      await api(`/api/admin/collections/${selectedId}`, { method: 'DELETE' }, 'admin')
      setNotice('合集已删除')
      await loadData('')
    } catch (error) {
      setNotice(`error:${error.message}`)
    } finally {
      setBusy(false)
    }
  }

  return <div className="admin-shell collection-admin-shell">
    <AdminCollectionsSidebar />
    <main className="admin-main collection-admin-main">
      <header className="admin-topbar"><div><h1>合集管理</h1><p>编排已审核发布的 Skills，预览后再公开到广场。</p></div><button className="collection-new-button" onClick={startNew}><Plus size={17} />新建合集</button></header>
      <div className="collection-admin-workspace">
        <aside className="collection-manager-list">
          <label><Search size={16} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="搜索合集" /></label>
          <div className="collection-manager-scroll">{loading ? <div className="collection-manager-empty"><LoaderCircle className="spin" /><span>正在读取合集</span></div> : filteredCollections.map((item) => <button key={item.collection_id} className={selectedId === item.collection_id ? 'active' : ''} onClick={() => selectCollection(item)}><span className={`collection-list-icon ${item.theme}`}><Layers3 size={18} /></span><span><b>{item.title}</b><small>{item.skill_count} Skills · {statusLabels[item.status]}</small></span><em>{item.sort_order}</em></button>)}</div>
        </aside>

        <section className="collection-editor">
          <header><div><span className={`collection-editor-icon ${form.theme}`}><Sparkles size={23} /></span><span><small>{selectedId === 'new' ? '新建草稿' : form.slug}</small><h2>{form.title || '未命名合集'}</h2></span></div><span className={`collection-admin-status ${form.status}`}>{statusLabels[form.status]}</span></header>

          <div className="collection-editor-grid">
            <label>合集名称<input value={form.title} onChange={(event) => setField('title', event.target.value)} maxLength="120" placeholder="例如：日常文档与报告工具箱" /></label>
            <label>Slug<input value={form.slug} onChange={(event) => setField('slug', event.target.value.toLowerCase().replace(/[^a-z0-9-]/g, ''))} maxLength="80" placeholder="daily-docs-and-reports" /></label>
            <label className="wide">合集说明<textarea value={form.description} onChange={(event) => setField('description', event.target.value)} rows="3" maxLength="1000" placeholder="说明适合谁、解决什么问题，以及推荐使用顺序。" /></label>
            <label>主题<select value={form.theme} onChange={(event) => setField('theme', event.target.value)}><option value="violet">紫色</option><option value="cyan">青色</option><option value="orange">橙色</option><option value="green">绿色</option></select></label>
            <label>图标<select value={form.icon} onChange={(event) => setField('icon', event.target.value)}><option value="workflow">工作流</option><option value="blocks">积木</option><option value="route">路线</option><option value="shield">质量</option><option value="sparkles">精选</option></select></label>
            <label>首页排序<input type="number" min="0" max="10000" value={form.sort_order} onChange={(event) => setField('sort_order', event.target.value)} /></label>
          </div>

          <div className="collection-skill-editor">
            <div className="collection-editor-section-heading"><div><h3>Skill 编排</h3><p>拖拽或使用箭头调整顺序，并为每一步填写推荐理由。</p></div><span>{form.skills.length}/30</span></div>
            <div className="collection-selected-skills">{form.skills.length ? form.skills.map((skill, index) => <article key={skill.skill_id} draggable onDragStart={() => setDragIndex(index)} onDragOver={(event) => event.preventDefault()} onDrop={() => dropSkill(index)}><GripVertical size={17} /><span className="collection-skill-order">{String(index + 1).padStart(2, '0')}</span><div><b>{skill.display_name}</b><small>{skill.category} · {skill.license}</small><input value={skill.note} onChange={(event) => setNote(skill.skill_id, event.target.value)} maxLength="500" placeholder="填写为什么选择它，以及在工作流中的作用" /></div><span className="collection-reorder-actions"><button onClick={() => moveSkill(index, -1)} disabled={index === 0} aria-label="上移"><ArrowUp size={14} /></button><button onClick={() => moveSkill(index, 1)} disabled={index === form.skills.length - 1} aria-label="下移"><ArrowDown size={14} /></button><button className="remove" onClick={() => removeSkill(skill.skill_id)} aria-label="移除"><X size={14} /></button></span></article>) : <div className="collection-editor-empty"><Layers3 size={25} /><b>还没有添加 Skill</b><span>从下方已发布目录中选择，至少添加一个后才能发布。</span></div>}</div>

            <div className="collection-catalog-picker"><label><Search size={15} /><input value={catalogQuery} onChange={(event) => setCatalogQuery(event.target.value)} placeholder="搜索已发布 Skill" /></label><div>{availableSkills.map((skill) => <button key={skill.skill_id} onClick={() => addSkill(skill)}><Plus size={14} /><span><b>{skill.display_name}</b><small>{skill.category} · {skill.license}</small></span></button>)}</div></div>
          </div>

          <footer className="collection-editor-footer"><div><button className="collection-delete-button" onClick={deleteCollection} disabled={busy || form.status === 'published'}><Trash2 size={16} />删除</button>{form.status === 'published' ? <button onClick={() => changeStatus('archived')} disabled={busy}><Archive size={16} />归档下架</button> : form.status === 'archived' ? <button onClick={() => changeStatus('draft')} disabled={busy}><Archive size={16} />恢复草稿</button> : null}</div><div><button className="collection-save-button" onClick={save} disabled={busy}>{busy ? <LoaderCircle className="spin" size={16} /> : <Save size={16} />}保存</button>{form.status !== 'published' && selectedId !== 'new' && <button className="collection-publish-button" onClick={() => changeStatus('published')} disabled={busy || form.skills.length === 0}><Check size={16} />发布合集</button>}</div></footer>
        </section>
      </div>
    </main>
    {notice && <div className={`toast ${notice.startsWith('error:') ? 'toast-error' : ''}`}>{notice.startsWith('error:') ? <X size={17} /> : <Check size={17} />}{notice.replace('error:', '')}</div>}
  </div>
}
