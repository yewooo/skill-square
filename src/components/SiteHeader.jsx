import { useState } from 'react'
import { Search, UploadCloud, X } from 'lucide-react'

import AuthControl from './AuthControl'

const navItems = [
  { id: 'discover', label: '发现', href: '/' },
  { id: 'collections', label: '合集', href: '/collections' },
  { id: 'create', label: '在线创建', href: '/create' },
]

export default function SiteHeader({
  active = 'discover',
  searchValue,
  onSearchChange,
  searchPlaceholder = '搜索 Skill、能力或作者',
}) {
  const [localSearch, setLocalSearch] = useState('')
  const controlled = typeof onSearchChange === 'function'
  const query = controlled ? (searchValue || '') : localSearch
  const updateQuery = controlled ? onSearchChange : setLocalSearch

  const submitSearch = (event) => {
    event.preventDefault()
    if (controlled || !query.trim()) return
    window.location.href = `/?q=${encodeURIComponent(query.trim())}`
  }

  return (
    <header className="site-header" id="top">
      <a className="brand" href="/" aria-label="Skill Square 首页">
        <span className="brand-mark" aria-hidden="true"><i /><i /></span>
        <span>Skill Square</span>
      </a>
      <nav className="top-nav" aria-label="主导航">
        {navItems.map((item) => (
          <a key={item.id} className={active === item.id ? 'active' : ''} href={item.href} aria-current={active === item.id ? 'page' : undefined}>
            {item.label}
          </a>
        ))}
      </nav>
      <form className="global-search" role="search" onSubmit={submitSearch}>
        <button className="global-search-submit" type="submit" aria-label="执行搜索"><Search size={19} /></button>
        <input value={query} onChange={(event) => updateQuery(event.target.value)} placeholder={searchPlaceholder} aria-label={searchPlaceholder} />
        {query ? <button type="button" onClick={() => updateQuery('')} aria-label="清空搜索"><X size={16} /></button> : null}
      </form>
      <div className="site-actions">
        <AuthControl />
        <a className="primary-button submit-button" href="/submit" aria-current={active === 'submit' ? 'page' : undefined}>
          <UploadCloud size={18} />提交 Skill
        </a>
      </div>
    </header>
  )
}
