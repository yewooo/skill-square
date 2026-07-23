import { useEffect, useRef, useState } from 'react'
import {
  ChevronDown,
  FileCheck2,
  FolderKanban,
  Home,
  LogIn,
  LogOut,
  PackageCheck,
  RefreshCw,
  Send,
} from 'lucide-react'
import { accountAvatarLabel, identitySourceLabel, loadAccountWorkspace } from '../data/accountData'

function csrfToken() {
  const raw = document.cookie.split('; ').find((item) => item.startsWith('skill_square_csrf='))
  return raw ? decodeURIComponent(raw.split('=').slice(1).join('=')) : ''
}

export default function AuthControl({ portal = false }) {
  const [identity, setIdentity] = useState(null)
  const [loaded, setLoaded] = useState(false)
  const [open, setOpen] = useState(false)
  const [workspace, setWorkspace] = useState(null)
  const [workspaceLoading, setWorkspaceLoading] = useState(false)
  const menuRef = useRef(null)

  useEffect(() => {
    fetch('/api/v1/me')
      .then((response) => (response.ok ? response.json() : null))
      .then(setIdentity)
      .catch(() => setIdentity(null))
      .finally(() => setLoaded(true))
  }, [])

  useEffect(() => {
    if (!open) return undefined
    const closeOnOutside = (event) => {
      if (!menuRef.current?.contains(event.target)) setOpen(false)
    }
    const closeOnEscape = (event) => {
      if (event.key === 'Escape') setOpen(false)
    }
    document.addEventListener('pointerdown', closeOnOutside)
    document.addEventListener('keydown', closeOnEscape)
    return () => {
      document.removeEventListener('pointerdown', closeOnOutside)
      document.removeEventListener('keydown', closeOnEscape)
    }
  }, [open])

  const returnTo = `${window.location.pathname}${window.location.search}`
  const className = portal ? 'portal-user auth-control' : 'header-auth-control'

  if (!loaded || !identity) {
    return (
      <a className={className} href={`/auth/agent/start?return_to=${encodeURIComponent(returnTo)}`}>
        <span className="avatar"><LogIn size={16} /></span>
        <span><b>Agent 登录</b><small>同步账号身份</small></span>
      </a>
    )
  }

  const toggleMenu = () => {
    const nextOpen = !open
    setOpen(nextOpen)
    if (nextOpen && !workspace && !workspaceLoading) {
      setWorkspaceLoading(true)
      loadAccountWorkspace()
        .then(setWorkspace)
        .catch(() => setWorkspace({ stats: { pending: 0, published: 0, changes: 0 } }))
        .finally(() => setWorkspaceLoading(false))
    }
  }

  const logout = async () => {
    await fetch('/auth/logout', {
      method: 'POST',
      headers: { 'X-CSRF-Token': csrfToken() },
    })
    window.location.href = '/'
  }

  return (
    <div className="account-menu" ref={menuRef}>
      <button
        className={`${className}${window.location.pathname.startsWith('/me') ? ' active' : ''}`}
        type="button"
        onClick={toggleMenu}
        aria-haspopup="menu"
        aria-expanded={open}
      >
        <span className="avatar">{identity.avatar_url ? <img src={identity.avatar_url} alt="" /> : accountAvatarLabel(identity)}</span>
        <span><b>我的</b><small>{identity.display_name}</small></span>
        <ChevronDown className={`auth-control-chevron${open ? ' open' : ''}`} size={14} />
      </button>

      {open ? (
        <div className="account-dropdown" role="menu">
          <div className="account-identity">
            <span className="account-dropdown-avatar">{identity.avatar_url ? <img src={identity.avatar_url} alt="" /> : accountAvatarLabel(identity)}</span>
            <div><strong>{identity.display_name}</strong><em>{identitySourceLabel(identity)}</em><small>{identity.role === 'admin' ? '广场管理员' : '普通用户'}</small></div>
          </div>
          <div className={`account-mini-stats${workspaceLoading ? ' loading' : ''}`} aria-label="我的提交状态">
            <span><small>待审核</small><b>{workspace?.stats?.pending ?? '—'}</b></span>
            <span><small>已发布</small><b>{workspace?.stats?.published ?? '—'}</b></span>
            <span><small>待修改</small><b>{workspace?.stats?.changes ?? '—'}</b></span>
          </div>
          <nav aria-label="我的账户" role="none">
            <a role="menuitem" href="/me"><Home size={17} /><span>我的主页</span></a>
            <a role="menuitem" href="/create"><FolderKanban size={17} /><span>我的创建</span></a>
            <a role="menuitem" href="/submit#my-submissions"><Send size={17} /><span>我的提交</span></a>
            <a role="menuitem" href="/submit?status=approved#my-submissions"><PackageCheck size={17} /><span>我发布的 Skills</span></a>
            {identity.role === 'admin' ? <a role="menuitem" href="/admin"><FileCheck2 size={17} /><span>审核管理</span></a> : null}
            <a role="menuitem" href={`/auth/agent/start?return_to=${encodeURIComponent(returnTo)}&prompt=login`}><RefreshCw size={17} /><span>切换 Agent 账号</span></a>
          </nav>
          <button className="account-logout" type="button" role="menuitem" onClick={logout}>
            <LogOut size={17} /><span><b>退出 Skill Square</b><small>不会退出 Agent</small></span>
          </button>
        </div>
      ) : null}
    </div>
  )
}
