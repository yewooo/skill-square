const API_HEADERS = {
  user: { 'X-Demo-User': 'demo-user', 'X-Demo-Role': 'user' },
  admin: { 'X-Demo-User': 'demo-admin', 'X-Demo-Role': 'admin' },
}

// These headers only take effect when demo authentication is explicitly enabled.
export async function api(path, options = {}, role = 'user') {
  const csrf = document.cookie
    .split('; ')
    .find((item) => item.startsWith('skill_square_csrf='))
    ?.split('=')
    .slice(1)
    .join('=')
  const headers = {
    ...API_HEADERS[role],
    ...(csrf ? { 'X-CSRF-Token': decodeURIComponent(csrf) } : {}),
    ...(options.headers || {}),
  }
  const response = await fetch(path, { ...options, headers })
  if (!response.ok) {
    let message = `请求失败（${response.status}）`
    try {
      const payload = await response.json()
      const detail = payload.detail
      message = payload.title || (typeof detail === 'string' ? detail : detail?.title) || message
    } catch {
      // Keep the HTTP fallback when the response is not JSON.
    }
    throw new Error(message)
  }
  return response.json()
}

export function formatDate(value) {
  if (!value) return '—'
  return new Intl.DateTimeFormat('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  }).format(new Date(value))
}

export function formatBytes(value = 0) {
  if (value < 1024) return `${value} B`
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`
  return `${(value / 1024 / 1024).toFixed(1)} MB`
}
