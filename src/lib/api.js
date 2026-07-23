export { formatBytes, formatDate } from './format'

export async function api(path, options = {}) {
  const csrf = document.cookie
    .split('; ')
    .find((item) => item.startsWith('skill_square_csrf='))
    ?.split('=')
    .slice(1)
    .join('=')
  const headers = {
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
