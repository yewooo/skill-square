import { api } from '../lib/api'

export const submissionStatusMeta = {
  draft: { label: '草稿', tone: 'neutral' },
  pending_review: { label: '审核中', tone: 'warning' },
  changes_requested: { label: '待修改', tone: 'orange' },
  approved: { label: '已发布', tone: 'success' },
  rejected: { label: '未通过', tone: 'danger' },
  withdrawn: { label: '已撤回', tone: 'neutral' },
  unpublished: { label: '已下架', tone: 'neutral' },
}

export const projectStatusMeta = {
  draft: { label: '待完善', tone: 'neutral' },
  ready: { label: '规范通过', tone: 'success' },
  submitted: { label: '已送审', tone: 'warning' },
  archived: { label: '已归档', tone: 'neutral' },
}

export function accountAvatarLabel(identity) {
  return identity?.display_name?.trim()?.slice(0, 1)?.toUpperCase() || '我'
}

export function identitySourceLabel(identity) {
  return identity?.issuer?.startsWith('urn:skill-square:demo') ? '本地演示身份' : '来自 Agent 账号'
}

export async function loadAccountWorkspace() {
  const [submissions, projects] = await Promise.all([
    api('/api/me/submissions'),
    api('/api/creator/projects'),
  ])

  return {
    submissions,
    projects,
    stats: {
      creating: projects.filter((item) => item.status === 'draft' || item.status === 'ready').length,
      pending: submissions.filter((item) => item.status === 'pending_review').length,
      published: submissions.filter((item) => item.status === 'approved').length,
      changes: submissions.filter((item) => item.status === 'changes_requested').length,
    },
  }
}
