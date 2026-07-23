const dayFormatter = new Intl.DateTimeFormat('zh-CN', {
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
})

const dateTimeFormatter = new Intl.DateTimeFormat('zh-CN', {
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
})

const compactNumberFormatter = new Intl.NumberFormat('zh-CN', {
  notation: 'compact',
  maximumFractionDigits: 1,
})

export function formatDay(value) {
  return value ? dayFormatter.format(new Date(value)) : '—'
}

export function formatDate(value) {
  return value ? dateTimeFormatter.format(new Date(value)) : '—'
}

export function formatBytes(value = 0) {
  if (value < 1024) return `${value} B`
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`
  return `${(value / 1024 / 1024).toFixed(1)} MB`
}

export function compactNumber(value = 0) {
  return compactNumberFormatter.format(value)
}

export function policyLabel(policy) {
  return {
    instruction_only_allowed: '仅指令，可直接读取',
    resources_read_only_allowed: '参考资料与资源只读',
    sandboxed_script_allowed: '固定入口通过审核，仅允许 OpenSandbox 强隔离执行',
    script_execution_blocked: '包含脚本，当前禁止执行',
    artifact_blocked: '制品已阻止',
  }[policy] || '等待策略判定'
}
