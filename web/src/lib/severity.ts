import type { FindingSeverity } from './api'

/** The tinted surface of a finding row, by severity: theme tokens only. */
export const SEVERITY_SURFACE: Record<FindingSeverity, string> = {
  critical: 'border-destructive/40 bg-destructive/10',
  warning: 'border-warning/40 bg-warning/10',
  info: 'border-info/40 bg-info/10',
}
