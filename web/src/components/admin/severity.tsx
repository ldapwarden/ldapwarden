import { AlertOctagon, AlertTriangle, Info } from 'lucide-react'
import type { FindingSeverity, HashStrength } from '@/lib/api'
import { cn } from '@/lib/utils'

const SEVERITY = {
  critical: { icon: AlertOctagon, label: 'Critical', className: 'text-destructive' },
  warning: { icon: AlertTriangle, label: 'Warning', className: 'text-warning' },
  info: { icon: Info, label: 'Info', className: 'text-info' },
} as const

/** The icon of a finding's severity, labelled for screen readers. */
export function SeverityIcon({ severity, className }: { severity: FindingSeverity; className?: string }) {
  const { icon: Icon, label, className: tone } = SEVERITY[severity]
  return <Icon className={cn('h-4 w-4 shrink-0', tone, className)} aria-label={label} role="img" />
}

const STRENGTH = {
  cleartext: { label: 'Cleartext', className: 'border-destructive/40 bg-destructive/10 text-destructive' },
  prefix_disabled: { label: 'Locked with !', className: 'border-destructive/40 bg-destructive/10 text-destructive' },
  weak: { label: 'Weak', className: 'border-warning/40 bg-warning/10 text-warning' },
  unknown: { label: 'Unknown', className: 'border-border bg-muted text-muted-foreground' },
  external: { label: 'External', className: 'border-info/40 bg-info/10 text-info' },
  strong: { label: 'Strong', className: 'border-success/40 bg-success/10 text-success' },
} as const

/** A pill grading how a password is stored — never how good the password is. */
export function HashStrengthBadge({ strength }: { strength: HashStrength }) {
  const { label, className } = STRENGTH[strength]
  return (
    <span className={cn('inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium', className)}>
      {label}
    </span>
  )
}
