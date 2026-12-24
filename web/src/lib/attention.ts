import { useQuery } from '@tanstack/react-query'
import { api, type AttentionItem, type FindingSeverity } from './api'
import { useIsAdmin } from './sections'
import { taskLabel } from './scheduled-tasks'

/**
 * What the server's attention codes mean, and where each is fixed.
 *
 * The server sends codes and the parameters a sentence needs
 * (handleGetAttention); the wording lives here so it is written once, next to
 * the link that resolves it — a warning that does not say where to go is a
 * warning nobody acts on.
 */
export interface AttentionMessage {
  title: string
  description: string
  to: string
}

export function describeAttention(item: AttentionItem): AttentionMessage {
  const p = item.params ?? {}
  switch (item.code) {
    case 'database.unreachable':
      return {
        title: 'The database is unreachable',
        description: `Sign-ins, the audit log and every change are failing. ${p.error ?? ''}`.trim(),
        to: '/admin/health',
      }
    case 'directory.unreachable':
      return {
        title: 'The directory is unreachable',
        description: `Nothing can be read or changed until it answers. ${p.error ?? ''}`.trim(),
        to: '/admin/health',
      }
    case 'policy.not_enforced':
      return {
        title: 'No password policy is enforced',
        description: 'Locked and expired accounts keep authenticating: the directory stores the lock and ignores it.',
        to: '/admin/directory',
      }
    case 'policy.lock_ignored':
      return {
        title: 'Account locks are ignored',
        description: 'Locked accounts keep authenticating: pwdLockout is off in the password policy. Expiry is enforced.',
        to: '/admin/directory',
      }
    case 'policy.unknown':
      return {
        title: 'Password policy enforcement is unproven',
        description: 'Nothing readable tells whether locks are honoured. The self-test settles it.',
        to: '/admin/directory',
      }
    case 'policy.default_dn_unset':
      return {
        title: 'The default password policy is not declared',
        description:
          'Without LDAP_DEFAULT_POLICY_DN, a lockout on an entry with no policy of its own cannot be told from an expired one, and counts as locked.',
        to: '/admin/configuration',
      }
    case 'ldap.cleartext':
      return {
        title: 'The directory connection is not encrypted',
        description: `The bind password, and every password set here, cross the network in clear (${p.url ?? 'ldap://'}). Use ldaps:// or StartTLS.`,
        to: '/admin/configuration',
      }
    case 'ldap.tls_skip_verify':
      return {
        title: 'The directory certificate is not verified',
        description: 'LDAP_TLS_SKIP_VERIFY accepts any certificate, so the connection is encrypted to whoever answers.',
        to: '/admin/configuration',
      }
    case 'app.dev_mode':
      return {
        title: 'Development mode is on',
        description: 'LDAPWARDEN_DEV_MODE skips the checks on secrets. It is meant for the bundled demo stack only.',
        to: '/admin/configuration',
      }
    case 'mail.disabled':
      return {
        title: 'Mail is not configured',
        description: 'No expiry reminder, lockout digest or password-reset link is sent.',
        to: '/admin/configuration',
      }
    case 'task.overdue':
      return {
        title: `${taskLabel(p.task ?? '')} missed its schedule`,
        description: 'A scheduled run should have started and did not — the process was down, or the schedule never fired.',
        to: '/admin/tasks',
      }
    case 'task.failed':
      return {
        title: `${taskLabel(p.task ?? '')} failed on its last run`,
        description: 'The run history says which steps went wrong.',
        to: '/admin/tasks',
      }
    default:
      return { title: item.code, description: '', to: '/admin' }
  }
}

export const SEVERITY_ORDER: Record<FindingSeverity, number> = { critical: 0, warning: 1, info: 2 }

/** Whether a severity deserves the dot on the navbar's admin icon. */
export function isAlert(severity: FindingSeverity): boolean {
  return severity !== 'info'
}

/**
 * The attention list, for administrators only. Polled, gently: it backs the
 * navbar dot, and the checks behind it ping both the database and the directory.
 */
export function useAttention() {
  const isAdmin = useIsAdmin()
  return useQuery({
    queryKey: ['admin', 'attention'],
    queryFn: ({ signal }) => api.admin.attention(signal),
    enabled: isAdmin,
    refetchInterval: 5 * 60 * 1000,
    staleTime: 60 * 1000,
    select: (res) => [...res.data].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]),
  })
}
