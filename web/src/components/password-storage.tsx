import { useState } from 'react'
import { AlertTriangle } from 'lucide-react'
import type { PasswordHash } from '@/lib/api'
import { parseLdapTimestamp } from '@/lib/utils'
import { HashStrengthBadge } from '@/components/admin/severity'

// One sentence per grade: what the scheme means for someone who obtains it.
const CONSEQUENCE: Record<PasswordHash['strength'], string> = {
  cleartext: 'Anyone who can read this entry reads the password. Set a new one here: it will be hashed.',
  prefix_disabled:
    'Locked the /etc/shadow way, with a "!" before the hash. The directory does not know that convention: it compares the whole value as a cleartext password, so the user\'s password no longer works but the stored string does. Lock the account here and remove the password, or set a new one.',
  weak: 'A fast digest: a leaked copy is cracked quickly. It is replaced the next time the password changes.',
  unknown: 'A scheme this app does not recognise.',
  external: 'The directory does not hold the secret; another service checks it.',
  strong: 'A slow, salted hash.',
}

/**
 * How the account's password is stored, and since when.
 *
 * Only the storage can be graded: the directory keeps a hash, and the strength
 * of the password behind it cannot be read back from one. The meter under the
 * new-password field covers the other half, for the password being set.
 */
export function PasswordStorage({
  hashes,
  hasNtHash,
  pwdChangedTime,
}: {
  hashes?: PasswordHash[]
  hasNtHash?: boolean
  pwdChangedTime?: string
}) {
  // Read once per mount: an age in days does not need to tick.
  const [now] = useState(() => Date.now())
  const changedAt = pwdChangedTime ? parseLdapTimestamp(pwdChangedTime) : null
  const ageDays = changedAt ? Math.floor((now - changedAt.getTime()) / 86_400_000) : null

  if (!hashes?.length && !hasNtHash) return null

  return (
    <div className="space-y-2 rounded-md border p-3 text-sm">
      <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Current password</p>
      {hashes?.map((hash, i) => (
        <div key={i} className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs">{`${hash.strength === 'prefix_disabled' ? '!' : ''}{${hash.scheme}}`}</span>
            <span>{hash.algorithm}</span>
            <HashStrengthBadge strength={hash.strength} />
          </div>
          <p className="text-xs text-muted-foreground">{CONSEQUENCE[hash.strength]}</p>
        </div>
      ))}
      {changedAt && (
        <p className="text-xs text-muted-foreground">
          Last changed {changedAt.toLocaleDateString()}
          {ageDays !== null && ageDays >= 1 && ` (${ageDays} day${ageDays === 1 ? '' : 's'} ago)`}
        </p>
      )}
      {hasNtHash && (
        <p className="flex items-start gap-1.5 text-xs text-warning">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          A Samba NT hash is stored too: an unsalted MD4 that lets whoever reads it authenticate to Samba without
          cracking anything.
        </p>
      )}
    </div>
  )
}
