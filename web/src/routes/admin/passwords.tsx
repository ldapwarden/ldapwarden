import { useState } from 'react'
import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight, RefreshCw } from 'lucide-react'
import { api, type PasswordReport } from '@/lib/api'
import { encodeDN } from '@/lib/utils'
import { collectionForDN, useCollections } from '@/lib/collections'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Callout } from '@/components/ui/callout'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { DetailSkeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { AdminPageHeader } from '@/components/admin/admin-page-header'
import { HashStrengthBadge, SeverityIcon } from '@/components/admin/severity'

const DEFAULT_MAX_AGE = 365

interface PasswordsSearch {
  maxAgeDays?: number
}

export const Route = createFileRoute('/admin/passwords')({
  // The threshold is view state like any filter: in the URL, so a report is a link.
  validateSearch: (raw: Record<string, unknown>): PasswordsSearch => {
    const n = Number(raw.maxAgeDays)
    return Number.isInteger(n) && n >= 1 && n <= 3650 && n !== DEFAULT_MAX_AGE ? { maxAgeDays: n } : {}
  },
  component: PasswordReportPage,
})

// What each finding means and what to do about it. The server sends codes
// (internal/ldap/password_report.go).
const FINDINGS: Record<string, { title: string; description: string }> = {
  cleartext: {
    title: 'Stored in cleartext',
    description:
      'Anyone who can read userPassword — a backup, an LDIF export, a replica, a loose ACL — reads the password. Set a new password through this app: the password policy overlay hashes it.',
  },
  prefix_disabled: {
    title: 'Locked with a "!" before the hash',
    description:
      'The /etc/shadow way of locking a password (passwd -l), carried into the directory by some tools. slapd does not know it: a value that does not start with "{" is compared as a cleartext password. The user\'s own password no longer matches, which was the intent — but the stored string itself does, so whoever reads userPassword can sign in as this account, and this app sees it as active. To disable an account, lock it here (enforced by the password policy) and remove its password.',
  },
  weak_hash: {
    title: 'Stored under a fast hash',
    description:
      'MD5, SHA-1 and single-round SHA-2 are tried by the billion per second on a GPU, salted or not. The hash only changes when the password does: set olcPasswordHash to a slow scheme, then let expiry or a forced reset renew them.',
  },
  nt_hash: {
    title: 'Samba NT hash present',
    description:
      'sambaNTPassword is an unsalted MD4 of the password, and pass-the-hash needs no cracking: whoever reads it can authenticate to Samba as this account. Remove it from accounts that no longer use Samba.',
  },
  grace_logins: {
    title: 'Signing in on grace logins',
    description: 'The password has expired and the account is using up the policy\'s grace logins. Once they are gone, it is refused.',
  },
  stale: {
    title: 'Not changed in a long time',
    description:
      'Older than the threshold below. Not a weakness by itself — current guidance (NIST 800-63B) advises against forced rotation — but an old password on an account nobody uses is often a forgotten one.',
  },
  unknown_hash: {
    title: 'Unrecognised scheme',
    description: 'A scheme this app does not know. Not a verdict either way: check what produced it.',
  },
  must_change: {
    title: 'Must change at next sign-in',
    description: 'pwdReset is set: the next bind can only change the password.',
  },
  no_change_date: {
    title: 'No change date',
    description:
      'pwdChangedTime is written by the password policy overlay, so it is missing for a password set before the overlay was loaded, or imported with slapadd. Its age is unknown.',
  },
  no_password: {
    title: 'No password',
    description:
      'No readable userPassword: the account cannot sign in with one. Expected for service accounts; for a person, often an account nobody remembers.',
  },
}

function PasswordReportPage() {
  const search = Route.useSearch()
  const navigate = useNavigate({ from: Route.fullPath })
  const maxAgeDays = search.maxAgeDays ?? DEFAULT_MAX_AGE
  const [draftAge, setDraftAge] = useState(String(maxAgeDays))

  // Run once per visit and threshold, never on focus: each run is audited, and
  // an audit log full of tab switches buries the views that matter.
  const { data: report, isLoading, error, refetch, isFetching } = useQuery({
    queryKey: ['admin', 'reports', 'passwords', maxAgeDays],
    queryFn: ({ signal }) => api.admin.passwordReport(maxAgeDays, signal),
    staleTime: Infinity,
    refetchOnWindowFocus: false,
    gcTime: 0,
  })

  const applyAge = (e: React.FormEvent) => {
    e.preventDefault()
    const n = Number(draftAge)
    if (!Number.isInteger(n) || n < 1 || n > 3650) return
    navigate({ search: n === DEFAULT_MAX_AGE ? {} : { maxAgeDays: n }, replace: true })
  }

  return (
    <div className="space-y-6">
      <AdminPageHeader
        title="Password report"
        description="How each account's password is stored, and how old it is. Viewing this report is recorded in the audit log."
      >
        <Button variant="outline" size="sm" onClick={() => refetch()} disabled={isFetching}>
          <RefreshCw className={`h-4 w-4 mr-1 ${isFetching ? 'animate-spin' : ''}`} aria-hidden="true" />
          Run again
        </Button>
      </AdminPageHeader>

      <Callout variant="info">
        This grades how passwords are <em>stored</em>, never how good they are: the directory keeps only a hash, and
        a password's strength cannot be read back from one. New passwords are checked as they are typed.
      </Callout>

      {isLoading ? (
        <DetailSkeleton cards={2} />
      ) : error ? (
        <Callout variant="error">Could not run the report: {error.message}</Callout>
      ) : report ? (
        <ReportBody report={report} draftAge={draftAge} setDraftAge={setDraftAge} applyAge={applyAge} />
      ) : null}
    </div>
  )
}

function ReportBody({
  report,
  draftAge,
  setDraftAge,
  applyAge,
}: {
  report: PasswordReport
  draftAge: string
  setDraftAge: (v: string) => void
  applyAge: (e: React.FormEvent) => void
}) {
  const totalHashes = report.schemes.reduce((sum, s) => sum + s.count, 0)
  return (
    <>
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3">
        <Tile label="Accounts examined" value={report.accounts} />
        <Tile label="With a password" value={report.withPassword} />
        <Tile
          label="Findings"
          value={report.findings.filter((f) => f.severity !== 'info').reduce((sum, f) => sum + f.count, 0)}
          hint="warnings and worse"
        />
      </div>

      {report.accounts > 0 && report.withPassword === 0 && (
        <Callout variant="warning">
          No account has a readable password. That is usually the bind identity being refused userPassword by an
          ACL, not a directory without passwords — and this report cannot see past it.
        </Callout>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Storage schemes</CardTitle>
          <CardDescription>
            Every userPassword value, by scheme. An account can hold several; it is as weak as the weakest.
          </CardDescription>
        </CardHeader>
        <CardContent className="p-0 sm:p-6 sm:pt-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Scheme</TableHead>
                <TableHead>Algorithm</TableHead>
                <TableHead>Storage</TableHead>
                <TableHead className="text-right">Values</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {report.schemes.map((s) => (
                <TableRow key={`${s.scheme}-${s.algorithm}`}>
                  <TableCell className="font-mono text-xs">{`{${s.scheme}}`}</TableCell>
                  <TableCell>{s.algorithm}</TableCell>
                  <TableCell>
                    <HashStrengthBadge strength={s.strength} />
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {s.count}
                    <span className="ml-2 text-xs text-muted-foreground">
                      {totalHashes ? Math.round((s.count / totalHashes) * 100) : 0}%
                    </span>
                  </TableCell>
                </TableRow>
              ))}
              {report.schemes.length === 0 && (
                <TableRow>
                  <TableCell colSpan={4} className="py-6 text-center text-sm text-muted-foreground">
                    No password values to classify.
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Findings</CardTitle>
          <CardDescription>Most severe first. Each list stops at 200 accounts; counts are exact.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <form onSubmit={applyAge} className="flex flex-wrap items-end gap-2">
            <div className="space-y-1">
              <Label htmlFor="max-age">Stale after (days)</Label>
              <Input
                id="max-age"
                type="number"
                min={1}
                max={3650}
                value={draftAge}
                onChange={(e) => setDraftAge(e.target.value)}
                className="w-32"
              />
            </div>
            <Button type="submit" variant="outline" size="sm" disabled={Number(draftAge) === report.maxAgeDays}>
              Apply
            </Button>
          </form>

          {report.findings.length === 0 ? (
            <p className="text-sm text-success">Nothing to report.</p>
          ) : (
            <div className="space-y-2">
              {report.findings.map((finding) => {
                const text = FINDINGS[finding.code] ?? { title: finding.code, description: '' }
                return (
                  <details key={finding.code} className="group rounded-md border">
                    <summary className="flex cursor-pointer list-none items-center gap-3 p-3 [&::-webkit-details-marker]:hidden">
                      <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-90" aria-hidden="true" />
                      <SeverityIcon severity={finding.severity} />
                      <span className="flex-1 text-sm font-medium">{text.title}</span>
                      <span className="rounded-full bg-muted px-2 text-xs tabular-nums">{finding.count}</span>
                    </summary>
                    <div className="space-y-3 border-t p-3">
                      {text.description && <p className="text-sm text-muted-foreground">{text.description}</p>}
                      <ul className="divide-y text-sm">
                        {finding.accounts.map((account) => (
                          <li key={account.dn} className="flex flex-wrap items-baseline justify-between gap-x-4 py-1.5">
                            <AccountLink account={account} />
                            {account.detail && (
                              <span className="text-xs text-muted-foreground">
                                {finding.code === 'stale' ? new Date(account.detail).toLocaleDateString() : account.detail}
                              </span>
                            )}
                          </li>
                        ))}
                      </ul>
                      {finding.truncated && (
                        <p className="text-xs text-muted-foreground">
                          {finding.count - finding.accounts.length} more not listed.
                        </p>
                      )}
                    </div>
                  </details>
                )
              })}
            </div>
          )}
        </CardContent>
      </Card>

      <p className="text-xs text-muted-foreground">Generated {new Date(report.generatedAt).toLocaleString()}.</p>
    </>
  )
}

function AccountLink({ account }: { account: PasswordReport['findings'][number]['accounts'][number] }) {
  const collections = useCollections()
  if (account.kind === 'service') {
    const collection = collectionForDN(collections, account.dn, 'services')
    return collection ? (
      <Link
        to="/services/$collection/$dn"
        params={{ collection: collection.key, dn: encodeDN(account.dn) }}
        className="font-medium hover:underline"
      >
        {account.uid}
        <span className="ml-2 font-normal text-muted-foreground">service account</span>
      </Link>
    ) : (
      <span className="font-medium">{account.uid}</span>
    )
  }
  return (
    <Link to="/users/$dn" params={{ dn: encodeDN(account.dn) }} search={{ tab: 'security' }} className="font-medium hover:underline">
      {account.uid}
      {account.displayName && <span className="ml-2 font-normal text-muted-foreground">{account.displayName}</span>}
    </Link>
  )
}

function Tile({ label, value, hint }: { label: string; value: number; hint?: string }) {
  return (
    <div className="rounded-lg border bg-card p-4">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="text-2xl font-semibold tabular-nums">{value}</p>
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  )
}
