import { createFileRoute, Link } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { Activity, ArrowRight, CheckCircle, FileSearch, KeyRound, MonitorSmartphone } from 'lucide-react'
import { api } from '@/lib/api'
import { describeAttention, useAttention } from '@/lib/attention'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Callout } from '@/components/ui/callout'
import { Skeleton } from '@/components/ui/skeleton'
import { AdminPageHeader } from '@/components/admin/admin-page-header'
import { SeverityIcon } from '@/components/admin/severity'
import { SEVERITY_SURFACE } from '@/lib/severity'
import { cn } from '@/lib/utils'

export const Route = createFileRoute('/admin/')({
  component: AdminOverview,
})

// The reports that scan the whole directory, offered rather than run: the
// overview only shows what is cheap to know.
const REPORTS = [
  {
    to: '/admin/passwords',
    icon: KeyRound,
    title: 'Password report',
    description: 'How passwords are stored: cleartext, weak hashes, NT hashes, stale passwords.',
  },
  {
    to: '/admin/hygiene',
    icon: FileSearch,
    title: 'Directory hygiene',
    description: 'Duplicate uid numbers, and memberships and sudo grants that name nobody.',
  },
  {
    to: '/admin/sessions',
    icon: MonitorSmartphone,
    title: 'Sessions',
    description: 'Who is signed in, and ending a session that should not be.',
  },
  {
    to: '/admin/health',
    icon: Activity,
    title: 'Health',
    description: 'Version, uptime, and how the database and the directory are answering.',
  },
] as const

function AdminOverview() {
  const { data: attention, isLoading, error } = useAttention()
  // Shares the dashboard's cache entry: same figures, fetched once.
  const { data: overview } = useQuery({
    queryKey: ['overview'],
    queryFn: ({ signal }) => api.overview.get(signal),
  })

  return (
    <div className="space-y-6">
      <AdminPageHeader title="Overview" description="What needs an administrator, and where to fix it." />

      <Card>
        <CardHeader>
          <CardTitle>Needs attention</CardTitle>
          <CardDescription>Checked every few minutes; the reports below go deeper.</CardDescription>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="space-y-2">
              <Skeleton className="h-14 w-full" />
              <Skeleton className="h-14 w-full" />
            </div>
          ) : error ? (
            <Callout variant="error">Could not run the checks: {error.message}</Callout>
          ) : attention && attention.length > 0 ? (
            <ul className="space-y-2">
              {attention.map((item, i) => {
                const message = describeAttention(item)
                return (
                  <li key={`${item.code}-${i}`}>
                    <Link
                      to={message.to}
                      className={cn(
                        'group flex items-start gap-3 rounded-md border p-3 transition-colors hover:bg-accent',
                        SEVERITY_SURFACE[item.severity],
                      )}
                    >
                      <SeverityIcon severity={item.severity} className="mt-0.5" />
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-medium text-foreground">{message.title}</p>
                        {message.description && (
                          <p className="break-words text-xs text-muted-foreground">{message.description}</p>
                        )}
                      </div>
                      <ArrowRight className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground group-hover:text-foreground" aria-hidden="true" />
                    </Link>
                  </li>
                )
              })}
            </ul>
          ) : (
            <p className="flex items-center gap-2 text-sm text-success">
              <CheckCircle className="h-4 w-4" aria-hidden="true" />
              Nothing needs attention.
            </p>
          )}
        </CardContent>
      </Card>

      {overview && (
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <Figure label="Accounts" value={overview.users.total} to="/users" />
          <Figure label="Locked" value={overview.users.locked} to="/users" />
          <Figure label="Expired" value={overview.users.expired} to="/users" />
          <Figure label="Groups" value={overview.groups} to="/groups" />
        </div>
      )}

      <div className="grid gap-4 sm:grid-cols-2">
        {REPORTS.map(({ to, icon: Icon, title, description }) => (
          <Link key={to} to={to} className="group rounded-lg border bg-card p-4 transition-colors hover:bg-accent">
            <div className="flex items-center gap-2 font-medium">
              <Icon className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
              {title}
              <ArrowRight className="ml-auto h-4 w-4 text-muted-foreground group-hover:text-foreground" aria-hidden="true" />
            </div>
            <p className="mt-1 text-sm text-muted-foreground">{description}</p>
          </Link>
        ))}
      </div>
    </div>
  )
}

function Figure({ label, value, to }: { label: string; value: number; to: string }) {
  return (
    <Link to={to} className="rounded-lg border bg-card p-4 transition-colors hover:bg-accent">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="text-2xl font-semibold tabular-nums">{value}</p>
    </Link>
  )
}
