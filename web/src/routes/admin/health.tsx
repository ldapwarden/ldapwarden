import { createFileRoute } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { CheckCircle, RefreshCw, XCircle } from 'lucide-react'
import { api } from '@/lib/api'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Callout } from '@/components/ui/callout'
import { DetailSkeleton } from '@/components/ui/skeleton'
import { AdminPageHeader } from '@/components/admin/admin-page-header'

export const Route = createFileRoute('/admin/health')({
  component: HealthPage,
})

const DEPENDENCY_LABELS: Record<string, string> = {
  database: 'PostgreSQL (audit log, sessions, task history)',
  directory: 'LDAP directory',
}

function formatBytes(bytes: number): string {
  const units = ['B', 'KiB', 'MiB', 'GiB']
  let value = bytes
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit++
  }
  return `${value.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`
}

function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor((seconds % 86400) / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  if (days > 0) return `${days}d ${hours}h`
  if (hours > 0) return `${hours}h ${minutes}m`
  return `${minutes}m`
}

function HealthPage() {
  const { data: health, isLoading, error, refetch, isFetching } = useQuery({
    queryKey: ['admin', 'health'],
    queryFn: ({ signal }) => api.admin.health(signal),
    refetchInterval: 30 * 1000,
  })

  return (
    <div className="space-y-6">
      <AdminPageHeader
        title="Health"
        description="What /readyz checks, with the detail an anonymous probe is not given."
      >
        <Button variant="outline" size="sm" onClick={() => refetch()} disabled={isFetching}>
          <RefreshCw className={`h-4 w-4 mr-1 ${isFetching ? 'animate-spin' : ''}`} aria-hidden="true" />
          Refresh
        </Button>
      </AdminPageHeader>

      {isLoading ? (
        <DetailSkeleton cards={2} />
      ) : error ? (
        <Callout variant="error">Could not read the health: {error.message}</Callout>
      ) : health ? (
        <div className="grid gap-6 lg:grid-cols-2">
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle>Dependencies</CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="divide-y">
                {health.checks.map((check) => (
                  <li key={check.name} className="flex flex-wrap items-start gap-3 py-2 first:pt-0 last:pb-0">
                    {check.ok ? (
                      <CheckCircle className="mt-0.5 h-4 w-4 text-success" aria-label="Up" role="img" />
                    ) : (
                      <XCircle className="mt-0.5 h-4 w-4 text-destructive" aria-label="Down" role="img" />
                    )}
                    <div className="min-w-0 flex-1">
                      <p className="text-sm font-medium">{DEPENDENCY_LABELS[check.name] ?? check.name}</p>
                      {check.error && <p className="break-words text-xs text-destructive">{check.error}</p>}
                    </div>
                    <span className="text-sm tabular-nums text-muted-foreground">{check.latencyMs.toFixed(1)} ms</span>
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Build</CardTitle>
            </CardHeader>
            <CardContent>
              <Facts
                rows={[
                  ['Version', health.version.version + (health.version.modified ? ' (modified)' : '')],
                  ['Revision', health.version.revision || '—'],
                  ['Go', health.goVersion],
                  ['Started', new Date(health.startedAt).toLocaleString()],
                  ['Uptime', formatUptime(health.uptimeSeconds)],
                ]}
              />
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Process</CardTitle>
            </CardHeader>
            <CardContent>
              <Facts
                rows={[
                  ['Active sessions', String(health.activeSessions)],
                  ['Goroutines', String(health.runtime.goroutines)],
                  ['Heap in use', formatBytes(health.runtime.heapAllocBytes)],
                  ['Memory from the OS', formatBytes(health.runtime.sysBytes)],
                  ['CPUs', String(health.runtime.numCpu)],
                  ['GC cycles', String(health.runtime.numGc)],
                ]}
              />
            </CardContent>
          </Card>
        </div>
      ) : null}
    </div>
  )
}

function Facts({ rows }: { rows: [string, string][] }) {
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
      {rows.map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-muted-foreground">{label}</dt>
          <dd className="min-w-0 break-words font-mono text-xs leading-5">{value}</dd>
        </div>
      ))}
    </dl>
  )
}
