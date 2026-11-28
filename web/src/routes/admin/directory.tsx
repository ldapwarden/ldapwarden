import { createFileRoute } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { Callout } from '@/components/ui/callout'
import { DetailSkeleton } from '@/components/ui/skeleton'
import { AdminPageHeader } from '@/components/admin/admin-page-header'
import { DirectoryEnforcementCard } from '@/components/admin/directory-enforcement-card'
import { DirectoryExportCard } from '@/components/admin/directory-export-card'

export const Route = createFileRoute('/admin/directory')({
  component: DirectoryPage,
})

function DirectoryPage() {
  const { hasPermission } = useAuth()
  const { data: config, isLoading, error } = useQuery({
    queryKey: ['admin', 'config'],
    queryFn: ({ signal }) => api.admin.getConfig(signal),
    enabled: hasPermission('settings:read'),
  })

  return (
    <div className="space-y-6">
      <AdminPageHeader
        title="Enforcement & export"
        description="Whether the directory applies what the app writes, and a copy of it before an operation that touches many entries."
      />
      {isLoading ? (
        <DetailSkeleton cards={2} />
      ) : error ? (
        <Callout variant="error">Failed to load configuration: {error.message}</Callout>
      ) : (
        <div className="grid gap-6 lg:grid-cols-2">
          <DirectoryEnforcementCard capabilities={config!.capabilities} />
          <DirectoryExportCard defaultBase={String(config!.ldap.baseDn.value)} />
        </div>
      )}
    </div>
  )
}
