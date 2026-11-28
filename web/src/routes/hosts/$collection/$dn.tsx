import { useState } from 'react'
import { createFileRoute, Link, redirect, useRouter } from '@tanstack/react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { api, type HostInput } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { requireCollection, useCollection } from '@/lib/collections'
import { useSyncedForm } from '@/lib/form-sync'
import { showOutcome } from '@/lib/outcome'
import { requireModule } from '@/lib/use-server-info'
import { decodeDN, encodeDN } from '@/lib/utils'
import { BackToList } from '@/components/back-to-list'
import { DetailLoadError } from '@/components/detail-load-error'
import { DNLine } from '@/components/dn-line'
import { FormActions } from '@/components/form-actions'
import { HostFields } from '@/components/host-form'
import { ReadOnlyNotice } from '@/components/read-only-notice'
import { UnsavedChangesGuard } from '@/components/unsaved-changes-guard'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { DetailSkeleton } from '@/components/ui/skeleton'

export const Route = createFileRoute('/hosts/$collection/$dn')({
  beforeLoad: async ({ context, params }) => {
    if (!context.auth.isAuthenticated) {
      throw redirect({ to: '/login' })
    }
    if (!context.auth.hasPermission('groups:read')) {
      throw redirect({ to: '/' })
    }
    await requireModule(context.queryClient, 'hosts')
    await requireCollection(context.queryClient, params.collection, 'hosts')
  },
  component: HostDetailPage,
})

function HostDetailPage() {
  const { collection: key, dn: encodedDN } = Route.useParams()
  const dn = decodeDN(encodedDN)
  const collection = useCollection(key)
  const listLabel = collection?.label ?? 'hosts'
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('groups:write')
  const canDelete = hasPermission('groups:delete')
  const router = useRouter()
  const queryClient = useQueryClient()

  const { data: host, isLoading, error } = useQuery({
    queryKey: ['host', key, dn],
    queryFn: ({ signal }) => api.hosts.get(key, dn, signal),
  })
  const { data: usage, error: usageError } = useQuery({
    queryKey: ['host', key, dn, 'usage'],
    queryFn: ({ signal }) => api.hosts.usage(key, dn, signal),
    enabled: !!host,
  })

  const serverForm: HostInput | undefined = host && {
    aliases: host.aliases,
    ipHostNumber: host.ipHostNumber,
    description: host.description ?? '',
    l: host.l ?? '',
  }
  const [form, setForm] = useState<HostInput>({ aliases: [], ipHostNumber: [], description: '', l: '' })
  const isDirty = useSyncedForm(serverForm, form, setForm)
  const requiresIP = (host?.objectClasses ?? []).some((c) => c.toLowerCase() === 'iphost')

  const update = useMutation({
    mutationFn: () => api.hosts.update(key, dn, form),
    onSuccess: (updated) => {
      queryClient.setQueryData(['host', key, dn], updated)
      queryClient.invalidateQueries({ queryKey: ['hosts', key] })
      queryClient.invalidateQueries({ queryKey: ['host', key, dn, 'usage'] })
      toast.success('Host updated')
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const [deleteOpen, setDeleteOpen] = useState(false)
  const remove = useMutation({
    mutationFn: () => api.hosts.delete(key, dn),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['hosts', key] })
      toast.success(`Host ${host?.cn ?? ''} deleted`)
      // Reported, not removed: a name in sudoHost may be a machine that exists
      // outside the directory, and only the operator knows which.
      showOutcome({ title: `Host ${host?.cn ?? ''} deleted: references left behind`, items: res.warnings })
      router.navigate({ to: '/hosts/$collection', params: { collection: key } })
    },
  })

  if (isLoading) return <DetailSkeleton cards={2} />
  if (error || !host) {
    return (
      <DetailLoadError error={error} noun="host" list="/hosts/$collection" params={{ collection: key }} listLabel={listLabel.toLowerCase()} />
    )
  }

  return (
    <div className="space-y-4">
      <UnsavedChangesGuard when={isDirty} />
      <div className="flex items-center gap-4">
        <BackToList to="/hosts/$collection" params={{ collection: key }} label={`Back to ${listLabel}`} />
        <div className="min-w-0">
          <h1 className="text-2xl font-bold">{host.cn}</h1>
          <DNLine dn={host.dn} />
        </div>
      </div>

      {!canWrite && <ReadOnlyNotice />}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Host</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="cn">Name</Label>
              <Input id="cn" value={host.cn} disabled />
              <p className="text-xs text-muted-foreground">
                Fixed: sudoHost and netgroup triples name it by string, and nothing would follow a rename.
              </p>
            </div>
            <HostFields form={form} onChange={setForm} canWrite={canWrite} requiresIP={requiresIP} />
            {canWrite && (
              <div className="flex justify-end gap-2">
                <FormActions
                  dirty={isDirty}
                  pending={update.isPending}
                  onDiscard={serverForm ? () => setForm(serverForm) : undefined}
                  submit={() => update.mutate()}
                />
              </div>
            )}
          </CardContent>
        </Card>

        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>What applies here</CardTitle>
              <CardDescription>
                The netgroups naming this host by any of its names, and the sudo rules whose sudoHost reaches it —
                directly, through ALL, or through one of those netgroups.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4 text-sm">
              {usageError ? (
                <p className="text-destructive">Could not read the references: {usageError.message}</p>
              ) : !usage ? (
                <p className="text-muted-foreground">Loading…</p>
              ) : (
                <>
                  <div className="space-y-1">
                    <p className="font-medium">Netgroups</p>
                    {usage.netgroups.length === 0 ? (
                      <p className="text-muted-foreground">None names it.</p>
                    ) : (
                      <ul className="flex flex-wrap gap-x-3 gap-y-1">
                        {usage.netgroups.map((n) => (
                          <li key={n.cn}>
                            {n.cn}
                            {!n.direct && <span className="text-muted-foreground"> (nested)</span>}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                  <div className="space-y-1">
                    <p className="font-medium">Sudo rules</p>
                    {usage.sudoRoles.length === 0 ? (
                      <p className="text-muted-foreground">No rule applies on this host.</p>
                    ) : (
                      <ul className="divide-y">
                        {usage.sudoRoles.map((r) => (
                          <li key={r.dn} className="flex flex-wrap items-baseline justify-between gap-x-4 py-1.5">
                            <Link to="/sudo-roles/$dn" params={{ dn: encodeDN(r.dn) }} className="hover:underline">
                              {r.cn}
                            </Link>
                            <span className="font-mono text-xs text-muted-foreground">via {r.via.join(', ')}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                  <p className="text-xs text-muted-foreground">
                    What the directory says. Whether a machine honours it depends on its own sudo and NSS
                    configuration; <code>sudo -l</code> on the host settles it.
                  </p>
                </>
              )}
            </CardContent>
          </Card>

          {canDelete && (
            <Card className="border-destructive/50">
              <CardHeader>
                <CardTitle className="text-destructive">Danger Zone</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/30 bg-destructive/5 p-4">
                  <div>
                    <p className="font-medium">Delete this host</p>
                    <p className="text-sm text-muted-foreground">
                      Sudo rules and netgroups naming it keep the name. You will be told which.
                    </p>
                  </div>
                  <ConfirmDialog
                    open={deleteOpen}
                    onOpenChange={(open) => {
                      setDeleteOpen(open)
                      if (!open) remove.reset()
                    }}
                    trigger={
                      <Button variant="destructive">
                        <Trash2 className="h-4 w-4 mr-1" />
                        Delete
                      </Button>
                    }
                    title="Delete host"
                    description={`Delete "${host.cn}"? The references to its names are reported, not removed.`}
                    confirmText={host.cn}
                    confirmLabel="Delete host"
                    error={remove.error?.message}
                    isPending={remove.isPending}
                    onConfirm={() => remove.mutate()}
                  />
                </div>
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </div>
  )
}
