import { useState } from 'react'
import { createFileRoute, Link, redirect, useRouter } from '@tanstack/react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Key, Lock, LockOpen, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { api, type Service } from '@/lib/api'
import { isLocked } from '@/lib/account'
import { useAuth } from '@/lib/auth'
import { requireCollection, useCollection } from '@/lib/collections'
import { useSyncedForm } from '@/lib/form-sync'
import { showOutcome } from '@/lib/outcome'
import { moduleAvailable, requireModule, useServerInfo } from '@/lib/use-server-info'
import { decodeDN, encodeDN, isLdapTimestampInFuture, ldapTimestampToDateString, rdnValue } from '@/lib/utils'
import { AccountStatus } from '@/components/account-status'
import { BackToList } from '@/components/back-to-list'
import { DetailLoadError } from '@/components/detail-load-error'
import { DNLine } from '@/components/dn-line'
import { FormActions } from '@/components/form-actions'
import { PasswordStorage } from '@/components/password-storage'
import { ReadOnlyNotice } from '@/components/read-only-notice'
import { UnsavedChangesGuard } from '@/components/unsaved-changes-guard'
import { ValueListInput } from '@/components/value-list-input'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { DatePicker } from '@/components/ui/date-picker'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { PasswordInput } from '@/components/ui/password-input'
import { PasswordStrength } from '@/components/ui/password-strength'
import { Select } from '@/components/ui/select'
import { DetailSkeleton } from '@/components/ui/skeleton'

export const Route = createFileRoute('/services/$collection/$dn')({
  beforeLoad: async ({ context, params }) => {
    if (!context.auth.isAuthenticated) {
      throw redirect({ to: '/login' })
    }
    if (!context.auth.hasPermission('users:read')) {
      throw redirect({ to: '/' })
    }
    await requireModule(context.queryClient, 'services')
    await requireCollection(context.queryClient, params.collection, 'services')
  },
  component: ServiceDetailPage,
})

// Bounded, as on the user page: an unbounded list stops at
// LDAP_SEARCH_SIZE_LIMIT without saying so.
const POLICY_OPTIONS_LIMIT = 200

function ServiceDetailPage() {
  const { collection: key, dn: encodedDN } = Route.useParams()
  const dn = decodeDN(encodedDN)
  const collection = useCollection(key)
  const listLabel = collection?.label ?? 'services'
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('users:write')
  const canDelete = hasPermission('users:delete')
  const router = useRouter()
  const queryClient = useQueryClient()

  const { data: service, isLoading, error } = useQuery({
    queryKey: ['service', key, dn],
    queryFn: ({ signal }) => api.services.get(key, dn, signal),
  })

  const refresh = (updated?: Service) => {
    if (updated) queryClient.setQueryData(['service', key, dn], updated)
    queryClient.invalidateQueries({ queryKey: ['services', key] })
  }

  const serverForm = service && { description: service.description ?? '', host: service.host }
  const [form, setForm] = useState({ description: '', host: [] as string[] })
  const isDirty = useSyncedForm(serverForm || undefined, form, setForm)

  const update = useMutation({
    mutationFn: () => api.services.update(key, dn, form),
    onSuccess: (updated) => {
      refresh(updated)
      toast.success('Service account updated')
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const [deleteOpen, setDeleteOpen] = useState(false)
  const remove = useMutation({
    mutationFn: () => api.services.delete(key, dn),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['services', key] })
      toast.success(`Service account ${service?.uid ?? ''} deleted`)
      showOutcome({ title: `Service account ${service?.uid ?? ''} deleted: references not cleaned`, items: res.warnings })
      router.navigate({ to: '/services/$collection', params: { collection: key } })
    },
  })

  if (isLoading) return <DetailSkeleton cards={3} />
  if (error || !service) {
    return (
      <DetailLoadError
        error={error}
        noun="service account"
        list="/services/$collection"
        params={{ collection: key }}
        listLabel={listLabel.toLowerCase()}
      />
    )
  }

  return (
    <div className="space-y-4">
      <UnsavedChangesGuard when={isDirty} />
      <div className="flex items-center gap-4">
        <BackToList to="/services/$collection" params={{ collection: key }} label={`Back to ${listLabel}`} />
        <div className="min-w-0">
          <h1 className="flex items-center gap-3 text-2xl font-bold">
            {service.uid}
            <AccountStatus user={service} withText />
          </h1>
          <DNLine dn={service.dn} />
        </div>
      </div>

      {!canWrite && <ReadOnlyNotice />}

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Account</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="uid">Username (uid)</Label>
                <Input id="uid" value={service.uid} disabled />
                <p className="text-xs text-muted-foreground">
                  Fixed: groups, sudo rules and the service's own configuration name it by string.
                </p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="description">Description</Label>
                <Input
                  id="description"
                  value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })}
                  disabled={!canWrite}
                />
              </div>
              <div className="space-y-2">
                <Label>Hosts</Label>
                <ValueListInput
                  values={form.host}
                  onChange={(host) => setForm({ ...form, host })}
                  canWrite={canWrite}
                  label="host"
                  placeholder="Add a host"
                  empty="None"
                />
              </div>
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

          <PasswordCard collection={key} service={service} canWrite={canWrite} onChanged={refresh} />
        </div>

        <div className="space-y-4">
          <StatusCard collection={key} service={service} canWrite={canWrite} onChanged={refresh} />
          <UsageCard collection={key} dn={dn} />

          {canDelete && (
            <Card className="border-destructive/50">
              <CardHeader>
                <CardTitle className="text-destructive">Danger Zone</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/30 bg-destructive/5 p-4">
                  <div>
                    <p className="font-medium">Delete this service account</p>
                    <p className="text-sm text-muted-foreground">
                      Its group memberships, sudo grants and netgroup triples are removed too, so the next account
                      created as “{service.uid}” does not inherit them.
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
                    title="Delete service account"
                    description={`Whatever binds as "${service.uid}" stops working at once.`}
                    confirmText={service.uid}
                    confirmLabel="Delete service account"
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

function PasswordCard({
  collection,
  service,
  canWrite,
  onChanged,
}: {
  collection: string
  service: Service
  canWrite: boolean
  onChanged: (s: Service) => void
}) {
  const [password, setPassword] = useState('')
  const change = useMutation({
    mutationFn: () => api.services.setPassword(collection, service.dn, password),
    onSuccess: (updated) => {
      onChanged(updated)
      setPassword('')
      toast.success('Password changed. Update the service configuration that uses it.')
    },
    onError: (e: Error) => toast.error(e.message),
  })

  return (
    <Card>
      <CardHeader>
        <CardTitle>Password</CardTitle>
        <CardDescription>Set through the directory, which hashes it with its own scheme.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <PasswordStorage hashes={service.passwordHashes} pwdChangedTime={service.pwdChangedTime} />
        {canWrite && (
          <form
            className="space-y-2"
            onSubmit={(e) => {
              e.preventDefault()
              change.mutate()
            }}
          >
            <Label htmlFor="new-password">New password</Label>
            <PasswordInput id="new-password" value={password} onValueChange={setPassword} generate autoComplete="new-password" />
            <PasswordStrength password={password} userInputs={[service.uid, service.description]} />
            <div className="flex justify-end">
              <Button type="submit" disabled={!password || change.isPending}>
                <Key className="h-4 w-4 mr-1" />
                {change.isPending ? 'Changing...' : 'Change password'}
              </Button>
            </div>
          </form>
        )}
      </CardContent>
    </Card>
  )
}

function StatusCard({
  collection,
  service,
  canWrite,
  onChanged,
}: {
  collection: string
  service: Service
  canWrite: boolean
  onChanged: (s: Service) => void
}) {
  const info = useServerInfo()
  const { hasPermission } = useAuth()
  const canExpire = info?.capabilities.scheduledExpirySupported ?? false
  // Listing policies takes settings:read, which the read-only role lacks.
  const showPolicies = moduleAvailable('policies', info) && hasPermission('settings:read')
  const locked = isLocked(service)
  const [lockDialog, setLockDialog] = useState<'lock' | 'unlock' | null>(null)

  const lockMutation = useMutation({
    mutationFn: () => (lockDialog === 'unlock' ? api.services.unlock(collection, service.dn) : api.services.lock(collection, service.dn)),
    onSuccess: (updated) => {
      onChanged(updated)
      toast.success(lockDialog === 'unlock' ? 'Service account unlocked' : 'Service account locked')
      setLockDialog(null)
    },
  })

  const currentExpiry =
    service.pwdEndTime && isLdapTimestampInFuture(service.pwdEndTime) ? ldapTimestampToDateString(service.pwdEndTime) : ''
  const [expiry, setExpiry] = useState(currentExpiry)
  const expiryMutation = useMutation({
    mutationFn: (date: string) => api.services.setExpiration(collection, service.dn, date),
    onSuccess: (updated, date) => {
      onChanged(updated)
      toast.success(date ? 'Expiry date set' : 'Expiry date cleared')
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const { data: policies } = useQuery({
    queryKey: ['password-policies', 'options'],
    queryFn: ({ signal }) => api.passwordPolicies.list({ sort: 'cn', order: 'asc', limit: POLICY_OPTIONS_LIMIT }, signal),
    enabled: showPolicies,
  })
  const policyMutation = useMutation({
    mutationFn: (pwdPolicySubentry: string) => api.services.update(collection, service.dn, { pwdPolicySubentry }),
    onSuccess: (updated) => {
      onChanged(updated)
      toast.success('Password policy updated')
    },
    onError: (e: Error) => toast.error(e.message),
  })
  const policyOptions = [
    { value: '', label: 'Default (the directory default policy)' },
    ...(policies?.data ?? []).map((p) => ({ value: p.dn, label: p.cn })),
  ]
  if (service.pwdPolicySubentry && !policyOptions.some((o) => o.value === service.pwdPolicySubentry)) {
    policyOptions.push({ value: service.pwdPolicySubentry, label: rdnValue(service.pwdPolicySubentry) })
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Status</CardTitle>
        <CardDescription>The same controls as a person's account: the directory enforces them.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <AccountStatus user={service} withText />
          {canWrite && (
            <Button variant="outline" size="sm" onClick={() => setLockDialog(locked ? 'unlock' : 'lock')}>
              {locked ? <LockOpen className="h-4 w-4 mr-1" /> : <Lock className="h-4 w-4 mr-1" />}
              {locked ? 'Unlock' : 'Lock'}
            </Button>
          )}
        </div>

        {canExpire && (
          <div className="space-y-2">
            <Label htmlFor="expiry">Expires on</Label>
            <div className="flex flex-wrap gap-2">
              <DatePicker id="expiry" value={expiry} onChange={setExpiry} disabled={!canWrite} className="w-48" />
              {canWrite && (
                <>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={expiry === currentExpiry || expiryMutation.isPending}
                    onClick={() => expiryMutation.mutate(expiry)}
                  >
                    Apply
                  </Button>
                  {currentExpiry && (
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={expiryMutation.isPending}
                      onClick={() => {
                        setExpiry('')
                        expiryMutation.mutate('')
                      }}
                    >
                      Clear
                    </Button>
                  )}
                </>
              )}
            </div>
            <p className="text-xs text-muted-foreground">
              The directory refuses the account's binds from that day (pwdEndTime). Useful for a temporary integration.
            </p>
          </div>
        )}

        {showPolicies && (
          <div className="space-y-2">
            <Label htmlFor="policy">Password policy</Label>
            <Select
              id="policy"
              value={service.pwdPolicySubentry ?? ''}
              disabled={!canWrite || policyMutation.isPending}
              onChange={(e) => policyMutation.mutate(e.target.value)}
              options={policyOptions}
            />
            <p className="text-xs text-muted-foreground">
              A policy without expiry or lockout often suits a service better than the one written for people.
            </p>
          </div>
        )}
      </CardContent>

      <ConfirmDialog
        open={lockDialog !== null}
        onOpenChange={(open) => {
          if (!open) {
            setLockDialog(null)
            lockMutation.reset()
          }
        }}
        title={lockDialog === 'unlock' ? `Unlock ${service.uid}?` : `Lock ${service.uid}?`}
        description={
          lockDialog === 'unlock'
            ? 'The account can bind again, and the failed-bind record the policy kept is cleared.'
            : 'Whatever binds as this account is refused until it is unlocked. The lock does not expire on its own.'
        }
        confirmLabel={lockDialog === 'unlock' ? 'Unlock' : 'Lock'}
        pendingLabel={lockDialog === 'unlock' ? 'Unlocking...' : 'Locking...'}
        confirmVariant={lockDialog === 'unlock' ? 'default' : 'destructive'}
        error={lockMutation.error?.message}
        isPending={lockMutation.isPending}
        onConfirm={() => lockMutation.mutate()}
      />
    </Card>
  )
}

function UsageCard({ collection, dn }: { collection: string; dn: string }) {
  const { data: usage, error } = useQuery({
    queryKey: ['service', collection, dn, 'usage'],
    queryFn: ({ signal }) => api.services.usage(collection, dn, signal),
  })

  return (
    <Card>
      <CardHeader>
        <CardTitle>Where it is used</CardTitle>
        <CardDescription>A service account's uid is named like a person's: by string, in groups, sudo and netgroups.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {error ? (
          <p className="text-destructive">Could not read the references: {error.message}</p>
        ) : !usage ? (
          <p className="text-muted-foreground">Loading…</p>
        ) : usage.groups.length + usage.sudoRoles.length + usage.netgroups.length === 0 ? (
          <p className="text-muted-foreground">Not named by any group, sudo rule or netgroup.</p>
        ) : (
          <>
            {usage.groups.length > 0 && (
              <UsageRow label="Groups">
                {usage.groups.map((g) => (
                  <Link key={g.dn} to="/groups/$dn" params={{ dn: encodeDN(g.dn) }} className="hover:underline">
                    {g.cn}
                  </Link>
                ))}
              </UsageRow>
            )}
            {usage.sudoRoles.length > 0 && (
              <UsageRow label="Sudo roles">
                {usage.sudoRoles.map((r) => (
                  <Link key={r.dn} to="/sudo-roles/$dn" params={{ dn: encodeDN(r.dn) }} className="hover:underline" title={`via ${r.via.join(', ')}`}>
                    {r.cn}
                  </Link>
                ))}
              </UsageRow>
            )}
            {usage.netgroups.length > 0 && (
              <UsageRow label="Netgroups">
                {usage.netgroups.map((n) => (
                  <span key={n.cn}>
                    {n.cn}
                    {!n.direct && <span className="text-muted-foreground"> (nested)</span>}
                  </span>
                ))}
              </UsageRow>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}

function UsageRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap gap-x-3 gap-y-1">
      <span className="w-24 shrink-0 text-muted-foreground">{label}</span>
      <div className="flex flex-wrap gap-x-3 gap-y-1">{children}</div>
    </div>
  )
}
