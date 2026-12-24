import { DetailSkeleton } from '@/components/ui/skeleton'
import { DNLine } from '@/components/dn-line'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { recallListSearch } from '@/lib/list-memory'
import { DetailLoadError } from '@/components/detail-load-error'
import { DangerZone } from '@/components/danger-zone'
import { FormActions } from '@/components/form-actions'
import { BackToList } from '@/components/back-to-list'
import { createFileRoute, redirect, useNavigate } from '@tanstack/react-router'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { decodeDN } from '@/lib/utils'
import { useSyncedForm } from '@/lib/form-sync'
import { UnsavedChangesGuard } from '@/components/unsaved-changes-guard'
import { ReadOnlyNotice } from '@/components/read-only-notice'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { GeneralizedTimeInput } from '@/components/ui/generalized-time-input'
import { Label } from '@/components/ui/label'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card'
import { MultiValueField } from '@/components/ui/multi-value-field'
import { NetgroupPicker, NetgroupResolutionNotice } from '@/components/netgroup-picker'
import { NetgroupUsageWarnings, NetgroupContents } from '@/components/netgroup-usage'
import { ShieldCheck, Plus, Users, Terminal, Clock } from 'lucide-react'
import { useState } from 'react'
import { requireModule } from '@/lib/use-server-info'

export const Route = createFileRoute('/sudo-roles/$dn')({
  beforeLoad: async ({ context }) => {
    if (!context.auth.isAuthenticated) {
      throw redirect({ to: '/login' })
    }
    await requireModule(context.queryClient, 'sudo')
  },
  component: SudoRoleDetailPage,
})

function SudoRoleDetailPage() {
  const { dn: encodedDN } = Route.useParams()
  const dn = decodeDN(encodedDN)
  const queryClient = useQueryClient()
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('users:write')
  // What DELETE /api/sudo-roles/:dn requires, as on the list.
  const canDelete = hasPermission('users:delete')
  const navigate = useNavigate()
  const [deleteOpen, setDeleteOpen] = useState(false)
  const deleteMutation = useMutation({
    mutationFn: () => api.sudoRoles.delete(dn),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['sudo-roles'] })
      toast.success('Sudo role deleted')
      navigate({ to: '/sudo-roles', search: recallListSearch('/sudo-roles') as never })
    },
    // No toast: the confirm dialog stays open and shows the error itself.
  })

  const { data: role, isLoading, error } = useQuery({
    queryKey: ['sudo-role', dn],
    queryFn: ({ signal }) => api.sudoRoles.get(dn, signal),
  })

  const [formData, setFormData] = useState({
    description: role?.description || '',
    sudoUser: role?.sudoUser || [] as string[],
    sudoHost: role?.sudoHost || [] as string[],
    sudoCommand: role?.sudoCommand || [] as string[],
    sudoRunAs: role?.sudoRunAs || [] as string[],
    sudoRunAsUser: role?.sudoRunAsUser || [] as string[],
    sudoRunAsGroup: role?.sudoRunAsGroup || [] as string[],
    sudoOption: role?.sudoOption || [] as string[],
    sudoOrder: role?.sudoOrder || 0,
    sudoNotBefore: role?.sudoNotBefore || '',
    sudoNotAfter: role?.sudoNotAfter || '',
  })

  // Input fields for adding new values
  const [newUser, setNewUser] = useState('')
  const [newHost, setNewHost] = useState('')
  const [newCommand, setNewCommand] = useState('')
  const [newRunAs, setNewRunAs] = useState('')
  const [newRunAsUser, setNewRunAsUser] = useState('')
  const [newRunAsGroup, setNewRunAsGroup] = useState('')
  const [newOption, setNewOption] = useState('')

  const updateMutation = useMutation({
    mutationFn: () => api.sudoRoles.update(dn, formData),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['sudo-roles'] })
      queryClient.invalidateQueries({ queryKey: ['sudo-role', dn] })
      toast.success('Sudo role updated successfully')
    },
    onError: (error: Error) => {
      toast.error(error.message)
    },
  })

  // Populate the form from server data once it loads (and re-sync on refetch
  // while pristine), and warn before navigating away with unsaved edits.
  const serverForm = role && {
    description: role.description || '',
    sudoUser: role.sudoUser || [],
    sudoHost: role.sudoHost || [],
    sudoCommand: role.sudoCommand || [],
    sudoRunAs: role.sudoRunAs || [],
    sudoRunAsUser: role.sudoRunAsUser || [],
    sudoRunAsGroup: role.sudoRunAsGroup || [],
    sudoOption: role.sudoOption || [],
    sudoOrder: role.sudoOrder || 0,
    sudoNotBefore: role.sudoNotBefore || '',
    sudoNotAfter: role.sudoNotAfter || '',
  }
  const isDirty = useSyncedForm(serverForm || undefined, formData, setFormData)

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    updateMutation.mutate()
  }

  const addToArray = (field: keyof typeof formData, value: string, setter: (v: string) => void) => {
    if (value.trim() && Array.isArray(formData[field])) {
      const arr = formData[field] as string[]
      if (!arr.includes(value.trim())) {
        setFormData({ ...formData, [field]: [...arr, value.trim()] })
      }
      setter('')
    }
  }

  // The picker hands over a finished value ("+ops"), so it does not go through
  // addToArray, which exists to drain a text input.
  // Shown only when the rule actually names one: the caveat is real but it is
  // noise on a rule that grants to plain usernames.
  const namesNetgroup =
    formData.sudoUser.some((v) => v.startsWith('+')) ||
    formData.sudoHost.some((v) => v.startsWith('+'))

  const addValue = (field: keyof typeof formData, value: string) => {
    const arr = formData[field] as string[]
    if (!arr.includes(value)) {
      setFormData({ ...formData, [field]: [...arr, value] })
    }
  }

  const removeFromArray = (field: keyof typeof formData, value: string) => {
    if (Array.isArray(formData[field])) {
      setFormData({
        ...formData,
        [field]: (formData[field] as string[]).filter(v => v !== value)
      })
    }
  }

  if (isLoading) {
    return <DetailSkeleton cards={2} />
  }

  if (error) {
    return <DetailLoadError error={error} noun="sudo role" list="/sudo-roles" listLabel="sudo roles" />
  }

  return (
    <div className="space-y-4">
      <UnsavedChangesGuard when={isDirty} />
      <div className="flex items-center gap-4">
        <BackToList to="/sudo-roles" label="Back to sudo roles" />
        <ShieldCheck className="h-8 w-8 text-muted-foreground" />
        <div className="flex-1">
          <h1 className="text-2xl font-bold">{role?.cn}</h1>
          <DNLine dn={role?.dn} />
        </div>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        {!canWrite && <ReadOnlyNotice />}
        <div className="grid gap-4 md:grid-cols-2">
          {/* Basic Info */}
          <Card>
            <CardHeader>
              <CardTitle>Basic Information</CardTitle>
              <CardDescription>General sudo role settings</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="cn">Name (CN)</Label>
                <Input id="cn" value={role?.cn || ''} disabled />
              </div>

              <div className="space-y-2">
                <Label htmlFor="description">Description</Label>
                <Input
                  id="description"
                  value={formData.description}
                  onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                  disabled={!canWrite}
                  placeholder="Optional description"
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="sudoOrder">Order (Priority)</Label>
                <Input
                  id="sudoOrder"
                  type="number"
                  value={formData.sudoOrder || ''}
                  onChange={(e) => setFormData({ ...formData, sudoOrder: parseInt(e.target.value) || 0 })}
                  disabled={!canWrite}
                  placeholder="0"
                />
                <p className="text-xs text-muted-foreground">
                  Higher values have higher priority when multiple rules match
                </p>
              </div>
            </CardContent>
          </Card>

          {/* Time Restrictions */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Clock className="h-5 w-5" />
                Time Restrictions
              </CardTitle>
              <CardDescription>When this sudo rule is valid</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="sudoNotBefore">Not Before</Label>
                <GeneralizedTimeInput
                  id="sudoNotBefore"
                  value={formData.sudoNotBefore}
                  onChange={(sudoNotBefore) => setFormData({ ...formData, sudoNotBefore })}
                  disabled={!canWrite}
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="sudoNotAfter">Not After</Label>
                <GeneralizedTimeInput
                  id="sudoNotAfter"
                  value={formData.sudoNotAfter}
                  onChange={(sudoNotAfter) => setFormData({ ...formData, sudoNotAfter })}
                  disabled={!canWrite}
                />
              </div>
            </CardContent>
          </Card>

          {/* Users */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Users className="h-5 w-5" />
                Users ({formData.sudoUser.length})
              </CardTitle>
              <CardDescription>Who can run these commands</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <MultiValueField
                values={formData.sudoUser}
                onRemove={(v) => removeFromArray('sudoUser', v)}
                canWrite={canWrite}
              />
              {canWrite && (
                <div className="flex gap-2">
                  <Input
                    value={newUser}
                    onChange={(e) => setNewUser(e.target.value)}
                    aria-label="User to add"
                    placeholder="Username or ALL"
                    onKeyDown={(e) => e.key === 'Enter' && (e.preventDefault(), addToArray('sudoUser', newUser, setNewUser))}
                  />
                  <Button aria-label="Add user" type="button" variant="outline" onClick={() => addToArray('sudoUser', newUser, setNewUser)}>
                    <Plus className="h-4 w-4" />
                  </Button>
                  <NetgroupPicker
                    side="sudoUser"
                    existing={formData.sudoUser}
                    onPick={(value) => addValue('sudoUser', value)}
                  />
                </div>
              )}
            </CardContent>
          </Card>

          {/* Hosts */}
          <Card>
            <CardHeader>
              <CardTitle>Hosts ({formData.sudoHost.length})</CardTitle>
              <CardDescription>Where commands can be run</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <MultiValueField
                values={formData.sudoHost}
                onRemove={(v) => removeFromArray('sudoHost', v)}
                canWrite={canWrite}
              />
              {canWrite && (
                <div className="flex gap-2">
                  <Input
                    value={newHost}
                    onChange={(e) => setNewHost(e.target.value)}
                    aria-label="Host to add"
                    placeholder="Hostname or ALL"
                    onKeyDown={(e) => e.key === 'Enter' && (e.preventDefault(), addToArray('sudoHost', newHost, setNewHost))}
                  />
                  <Button aria-label="Add host" type="button" variant="outline" onClick={() => addToArray('sudoHost', newHost, setNewHost)}>
                    <Plus className="h-4 w-4" />
                  </Button>
                  <NetgroupPicker
                    side="sudoHost"
                    existing={formData.sudoHost}
                    onPick={(value) => addValue('sudoHost', value)}
                  />
                </div>
              )}
            </CardContent>
          </Card>

          {namesNetgroup && (
            <div className="space-y-3">
              <NetgroupUsageWarnings sudoUser={formData.sudoUser} sudoHost={formData.sudoHost} />
              <NetgroupContents sudoUser={formData.sudoUser} sudoHost={formData.sudoHost} />
              <NetgroupResolutionNotice />
            </div>
          )}

          {/* Commands */}
          <Card className="md:col-span-2">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Terminal className="h-5 w-5" />
                Commands ({formData.sudoCommand.length})
              </CardTitle>
              <CardDescription>What commands can be run (use ALL for all commands)</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <MultiValueField
                values={formData.sudoCommand}
                onRemove={(v) => removeFromArray('sudoCommand', v)}
                canWrite={canWrite}
                mono
              />
              {canWrite && (
                <div className="flex gap-2">
                  <Input
                    value={newCommand}
                    onChange={(e) => setNewCommand(e.target.value)}
                    aria-label="Command to add"
                    placeholder="/usr/bin/command or ALL"
                    className="font-mono"
                    onKeyDown={(e) => e.key === 'Enter' && (e.preventDefault(), addToArray('sudoCommand', newCommand, setNewCommand))}
                  />
                  <Button aria-label="Add command" type="button" variant="outline" onClick={() => addToArray('sudoCommand', newCommand, setNewCommand)}>
                    <Plus className="h-4 w-4" />
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Run As (deprecated) */}
          <Card>
            <CardHeader>
              <CardTitle>Run As (Deprecated) ({formData.sudoRunAs.length})</CardTitle>
              <CardDescription>Legacy field - use Run As User instead</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <MultiValueField
                values={formData.sudoRunAs}
                onRemove={(v) => removeFromArray('sudoRunAs', v)}
                canWrite={canWrite}
              />
              {canWrite && (
                <div className="flex gap-2">
                  <Input
                    value={newRunAs}
                    onChange={(e) => setNewRunAs(e.target.value)}
                    aria-label="Legacy run-as value to add"
                    placeholder="Username"
                    onKeyDown={(e) => e.key === 'Enter' && (e.preventDefault(), addToArray('sudoRunAs', newRunAs, setNewRunAs))}
                  />
                  <Button aria-label="Add legacy run-as value" type="button" variant="outline" onClick={() => addToArray('sudoRunAs', newRunAs, setNewRunAs)}>
                    <Plus className="h-4 w-4" />
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Run As User */}
          <Card>
            <CardHeader>
              <CardTitle>Run As User ({formData.sudoRunAsUser.length})</CardTitle>
              <CardDescription>Users to impersonate</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <MultiValueField
                values={formData.sudoRunAsUser}
                onRemove={(v) => removeFromArray('sudoRunAsUser', v)}
                canWrite={canWrite}
              />
              {canWrite && (
                <div className="flex gap-2">
                  <Input
                    value={newRunAsUser}
                    onChange={(e) => setNewRunAsUser(e.target.value)}
                    aria-label="Run-as user to add"
                    placeholder="Username or ALL"
                    onKeyDown={(e) => e.key === 'Enter' && (e.preventDefault(), addToArray('sudoRunAsUser', newRunAsUser, setNewRunAsUser))}
                  />
                  <Button aria-label="Add run-as user" type="button" variant="outline" onClick={() => addToArray('sudoRunAsUser', newRunAsUser, setNewRunAsUser)}>
                    <Plus className="h-4 w-4" />
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Run As Group */}
          <Card>
            <CardHeader>
              <CardTitle>Run As Group ({formData.sudoRunAsGroup.length})</CardTitle>
              <CardDescription>Groups to impersonate</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <MultiValueField
                values={formData.sudoRunAsGroup}
                onRemove={(v) => removeFromArray('sudoRunAsGroup', v)}
                canWrite={canWrite}
              />
              {canWrite && (
                <div className="flex gap-2">
                  <Input
                    value={newRunAsGroup}
                    onChange={(e) => setNewRunAsGroup(e.target.value)}
                    aria-label="Run-as group to add"
                    placeholder="Group name or ALL"
                    onKeyDown={(e) => e.key === 'Enter' && (e.preventDefault(), addToArray('sudoRunAsGroup', newRunAsGroup, setNewRunAsGroup))}
                  />
                  <Button aria-label="Add run-as group" type="button" variant="outline" onClick={() => addToArray('sudoRunAsGroup', newRunAsGroup, setNewRunAsGroup)}>
                    <Plus className="h-4 w-4" />
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Options */}
          <Card>
            <CardHeader>
              <CardTitle>Options ({formData.sudoOption.length})</CardTitle>
              <CardDescription>Sudo options (e.g., !authenticate, env_keep)</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <MultiValueField
                values={formData.sudoOption}
                onRemove={(v) => removeFromArray('sudoOption', v)}
                canWrite={canWrite}
                mono
              />
              {canWrite && (
                <div className="flex gap-2">
                  <Input
                    value={newOption}
                    onChange={(e) => setNewOption(e.target.value)}
                    aria-label="Option to add"
                    placeholder="!authenticate, env_keep, etc."
                    className="font-mono"
                    onKeyDown={(e) => e.key === 'Enter' && (e.preventDefault(), addToArray('sudoOption', newOption, setNewOption))}
                  />
                  <Button aria-label="Add option" type="button" variant="outline" onClick={() => addToArray('sudoOption', newOption, setNewOption)}>
                    <Plus className="h-4 w-4" />
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        {canWrite && (
          <FormActions
            dirty={isDirty}
            pending={updateMutation.isPending}
            onDiscard={serverForm ? () => setFormData(serverForm) : undefined}
          />
        )}
      </form>

      {canDelete && (
        <DangerZone
          title="Delete this sudo role"
          description="Everyone it grants to loses those commands on the hosts it names."
          onDelete={() => setDeleteOpen(true)}
        />
      )}

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={(open) => {
          setDeleteOpen(open)
          if (!open) deleteMutation.reset()
        }}
        title="Delete sudo role"
        description={`Delete ${role?.cn ?? 'this sudo role'}? Everyone it grants to loses those commands on the hosts it names. This cannot be undone.`}
        confirmLabel="Delete Sudo Role"
        error={deleteMutation.error?.message}
        isPending={deleteMutation.isPending}
        onConfirm={() => deleteMutation.mutate()}
      />
    </div>
  )
}
