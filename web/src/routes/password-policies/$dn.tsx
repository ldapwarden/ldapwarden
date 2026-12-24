import { DetailSkeleton } from '@/components/ui/skeleton'
import { DNLine } from '@/components/dn-line'
import { DetailLoadError } from '@/components/detail-load-error'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { showOutcome } from '@/lib/outcome'
import { FormActions } from '@/components/form-actions'
import { BackToList } from '@/components/back-to-list'
import { createFileRoute, redirect, useNavigate } from '@tanstack/react-router'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { useSyncedForm } from '@/lib/form-sync'
import { UnsavedChangesGuard } from '@/components/unsaved-changes-guard'
import { ReadOnlyNotice } from '@/components/read-only-notice'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { FieldRow } from '@/components/ui/field-row'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { Switch } from '@/components/ui/switch'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Trash2 } from 'lucide-react'
import { useState } from 'react'
import { decodeDN } from '@/lib/utils'
import { toast } from 'sonner'
import { requireModule } from '@/lib/use-server-info'

export const Route = createFileRoute('/password-policies/$dn')({
  beforeLoad: async ({ context }) => {
    if (!context.auth.isAuthenticated) {
      throw redirect({ to: '/login' })
    }
    await requireModule(context.queryClient, 'policies')
    // The permission the API asks for; without it the page rendered and every
    // request it made came back 403.
    if (!context.auth.hasPermission('settings:read')) {
      throw redirect({ to: '/' })
    }
  },
  component: PasswordPolicyDetailPage,
})

function PasswordPolicyDetailPage() {
  const { dn: encodedDn } = Route.useParams()
  const dn = decodeDN(encodedDn)
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('settings:write')

  const [showDeleteDialog, setShowDeleteDialog] = useState(false)
  const { data: policy, isLoading, error } = useQuery({
    queryKey: ['password-policy', dn],
    queryFn: ({ signal }) => api.passwordPolicies.get(dn, signal),
  })

  const [formData, setFormData] = useState({
    description: policy?.description || '',
    pwdAttribute: policy?.pwdAttribute || 'userPassword',
    pwdMinAge: policy?.pwdMinAge || 0,
    pwdMaxAge: policy?.pwdMaxAge || 0,
    pwdInHistory: policy?.pwdInHistory || 0,
    pwdCheckQuality: policy?.pwdCheckQuality || 0,
    pwdMinLength: policy?.pwdMinLength || 0,
    pwdExpireWarning: policy?.pwdExpireWarning || 0,
    pwdGraceAuthNLimit: policy?.pwdGraceAuthNLimit || 0,
    pwdLockout: policy?.pwdLockout || false,
    pwdLockoutDuration: policy?.pwdLockoutDuration || 0,
    pwdMaxFailure: policy?.pwdMaxFailure || 0,
    pwdFailureCountInterval: policy?.pwdFailureCountInterval || 0,
    pwdMustChange: policy?.pwdMustChange || false,
    pwdAllowUserChange: policy?.pwdAllowUserChange ?? true,
    pwdSafeModify: policy?.pwdSafeModify || false,
    pwdCheckModule: policy?.pwdCheckModule || '',
  })

  const updateMutation = useMutation({
    mutationFn: () => api.passwordPolicies.update(dn, formData),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['password-policy', dn] })
      queryClient.invalidateQueries({ queryKey: ['password-policies'] })
      toast.success('Password policy updated')
    },
    onError: (error) => {
      toast.error(error.message)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: () => api.passwordPolicies.delete(dn),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['password-policies'] })
      queryClient.invalidateQueries({ queryKey: ['users'] })
      toast.success('Password policy deleted')
      showOutcome({ title: `Policy ${policy?.cn ?? ''} deleted: references left behind`, items: res.warnings })
      navigate({ to: '/password-policies' })
    },
    // No toast: the confirm dialog stays open and shows the error itself.
  })

  // Populate the form from server data once it loads (and re-sync on refetch
  // while pristine), and warn before navigating away with unsaved edits.
  const serverForm = policy && {
    description: policy.description || '',
    pwdAttribute: policy.pwdAttribute || 'userPassword',
    pwdMinAge: policy.pwdMinAge || 0,
    pwdMaxAge: policy.pwdMaxAge || 0,
    pwdInHistory: policy.pwdInHistory || 0,
    pwdCheckQuality: policy.pwdCheckQuality || 0,
    pwdMinLength: policy.pwdMinLength || 0,
    pwdExpireWarning: policy.pwdExpireWarning || 0,
    pwdGraceAuthNLimit: policy.pwdGraceAuthNLimit || 0,
    pwdLockout: policy.pwdLockout || false,
    pwdLockoutDuration: policy.pwdLockoutDuration || 0,
    pwdMaxFailure: policy.pwdMaxFailure || 0,
    pwdFailureCountInterval: policy.pwdFailureCountInterval || 0,
    pwdMustChange: policy.pwdMustChange || false,
    pwdAllowUserChange: policy.pwdAllowUserChange ?? true,
    pwdSafeModify: policy.pwdSafeModify || false,
    pwdCheckModule: policy.pwdCheckModule || '',
  }
  const isDirty = useSyncedForm(serverForm || undefined, formData, setFormData)

  if (isLoading) {
    return <DetailSkeleton cards={2} />
  }

  if (error || !policy) {
    return (
      <DetailLoadError error={error} noun="password policy" list="/password-policies" listLabel="password policies" />
    )
  }

  return (
    <div className="space-y-6">
      <UnsavedChangesGuard when={isDirty} />
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-4">
          <BackToList to="/password-policies" label="Back to password policies" />
          <div>
            <h1 className="text-2xl font-bold">{policy.cn}</h1>
            <DNLine dn={policy.dn} />
          </div>
        </div>
      </div>

      {!canWrite && <ReadOnlyNotice />}

      <div className="grid gap-6">
        <Card>
          <CardHeader>
            <CardTitle>General Settings</CardTitle>
            <CardDescription>Basic policy configuration</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="description">Description</Label>
              <Textarea
                id="description"
                value={formData.description}
                onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                disabled={!canWrite}
                rows={2}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="pwdAttribute">Password Attribute</Label>
              <Input
                id="pwdAttribute"
                value={formData.pwdAttribute}
                onChange={(e) => setFormData({ ...formData, pwdAttribute: e.target.value })}
                disabled={!canWrite}
                placeholder="userPassword"
              />
              <p className="text-xs text-muted-foreground">
                The LDAP attribute this policy applies to (usually userPassword)
              </p>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Password Quality</CardTitle>
            <CardDescription>Requirements for password strength</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <FieldRow>
              <div className="space-y-2">
                <Label htmlFor="pwdMinLength">Minimum Length</Label>
                <Input
                  id="pwdMinLength"
                  type="number"
                  min="0"
                  value={formData.pwdMinLength}
                  onChange={(e) => setFormData({ ...formData, pwdMinLength: parseInt(e.target.value) || 0 })}
                  disabled={!canWrite}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="pwdCheckQuality">Check Quality</Label>
                <Input
                  id="pwdCheckQuality"
                  type="number"
                  min="0"
                  max="2"
                  value={formData.pwdCheckQuality}
                  onChange={(e) => setFormData({ ...formData, pwdCheckQuality: parseInt(e.target.value) || 0 })}
                  disabled={!canWrite}
                />
                <p className="text-xs text-muted-foreground">
                  0=disabled, 1=check if module, 2=always check
                </p>
              </div>
            </FieldRow>
            <div className="space-y-2">
              <Label htmlFor="pwdCheckModule">Check Module</Label>
              <Input
                id="pwdCheckModule"
                value={formData.pwdCheckModule}
                onChange={(e) => setFormData({ ...formData, pwdCheckModule: e.target.value })}
                disabled={!canWrite}
                placeholder="e.g., check_password.so"
              />
              <p className="text-xs text-muted-foreground">
                External module for password quality checking
              </p>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Password Expiration</CardTitle>
            <CardDescription>Settings for password aging (values in seconds)</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <FieldRow>
              <div className="space-y-2">
                <Label htmlFor="pwdMinAge">Minimum Age (seconds)</Label>
                <Input
                  id="pwdMinAge"
                  type="number"
                  min="0"
                  value={formData.pwdMinAge}
                  onChange={(e) => setFormData({ ...formData, pwdMinAge: parseInt(e.target.value) || 0 })}
                  disabled={!canWrite}
                />
                <p className="text-xs text-muted-foreground">
                  Time before password can be changed (0 = no minimum)
                </p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="pwdMaxAge">Maximum Age (seconds)</Label>
                <Input
                  id="pwdMaxAge"
                  type="number"
                  min="0"
                  value={formData.pwdMaxAge}
                  onChange={(e) => setFormData({ ...formData, pwdMaxAge: parseInt(e.target.value) || 0 })}
                  disabled={!canWrite}
                />
                <p className="text-xs text-muted-foreground">
                  Password expiration time (0 = never expires)
                </p>
              </div>
            </FieldRow>
            <FieldRow>
              <div className="space-y-2">
                <Label htmlFor="pwdExpireWarning">Expire Warning (seconds)</Label>
                <Input
                  id="pwdExpireWarning"
                  type="number"
                  min="0"
                  value={formData.pwdExpireWarning}
                  onChange={(e) => setFormData({ ...formData, pwdExpireWarning: parseInt(e.target.value) || 0 })}
                  disabled={!canWrite}
                />
                <p className="text-xs text-muted-foreground">
                  Time before expiration to start warning
                </p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="pwdGraceAuthNLimit">Grace Logins</Label>
                <Input
                  id="pwdGraceAuthNLimit"
                  type="number"
                  min="0"
                  value={formData.pwdGraceAuthNLimit}
                  onChange={(e) => setFormData({ ...formData, pwdGraceAuthNLimit: parseInt(e.target.value) || 0 })}
                  disabled={!canWrite}
                />
                <p className="text-xs text-muted-foreground">
                  Allowed logins after password expires
                </p>
              </div>
            </FieldRow>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Password History</CardTitle>
            <CardDescription>Prevent password reuse</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              <Label htmlFor="pwdInHistory">Passwords in History</Label>
              <Input
                id="pwdInHistory"
                type="number"
                min="0"
                value={formData.pwdInHistory}
                onChange={(e) => setFormData({ ...formData, pwdInHistory: parseInt(e.target.value) || 0 })}
                disabled={!canWrite}
              />
              <p className="text-xs text-muted-foreground">
                Number of previous passwords to remember (0 = disabled)
              </p>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Account Lockout</CardTitle>
            <CardDescription>Lock accounts after failed login attempts</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <Switch
              label="Enable Lockout"
              description="Lock accounts after too many failed attempts. Locks set by an administrator need it too: when off, the directory ignores them."
              checked={formData.pwdLockout}
              onCheckedChange={(checked) => setFormData({ ...formData, pwdLockout: checked })}
              disabled={!canWrite}
            />
            {formData.pwdLockout && (
              <FieldRow cols={3} className="pt-4 border-t">
                <div className="space-y-2">
                  <Label htmlFor="pwdMaxFailure">Max Failures</Label>
                  <Input
                    id="pwdMaxFailure"
                    type="number"
                    min="0"
                    value={formData.pwdMaxFailure}
                    onChange={(e) => setFormData({ ...formData, pwdMaxFailure: parseInt(e.target.value) || 0 })}
                    disabled={!canWrite}
                  />
                  <p className="text-xs text-muted-foreground">
                    0 = no automatic lock
                  </p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="pwdLockoutDuration">Lockout Duration (s)</Label>
                  <Input
                    id="pwdLockoutDuration"
                    type="number"
                    min="0"
                    value={formData.pwdLockoutDuration}
                    onChange={(e) => setFormData({ ...formData, pwdLockoutDuration: parseInt(e.target.value) || 0 })}
                    disabled={!canWrite}
                  />
                  <p className="text-xs text-muted-foreground">
                    0 = permanent lock
                  </p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="pwdFailureCountInterval">Failure Reset (s)</Label>
                  <Input
                    id="pwdFailureCountInterval"
                    type="number"
                    min="0"
                    value={formData.pwdFailureCountInterval}
                    onChange={(e) => setFormData({ ...formData, pwdFailureCountInterval: parseInt(e.target.value) || 0 })}
                    disabled={!canWrite}
                  />
                  <p className="text-xs text-muted-foreground">
                    Time to reset failure count
                  </p>
                </div>
              </FieldRow>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>User Options</CardTitle>
            <CardDescription>Control user password change behavior</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <Switch
              label="Must Change on Reset"
              description="Require password change after admin reset"
              checked={formData.pwdMustChange}
              onCheckedChange={(checked) => setFormData({ ...formData, pwdMustChange: checked })}
              disabled={!canWrite}
            />
            <Switch
              label="Allow User Change"
              description="Allow users to change their own password"
              checked={formData.pwdAllowUserChange}
              onCheckedChange={(checked) => setFormData({ ...formData, pwdAllowUserChange: checked })}
              disabled={!canWrite}
            />
            <Switch
              label="Safe Modify"
              description="Require current password when changing"
              checked={formData.pwdSafeModify}
              onCheckedChange={(checked) => setFormData({ ...formData, pwdSafeModify: checked })}
              disabled={!canWrite}
            />
          </CardContent>
        </Card>
      </div>

      {canWrite && (
        <div className="flex justify-between">
          <Button variant="destructive" onClick={() => setShowDeleteDialog(true)}>
            <Trash2 className="h-4 w-4 mr-1" />
            Delete
          </Button>
          <div className="flex gap-2">
            <FormActions
              dirty={isDirty}
              pending={updateMutation.isPending}
              onDiscard={serverForm ? () => setFormData(serverForm) : undefined}
              submit={() => updateMutation.mutate()}
            />
          </div>
        </div>
      )}

      <ConfirmDialog
        open={showDeleteDialog}
        onOpenChange={(open) => {
          setShowDeleteDialog(open)
          if (!open) deleteMutation.reset()
        }}
        title="Delete password policy"
        description={
          <>
            Delete {policy.cn}? Accounts that name it in pwdPolicySubentry are left as they are
            and stop getting it; they are listed once the policy is gone. This cannot be undone.
          </>
        }
        confirmText={policy.cn}
        confirmLabel="Delete Policy"
        error={deleteMutation.error?.message}
        isPending={deleteMutation.isPending}
        onConfirm={() => deleteMutation.mutate()}
      />
    </div>
  )
}
