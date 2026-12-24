import { createFileRoute, Link, redirect, useRouter } from '@tanstack/react-router'
import { encodeDN } from '@/lib/utils'
import { BackToList } from '@/components/back-to-list'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { useServerInfo, requireModule } from '@/lib/use-server-info'
import { useAuth } from '@/lib/auth'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { FieldRow } from '@/components/ui/field-row'
import { PasswordInput } from '@/components/ui/password-input'
import { PasswordStrength } from '@/components/ui/password-strength'
import { Label } from '@/components/ui/label'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { DatePicker } from '@/components/ui/date-picker'
import { Select } from '@/components/ui/select'
import { UnsavedChangesGuard } from '@/components/unsaved-changes-guard'
import { PickerOverflow } from '@/components/ui/picker-overflow'
import { recallListSearch } from '@/lib/list-memory'
import { Disclosure } from '@/components/ui/disclosure'
import { useCreationFormDirty } from '@/lib/form-sync'
import { Checkbox } from '@/components/ui/checkbox'
import { Textarea } from '@/components/ui/textarea'
import { showOutcome } from '@/lib/outcome'
import {
  BASE_USER_CLASSES,
  USER_CLASS_INFO,
  classUnavailableReason,
  defaultUserClasses,
  parseSSHKeys,
  sambaSIDPreview,
} from '@/lib/user-classes'
import { usePickerSearch } from '@/lib/use-picker-search'
import { Save, Users, X, CalendarClock, Layers } from 'lucide-react'
import { useState, useMemo } from 'react'

// The primary-group dropdown is not searched, so it takes a generous bound —
// still a bound, because an unbounded list stops at LDAP_SEARCH_SIZE_LIMIT
// without saying so.
const PRIMARY_GROUP_OPTIONS_LIMIT = 200

export const Route = createFileRoute('/users/new')({
  beforeLoad: async ({ context }) => {
    if (!context.auth.isAuthenticated) {
      throw redirect({ to: '/login' })
    }
    await requireModule(context.queryClient, 'users')
    if (!context.auth.hasPermission('users:write')) {
      throw redirect({ to: '/users' })
    }
  },
  component: NewUserPage,
})

function NewUserPage() {
  const router = useRouter()
  const { hasPermission } = useAuth()
  const queryClient = useQueryClient()

  const { data: nextIds } = useQuery({
    queryKey: ['nextIds'],
    queryFn: ({ signal }) => api.nextIds.get(signal),
  })

  // Two different needs, two different requests: the primary-group dropdown has
  // to list groups without a search term, while the membership box searches.
  const { data: allGroups } = useQuery({
    queryKey: ['groups', 'options'],
    queryFn: ({ signal }) =>
      api.groups.list({ sort: 'cn', order: 'asc', limit: PRIMARY_GROUP_OPTIONS_LIMIT }, signal),
  })

  // Scheduled expiry needs pwdEndTime in the directory (OpenLDAP >= 2.5); the
  // backend refuses to write one otherwise, so the field is not offered.
  const canExpire = useServerInfo()?.capabilities?.scheduledExpirySupported ?? false

  // Which optional object classes the account may get here: configured for
  // people, and known to the directory's schema.
  const { data: creationOptions } = useQuery({
    queryKey: ['users', 'creation-options'],
    queryFn: ({ signal }) => api.users.creationOptions(signal),
  })
  // null until the operator touches a box: the defaults then follow the options
  // as they arrive instead of being frozen before they did.
  const [chosenClasses, setChosenClasses] = useState<string[] | null>(null)
  const classes = chosenClasses ?? defaultUserClasses(creationOptions)
  const toggleClass = (name: string, on: boolean) =>
    setChosenClasses(on ? [...classes, name] : classes.filter(c => c !== name))
  const [sshKeys, setSSHKeys] = useState('')
  const [samba, setSamba] = useState({
    sambaHomeDrive: '',
    sambaHomePath: '',
    sambaLogonScript: '',
    sambaProfilePath: '',
  })
  const withSSH = classes.includes('ldapPublicKey')
  const withSamba = classes.includes('sambaSamAccount')

  const [primaryGroup, setPrimaryGroup] = useState('')
  const [selectedGroups, setSelectedGroups] = useState<string[]>([])

  // Options for the primary group dropdown
  const primaryGroupOptions = useMemo(() => {
    const groups = allGroups?.data ?? []
    return [
      { value: '', label: 'None — create new group' },
      ...[...groups].sort((a, b) => a.cn.localeCompare(b.cn)).map(g => ({
        value: g.cn,
        label: `${g.cn} (${g.gidNumber})`,
      })),
    ]
  }, [allGroups?.data])

  const groupsNotListed = Math.max(0, (allGroups?.total ?? 0) - (allGroups?.data.length ?? 0))

  // The selected primary group's gidNumber, or 0 when the account gets a new
  // group of its own: the server allocates that one at write time, like the
  // uidNumber, rather than taking a nextGid read when the page loaded.
  const resolvedGidNumber = useMemo(() => {
    if (primaryGroup) {
      const group = allGroups?.data?.find(g => g.cn === primaryGroup)
      if (group) return group.gidNumber
    }
    return 0
  }, [primaryGroup, allGroups?.data])

  // Membership candidates come from the directory. Headroom covers the groups
  // already picked, which are filtered out below.
  const groupPicker = usePickerSearch(['groups', 'picker', 'new-user'], api.groups.list, {
    sort: 'cn',
    headroom: selectedGroups.length,
  })

  const availableGroups = useMemo(
    () => groupPicker.items.filter(g => !selectedGroups.includes(g.cn)),
    [groupPicker.items, selectedGroups],
  )

  const [formData, setFormData] = useState({
    uid: '',
    givenName: '',
    sn: '',
    cn: '',
    displayName: '',
    mail: '',
    telephoneNumber: '',
    title: '',
    departmentNumber: '',
    o: '',
    employeeType: '',
    uidNumber: '',
    homeDirectory: '',
    loginShell: '/bin/bash',
    description: '',
    expirationDate: '',
    password: '',
  })

  const createMutation = useMutation({
    mutationFn: () => api.users.create({
      uid: formData.uid,
      givenName: formData.givenName,
      sn: formData.sn,
      cn: formData.cn || `${formData.givenName} ${formData.sn}`,
      displayName: formData.displayName || `${formData.givenName} ${formData.sn}`,
      mail: formData.mail || undefined,
      telephoneNumber: formData.telephoneNumber || undefined,
      title: formData.title || undefined,
      departmentNumber: formData.departmentNumber || undefined,
      o: formData.o || undefined,
      employeeType: formData.employeeType || undefined,
      // Left as the server's job when untouched: 0 means "allocate one". Filling
      // it in here replayed a number read when the page loaded, which two people
      // creating accounts at once would both have sent.
      uidNumber: formData.uidNumber === '' ? 0 : parseInt(formData.uidNumber),
      gidNumber: resolvedGidNumber,
      homeDirectory: formData.homeDirectory || `/home/${formData.uid}`,
      loginShell: formData.loginShell,
      description: formData.description || undefined,
      password: formData.password || undefined,
      groups: selectedGroups.length > 0 ? selectedGroups : undefined,
      createPrimaryGroup: !primaryGroup || undefined,
      expirationDate: formData.expirationDate || undefined,
      // The complete list once the options are known; otherwise left to the
      // server's defaults.
      objectClasses: creationOptions ? [...BASE_USER_CLASSES, ...classes] : undefined,
      sshPublicKeys: withSSH ? parseSSHKeys(sshKeys) : undefined,
      samba: withSamba
        ? Object.fromEntries(Object.entries(samba).filter(([, v]) => v !== ''))
        : undefined,
    }),
    onSuccess: (user) => {
      queryClient.invalidateQueries({ queryKey: ['users'] })
      queryClient.invalidateQueries({ queryKey: ['groups'] })
      toast.success('User created successfully')
      showOutcome({ title: `User ${user.uid} created: still to do`, items: user.warnings ?? [] })
      // To the new entry, not the list: the next step is almost always on it
      // (groups, keys, members), and the list would mean searching for it again.
      router.navigate({ to: '/users/$dn', params: { dn: encodeDN(user.dn) } })
    },
    onError: (error: Error) => {
      toast.error(error.message)
    },
  })

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    createMutation.mutate()
  }

  // Group selections are part of the form, so a half-filled membership list
  // counts as unsaved work like any typed field.
  const isDirty = useCreationFormDirty(
    { ...formData, primaryGroup, selectedGroups, chosenClasses, sshKeys, samba },
    createMutation.isPending || createMutation.isSuccess,
  )

  // What the folded Unix section will write, so leaving it folded is a choice.
  const unixSummary = [
    formData.uidNumber ? `UID ${formData.uidNumber}` : `Next free UID${nextIds ? ` (${nextIds.nextUid})` : ''}`,
    primaryGroup ? `group ${primaryGroup}` : `new group ${formData.uid || 'named after the user'}`,
    formData.homeDirectory || `/home/${formData.uid || 'username'}`,
    formData.loginShell || 'no login shell',
    ...classes.map((name) => USER_CLASS_INFO[name]?.label ?? name),
  ].join(' · ')

  if (!hasPermission('users:write')) {
    return null
  }

  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <UnsavedChangesGuard when={isDirty} />
      <div className="flex items-center gap-4">
        <BackToList to="/users" label="Back to users" />
        <h1 className="text-2xl font-bold">Create New User</h1>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        <Card>
          <CardHeader>
            <CardTitle>Identity</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <FieldRow>
              <div className="space-y-2">
                <Label htmlFor="givenName">First Name *</Label>
                <Input
                  id="givenName"
                  value={formData.givenName}
                  autoFocus
                  onChange={(e) => setFormData({ ...formData, givenName: e.target.value })}
                  required
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="sn">Last Name *</Label>
                <Input
                  id="sn"
                  value={formData.sn}
                  onChange={(e) => setFormData({ ...formData, sn: e.target.value })}
                  required
                />
              </div>
            </FieldRow>
            <FieldRow>
              <div className="space-y-2">
                <Label htmlFor="uid">Username (UID) *</Label>
                <Input
                  id="uid"
                  value={formData.uid}
                  onChange={(e) => setFormData({ ...formData, uid: e.target.value })}
                  required
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="mail">Email</Label>
                <Input
                  id="mail"
                  type="email"
                  value={formData.mail}
                  onChange={(e) => setFormData({ ...formData, mail: e.target.value })}
                />
              </div>
            </FieldRow>
            <div className="border-t pt-4">
              <Disclosure
                title={<span className="text-sm font-medium">Contact and job details</span>}
                summary="Phone, title, department, organization, employee type, description, display name"
              >
                <FieldRow>
                  <div className="space-y-2">
                    <Label htmlFor="telephoneNumber">Phone</Label>
                    <Input
                      id="telephoneNumber"
                      value={formData.telephoneNumber}
                      onChange={(e) => setFormData({ ...formData, telephoneNumber: e.target.value })}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="title">Title</Label>
                    <Input
                      id="title"
                      value={formData.title}
                      onChange={(e) => setFormData({ ...formData, title: e.target.value })}
                    />
                  </div>
                </FieldRow>
                <FieldRow>
                  <div className="space-y-2">
                    <Label htmlFor="departmentNumber">Department</Label>
                    <Input
                      id="departmentNumber"
                      value={formData.departmentNumber}
                      onChange={(e) => setFormData({ ...formData, departmentNumber: e.target.value })}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="o">Organization</Label>
                    <Input
                      id="o"
                      value={formData.o}
                      onChange={(e) => setFormData({ ...formData, o: e.target.value })}
                    />
                  </div>
                </FieldRow>
                <FieldRow>
                  <div className="space-y-2">
                    <Label htmlFor="employeeType">Employee Type</Label>
                    <Input
                      id="employeeType"
                      value={formData.employeeType}
                      onChange={(e) => setFormData({ ...formData, employeeType: e.target.value })}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="description">Description</Label>
                    <Input
                      id="description"
                      value={formData.description}
                      onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                    />
                  </div>
                </FieldRow>
                <FieldRow>
                  <div className="space-y-2">
                    <Label htmlFor="cn">Common Name (CN)</Label>
                    <Input
                      id="cn"
                      value={formData.cn}
                      onChange={(e) => setFormData({ ...formData, cn: e.target.value })}
                      placeholder="Auto-generated if empty"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="displayName">Display Name</Label>
                    <Input
                      id="displayName"
                      value={formData.displayName}
                      onChange={(e) => setFormData({ ...formData, displayName: e.target.value })}
                      placeholder="Auto-generated if empty"
                    />
                  </div>
                </FieldRow>
              </Disclosure>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Access</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="password">Initial password</Label>
              <PasswordInput
                id="password"
                generate
                value={formData.password}
                onValueChange={(password) => setFormData({ ...formData, password })}
                autoComplete="new-password"
                placeholder="Leave empty to set one later"
              />
              <PasswordStrength password={formData.password} userInputs={[formData.uid, formData.givenName, formData.sn, formData.mail]} />
              {!formData.password && (
                <p className="text-xs text-muted-foreground">
                  Without a password the account cannot sign in. You can set one later, or send the
                  user a reset link from their Security tab.
                </p>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="groups" className="flex items-center gap-2">
                <Users className="h-4 w-4" />
                Group Memberships
              </Label>
              {selectedGroups.length > 0 && (
                <div className="flex flex-wrap gap-2 mb-2">
                  {selectedGroups.map(groupCn => (
                    <span
                      key={groupCn}
                      className="inline-flex items-center gap-1 px-2 py-1 bg-primary text-primary-foreground text-sm rounded-md"
                    >
                      {groupCn}
                      <button
                        type="button"
                        onClick={() => setSelectedGroups(selectedGroups.filter(g => g !== groupCn))}
                        aria-label={`Remove ${groupCn}`}
                        // 24px of target around a 12px glyph, pulled into the
                        // chip's padding so the chip keeps its height.
                        className="-my-1 -mr-1.5 rounded p-1.5 hover:bg-primary-foreground/20"
                      >
                        <X className="h-3 w-3" aria-hidden="true" />
                      </button>
                    </span>
                  ))}
                </div>
              )}
              <div className="relative">
                <Input
                  id="groups"
                  placeholder="Search groups to add..."
                  value={groupPicker.input}
                  onChange={(e) => groupPicker.setInput(e.target.value)}
                />
              </div>
              {groupPicker.input && (
                <>
                  <div className="max-h-40 overflow-y-auto border rounded-md bg-background">
                    {availableGroups.length > 0 ? (
                      availableGroups.map((group) => (
                        <button
                          key={group.dn}
                          type="button"
                          onClick={() => {
                            setSelectedGroups([...selectedGroups, group.cn])
                            groupPicker.reset()
                          }}
                          className="w-full flex items-center gap-2 p-2 text-left hover:bg-muted transition-colors"
                        >
                          <Users className="h-4 w-4 text-muted-foreground" />
                          <span className="font-medium">{group.cn}</span>
                        </button>
                      ))
                    ) : (
                      <p className="text-sm text-muted-foreground text-center py-2">
                        {groupPicker.isFetching ? 'Searching...' : 'No matching groups'}
                      </p>
                    )}
                  </div>
                  <PickerOverflow count={groupPicker.overflow} />
                </>
              )}
              <p className="text-xs text-muted-foreground">
                Additional groups the user will be added to after creation.
              </p>
            </div>
            {canExpire && (
              <div className="space-y-2">
                <Label htmlFor="expirationDate" className="flex items-center gap-2">
                  <CalendarClock className="h-4 w-4" />
                  Account Expiration Date
                </Label>
                <DatePicker
                  id="expirationDate"
                  value={formData.expirationDate}
                  onChange={(value) => setFormData({ ...formData, expirationDate: value })}
                  min={new Date().toISOString().split('T')[0]} // Minimum is today
                />
                <p className="text-xs text-muted-foreground">
                  Optional. The directory refuses this account from that date on.
                </p>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Folded: every field here has a default, and the summary says which. */}
        <Card>
          <CardContent className="pt-6">
            <Disclosure
              title={<span className="font-semibold leading-none tracking-tight">Unix account</span>}
              summary={unixSummary}
            >
              <FieldRow>
                <div className="space-y-2">
                  <Label htmlFor="uidNumber">UID Number</Label>
                  <Input
                    id="uidNumber"
                    type="number"
                    value={formData.uidNumber}
                    onChange={(e) => setFormData({ ...formData, uidNumber: e.target.value })}
                    placeholder={nextIds?.nextUid?.toString()}
                    min={nextIds?.minUid}
                  />
                  {/* A placeholder, not a value: the number read when the page loaded may be
                      taken by the time the account is written. */}
                  <p className="text-xs text-muted-foreground">
                    Left empty, the next free number is picked when the account is created.
                    {nextIds && ` Minimum ${nextIds.minUid}.`}
                  </p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="primaryGroup" className="flex items-center gap-2">
                    <Users className="h-4 w-4" />
                    Primary Group
                  </Label>
                  <Select
                    id="primaryGroup"
                    value={primaryGroup}
                    onChange={(e) => setPrimaryGroup(e.target.value)}
                    options={primaryGroupOptions}
                  />
                  <p className="text-xs text-muted-foreground">
                    If left empty, a new group will be created with the user's UID as name.
                  </p>
                  {groupsNotListed > 0 && (
                    <p className="text-xs text-muted-foreground">
                      {groupsNotListed} further {groupsNotListed === 1 ? 'group is' : 'groups are'} not
                      listed here — search for them under Group Memberships instead.
                    </p>
                  )}
                </div>
              </FieldRow>
              <FieldRow>
                <div className="space-y-2">
                  <Label htmlFor="homeDirectory">Home Directory</Label>
                  <Input
                    id="homeDirectory"
                    value={formData.homeDirectory}
                    onChange={(e) => setFormData({ ...formData, homeDirectory: e.target.value })}
                    placeholder={`/home/${formData.uid || 'username'}`}
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="loginShell">Login Shell</Label>
                  <Input
                    id="loginShell"
                    value={formData.loginShell}
                    onChange={(e) => setFormData({ ...formData, loginShell: e.target.value })}
                  />
                </div>
              </FieldRow>
              {creationOptions && creationOptions.classes.length > 0 && (
                <fieldset className="space-y-3 rounded-md border p-4">
                  <legend className="flex items-center gap-2 px-1 text-sm font-medium">
                    <Layers className="h-4 w-4" aria-hidden="true" />
                    Account capabilities
                  </legend>
                  <p className="text-xs text-muted-foreground">
                    Every account is an inetOrgPerson and a posixAccount. These are added on top; any
                    of them can also be added later from the user&apos;s page.
                  </p>
                  {creationOptions.classes.map((option) => {
                    const info = USER_CLASS_INFO[option.name]
                    const id = `class-${option.name}`
                    return (
                      <div key={option.name} className="space-y-2">
                        <div className="flex items-start gap-3">
                          <Checkbox
                            id={id}
                            className="mt-0.5"
                            checked={classes.includes(option.name)}
                            disabled={!option.available}
                            onCheckedChange={(on) => toggleClass(option.name, on)}
                            aria-describedby={`${id}-description`}
                          />
                          <div className="space-y-0.5">
                            <Label htmlFor={id} className={option.available ? undefined : 'text-muted-foreground'}>
                              {info?.label ?? option.name}
                            </Label>
                            <p id={`${id}-description`} className="text-xs text-muted-foreground">
                              {option.available
                                ? info?.description ?? option.name
                                : classUnavailableReason(option.name, option.reason)}
                            </p>
                          </div>
                        </div>

                        {option.name === 'ldapPublicKey' && withSSH && (
                          <div className="ml-7 space-y-2">
                            <Label htmlFor="sshPublicKeys">SSH public keys *</Label>
                            <Textarea
                              id="sshPublicKeys"
                              value={sshKeys}
                              onChange={(e) => setSSHKeys(e.target.value)}
                              placeholder="ssh-ed25519 AAAA… user@host"
                              className="font-mono text-xs"
                              rows={3}
                              required
                            />
                            <p className="text-xs text-muted-foreground">One key per line.</p>
                          </div>
                        )}

                        {option.name === 'sambaSamAccount' && withSamba && creationOptions.sambaDomain && (
                          <div className="ml-7 space-y-3">
                            <div className="space-y-1">
                              <Label>SID</Label>
                              <p className="font-mono text-xs">
                                {sambaSIDPreview(
                                  creationOptions.sambaDomain,
                                  formData.uidNumber ? parseInt(formData.uidNumber) : undefined,
                                )}
                              </p>
                              <p className="text-xs text-muted-foreground">
                                Derived when the account is created, from the domain
                                {creationOptions.sambaDomain.name ? ` ${creationOptions.sambaDomain.name}` : ''}
                                {creationOptions.sambaDomain.source === 'config' ? ' (LDAP_SAMBA_DOMAIN_SID)' : ''}
                                {' '}and the UID number.
                              </p>
                            </div>
                            <FieldRow>
                              <div className="space-y-2">
                                <Label htmlFor="sambaHomeDrive">Home drive</Label>
                                <Input
                                  id="sambaHomeDrive"
                                  value={samba.sambaHomeDrive}
                                  onChange={(e) => setSamba({ ...samba, sambaHomeDrive: e.target.value })}
                                  placeholder="H:"
                                />
                              </div>
                              <div className="space-y-2">
                                <Label htmlFor="sambaHomePath">Home path</Label>
                                <Input
                                  id="sambaHomePath"
                                  value={samba.sambaHomePath}
                                  onChange={(e) => setSamba({ ...samba, sambaHomePath: e.target.value })}
                                  placeholder={`\\\\server\\${formData.uid || 'username'}`}
                                />
                              </div>
                            </FieldRow>
                            <FieldRow>
                              <div className="space-y-2">
                                <Label htmlFor="sambaLogonScript">Logon script</Label>
                                <Input
                                  id="sambaLogonScript"
                                  value={samba.sambaLogonScript}
                                  onChange={(e) => setSamba({ ...samba, sambaLogonScript: e.target.value })}
                                />
                              </div>
                              <div className="space-y-2">
                                <Label htmlFor="sambaProfilePath">Profile path</Label>
                                <Input
                                  id="sambaProfilePath"
                                  value={samba.sambaProfilePath}
                                  onChange={(e) => setSamba({ ...samba, sambaProfilePath: e.target.value })}
                                />
                              </div>
                            </FieldRow>
                          </div>
                        )}
                      </div>
                    )
                  })}
                </fieldset>
              )}
            </Disclosure>
          </CardContent>
        </Card>

        <div className="sticky bottom-4 z-10 flex flex-wrap items-center justify-end gap-2 rounded-lg border bg-background p-3 shadow-lg">
          {formData.uid && (
            <span className="mr-auto hidden text-sm text-muted-foreground sm:inline">Creates {formData.uid}</span>
          )}
          <Button asChild variant="outline">
            <Link to="/users" search={recallListSearch('/users') as never}>
              Cancel
            </Link>
          </Button>
          <Button type="submit" disabled={createMutation.isPending}>
            <Save className="h-4 w-4 mr-1" />
            {createMutation.isPending ? 'Creating...' : 'Create User'}
          </Button>
        </div>
      </form>
    </div>
  )
}
