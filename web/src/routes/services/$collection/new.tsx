import { useState } from 'react'
import { createFileRoute, redirect, useRouter } from '@tanstack/react-router'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Bot } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { requireCollection, useCollection } from '@/lib/collections'
import { useCreationFormDirty } from '@/lib/form-sync'
import { requireModule } from '@/lib/use-server-info'
import { encodeDN } from '@/lib/utils'
import { BackToList } from '@/components/back-to-list'
import { UnsavedChangesGuard } from '@/components/unsaved-changes-guard'
import { ValueListInput } from '@/components/value-list-input'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { PasswordInput } from '@/components/ui/password-input'
import { PasswordStrength } from '@/components/ui/password-strength'

export const Route = createFileRoute('/services/$collection/new')({
  beforeLoad: async ({ context, params }) => {
    if (!context.auth.isAuthenticated) {
      throw redirect({ to: '/login' })
    }
    if (!context.auth.hasPermission('users:write')) {
      throw redirect({ to: '/' })
    }
    await requireModule(context.queryClient, 'services')
    await requireCollection(context.queryClient, params.collection, 'services')
  },
  component: NewServicePage,
})

// The same charset the server accepts for an RDN value it builds a DN from.
const UID_PATTERN = /^[a-zA-Z0-9._-]+$/

function NewServicePage() {
  const { collection: key } = Route.useParams()
  const collection = useCollection(key)
  const router = useRouter()
  const queryClient = useQueryClient()

  const [uid, setUid] = useState('')
  const [description, setDescription] = useState('')
  const [hosts, setHosts] = useState<string[]>([])
  const [password, setPassword] = useState('')

  const create = useMutation({
    mutationFn: () => api.services.create(key, { uid, description: description || undefined, host: hosts, password }),
    onSuccess: (service) => {
      queryClient.invalidateQueries({ queryKey: ['services', key] })
      toast.success(`Service account ${service.uid} created`)
      router.navigate({ to: '/services/$collection/$dn', params: { collection: key, dn: encodeDN(service.dn) } })
    },
    onError: (error: Error) => toast.error(error.message),
  })

  const isDirty = useCreationFormDirty({ uid, description, hosts, password }, create.isPending || create.isSuccess)
  const uidValid = UID_PATTERN.test(uid)

  return (
    <div className="space-y-4">
      <UnsavedChangesGuard when={isDirty} />
      <div className="flex items-center gap-4">
        <BackToList to="/services/$collection" params={{ collection: key }} label={`Back to ${collection?.label ?? 'services'}`} />
        <h1 className="text-2xl font-bold">New service account</h1>
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault()
          create.mutate()
        }}
      >
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Bot className="h-5 w-5" aria-hidden="true" />
                Account
              </CardTitle>
              <CardDescription>
                Created as {(collection?.objectClasses ?? ['account', 'simpleSecurityObject']).join(' + ')} under{' '}
                <code className="text-xs">{collection?.base}</code>.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="uid">Username (uid)</Label>
                <Input id="uid" value={uid} onChange={(e) => setUid(e.target.value)} placeholder="svc-backup" autoComplete="off" />
                <p className={`text-xs ${uid && !uidValid ? 'text-destructive' : 'text-muted-foreground'}`}>
                  Letters, digits, dots, dashes and underscores. Shared with people: no account may already hold it. It
                  cannot be changed later.
                </p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="description">Description</Label>
                <Input id="description" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="What uses this account" />
              </div>
              <div className="space-y-2">
                <Label>Hosts</Label>
                <ValueListInput values={hosts} onChange={setHosts} canWrite label="host" placeholder="Add a host" empty="None" />
                <p className="text-xs text-muted-foreground">Where the service runs, for reference. Nothing enforces it.</p>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Password</CardTitle>
              <CardDescription>
                Required: a service account without one cannot be used. The directory hashes it with its own scheme.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-2">
              <Label htmlFor="password">Password</Label>
              <PasswordInput id="password" value={password} onValueChange={setPassword} generate autoComplete="new-password" />
              <PasswordStrength password={password} userInputs={[uid, description]} />
              <p className="text-xs text-muted-foreground">
                A generated password is the right choice here: nobody has to remember it, only the service's
                configuration.
              </p>
            </CardContent>
          </Card>
        </div>

        <div className="mt-4 flex justify-end">
          <Button type="submit" disabled={!uidValid || !password || create.isPending}>
            {create.isPending ? 'Creating...' : 'Create service account'}
          </Button>
        </div>
      </form>
    </div>
  )
}
