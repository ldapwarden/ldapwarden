import { useState } from 'react'
import { createFileRoute, redirect, useRouter } from '@tanstack/react-router'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Server } from 'lucide-react'
import { toast } from 'sonner'
import { api, type HostInput } from '@/lib/api'
import { requireCollection, useCollection } from '@/lib/collections'
import { useCreationFormDirty } from '@/lib/form-sync'
import { HOST_NAME_PATTERN } from '@/lib/host'
import { requireModule } from '@/lib/use-server-info'
import { encodeDN } from '@/lib/utils'
import { BackToList } from '@/components/back-to-list'
import { HostFields } from '@/components/host-form'
import { UnsavedChangesGuard } from '@/components/unsaved-changes-guard'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

export const Route = createFileRoute('/hosts/$collection/new')({
  beforeLoad: async ({ context, params }) => {
    if (!context.auth.isAuthenticated) {
      throw redirect({ to: '/login' })
    }
    if (!context.auth.hasPermission('groups:write')) {
      throw redirect({ to: '/' })
    }
    await requireModule(context.queryClient, 'hosts')
    await requireCollection(context.queryClient, params.collection, 'hosts')
  },
  component: NewHostPage,
})

function NewHostPage() {
  const { collection: key } = Route.useParams()
  const collection = useCollection(key)
  const router = useRouter()
  const queryClient = useQueryClient()
  const requiresIP = (collection?.objectClasses ?? ['ipHost']).some((c) => c.toLowerCase() === 'iphost')

  const [cn, setCN] = useState('')
  const [form, setForm] = useState<HostInput>({ aliases: [], ipHostNumber: [], description: '', l: '' })

  const create = useMutation({
    mutationFn: () => api.hosts.create(key, { ...form, cn }),
    onSuccess: (host) => {
      queryClient.invalidateQueries({ queryKey: ['hosts', key] })
      toast.success(`Host ${host.cn} created`)
      router.navigate({ to: '/hosts/$collection/$dn', params: { collection: key, dn: encodeDN(host.dn) } })
    },
    onError: (error: Error) => toast.error(error.message),
  })
  const isDirty = useCreationFormDirty({ cn, form }, create.isPending || create.isSuccess)
  const valid = HOST_NAME_PATTERN.test(cn) && (!requiresIP || form.ipHostNumber.length > 0)

  return (
    <div className="space-y-4">
      <UnsavedChangesGuard when={isDirty} />
      <div className="flex items-center gap-4">
        <BackToList to="/hosts/$collection" params={{ collection: key }} label={`Back to ${collection?.label ?? 'hosts'}`} />
        <h1 className="text-2xl font-bold">New host</h1>
      </div>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          create.mutate()
        }}
      >
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Server className="h-5 w-5" aria-hidden="true" />
              Host
            </CardTitle>
            <CardDescription>
              Created as {(collection?.objectClasses ?? ['device', 'ipHost']).join(' + ')} under{' '}
              <code className="text-xs">{collection?.base}</code>.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="cn">Name</Label>
              <Input id="cn" value={cn} onChange={(e) => setCN(e.target.value)} placeholder="web03" autoComplete="off" />
              <p className="text-xs text-muted-foreground">
                The name sudoHost and netgroup triples use. It cannot be changed later: nothing would follow the
                rename to them.
              </p>
            </div>
            <HostFields form={form} onChange={setForm} canWrite requiresIP={requiresIP} />
          </CardContent>
        </Card>
        <div className="mt-4 flex justify-end">
          <Button type="submit" disabled={!valid || create.isPending}>
            {create.isPending ? 'Creating...' : 'Create host'}
          </Button>
        </div>
      </form>
    </div>
  )
}
