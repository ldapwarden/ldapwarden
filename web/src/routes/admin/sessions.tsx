import { useState } from 'react'
import { createFileRoute, Link } from '@tanstack/react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { LogOut, MonitorSmartphone } from 'lucide-react'
import { toast } from 'sonner'
import { api, type ActiveSession } from '@/lib/api'
import { encodeDN } from '@/lib/utils'
import { Card, CardContent } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Callout } from '@/components/ui/callout'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { TableEmptyState } from '@/components/ui/empty-state'
import { TableSkeletonRows } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { AdminPageHeader } from '@/components/admin/admin-page-header'

export const Route = createFileRoute('/admin/sessions')({
  component: SessionsPage,
})

function SessionsPage() {
  const queryClient = useQueryClient()
  const [target, setTarget] = useState<ActiveSession | null>(null)

  const { data, isLoading, error } = useQuery({
    queryKey: ['admin', 'sessions'],
    queryFn: ({ signal }) => api.admin.sessions.list(signal),
  })

  const revoke = useMutation({
    mutationFn: (id: string) => api.admin.sessions.revoke(id),
    onSuccess: (res) => {
      toast.success(`Signed ${res.revoked} out`)
      setTarget(null)
      queryClient.invalidateQueries({ queryKey: ['admin', 'sessions'] })
    },
  })

  const sessions = data?.data ?? []

  return (
    <div className="space-y-6">
      <AdminPageHeader
        title="Sessions"
        description="Everyone signed in right now. Locking, deleting or demoting an account already ends its sessions; this is for the cases those do not cover — a cookie left on a shared machine."
      />

      {error ? (
        <Callout variant="error">Could not list the sessions: {error.message}</Callout>
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Account</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Method</TableHead>
                  <TableHead>Signed in</TableHead>
                  <TableHead>Expires</TableHead>
                  <TableHead className="w-0" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {isLoading ? (
                  <TableSkeletonRows columns={6} rows={3} />
                ) : sessions.length === 0 ? (
                  <TableEmptyState colSpan={6} icon={MonitorSmartphone} title="No active sessions" />
                ) : (
                  sessions.map((session) => (
                    <TableRow key={session.id}>
                      <TableCell>
                        <Link to="/users/$dn" params={{ dn: encodeDN(session.userDn) }} className="font-medium hover:underline">
                          {session.userUid || session.userDn}
                        </Link>
                        {session.displayName && (
                          <span className="ml-2 text-sm text-muted-foreground">{session.displayName}</span>
                        )}
                        {session.current && (
                          <Badge variant="secondary" className="ml-2">
                            You
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="capitalize">{session.roleName}</TableCell>
                      <TableCell className="text-sm">{session.authMethod === 'oidc' ? 'Single sign-on' : 'Password'}</TableCell>
                      <TableCell className="whitespace-nowrap text-sm">{new Date(session.createdAt).toLocaleString()}</TableCell>
                      <TableCell className="whitespace-nowrap text-sm">{new Date(session.expiresAt).toLocaleString()}</TableCell>
                      <TableCell>
                        {!session.current && (
                          <Button variant="ghost" size="sm" onClick={() => setTarget(session)}>
                            <LogOut className="h-4 w-4 mr-1" aria-hidden="true" />
                            Sign out
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      <ConfirmDialog
        open={target !== null}
        onOpenChange={(open) => {
          if (!open) {
            setTarget(null)
            revoke.reset()
          }
        }}
        title={`Sign ${target?.userUid ?? 'this account'} out?`}
        description="That browser loses its session at its next request. The account itself is untouched: its owner can sign in again."
        confirmLabel="Sign out"
        pendingLabel="Signing out..."
        isPending={revoke.isPending}
        error={revoke.error?.message}
        onConfirm={() => target && revoke.mutate(target.id)}
      />
    </div>
  )
}
