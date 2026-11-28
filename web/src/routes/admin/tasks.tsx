import { createFileRoute } from '@tanstack/react-router'
import { useMutation, useQuery } from '@tanstack/react-query'
import { AlertTriangle, CalendarClock, CheckCircle, History, KeyRound, Loader2, Lock, Play, Users, XCircle } from 'lucide-react'
import { toast } from 'sonner'
import { api, type TriggerTaskResponse } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { showOutcome } from '@/lib/outcome'
import { taskCheckedLabel, taskLabel, taskNotifiedLabel } from '@/lib/scheduled-tasks'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { AdminPageHeader } from '@/components/admin/admin-page-header'

export const Route = createFileRoute('/admin/tasks')({
  component: TasksPage,
})

function TasksPage() {
  const { hasPermission } = useAuth()

  const { data: scheduledTasksConfig } = useQuery({
    queryKey: ['admin', 'scheduled-tasks', 'config'],
    queryFn: ({ signal }) => api.admin.scheduledTasks.getConfig(signal),
    enabled: hasPermission('settings:read'),
  })

  const { data: taskRuns, refetch: refetchTaskRuns } = useQuery({
    queryKey: ['admin', 'scheduled-tasks', 'runs'],
    queryFn: ({ signal }) => api.admin.scheduledTasks.getRuns(undefined, signal),
    enabled: hasPermission('settings:read'),
  })

  // Missed runs leave nothing in the history, so they are only visible by
  // comparing the schedule with it — which the server does.
  const { data: health } = useQuery({
    queryKey: ['admin', 'scheduled-tasks', 'health'],
    queryFn: ({ signal }) => api.admin.scheduledTasks.getHealth(signal),
    enabled: hasPermission('settings:read'),
  })
  const overdue = health?.data.filter((task) => task.overdue) ?? []

  // All three toasts read their wording from the same table as the run list, so
  // a task can never be described one way when triggered and another when
  // listed. Each counts something different: "users checked" would misdescribe
  // the lockout scan, which only reads the accounts already locked.
  const reportRun = (taskName: string) => (result: TriggerTaskResponse) => {
    refetchTaskRuns()
    toast.success(
      `${taskLabel(taskName)} completed: ${taskCheckedLabel(taskName, result.usersChecked)}, ` +
        taskNotifiedLabel(result.notificationsSent),
    )
    showOutcome({
      title: `${taskLabel(taskName)} completed with errors`,
      description: 'The run finished, but these steps failed. The accounts they concern were not handled.',
      items: result.errors ?? [],
      tone: 'error',
    })
  }

  const triggerUsersMutation = useMutation({
    mutationFn: api.admin.scheduledTasks.triggerUsersExpiration,
    onSuccess: reportRun('users_expiration'),
    onError: (error: Error) => toast.error(error.message),
  })

  const triggerPasswordsMutation = useMutation({
    mutationFn: api.admin.scheduledTasks.triggerPasswordsExpiration,
    onSuccess: reportRun('passwords_expiration'),
    onError: (error: Error) => toast.error(error.message),
  })

  const triggerLockoutScanMutation = useMutation({
    mutationFn: api.admin.scheduledTasks.triggerLockoutScan,
    onSuccess: reportRun('lockouts_scan'),
    onError: (error: Error) => toast.error(error.message),
  })

  return (
    <div className="space-y-6">
      <AdminPageHeader title="Scheduled tasks" description="Expiration notifications and lockout detection" />

      {overdue.length > 0 && (
        <div className="rounded-lg border border-warning/40 bg-warning/10 p-4 text-sm text-warning">
          <p className="flex items-center gap-2 font-medium">
            <AlertTriangle className="h-4 w-4" aria-hidden="true" />
            {overdue.length === 1 ? 'A scheduled run was missed' : `${overdue.length} scheduled runs were missed`}
          </p>
          <ul className="mt-1 list-disc pl-6">
            {overdue.map((task) => (
              <li key={task.taskName}>
                {taskLabel(task.taskName)}
                {task.expectedAt && <> — expected at {new Date(task.expectedAt).toLocaleString()}</>}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="grid gap-6">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <CalendarClock className="h-5 w-5" />
              Scheduled Tasks
            </CardTitle>
            <CardDescription>Expiration notifications and lockout detection</CardDescription>
          </CardHeader>
          <CardContent className="space-y-6">
            <div className="grid gap-4 md:grid-cols-2">
              {/* Users Expiration Task */}
              <div className="border rounded-lg p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Users className="h-4 w-4 text-muted-foreground" />
                    <span className="font-medium">{taskLabel('users_expiration')}</span>
                  </div>
                  <Badge variant={scheduledTasksConfig?.usersExpiration.value ? 'default' : 'secondary'}>
                    {scheduledTasksConfig?.usersExpiration.value || 'Disabled'}
                  </Badge>
                </div>
                <p className="text-sm text-muted-foreground">
                  Notifies admins when user accounts are about to expire
                </p>
                <Button
                  size="sm"
                  onClick={() => triggerUsersMutation.mutate()}
                  disabled={triggerUsersMutation.isPending || !scheduledTasksConfig?.usersExpiration.value}
                >
                  {triggerUsersMutation.isPending ? (
                    <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                  ) : (
                    <Play className="h-4 w-4 mr-2" />
                  )}
                  Run Now
                </Button>
              </div>

              {/* Passwords Expiration Task */}
              <div className="border rounded-lg p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <KeyRound className="h-4 w-4 text-muted-foreground" />
                    <span className="font-medium">{taskLabel('passwords_expiration')}</span>
                  </div>
                  <Badge variant={scheduledTasksConfig?.passwordsExpiration.value ? 'default' : 'secondary'}>
                    {scheduledTasksConfig?.passwordsExpiration.value || 'Disabled'}
                  </Badge>
                </div>
                <p className="text-sm text-muted-foreground">
                  Notifies users when their passwords are about to expire
                </p>
                <Button
                  size="sm"
                  onClick={() => triggerPasswordsMutation.mutate()}
                  disabled={triggerPasswordsMutation.isPending || !scheduledTasksConfig?.passwordsExpiration.value}
                >
                  {triggerPasswordsMutation.isPending ? (
                    <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                  ) : (
                    <Play className="h-4 w-4 mr-2" />
                  )}
                  Run Now
                </Button>
              </div>

              {/* Lockout Scan */}
              <div className="border rounded-lg p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Lock className="h-4 w-4 text-muted-foreground" />
                    <span className="font-medium">{taskLabel('lockouts_scan')}</span>
                  </div>
                  <Badge variant={scheduledTasksConfig?.lockoutScan.value ? 'default' : 'secondary'}>
                    {scheduledTasksConfig?.lockoutScan.value || 'Disabled'}
                  </Badge>
                </div>
                <p className="text-sm text-muted-foreground">
                  Reports accounts the directory locked by itself after failed sign-ins. Runs
                  frequently on purpose: the directory erases the failed-attempt timestamps at the
                  account's next sign-in.
                </p>
                <Button
                  size="sm"
                  onClick={() => triggerLockoutScanMutation.mutate()}
                  disabled={triggerLockoutScanMutation.isPending || !scheduledTasksConfig?.lockoutScan.value}
                >
                  {triggerLockoutScanMutation.isPending ? (
                    <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                  ) : (
                    <Play className="h-4 w-4 mr-2" />
                  )}
                  Run Now
                </Button>
              </div>
            </div>

            {/* Recent Task Runs */}
            <div>
              <h4 className="text-sm font-medium mb-3 flex items-center gap-2">
                <History className="h-4 w-4" />
                Recent Runs
              </h4>
              <div className="space-y-2">
                {taskRuns?.data.slice(0, 5).map((run) => (
                  <div key={run.id} className="flex flex-wrap items-center justify-between gap-2 text-sm border rounded p-2">
                    <div className="flex items-center gap-2">
                      {run.status === 'completed' ? (
                        <CheckCircle className="h-4 w-4 text-success" />
                      ) : run.status === 'failed' ? (
                        <XCircle className="h-4 w-4 text-destructive" />
                      ) : (
                        <Loader2 className="h-4 w-4 animate-spin" />
                      )}
                      <span>{taskLabel(run.taskName)}</span>
                      <Badge variant="outline" className="text-xs">{run.triggeredBy}</Badge>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-4 text-muted-foreground">
                      <span>{taskCheckedLabel(run.taskName, run.usersChecked)}</span>
                      <span>{taskNotifiedLabel(run.notificationsSent)}</span>
                      <span>{new Date(run.startedAt).toLocaleString()}</span>
                    </div>
                  </div>
                ))}
                {(!taskRuns || taskRuns.data.length === 0) && (
                  <p className="text-sm text-muted-foreground text-center py-4">No task runs yet</p>
                )}
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
