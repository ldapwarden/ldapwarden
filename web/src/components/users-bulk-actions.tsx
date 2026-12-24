import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { runBulk, bulkSummary, warningsOf } from '@/lib/bulk'
import { BulkResultDialog, type BulkOutcome, type BulkWarning } from '@/components/bulk-result-dialog'
import { BulkActionBar } from '@/components/bulk-action-bar'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { DatePicker } from '@/components/ui/date-picker'
import { Label } from '@/components/ui/label'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { PickerOverflow } from '@/components/ui/picker-overflow'
import { usePickerSearch } from '@/lib/use-picker-search'
import { Lock, Unlock, Trash2, UserPlus, UserMinus, CalendarClock } from 'lucide-react'

export interface BulkUser {
  dn: string
  uid: string
  cn: string
  displayName?: string
}

interface GroupOption {
  dn: string
  cn: string
}

/**
 * Selection toolbar + dialogs for bulk actions on the users list. Each action
 * loops the existing per-item API endpoints via runBulk (bounded concurrency),
 * reporting a summary toast. On completion it invalidates the affected queries
 * and clears the selection via onDone.
 */
export function UsersBulkActions({
  selected,
  onClear,
  canDelete,
}: {
  selected: BulkUser[]
  onClear: () => void
  /**
   * users:delete, which DELETE /api/users/:dn requires. The bar itself is shown
   * on users:write for lock, groups and expiry; without this, a role holding
   * write but not delete was offered a Delete that failed on every row.
   */
  canDelete: boolean
}) {
  const queryClient = useQueryClient()
  const [running, setRunning] = useState(false)
  // How far a run has got, so the toolbar can say so rather than just greying
  // its buttons out for the length of N requests.
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null)
  const [deleteOpen, setDeleteOpen] = useState(false)
  // Locking a page of accounts turns them away from every service the directory
  // backs, and "Unlock" is not an undo: the pwdFailureTime evidence ppolicy
  // pruned does not come back. So both ask first, as delete already did.
  const [lockMode, setLockMode] = useState<'lock' | 'unlock' | null>(null)
  const [groupMode, setGroupMode] = useState<'add' | 'remove' | null>(null)
  const [expirationOpen, setExpirationOpen] = useState(false)
  // Set when a run had failures or left something behind, so they can be listed
  // rather than summarised.
  const [outcome, setOutcome] = useState<BulkOutcome<BulkUser> | null>(null)

  const invalidateUsers = () => queryClient.invalidateQueries({ queryKey: ['users'] })
  const invalidateGroups = () => queryClient.invalidateQueries({ queryKey: ['groups'] })
  const invalidateSudo = () => queryClient.invalidateQueries({ queryKey: ['sudo-roles'] })

  // Run a bulk action, report it, refresh and clear the selection. Warnings a
  // worker's endpoint answers with (delete strips the uid from groups and sudo
  // roles, and says what it could not reach) are collected per user and listed
  // in the result dialog: a bulk run is exactly where a silent leftover would go
  // unnoticed, and a toast is gone before anyone has read it.
  async function run(
    verb: string,
    worker: (u: BulkUser) => Promise<unknown>,
    opts: { touchesGroups?: boolean; touchesSudo?: boolean } = {},
  ) {
    setRunning(true)
    setProgress({ done: 0, total: selected.length })
    try {
      const warned: BulkWarning<BulkUser>[] = []
      const result = await runBulk(selected, async (u) => {
        const warnings = warningsOf(await worker(u))
        if (warnings.length > 0) warned.push({ item: u, warnings })
      }, {
        onProgress: (done, total) => setProgress({ done, total }),
      })
      invalidateUsers()
      if (opts.touchesGroups) invalidateGroups()
      if (opts.touchesSudo) invalidateSudo()
      const summary = bulkSummary(verb, 'user', result)
      // The toast reports the shape; the dialog says which items failed and why,
      // and what the ones that went through left behind.
      if (result.failed.length === 0) {
        toast.success(summary)
      } else {
        toast.error(summary)
      }
      if (result.failed.length > 0 || warned.length > 0) {
        setOutcome({ verb, noun: 'user', succeeded: result.succeeded, failed: result.failed, warned })
      }
      onClear()
    } finally {
      setRunning(false)
      setProgress(null)
    }
  }

  return (
    <>
      <BulkResultDialog
        outcome={outcome}
        label={(user) => `${user.displayName || user.cn} (${user.uid})`}
        onClose={() => setOutcome(null)}
      />
      <BulkActionBar count={selected.length} onClear={onClear} progress={progress}>
        <Button variant="outline" size="sm" disabled={running} onClick={() => setLockMode('lock')}>
          <Lock className="h-4 w-4 mr-1" />
          Lock
        </Button>
        <Button variant="outline" size="sm" disabled={running} onClick={() => setLockMode('unlock')}>
          <Unlock className="h-4 w-4 mr-1" />
          Unlock
        </Button>
        <Button variant="outline" size="sm" disabled={running} onClick={() => setGroupMode('add')}>
          <UserPlus className="h-4 w-4 mr-1" />
          Add to group
        </Button>
        <Button variant="outline" size="sm" disabled={running} onClick={() => setGroupMode('remove')}>
          <UserMinus className="h-4 w-4 mr-1" />
          Remove from group
        </Button>
        <Button variant="outline" size="sm" disabled={running} onClick={() => setExpirationOpen(true)}>
          <CalendarClock className="h-4 w-4 mr-1" />
          Set expiration
        </Button>
        {canDelete && (
          <Button variant="destructive" size="sm" disabled={running} onClick={() => setDeleteOpen(true)}>
            <Trash2 className="h-4 w-4 mr-1" />
            Delete
          </Button>
        )}
      </BulkActionBar>

      <ConfirmDialog
        open={lockMode !== null}
        onOpenChange={(open) => { if (!open) setLockMode(null) }}
        title={lockMode === 'unlock' ? 'Unlock users' : 'Lock users'}
        description={
          lockMode === 'unlock'
            ? `Unlock ${selected.length} selected user${selected.length === 1 ? '' : 's'}? Any lockout the password policy applied after failed sign-ins is cleared too, along with the record of those attempts.`
            : `Lock ${selected.length} selected user${selected.length === 1 ? '' : 's'}? They will be refused by every service that authenticates against this directory until someone unlocks them.`
        }
        confirmLabel={`${lockMode === 'unlock' ? 'Unlock' : 'Lock'} ${selected.length}`}
        pendingLabel={lockMode === 'unlock' ? 'Unlocking...' : 'Locking...'}
        confirmVariant={lockMode === 'unlock' ? 'default' : 'destructive'}
        isPending={running}
        onConfirm={async () => {
          const mode = lockMode
          if (mode === 'unlock') {
            await run('Unlocked', (u) => api.users.unlock(u.dn))
          } else {
            await run('Locked', (u) => api.users.lock(u.dn))
          }
          setLockMode(null)
        }}
      />

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={(open) => { if (!open) setDeleteOpen(false) }}
        title="Delete users"
        description={`Delete ${selected.length} selected user${selected.length === 1 ? '' : 's'}? This permanently removes them from the directory and cannot be undone.`}
        confirmLabel={`Delete ${selected.length}`}
        pendingLabel="Deleting..."
        isPending={running}
        onConfirm={async () => {
          // Each delete also strips the uid from groups and sudo roles; what it
          // could not reach comes back as warnings, which run() lists.
          await run('Deleted', (u) => api.users.delete(u.dn), { touchesGroups: true, touchesSudo: true })
          setDeleteOpen(false)
        }}
      />

      <GroupPickerDialog
        mode={groupMode}
        count={selected.length}
        running={running}
        onClose={() => setGroupMode(null)}
        onConfirm={async (group) => {
          const verb = groupMode === 'add' ? 'Added to group' : 'Removed from group'
          const worker =
            groupMode === 'add'
              ? (u: BulkUser) => api.groups.addMember(group.dn, u.uid)
              : (u: BulkUser) => api.groups.removeMember(group.dn, u.uid)
          await run(verb, worker, { touchesGroups: true })
          setGroupMode(null)
        }}
      />

      <ExpirationDialog
        open={expirationOpen}
        count={selected.length}
        running={running}
        onClose={() => setExpirationOpen(false)}
        onConfirm={async (date) => {
          const verb = date ? 'Set expiration for' : 'Cleared expiration for'
          await run(verb, (u) => api.users.setExpiration(u.dn, date || null))
          setExpirationOpen(false)
        }}
      />
    </>
  )
}

function GroupPickerDialog({
  mode,
  count,
  running,
  onClose,
  onConfirm,
}: {
  mode: 'add' | 'remove' | null
  count: number
  running: boolean
  onClose: () => void
  onConfirm: (group: GroupOption) => void
}) {
  // The chosen group is held whole rather than by DN: the candidate list is one
  // search's worth, so a later keystroke can drop the choice out of it, and the
  // confirm button must not go dead because of that.
  const [selected, setSelected] = useState<GroupOption | null>(null)
  const picker = usePickerSearch(['groups', 'picker', 'bulk'], api.groups.list, {
    sort: 'cn',
    enabled: mode !== null,
  })

  return (
    <Dialog
      open={mode !== null}
      onOpenChange={(open) => {
        if (!open) {
          picker.reset()
          setSelected(null)
          onClose()
        }
      }}
    >
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{mode === 'remove' ? 'Remove from group' : 'Add to group'}</DialogTitle>
          <DialogDescription>
            {mode === 'remove'
              ? `Remove the ${count} selected user${count === 1 ? '' : 's'} from a group.`
              : `Add the ${count} selected user${count === 1 ? '' : 's'} to a group.`}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <Input
            aria-label="Search groups"
            placeholder="Search groups..."
            value={picker.input}
            onChange={(e) => picker.setInput(e.target.value)}
          />
          <div className="max-h-64 overflow-y-auto space-y-1">
            {picker.items.length > 0 ? (
              picker.items.map((group) => {
                const isSelected = group.dn === selected?.dn
                return (
                  <button
                    key={group.dn}
                    type="button"
                    // The highlight is colour alone; this says it to a screen reader.
                    aria-pressed={isSelected}
                    onClick={() => setSelected({ dn: group.dn, cn: group.cn })}
                    className={`w-full flex items-center gap-3 p-2 rounded-md text-left transition-colors ${
                      isSelected ? 'bg-primary text-primary-foreground' : 'hover:bg-muted'
                    }`}
                  >
                    <span className="font-medium">{group.cn}</span>
                  </button>
                )
              })
            ) : (
              <p className="text-sm text-muted-foreground text-center py-4">
                {picker.isFetching ? 'Searching...' : 'No groups found'}
              </p>
            )}
          </div>
          <PickerOverflow count={picker.overflow} />
          {selected && !picker.items.some((g) => g.dn === selected.dn) && (
            <p className="text-xs text-muted-foreground">
              Selected: <span className="font-medium">{selected.cn}</span>
            </p>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant={mode === 'remove' ? 'destructive' : 'default'}
            disabled={!selected || running}
            onClick={() => selected && onConfirm(selected)}
          >
            {running ? 'Working...' : mode === 'remove' ? 'Remove' : 'Add'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function ExpirationDialog({
  open,
  count,
  running,
  onClose,
  onConfirm,
}: {
  open: boolean
  count: number
  running: boolean
  onClose: () => void
  onConfirm: (date: string) => void
}) {
  const [date, setDate] = useState('')

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) {
          setDate('')
          onClose()
        }
      }}
    >
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>Set expiration</DialogTitle>
          <DialogDescription>
            Set the account expiration date for the {count} selected user{count === 1 ? '' : 's'}. Leave
            empty to clear any existing expiration.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-2">
          <Label htmlFor="bulk-expiration">Expiration date</Label>
          {/* DatePicker, like every other date in the app: it carries the
              calendar affordance and the `min` the per-user form already had, so
              a bulk edit can no longer set a date that a single edit refuses. */}
          <DatePicker
            id="bulk-expiration"
            value={date}
            onChange={setDate}
            min={new Date().toISOString().split('T')[0]}
          />
          <p className="text-xs text-muted-foreground">
            The accounts stop working at the end of this day, UTC.
          </p>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={running} onClick={() => onConfirm(date)}>
            {running ? 'Working...' : date ? 'Set expiration' : 'Clear expiration'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
