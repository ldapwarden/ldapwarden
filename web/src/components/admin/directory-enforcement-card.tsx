import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { CheckCircle, Loader2, Play, ShieldAlert, ShieldCheck, ShieldQuestion, XCircle } from 'lucide-react'
import { toast } from 'sonner'
import { api, type PolicySelfTest } from '@/lib/api'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card'
import { Label } from '@/components/ui/label'
import { Button } from '@/components/ui/button'
import { Callout } from '@/components/ui/callout'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'

// What the app knows about whether the directory enforces a password policy, and
// the one way to find out for certain.
//
// The distinction is not academic: ppolicy enforces nothing unless a policy
// applies to the entry, yet pwdAccountLockedTime and pwdEndTime stay writable, so
// an unenforced directory happily reports accounts as locked or expired while
// letting them authenticate. Nothing readable with an ordinary bind identity
// distinguishes the two states, hence "unknown" and hence the self-test.
export function DirectoryEnforcementCard({
  capabilities,
}: {
  capabilities: { scheduledExpirySupported: boolean; policyEnforcement: string } | undefined
}) {
  const queryClient = useQueryClient()
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [result, setResult] = useState<PolicySelfTest | null>(null)

  const selfTest = useMutation({
    mutationFn: api.admin.policySelfTest,
    onSuccess: (res) => {
      setResult(res)
      setConfirmOpen(false)
      // The server now knows something it did not before; the state shown above
      // comes from the config query, so it has to be re-read.
      queryClient.invalidateQueries({ queryKey: ['admin', 'config'] })
      if (res.result === 'enforced') {
        toast.success('The directory enforces the password policy')
      } else if (res.result === 'lock-ignored') {
        toast.warning('The directory ignores account locks')
      } else if (res.result === 'not-enforced') {
        toast.warning('The directory does not enforce any password policy')
      } else {
        toast.warning('The self-test could not reach a conclusion')
      }
      // A probe left behind is reported in the result below, which stays on the
      // page: a toast was gone before anyone had copied the DN to delete.
    },
    onError: (error: Error) => toast.error(error.message),
  })

  const enforcement = capabilities?.policyEnforcement ?? 'unknown'
  const state = {
    enforced: {
      icon: ShieldCheck,
      tone: 'text-success',
      label: 'Enforced',
      blurb: 'A password policy applies. Locking an account and expiring it will be honoured by the directory.',
    },
    'lock-ignored': {
      icon: ShieldAlert,
      tone: 'text-destructive',
      label: 'Locks ignored',
      blurb:
        'A password policy applies and account expiry is honoured, but locked accounts keep authenticating: pwdLockout is off in that policy. Turn on Enable Lockout in the policy, then run the self-test again.',
    },
    'not-enforced': {
      icon: ShieldAlert,
      tone: 'text-destructive',
      label: 'Not enforced',
      blurb:
        'No password policy applies. Locking and account expiry will be written to the directory and ignored — accounts will keep authenticating. Set olcPPolicyDefault on the ppolicy overlay, or a pwdPolicySubentry on each entry.',
    },
    unknown: {
      icon: ShieldQuestion,
      tone: 'text-muted-foreground',
      label: 'Unknown',
      blurb:
        'This bind identity cannot read cn=config, which is normal. Every other signal is identical whether or not a policy applies, so the app will not guess. Run the self-test for a definitive answer.',
    },
  }[enforcement] ?? {
    icon: ShieldQuestion,
    tone: 'text-muted-foreground',
    label: enforcement,
    blurb: '',
  }
  const StateIcon = state.icon

  return (
    // Anchored: the dashboard links here when enforcement is unknown or absent.
    <Card id="directory-enforcement" className="scroll-mt-20">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldCheck className="h-5 w-5" />
          Directory enforcement
        </CardTitle>
        <CardDescription>What the connected directory will actually apply</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="space-y-1.5">
          <Label>Scheduled account expiry</Label>
          <div className="flex items-center gap-2 text-sm">
            {capabilities?.scheduledExpirySupported ? (
              <>
                <CheckCircle className="h-4 w-4 text-success" aria-hidden="true" />
                <span>Supported</span>
              </>
            ) : (
              <>
                <XCircle className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                <span>Unavailable</span>
              </>
            )}
          </div>
          <p className="text-xs text-muted-foreground">
            Whether <code>pwdEndTime</code> exists, i.e. OpenLDAP 2.5 or later with the ppolicy
            overlay loaded. Says nothing about whether it will be enforced.
          </p>
        </div>

        <div className="space-y-1.5">
          <Label>Password policy</Label>
          <div className="flex items-center gap-2 text-sm">
            <StateIcon className={`h-4 w-4 ${state.tone}`} aria-hidden="true" />
            <span>{state.label}</span>
          </div>
          <p className="text-xs text-muted-foreground">{state.blurb}</p>
        </div>

        <div className="pt-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => setConfirmOpen(true)}
            disabled={selfTest.isPending}
          >
            {selfTest.isPending ? (
              <Loader2 className="h-4 w-4 mr-1 animate-spin" />
            ) : (
              <Play className="h-4 w-4 mr-1" />
            )}
            {selfTest.isPending ? 'Testing...' : 'Run self-test'}
          </Button>
        </div>

        {result && (
          <Callout
            variant={
              result.result === 'enforced' ? 'success' : result.result === 'unknown' ? 'warning' : 'error'
            }
          >
            <p className="font-medium">
              {result.result === 'enforced'
                ? 'Enforced: a locked probe account was refused.'
                : result.result === 'lock-ignored'
                  ? 'Locks ignored: a locked probe account authenticated, an expired one was refused.'
                  : result.result === 'not-enforced'
                    ? 'Not enforced: a locked probe account authenticated anyway.'
                    : 'Inconclusive.'}
            </p>
            {result.detail && <p className="mt-1 text-xs">{result.detail}</p>}
            {/* The steps are the evidence — a verdict about security should be
                checkable, not taken on faith. */}
            <ul className="mt-2 space-y-0.5 text-xs font-mono">
              {result.steps.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ul>
          </Callout>
        )}

        {result && !result.cleanedUp && (
          <Callout variant="error">
            <p className="font-medium">The probe entry could not be removed.</p>
            <p className="mt-1 text-xs">
              It is a locked account with a random password, so it grants nothing, but it is
              yours to delete by hand:
            </p>
            <p className="mt-1 text-xs font-mono break-all">{result.probeDn}</p>
          </Callout>
        )}
      </CardContent>

      <ConfirmDialog
        open={confirmOpen}
        onOpenChange={(open) => { if (!open) setConfirmOpen(false) }}
        title="Run the policy self-test?"
        description={
          'This is the only way to know for certain, and it writes to the directory: it creates ' +
          'the entry uid=ldapwarden-policy-selftest in the user OU, gives it a random password, ' +
          'locks it, tries to authenticate as it, and removes it. If the lock is ignored, it also tries ' +
          'an expiry date before removing it. The verdict covers newly created ' +
          'entries in that OU. If an entry with that name already exists, nothing is touched.'
        }
        confirmLabel="Run self-test"
        pendingLabel="Testing..."
        isPending={selfTest.isPending}
        onConfirm={() => selfTest.mutate()}
      />
    </Card>
  )
}
