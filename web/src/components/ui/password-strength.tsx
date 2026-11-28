import { useDeferredValue, useEffect, useState } from 'react'
import { estimateStrength, type StrengthResult } from '@/lib/password-strength'

const LEVELS = [
  { label: 'Very weak', bar: 'bg-destructive', text: 'text-destructive' },
  { label: 'Weak', bar: 'bg-destructive', text: 'text-destructive' },
  { label: 'Fair', bar: 'bg-warning', text: 'text-warning' },
  { label: 'Strong', bar: 'bg-success', text: 'text-success' },
  { label: 'Very strong', bar: 'bg-success', text: 'text-success' },
] as const

/**
 * A strength meter for a new password, shared by every form that collects one.
 * Renders nothing while the field is empty.
 *
 * Advice, not a rule: the directory enforces only what its password policy says
 * (PasswordRequirements shows that). This estimates how long the password would
 * resist someone guessing it — see lib/password-strength.ts.
 */
export function PasswordStrength({ password, userInputs }: { password: string; userInputs?: (string | undefined)[] }) {
  // Deferred: the estimate runs on every keystroke, and typing must not wait on it.
  const deferred = useDeferredValue(password)
  const [result, setResult] = useState<{ password: string; strength: StrengthResult } | null>(null)
  const inputsKey = (userInputs ?? []).filter(Boolean).join('\u0000')

  useEffect(() => {
    if (!deferred) return
    let cancelled = false
    estimateStrength(deferred, inputsKey ? inputsKey.split('\u0000') : [])
      .then((strength) => {
        if (!cancelled) setResult({ password: deferred, strength })
      })
      .catch(() => {
        // The dictionaries failed to load (offline, a deploy replaced the
        // chunk). No meter is better than a wrong one.
      })
    return () => {
      cancelled = true
    }
  }, [deferred, inputsKey])

  if (!password) return null
  // Until the first estimate arrives, an empty bar rather than the previous
  // password's verdict.
  const strength = result && result.password === deferred ? result.strength : null
  const level = strength ? LEVELS[strength.score] : null
  const advice = strength?.feedback.warning || strength?.feedback.suggestions[0]

  return (
    <div className="space-y-1" aria-live="polite">
      <div className="flex gap-1" aria-hidden="true">
        {[0, 1, 2, 3, 4].map((i) => (
          <div
            key={i}
            className={`h-1 flex-1 rounded ${level && strength && i <= strength.score ? level.bar : 'bg-muted'}`}
          />
        ))}
      </div>
      {level && (
        <p className={`text-xs ${level.text}`}>
          Password strength: {level.label}
          {advice && <span className="text-muted-foreground"> — {advice}</span>}
        </p>
      )}
    </div>
  )
}
