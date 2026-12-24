import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { generalizedTimeToLocalInput, localInputToGeneralizedTime } from '@/lib/generalized-time'

/**
 * An LDAP generalized time, picked as a local date and time.
 *
 * A stored value the picker cannot hold exactly (an offset, a fraction, missing
 * minutes) stays editable as text rather than being silently rewritten.
 */
export function GeneralizedTimeInput({
  id,
  value,
  onChange,
  disabled,
}: {
  id: string
  value: string
  onChange: (value: string) => void
  disabled?: boolean
}) {
  const local = value === '' ? '' : generalizedTimeToLocalInput(value)

  return (
    <div className="space-y-2">
      <div className="flex gap-2">
        {local === null ? (
          <Input id={id} value={value} onChange={(e) => onChange(e.target.value)} disabled={disabled} />
        ) : (
          <Input
            id={id}
            type="datetime-local"
            // Seconds only when stored: a step of 60 would make 23:59:59 invalid
            // and block the form.
            step={local.length > 16 ? 1 : 60}
            max="9999-12-31T23:59"
            value={local}
            onChange={(e) => onChange(localInputToGeneralizedTime(e.target.value))}
            disabled={disabled}
          />
        )}
        {value !== '' && !disabled && (
          <Button type="button" variant="outline" onClick={() => onChange('')}>
            Clear
          </Button>
        )}
      </div>
      <p className="text-xs text-muted-foreground">
        {local === null
          ? 'Not in the usual UTC form, so shown as stored (YYYYMMDDHHmmssZ).'
          : value === ''
            ? 'In your local time. Empty means no limit.'
            : `In your local time. Stored in UTC as ${value}.`}
      </p>
    </div>
  )
}
