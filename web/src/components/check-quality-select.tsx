import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'

// What slapd does with each value (slapo-ppolicy, pwdCheckQuality). The hint used
// to describe 1 as "check if module", which is not what it means.
const LEVELS = [
  {
    value: '0',
    label: 'Not checked',
    hint: 'Any password is accepted; the minimum length is not enforced either.',
  },
  {
    value: '1',
    label: 'Checked when possible',
    hint: 'A password sent already hashed cannot be checked, and is accepted.',
  },
  {
    value: '2',
    label: 'Always checked',
    hint: 'A password sent already hashed cannot be checked, and is refused.',
  },
]

export function CheckQualitySelect({
  value,
  onChange,
  disabled,
}: {
  value: number
  onChange: (value: number) => void
  disabled?: boolean
}) {
  return (
    <div className="space-y-2">
      <Label htmlFor="pwdCheckQuality">Quality Check</Label>
      <Select
        id="pwdCheckQuality"
        options={LEVELS}
        value={String(value)}
        onChange={(e) => onChange(Number(e.target.value))}
        disabled={disabled}
      />
      <p className="text-xs text-muted-foreground">{LEVELS.find((l) => l.value === String(value))?.hint}</p>
    </div>
  )
}
