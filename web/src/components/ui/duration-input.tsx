import { useState } from 'react'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { DURATION_UNITS, durationUnit, unitSeconds, type DurationUnit } from '@/lib/duration'

/**
 * A duration held in seconds, entered as a number and a unit: nobody reads
 * 7776000 as 90 days, and a digit too many went unnoticed.
 */
export function DurationInput({
  id,
  label,
  value,
  onChange,
  disabled,
  defaultUnit,
}: {
  id: string
  /** The field's label, to name the unit select after it. */
  label: string
  /** Seconds. */
  value: number
  onChange: (seconds: number) => void
  disabled?: boolean
  /** The unit offered while the value is 0, which fits them all. */
  defaultUnit: DurationUnit
}) {
  // The unit in use, and the value it was used for: once the value comes from
  // elsewhere (Discard, a refetch) it is shown in its own natural unit again.
  const [chosen, setChosen] = useState<{ unit: DurationUnit; value: number } | null>(null)
  const preferred = chosen?.value === value ? chosen.unit : value === 0 ? defaultUnit : undefined
  const unit = durationUnit(value, preferred)
  const size = unitSeconds(unit)

  const change = (count: number, unit: DurationUnit) => {
    const seconds = count * unitSeconds(unit)
    setChosen({ unit, value: seconds })
    onChange(seconds)
  }

  return (
    <div className="flex gap-2">
      <Input
        id={id}
        type="number"
        min="0"
        value={value / size}
        onChange={(e) => change(Math.max(0, parseInt(e.target.value) || 0), unit)}
        disabled={disabled}
      />
      <div className="w-32 shrink-0">
        <Select
          aria-label={`${label} unit`}
          options={DURATION_UNITS.map(({ value, label }) => ({ value, label }))}
          value={unit}
          onChange={(e) => change(value / size, e.target.value as DurationUnit)}
          disabled={disabled}
        />
      </div>
    </div>
  )
}
