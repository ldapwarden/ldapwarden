import { useId, useState } from 'react'
import { Plus } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { MultiValueField } from '@/components/ui/multi-value-field'

/**
 * A multi-valued attribute as removable chips and a field to add one: the
 * hosts of a service account, the aliases and addresses of a host.
 */
export function ValueListInput({
  values,
  onChange,
  canWrite,
  label,
  placeholder,
  empty,
  validate,
}: {
  values: string[]
  onChange: (values: string[]) => void
  canWrite: boolean
  /** Singular, lower case: "host", "alias", "IP address". */
  label: string
  placeholder?: string
  empty?: string
  /** An error message for a value that must not be added, or null. */
  validate?: (value: string) => string | null
}) {
  const [draft, setDraft] = useState('')
  const [error, setError] = useState<string | null>(null)
  const inputId = useId()

  const add = () => {
    const value = draft.trim()
    if (!value) return
    const problem = validate?.(value) ?? null
    if (problem) {
      setError(problem)
      return
    }
    if (!values.some((v) => v.toLowerCase() === value.toLowerCase())) onChange([...values, value])
    setDraft('')
    setError(null)
  }

  return (
    <div className="space-y-2">
      <MultiValueField
        values={values}
        onRemove={(value) => onChange(values.filter((v) => v !== value))}
        canWrite={canWrite}
        label={label}
        empty={empty}
      />
      {canWrite && (
        <div className="space-y-1">
          <div className="flex gap-2">
            <Input
              id={inputId}
              aria-label={`Add ${label}`}
              value={draft}
              placeholder={placeholder}
              aria-invalid={error ? true : undefined}
              onChange={(e) => {
                setDraft(e.target.value)
                setError(null)
              }}
              onKeyDown={(e) => {
                if (e.key !== 'Enter') return
                e.preventDefault()
                add()
              }}
            />
            <Button type="button" variant="outline" onClick={add}>
              <Plus className="h-4 w-4 mr-1" />
              Add
            </Button>
          </div>
          {error && <p className="text-xs text-destructive">{error}</p>}
        </div>
      )}
    </div>
  )
}
