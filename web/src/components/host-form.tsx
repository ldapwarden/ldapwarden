import type { HostInput } from '@/lib/api'
import { validateIP } from '@/lib/host'
import { ValueListInput } from '@/components/value-list-input'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

/** The fields a host's create and detail pages share; the name is the caller's. */
export function HostFields({
  form,
  onChange,
  canWrite,
  requiresIP,
}: {
  form: HostInput
  onChange: (form: HostInput) => void
  canWrite: boolean
  /** ipHost makes ipHostNumber mandatory. */
  requiresIP: boolean
}) {
  return (
    <>
      <div className="space-y-2">
        <Label>Aliases</Label>
        <ValueListInput
          values={form.aliases}
          onChange={(aliases) => onChange({ ...form, aliases })}
          canWrite={canWrite}
          label="alias"
          placeholder="Add an alias"
          empty="None"
        />
        <p className="text-xs text-muted-foreground">
          Other names for the machine (more cn values). A sudo rule or netgroup naming an alias matches it too.
        </p>
      </div>
      <div className="space-y-2">
        <Label>IP addresses{requiresIP && ' (at least one)'}</Label>
        <ValueListInput
          values={form.ipHostNumber}
          onChange={(ipHostNumber) => onChange({ ...form, ipHostNumber })}
          canWrite={canWrite}
          label="IP address"
          placeholder="Add an address, e.g. 192.0.2.10"
          empty="None"
          validate={validateIP}
        />
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="space-y-2">
          <Label htmlFor="host-l">Location</Label>
          <Input id="host-l" value={form.l} onChange={(e) => onChange({ ...form, l: e.target.value })} disabled={!canWrite} />
        </div>
        <div className="space-y-2">
          <Label htmlFor="host-description">Description</Label>
          <Input
            id="host-description"
            value={form.description}
            onChange={(e) => onChange({ ...form, description: e.target.value })}
            disabled={!canWrite}
          />
        </div>
      </div>
    </>
  )
}
