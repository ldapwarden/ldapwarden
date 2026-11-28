import { useId } from 'react'
import type { ConfigValue } from '@/lib/api'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

const CONFIG_SOURCE_LABELS: Record<ConfigValue['source'], string> = {
  env: 'Environment',
  file: 'Secret file',
  default: 'Default',
}

export function ConfigField({ label, config, description }: { label: string; config: ConfigValue; description?: string }) {
  const displayValue = Array.isArray(config.value) ? config.value.join(', ') : String(config.value)
  const id = useId()
  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Label htmlFor={id} className="text-sm font-medium">{label}</Label>
        <span className={`text-xs px-2 py-0.5 rounded-full ${
          config.source === 'default'
            ? 'bg-muted text-muted-foreground'
            : 'bg-success/15 text-success'
        }`}>
          {CONFIG_SOURCE_LABELS[config.source]}
        </span>
      </div>
      {/* Read-only rather than disabled: a disabled field cannot be focused,
          selected or copied, and a config value is mostly there to be copied. */}
      <Input
        id={id}
        value={displayValue}
        readOnly
        className="font-mono text-sm bg-muted"
      />
      <div className="flex flex-wrap items-center justify-between gap-x-2 text-xs text-muted-foreground">
        {description && <span>{description}</span>}
        {config.envVar && <code className="break-all bg-muted px-1 py-0.5 rounded">{config.envVar}</code>}
      </div>
    </div>
  )
}
