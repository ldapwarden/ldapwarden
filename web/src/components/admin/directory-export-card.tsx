import { useId, useState } from 'react'
import { Download } from 'lucide-react'
import { api, type ExportScope } from '@/lib/api'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card'
import { Label } from '@/components/ui/label'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import { Callout } from '@/components/ui/callout'
import { Checkbox } from '@/components/ui/checkbox'
import { Select } from '@/components/ui/select'

const EXPORT_SCOPE_OPTIONS: { value: ExportScope; label: string }[] = [
  { value: 'sub', label: 'The entry and everything under it' },
  { value: 'one', label: 'The entries directly under it' },
  { value: 'base', label: 'The entry alone' },
]

// LDIF download of the directory, for a backup before an operation that touches
// many entries. A plain link: the server streams the file and records the export
// in the audit log before sending anything.
export function DirectoryExportCard({ defaultBase }: { defaultBase: string }) {
  const [base, setBase] = useState(defaultBase)
  const [scope, setScope] = useState<ExportScope>('sub')
  const [operational, setOperational] = useState(false)
  const baseId = useId()
  const scopeId = useId()
  const operationalId = useId()
  const trimmedBase = base.trim()

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Download className="h-5 w-5" />
          Directory export
        </CardTitle>
        <CardDescription>
          Downloads entries as LDIF, ready to replay with <code>ldapadd</code>: parents before children, binary
          values such as photos base64-encoded, and each account's lock, expiry and password policy kept.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor={baseId}>Base DN</Label>
            <Input
              id={baseId}
              value={base}
              onChange={(e) => setBase(e.target.value)}
              className="font-mono text-sm"
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={scopeId}>Scope</Label>
            <Select
              id={scopeId}
              value={scope}
              onChange={(e) => setScope(e.target.value as ExportScope)}
              options={EXPORT_SCOPE_OPTIONS}
            />
          </div>
        </div>
        <div className="flex items-start gap-2">
          <Checkbox id={operationalId} checked={operational} onCheckedChange={setOperational} className="mt-0.5" />
          <div className="space-y-0.5">
            <Label htmlFor={operationalId}>Include every operational attribute</Label>
            <p className="text-xs text-muted-foreground">
              Timestamps, entryUUID, password history… For a restore with <code>slapadd</code>; <code>ldapadd</code>{' '}
              refuses most of them.
            </p>
          </div>
        </div>
        <Callout variant="warning">
          The file contains every password hash in the export. Store it like any other secret.
        </Callout>
        <div className="flex justify-end">
          {trimmedBase ? (
            <Button asChild>
              <a href={api.admin.exportUrl({ base: trimmedBase, scope, operational })} download>
                <Download className="h-4 w-4 mr-1" />
                Download LDIF
              </a>
            </Button>
          ) : (
            <Button disabled>
              <Download className="h-4 w-4 mr-1" />
              Download LDIF
            </Button>
          )}
        </div>
      </CardContent>
    </Card>
  )
}
