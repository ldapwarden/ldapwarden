import type { ReactNode } from 'react'
import { Save, Undo2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

/**
 * The Discard / Save pair at the foot of a detail form.
 *
 * Save used to be enabled whatever the state of the form, so saving an
 * untouched form sent an empty change and answered "updated successfully" — a
 * confirmation of nothing. Every detail form already knew whether it was dirty
 * (the unsaved-changes guard reads it); this puts that on the button, and
 * offers the way back to the stored values that only a reload gave before.
 *
 * Once the form is dirty the row sticks to the bottom of the window: on a long
 * form Save was up to two screens below the field just edited. It has to be the
 * last thing in the form's own container, which is as far as it follows.
 */
export function FormActions({
  dirty,
  pending,
  onDiscard,
  submit,
  children,
}: {
  dirty: boolean
  pending: boolean
  /** Puts the stored values back. Omitted where there is nothing to go back to. */
  onDiscard?: () => void
  /**
   * Called on Save for a form without a <form> element; when absent the button
   * is a submit button and the enclosing form handles it.
   */
  submit?: () => void
  /** Extra buttons placed before Discard, e.g. a Cancel. */
  children?: ReactNode
}) {
  return (
    <div
      className={cn(
        'flex flex-wrap items-center justify-end gap-2',
        dirty ? 'sticky bottom-4 z-10 rounded-lg border bg-background p-3 shadow-lg' : 'pt-4',
      )}
    >
      {/* Not in an add mode (no onDiscard): nothing has been edited yet there. */}
      {dirty && onDiscard && (
        <span className="mr-auto hidden text-sm text-muted-foreground sm:inline">Unsaved changes</span>
      )}
      {children}
      {onDiscard && dirty && (
        <Button type="button" variant="outline" disabled={pending} onClick={onDiscard}>
          <Undo2 className="h-4 w-4 mr-1" />
          Discard
        </Button>
      )}
      <Button
        type={submit ? 'button' : 'submit'}
        onClick={submit}
        disabled={!dirty || pending}
        title={!dirty && !pending ? 'No changes to save' : undefined}
      >
        <Save className="h-4 w-4 mr-1" />
        {pending ? 'Saving...' : 'Save Changes'}
      </Button>
    </div>
  )
}
