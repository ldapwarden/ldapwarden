import { useId, useState, type ReactNode } from 'react'
import { flushSync } from 'react-dom'
import { ChevronDown } from 'lucide-react'
import { cn } from '@/lib/utils'

/**
 * Part of a form folded behind its title, with a summary of what it holds.
 *
 * The fields stay mounted, so they keep their values and still validate. A field
 * refused while folded opens the section: the browser cannot focus a hidden
 * input, and would drop the submit without a word.
 */
export function Disclosure({
  title,
  summary,
  children,
}: {
  title: ReactNode
  summary: ReactNode
  children: ReactNode
}) {
  const [open, setOpen] = useState(false)
  const id = useId()

  return (
    <div onInvalidCapture={() => flushSync(() => setOpen(true))}>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(!open)}
        className="flex w-full items-center justify-between gap-4 rounded-sm text-left focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-ring"
      >
        <span className="min-w-0 space-y-1">
          <span className="block">{title}</span>
          <span className="block text-sm text-muted-foreground wrap-anywhere">{summary}</span>
        </span>
        <ChevronDown
          className={cn('h-5 w-5 shrink-0 text-muted-foreground transition-transform', open && 'rotate-180')}
          aria-hidden="true"
        />
      </button>
      <div id={id} hidden={!open} className="space-y-4 pt-4">
        {children}
      </div>
    </div>
  )
}
