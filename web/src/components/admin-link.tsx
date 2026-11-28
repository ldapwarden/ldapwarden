import { Link } from '@tanstack/react-router'
import { Settings } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useIsAdmin } from '@/lib/sections'
import { isAlert, useAttention } from '@/lib/attention'

/**
 * The navbar's way into the admin area: an icon, beside the account menu.
 *
 * It used to be an entry in the account menu, which hid the one place that says
 * when something is wrong behind two clicks. The dot is that signal: a warning
 * or worse from /api/admin/attention. Informational items (enforcement not yet
 * proven, mail off) are listed on the overview but do not light it — a dot that
 * is always on is a dot nobody looks at.
 *
 * Visible from md up; below that the main menu carries Administration.
 */
export function AdminLink() {
  const isAdmin = useIsAdmin()
  const { data: attention } = useAttention()
  if (!isAdmin) return null

  const alerts = attention?.filter((item) => isAlert(item.severity)).length ?? 0
  const label = alerts > 0 ? `Administration (${alerts} item${alerts === 1 ? '' : 's'} need attention)` : 'Administration'

  return (
    <Link to="/admin" className="hidden md:inline-flex" aria-label={label} title={label}>
      {({ isActive }) => (
        <Button asChild variant={isActive ? 'secondary' : 'ghost'} size="icon" className="relative">
          <span>
            <Settings className="h-4 w-4" aria-hidden="true" />
            {alerts > 0 && (
              <span
                className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full bg-destructive ring-2 ring-card"
                aria-hidden="true"
              />
            )}
          </span>
        </Button>
      )}
    </Link>
  )
}
