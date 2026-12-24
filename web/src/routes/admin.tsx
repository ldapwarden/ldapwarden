import { createFileRoute, Link, Outlet, redirect, useLocation, useNavigate } from '@tanstack/react-router'
import {
  Activity,
  CalendarClock,
  FileSearch,
  KeyRound,
  LayoutDashboard,
  MonitorSmartphone,
  ScrollText,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react'
import { Select } from '@/components/ui/select'
import { isAlert, useAttention } from '@/lib/attention'

export const Route = createFileRoute('/admin')({
  // Children inherit the guard: every page under /admin is administrators only,
  // the same test useIsAdmin() applies to the navbar link.
  beforeLoad: ({ context }) => {
    if (!context.auth.isAuthenticated) {
      throw redirect({ to: '/login' })
    }
    if (context.auth.session?.roleName !== 'admin') {
      throw redirect({ to: '/' })
    }
  },
  component: AdminLayout,
})

interface AdminNavItem {
  to: string
  label: string
  icon: typeof Activity
}

// Grouped as codehearth's admin menu is: what to look at first, what to audit,
// what the app is connected to, how the process is doing.
const NAV: { group?: string; items: AdminNavItem[] }[] = [
  { items: [{ to: '/admin', label: 'Overview', icon: LayoutDashboard }] },
  {
    group: 'Security',
    items: [
      { to: '/admin/passwords', label: 'Password report', icon: KeyRound },
      { to: '/admin/hygiene', label: 'Directory hygiene', icon: FileSearch },
      { to: '/admin/sessions', label: 'Sessions', icon: MonitorSmartphone },
      { to: '/admin/audit', label: 'Audit log', icon: ScrollText },
    ],
  },
  {
    group: 'Directory',
    items: [{ to: '/admin/directory', label: 'Enforcement & export', icon: ShieldCheck }],
  },
  {
    group: 'System',
    items: [
      { to: '/admin/health', label: 'Health', icon: Activity },
      { to: '/admin/tasks', label: 'Scheduled tasks', icon: CalendarClock },
      { to: '/admin/configuration', label: 'Configuration', icon: SlidersHorizontal },
    ],
  },
]

function AdminLayout() {
  const { data: attention } = useAttention()
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const alerts = attention?.filter((item) => isAlert(item.severity)).length ?? 0

  return (
    <div className="flex flex-col gap-6 md:flex-row">
      <nav aria-label="Administration" className="md:w-56 md:shrink-0">
        <p className="mb-2 hidden px-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground md:block">
          Administration
        </p>
        {/* Below md, a select: a sidebar would leave the content no width, and the
            links wrapped over five lines above every page. */}
        <div className="md:hidden">
          <Select
            aria-label="Administration page"
            options={NAV.flatMap(({ items }) =>
              items.map(({ to, label }) => ({
                value: to,
                label: to === '/admin' && alerts > 0 ? `${label} (${alerts})` : label,
              })),
            )}
            value={pathname.replace(/\/$/, '')}
            onChange={(e) => navigate({ to: e.target.value })}
          />
        </div>
        <div className="hidden flex-col gap-4 md:flex">
          {NAV.map(({ group, items }) => (
            <div key={group ?? 'top'} className="space-y-0.5">
              {group && (
                <p className="px-2 pb-1 text-xs font-medium text-muted-foreground">{group}</p>
              )}
              {items.map(({ to, label, icon: Icon }) => (
                <Link
                  key={to}
                  to={to}
                  activeOptions={{ exact: true }}
                  className="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground data-[status=active]:bg-secondary data-[status=active]:font-medium data-[status=active]:text-foreground"
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{label}</span>
                  {to === '/admin' && alerts > 0 && (
                    <span className="ml-auto rounded-full bg-destructive px-1.5 text-xs font-medium text-destructive-foreground">
                      {alerts}
                    </span>
                  )}
                </Link>
              ))}
            </div>
          ))}
        </div>
      </nav>
      <div className="min-w-0 flex-1">
        <Outlet />
      </div>
    </div>
  )
}
