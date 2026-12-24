import { useMemo } from 'react'
import { Bot, KeyRound, Network, Server, ShieldCheck, Users, UsersRound } from 'lucide-react'
import { useAuth } from './auth'
import { moduleAvailable, useServerInfo } from './use-server-info'
import { collectionsOfKind, labelOf } from './collections'

export interface SectionAction {
  to: string
  label: string
}

/**
 * One top-level area of the app, and what this session may do in it.
 *
 * The nav bar, the mobile menu and the command palette all list these. They
 * used to decide visibility each on their own: the palette offered Sudo and
 * Netgroups whatever the enabled modules, so on a directory without nisNetgroup
 * it linked to a page that answers 501 and fired a failing search on every
 * keystroke; and it showed Administration on settings:read while the route
 * itself redirects anyone who is not an admin. One list, one set of rules.
 */
export interface Section {
  /**
   * The built-in sections by name; a services or hosts collection by
   * "services:<key>" / "hosts:<key>", since there can be several.
   */
  key: 'users' | 'groups' | 'sudo' | 'netgroups' | 'policies' | `services:${string}` | `hosts:${string}`
  to: string
  label: string
  /** For the top bar, where six full labels do not fit beside the account menu. */
  shortLabel?: string
  icon: typeof Users
  /** The create form, when this session may create here. */
  create?: SectionAction
  /** The CSV import, when this section has one and this session may use it. */
  import?: SectionAction
}

/**
 * Whether the account may open the admin page — the same test the route's
 * beforeLoad applies, so no link to it is ever shown to someone it redirects.
 */
export function useIsAdmin(): boolean {
  const { session } = useAuth()
  return session?.roleName === 'admin'
}

/** The sections this session can reach, in nav order. */
export function useSections(): Section[] {
  const { hasPermission } = useAuth()
  // The same rule the routes apply (requireModule), so a section is listed
  // exactly when its pages render.
  const info = useServerInfo()

  return useMemo(() => {
    const sections: Section[] = []
    // Each read permission is the one the list endpoint requires, and each
    // create permission the one its POST requires (internal/api/routes.go).
    if (moduleAvailable('users', info) && hasPermission('users:read')) {
      sections.push({
        key: 'users',
        to: '/users',
        label: labelOf(info, 'people', 'Users'),
        icon: Users,
        create: hasPermission('users:write') ? { to: '/users/new', label: 'New User' } : undefined,
        import: hasPermission('users:write') ? { to: '/users/import', label: 'Import Users' } : undefined,
      })
    }
    if (moduleAvailable('groups', info) && hasPermission('groups:read')) {
      sections.push({
        key: 'groups',
        to: '/groups',
        label: labelOf(info, 'groups', 'Groups'),
        icon: UsersRound,
        create: hasPermission('groups:write') ? { to: '/groups/new', label: 'New Group' } : undefined,
        import: hasPermission('groups:write') ? { to: '/groups/import', label: 'Import Groups' } : undefined,
      })
    }
    if (moduleAvailable('sudo', info) && hasPermission('users:read')) {
      sections.push({
        key: 'sudo',
        to: '/sudo-roles',
        label: labelOf(info, 'sudo', 'Sudo Roles'),
        icon: ShieldCheck,
        create: hasPermission('users:write') ? { to: '/sudo-roles/new', label: 'New Sudo Role' } : undefined,
      })
    }
    // Gated on the directory declaring nisNetgroup as well as on the module: the
    // API answers 501 without it, and a link to a dead page is worse than none.
    if (moduleAvailable('netgroups', info) && hasPermission('groups:read')) {
      sections.push({
        key: 'netgroups',
        to: '/netgroups',
        label: labelOf(info, 'netgroups', 'Netgroups'),
        icon: Network,
        create: hasPermission('groups:write') ? { to: '/netgroups/new', label: 'New Netgroup' } : undefined,
        import: hasPermission('groups:write') ? { to: '/netgroups/import', label: 'Import Netgroups' } : undefined,
      })
    }
    if (moduleAvailable('policies', info) && hasPermission('settings:read')) {
      sections.push({
        key: 'policies',
        to: '/password-policies',
        label: labelOf(info, 'policies', 'Password Policies'),
        shortLabel: 'Policies',
        icon: KeyRound,
        create: hasPermission('settings:write')
          ? { to: '/password-policies/new', label: 'New Password Policy' }
          : undefined,
      })
    }
    // Service accounts are accounts (users:*); hosts are infrastructure named
    // from netgroups and sudo (groups:*, like netgroups). One section per
    // collection, placed after the people and groups they sit beside.
    const extra: Section[] = []
    if (moduleAvailable('services', info) && hasPermission('users:read')) {
      for (const c of collectionsOfKind(info, 'services')) {
        extra.push({
          key: `services:${c.key}`,
          to: `/services/${c.key}`,
          label: c.label,
          icon: Bot,
          create: hasPermission('users:write') ? { to: `/services/${c.key}/new`, label: `New ${singular(c.label)}` } : undefined,
        })
      }
    }
    if (moduleAvailable('hosts', info) && hasPermission('groups:read')) {
      for (const c of collectionsOfKind(info, 'hosts')) {
        extra.push({
          key: `hosts:${c.key}`,
          to: `/hosts/${c.key}`,
          label: c.label,
          icon: Server,
          create: hasPermission('groups:write') ? { to: `/hosts/${c.key}/new`, label: `New ${singular(c.label)}` } : undefined,
        })
      }
    }
    const afterGroups = sections.findIndex((section) => section.key === 'groups') + 1
    sections.splice(afterGroups > 0 ? afterGroups : sections.length, 0, ...extra)
    return sections
  }, [info, hasPermission])
}

// What stays in the bar when not everything fits: the sections worked in daily.
const PRIMARY_KEYS: ReadonlySet<Section['key']> = new Set(['users', 'groups', 'sudo', 'netgroups'])

/**
 * Which sections the top bar shows by name and which go in its More menu.
 *
 * Up to five fit with their labels. Past that the bar used to drop every label
 * and leave a row of icons to guess from, Users and Groups nearly alike.
 */
export function splitNav(sections: Section[]): { bar: Section[]; more: Section[] } {
  if (sections.length <= 5) return { bar: sections, more: [] }
  return {
    bar: sections.filter((s) => PRIMARY_KEYS.has(s.key)),
    more: sections.filter((s) => !PRIMARY_KEYS.has(s.key)),
  }
}

// "Services" -> "Service", for the create action's label. A label that is not a
// plain plural is used as is: "New Robots" reads better than a wrong singular.
function singular(label: string): string {
  return /[^s]s$/i.test(label) ? label.slice(0, -1) : label
}
