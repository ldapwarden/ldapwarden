import { decodeDN } from './utils'

export const APP_NAME = 'LDAP Warden'

const SECTIONS: Record<string, string> = {
  users: 'Users',
  groups: 'Groups',
  'sudo-roles': 'Sudo Roles',
  netgroups: 'Netgroups',
  'password-policies': 'Password Policies',
  admin: 'Administration',
  services: 'Services',
  hosts: 'Hosts',
  login: 'Sign in',
  'reset-password': 'Reset password',
}

const SUBPAGES: Record<string, string> = {
  new: 'New',
  import: 'Import',
}

// The admin area's pages, which are named rather than DNs.
const ADMIN_PAGES: Record<string, string> = {
  passwords: 'Password report',
  hygiene: 'Directory hygiene',
  sessions: 'Sessions',
  directory: 'Enforcement & export',
  health: 'Health',
  tasks: 'Scheduled tasks',
  configuration: 'Configuration',
  audit: 'Audit log',
}

/**
 * The browser-tab title for a path: the section, and on a detail page the
 * entry's name, so a row of tabs reads "jdoe · Users" rather than six
 * identical "Users".
 *
 * The name comes from the DN in the path — its first RDN value is the uid or
 * cn — so no detail page has to set the title itself, and a child effect
 * setting it would be overwritten by the root's anyway.
 */
export function pageTitle(pathname: string): string {
  const parts = pathname.split('/').filter(Boolean)
  // Services and hosts are per collection: /services/<collection>/<dn>, so the
  // entry is one segment further down.
  if (parts[0] === 'services' || parts[0] === 'hosts') parts.splice(1, 1)
  const [seg, sub] = parts
  const section = seg ? SECTIONS[seg] : undefined
  if (!section) return APP_NAME
  if (!sub) return `${section} · ${APP_NAME}`
  const name = (seg === 'admin' ? ADMIN_PAGES[sub] : undefined) ?? SUBPAGES[sub] ?? rdnValue(sub)
  return name ? `${name} · ${section} · ${APP_NAME}` : `${section} · ${APP_NAME}`
}

// rdnValue reads "jdoe" out of the encoded "uid=jdoe,ou=People,…", or returns
// undefined for anything that is not an encoded DN.
function rdnValue(encoded: string): string | undefined {
  let dn: string
  try {
    dn = decodeDN(decodeURIComponent(encoded))
  } catch {
    return undefined
  }
  // Up to the first comma that is not escaped; RFC 4514 escapes are a
  // backslash before the character.
  const match = /^[^=,]+=((?:\\.|[^,\\])+)/.exec(dn)
  return match ? match[1].replace(/\\(.)/g, '$1') : undefined
}
