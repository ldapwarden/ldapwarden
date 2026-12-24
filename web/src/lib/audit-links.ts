import type { AuditLog, Collection } from './api'
import { collectionForDN } from './collections'
import { encodeDN, rdnValue } from './utils'

/**
 * What to call an audit row's resource: the name the handlers recorded, or the
 * entry's own out of its DN. The whole DN wrapped over three lines to say
 * "admin"; it belongs in a title and in the expanded details.
 */
export function resourceLabel(log: AuditLog): string {
  const name = log.details?.resourceName
  if (typeof name === 'string' && name !== '') return name
  return log.resourceDn ? rdnValue(log.resourceDn) : ''
}

/** Where an audit row's resource lives: a route and its parameters. */
export interface ResourceLink {
  to: string
  params: { dn: string; collection?: string }
}

// resourceLink maps an entry back to the page for its resource. Deletions get no
// link: the entry is precisely the record that the target no longer exists.
//
// Service accounts and hosts live in collections, of which there can be several:
// the DN says which one, so the collections are needed to build their link.
export function resourceLink(log: AuditLog, collections: Collection[] = []): ResourceLink | null {
  if (!log.resourceDn || log.action.includes('delete')) return null
  const dn = encodeDN(log.resourceDn)
  if (log.resourceType === 'service' || log.resourceType === 'host') {
    const kind = log.resourceType === 'service' ? 'services' : 'hosts'
    const collection = collectionForDN(collections, log.resourceDn, kind)
    if (!collection) return null
    return { to: `/${kind}/$collection/$dn`, params: { dn, collection: collection.key } }
  }
  const route: Record<string, string> = {
    user: '/users/$dn',
    group: '/groups/$dn',
    sudorole: '/sudo-roles/$dn',
    pwdpolicy: '/password-policies/$dn',
    netgroup: '/netgroups/$dn',
  }
  const to = route[log.resourceType]
  return to ? { to, params: { dn } } : null
}
