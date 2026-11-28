import { describe, expect, it } from 'vitest'
import type { Collection } from './api'
import { collectionForDN } from './collections'

const collections: Collection[] = [
  { key: 'people', kind: 'people', label: 'People', base: 'ou=People,dc=example,dc=org', objectClasses: [] },
  { key: 'services', kind: 'services', label: 'Services', base: 'ou=services,dc=example,dc=org', objectClasses: [] },
  { key: 'robots', kind: 'services', label: 'Robots', base: 'ou=robots,dc=example,dc=org', objectClasses: [] },
]

describe('collectionForDN', () => {
  it('finds the collection whose base holds the entry', () => {
    expect(collectionForDN(collections, 'uid=r2,ou=Robots,dc=example,dc=org', 'services')?.key).toBe('robots')
    expect(collectionForDN(collections, 'uid=svc,ou=services,dc=example,dc=org')?.key).toBe('services')
  })

  it('does not match a base that is only a suffix of another name', () => {
    expect(collectionForDN(collections, 'uid=x,ou=myservices,dc=example,dc=org')).toBeUndefined()
  })

  it('restricts to a kind', () => {
    expect(collectionForDN(collections, 'uid=jdoe,ou=People,dc=example,dc=org', 'services')).toBeUndefined()
  })
})
