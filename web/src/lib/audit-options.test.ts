import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { ACTION_OPTIONS, RESOURCE_TYPE_OPTIONS } from './audit-options'

// The constants the server writes. A type or an action added there and not here
// cannot be filtered on, and a link naming it silently loses its filter.
const source = readFileSync(new URL('../../../internal/audit/audit.go', import.meta.url), 'utf8')
const declared = (type: string) =>
  [...source.matchAll(new RegExp(`^\\s+\\w+\\s+${type}\\s+= "([^"]+)"`, 'gm'))].map((m) => m[1]).sort()
const offered = (options: { value: string }[]) => options.map((o) => o.value).filter(Boolean).sort()

describe('audit filter options', () => {
  it('offer every resource type the server records', () => {
    expect(declared('ResourceType')).toContain('user')
    expect(offered(RESOURCE_TYPE_OPTIONS)).toEqual(declared('ResourceType'))
  })

  it('offer every action the server records', () => {
    expect(declared('Action')).toContain('login')
    expect(offered(ACTION_OPTIONS)).toEqual(declared('Action'))
  })
})
