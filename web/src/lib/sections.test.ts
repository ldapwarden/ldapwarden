import { Users } from 'lucide-react'
import { describe, expect, it } from 'vitest'
import { splitNav, type Section } from './sections'

const section = (key: Section['key']): Section => ({ key, to: `/${key}`, label: key, icon: Users })
const keys = (sections: Section[]) => sections.map((s) => s.key)

describe('splitNav', () => {
  it('keeps up to five sections in the bar', () => {
    const all = (['users', 'groups', 'sudo', 'netgroups', 'policies'] as const).map(section)
    expect(splitNav(all)).toEqual({ bar: all, more: [] })
  })

  it('moves the rest to More past five, in nav order and without losing any', () => {
    const all = (
      ['users', 'groups', 'services:apps', 'hosts:servers', 'sudo', 'netgroups', 'policies'] as const
    ).map(section)
    const { bar, more } = splitNav(all)
    expect(keys(bar)).toEqual(['users', 'groups', 'sudo', 'netgroups'])
    expect(keys(more)).toEqual(['services:apps', 'hosts:servers', 'policies'])
  })
})
