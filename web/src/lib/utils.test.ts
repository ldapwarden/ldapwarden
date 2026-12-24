import { describe, expect, it } from 'vitest'
import { decodeDN, encodeDN, rdnValue } from './utils'

describe('encodeDN / decodeDN', () => {
  it.each([
    'uid=jdoe,ou=People,dc=example,dc=org',
    'cn=équipe,ou=Groups,dc=example,dc=org',
    'cn=Łukasz 日本,ou=Groups,dc=example,dc=org',
  ])('round-trips %s', (dn) => {
    const encoded = encodeDN(dn)
    expect(encoded).toMatch(/^[\w-]+$/)
    expect(decodeDN(encoded)).toBe(dn)
  })

  it('still reads links made with one byte per character', () => {
    const dn = 'cn=équipe,ou=Groups,dc=example,dc=org'
    expect(decodeDN(btoa(dn).replace(/=+$/, ''))).toBe(dn)
  })

  it('returns a malformed segment as it is instead of throwing', () => {
    expect(decodeDN('not*base64')).toBe('not*base64')
  })
})

describe('rdnValue', () => {
  it('reads the first component, unescaped', () => {
    expect(rdnValue('uid=jdoe,ou=People,dc=example,dc=org')).toBe('jdoe')
    expect(rdnValue('cn=Doe\\, John,ou=Groups,dc=example,dc=org')).toBe('Doe, John')
  })

  it('falls back to the whole string', () => {
    expect(rdnValue('jdoe')).toBe('jdoe')
  })
})
