import { describe, expect, it } from 'vitest'
import {
  classUnavailableReason,
  defaultUserClasses,
  parseSSHKeys,
  sambaAccountSID,
  sambaSIDPreview,
  sidInDomain,
} from './user-classes'

describe('defaultUserClasses', () => {
  it('ticks only what is offered and marked default', () => {
    expect(defaultUserClasses({
      classes: [
        { name: 'shadowAccount', default: true, available: true },
        { name: 'ldapPublicKey', default: false, available: true },
        { name: 'sambaSamAccount', default: true, available: false, reason: 'no_samba_domain' },
      ],
    })).toEqual(['shadowAccount'])
  })

  it('is empty until the options arrive', () => {
    expect(defaultUserClasses(undefined)).toEqual([])
  })
})

describe('sambaSIDPreview', () => {
  const domain = { sid: 'S-1-5-21-1-2-3', ridBase: 1000 }

  it('matches the server derivation', () => {
    // ldap.SambaDomain.AccountSID: 2*uid + ridBase.
    expect(sambaSIDPreview(domain, 1500)).toBe('S-1-5-21-1-2-3-4000')
  })

  it('describes the rule while the number is still to be allocated', () => {
    expect(sambaSIDPreview(domain, undefined)).toBe('S-1-5-21-1-2-3-(2 × UID number + 1000)')
  })
})

describe('sambaAccountSID', () => {
  it('follows the domain RID base', () => {
    expect(sambaAccountSID({ sid: 'S-1-5-21-1-2-3', ridBase: 3000 }, 10)).toBe('S-1-5-21-1-2-3-3020')
  })
})

describe('sidInDomain', () => {
  it('accepts a RID under the domain', () => {
    expect(sidInDomain('S-1-5-21-1-2-3-4000', 'S-1-5-21-1-2-3')).toBe(true)
  })

  it('refuses another domain, even one sharing a prefix', () => {
    expect(sidInDomain('S-1-5-21-0-0-0-1500', 'S-1-5-21-1-2-3')).toBe(false)
    expect(sidInDomain('S-1-5-21-1-2-33-4000', 'S-1-5-21-1-2-3')).toBe(false)
  })

  it('refuses a SID with more than a RID after the domain', () => {
    expect(sidInDomain('S-1-5-21-1-2-3-4-5', 'S-1-5-21-1-2-3')).toBe(false)
  })
})

describe('parseSSHKeys', () => {
  it('takes one key per line and drops blanks', () => {
    expect(parseSSHKeys('ssh-ed25519 AAA a@b\n\n  ssh-rsa BBB c@d  \r\n')).toEqual(['ssh-ed25519 AAA a@b', 'ssh-rsa BBB c@d'])
  })
})

describe('classUnavailableReason', () => {
  it('names the class missing from the schema', () => {
    expect(classUnavailableReason('ldapPublicKey', 'not_in_schema')).toContain('ldapPublicKey')
  })

  it('has a fallback for a code it does not know', () => {
    expect(classUnavailableReason('x', 'new_code')).toBe('Not available in this deployment.')
  })
})
