import { describe, expect, it } from 'vitest'
import { ssoErrorMessage, ssoLoginHref, SSO_ERROR_MESSAGES } from './sso'

describe('ssoErrorMessage', () => {
  it('has a sentence for every reason the server sends', () => {
    // Keep in step with the Reason* constants in internal/auth/oidc.go.
    // "internal" deliberately falls back to the generic sentence.
    for (const code of [
      'unavailable', 'denied', 'state', 'token', 'claim', 'email_unverified',
      'unknown_user', 'ambiguous_user', 'locked', 'expired',
    ]) {
      expect(SSO_ERROR_MESSAGES[code], code).toBeTruthy()
    }
  })

  it('falls back for a code it does not know', () => {
    expect(ssoErrorMessage('something-new')).toBe('Single sign-on failed. Try again.')
  })
})

describe('ssoLoginHref', () => {
  it('carries the destination', () => {
    expect(ssoLoginHref('/groups?page=2')).toBe('/api/auth/oidc/login?redirect=%2Fgroups%3Fpage%3D2')
  })

  it('leaves out the default destination', () => {
    expect(ssoLoginHref('/')).toBe('/api/auth/oidc/login')
  })
})
