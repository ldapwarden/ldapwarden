// Single sign-on through an OpenID Connect provider.
//
// The server ends every failed sign-in with a redirect to
// /login?sso_error=<reason>; the reasons are the auth.Reason* constants in
// internal/auth/oidc.go, and the sentences live here.

export const SSO_ERROR_MESSAGES: Record<string, string> = {
  unavailable: 'The identity provider could not be reached.',
  denied: 'Sign-in was cancelled or refused at the identity provider.',
  state: 'The sign-in took too long, or was started in another tab. Try again.',
  token: "The identity provider's answer could not be verified.",
  claim: 'The identity provider did not say which account you are. An administrator should check OIDC_CLAIM.',
  email_unverified: 'Your identity provider has not verified your email address, so it cannot designate a directory account.',
  unknown_user: 'Your identity provider account matches no user in the directory.',
  ambiguous_user: 'Several directory accounts match your identity provider account. An administrator has to make it unique.',
  locked: 'This account is locked in the directory.',
  expired: 'This account has expired in the directory.',
}

// ssoErrorMessage is the sentence for a reason code, with a fallback for a code
// this build does not know.
export function ssoErrorMessage(code: string): string {
  return SSO_ERROR_MESSAGES[code] ?? 'Single sign-on failed. Try again.'
}

// ssoLoginHref starts a sign-in through the provider. A navigation, not a
// fetch: the provider's own pages have to be shown.
export function ssoLoginHref(redirect: string): string {
  return redirect === '/'
    ? '/api/auth/oidc/login'
    : `/api/auth/oidc/login?redirect=${encodeURIComponent(redirect)}`
}
