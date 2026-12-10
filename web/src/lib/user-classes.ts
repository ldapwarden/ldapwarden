import type { UserCreationOptions } from './api'

// The classes every new account carries; the server adds them whatever is sent.
export const BASE_USER_CLASSES = ['inetOrgPerson', 'posixAccount'] as const

// What each optional class means to the person creating the account.
export const USER_CLASS_INFO: Record<string, { label: string; description: string }> = {
  shadowAccount: {
    label: 'Unix password aging',
    description: 'shadowAccount: password age and expiry as PAM and SSSD read them on the hosts.',
  },
  ldapPublicKey: {
    label: 'SSH keys',
    description: 'ldapPublicKey: SSH public keys served to the hosts. It requires at least one key.',
  },
  sambaSamAccount: {
    label: 'Samba / Windows',
    description: 'sambaSamAccount: a Samba account whose SID is derived from the domain and the UID number.',
  },
}

// Why a configured class is not offered. The codes are the ClassReason*
// constants in internal/ldap/user_classes.go.
export function classUnavailableReason(name: string, reason: string | undefined): string {
  switch (reason) {
    case 'not_in_schema':
      return `The directory's schema has no ${name}, so the directory would refuse it.`
    case 'no_samba_domain':
      return 'No Samba domain to number the account in: the directory has no sambaDomain entry, and LDAP_SAMBA_DOMAIN_SID is not set.'
    case 'several_samba_domains':
      return 'The directory holds several sambaDomain entries: set LDAP_SAMBA_DOMAIN_SID to say which one new accounts belong to.'
    default:
      return 'Not available in this deployment.'
  }
}

// defaultUserClasses are the optional classes the form ticks to begin with.
export function defaultUserClasses(options: UserCreationOptions | undefined): string[] {
  return (options?.classes ?? []).filter(c => c.available && c.default).map(c => c.name)
}

// sambaSIDPreview is the SID the account will get, as the server derives it:
// Samba's algorithmic mapping, 2 × uidNumber + the domain's RID base.
export function sambaSIDPreview(domain: { sid: string; ridBase: number }, uidNumber: number | undefined): string {
  if (!uidNumber) return `${domain.sid}-(2 × UID number + ${domain.ridBase})`
  return `${domain.sid}-${2 * uidNumber + domain.ridBase}`
}

// parseSSHKeys splits the keys textarea: one key per line, blanks dropped.
export function parseSSHKeys(text: string): string[] {
  return text.split(/\r?\n/).map(line => line.trim()).filter(Boolean)
}
