// Filter options. Values match the backend's resource-type and action strings
// exactly (see internal/audit/audit.go); labels mirror them so the dropdown
// reads the same as the action badge in the table. audit-options.test.ts checks
// that none is missing.
export const RESOURCE_TYPE_OPTIONS = [
  { value: '', label: 'All resource types' },
  { value: 'user', label: 'User' },
  { value: 'group', label: 'Group' },
  { value: 'sudorole', label: 'Sudo role' },
  { value: 'pwdpolicy', label: 'Password policy' },
  { value: 'netgroup', label: 'Netgroup' },
  { value: 'service', label: 'Service account' },
  { value: 'host', label: 'Host' },
  { value: 'schema', label: 'Schema' },
  { value: 'directory', label: 'Directory' },
  { value: 'session', label: 'Session' },
]

export const ACTION_OPTIONS = [
  { value: '', label: 'All actions' },
  { value: 'login', label: 'login' },
  { value: 'login.failed', label: 'login.failed' },
  { value: 'logout', label: 'logout' },
  { value: 'user.create', label: 'user.create' },
  { value: 'user.update', label: 'user.update' },
  { value: 'user.delete', label: 'user.delete' },
  { value: 'user.rename', label: 'user.rename' },
  { value: 'user.lock', label: 'user.lock' },
  { value: 'user.unlock', label: 'user.unlock' },
  // The directory locking an account by itself, found by the lockout scan — as
  // opposed to user.lock, which is an administrator doing it here.
  { value: 'user.lockout', label: 'user.lockout' },
  { value: 'group.create', label: 'group.create' },
  { value: 'group.update', label: 'group.update' },
  { value: 'group.delete', label: 'group.delete' },
  { value: 'group.rename', label: 'group.rename' },
  { value: 'group.member.add', label: 'group.member.add' },
  { value: 'group.member.remove', label: 'group.member.remove' },
  { value: 'sudorole.create', label: 'sudorole.create' },
  { value: 'sudorole.update', label: 'sudorole.update' },
  { value: 'sudorole.delete', label: 'sudorole.delete' },
  { value: 'sudorole.user.add', label: 'sudorole.user.add' },
  { value: 'sudorole.user.remove', label: 'sudorole.user.remove' },
  { value: 'sudorole.group.add', label: 'sudorole.group.add' },
  { value: 'sudorole.group.remove', label: 'sudorole.group.remove' },
  { value: 'netgroup.create', label: 'netgroup.create' },
  { value: 'netgroup.update', label: 'netgroup.update' },
  { value: 'netgroup.delete', label: 'netgroup.delete' },
  { value: 'service.create', label: 'service.create' },
  { value: 'service.update', label: 'service.update' },
  { value: 'service.delete', label: 'service.delete' },
  { value: 'service.lock', label: 'service.lock' },
  { value: 'service.unlock', label: 'service.unlock' },
  { value: 'service.password', label: 'service.password' },
  { value: 'host.create', label: 'host.create' },
  { value: 'host.update', label: 'host.update' },
  { value: 'host.delete', label: 'host.delete' },
  { value: 'pwdpolicy.create', label: 'pwdpolicy.create' },
  { value: 'pwdpolicy.update', label: 'pwdpolicy.update' },
  { value: 'pwdpolicy.delete', label: 'pwdpolicy.delete' },
  { value: 'schema.refresh', label: 'schema.refresh' },
  { value: 'policy.selftest', label: 'policy.selftest' },
  // An LDIF download: not a change, but it hands over every password hash.
  { value: 'directory.export', label: 'directory.export' },
  // A view of the password report, which lists the accounts with weak hashes.
  { value: 'report.passwords', label: 'report.passwords' },
  { value: 'session.revoke', label: 'session.revoke' },
  // The scheduled expiry emails.
  { value: 'notification.account_expiration', label: 'notification.account_expiration' },
  { value: 'notification.password_expiration', label: 'notification.password_expiration' },
]
