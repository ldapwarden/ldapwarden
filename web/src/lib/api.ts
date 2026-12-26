import { z } from 'zod'

const API_BASE = '/api'

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message)
    this.name = 'ApiError'
  }
}

// Callback for when the API receives a 401 (session expired)
let onAuthError: (() => void) | null = null

export function setOnAuthError(callback: (() => void) | null) {
  onAuthError = callback
}

const FETCH_TIMEOUT_MS = 30_000

/**
 * Validates a response, or fails with a message worth showing.
 *
 * `schema.parse` throws a ZodError whose `.message` is a JSON dump of every
 * issue — and the UI shows `error.message` verbatim in a toast or a Callout, so
 * a backend that drifted by one field produced "Failed to load users:
 * [{"code":"invalid_type","expected":"string"…". Unreadable, and it looks like
 * the app is broken rather than out of step with the server. The detail still
 * matters, so it goes to the console where a developer will find it.
 */
function parseResponse<T>(schema: z.ZodType<T>, data: unknown, endpoint: string): T {
  const result = schema.safeParse(data)
  if (result.success) {
    return result.data
  }
  console.error(`Unexpected response shape from ${endpoint}`, result.error.issues, data)
  throw new ApiError(
    0,
    'The server sent something this version of the app does not understand. ' +
      'It may have been updated — reload the page, and report it if it persists.',
  )
}

async function fetchApi<T>(
  endpoint: string,
  options: RequestInit = {},
  schema?: z.ZodType<T>,
  signal?: AbortSignal,
): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  }

  // Compose external signal (from React Query) with a timeout to prevent hung requests
  const controller = new AbortController()
  let timedOut = false
  const timeoutId = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, FETCH_TIMEOUT_MS)

  if (signal) {
    if (signal.aborted) {
      controller.abort()
    } else {
      signal.addEventListener('abort', () => controller.abort(), { once: true })
    }
  }

  try {
    const response = await fetch(`${API_BASE}${endpoint}`, {
      ...options,
      headers,
      // Session token now lives in an HttpOnly cookie set by the backend at
      // login; credentials: 'include' makes the browser ship that cookie on
      // every API call (including Vite's dev proxy hop).
      credentials: 'include',
      signal: controller.signal,
    })

    if (!response.ok) {
      if (response.status === 401) {
        onAuthError?.()
        throw new ApiError(response.status, 'Session expired')
      }
      const error = await response.json().catch(() => ({ error: 'Unknown error' }))
      throw new ApiError(response.status, error.error || 'Request failed')
    }

    const data = await response.json()

    if (schema) {
      return parseResponse(schema, data, endpoint)
    }

    return data as T
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') {
      // Only OUR timeout is a real failure. A cancellation coming from the
      // caller's signal (React Query aborting an in-flight query on
      // navigation/unmount) must propagate as the original AbortError:
      // translating it into a regular error breaks the library's cancellation
      // contract — the phantom failure enters the retry path and can strand
      // the query in a permanently "fetching" state (infinite spinner until a
      // full page reload).
      if (!timedOut) {
        throw error
      }
      throw new ApiError(0, 'Request timed out')
    }
    throw error
  } finally {
    clearTimeout(timeoutId)
  }
}

// Public API fetch (no auth header)
async function fetchApiPublic<T>(
  endpoint: string,
  options: RequestInit = {},
  schema?: z.ZodType<T>,
  signal?: AbortSignal,
): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  }

  const controller = new AbortController()
  let timedOut = false
  const timeoutId = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, FETCH_TIMEOUT_MS)

  if (signal) {
    if (signal.aborted) {
      controller.abort()
    } else {
      signal.addEventListener('abort', () => controller.abort(), { once: true })
    }
  }

  try {
    const response = await fetch(`${API_BASE}${endpoint}`, {
      ...options,
      headers,
      signal: controller.signal,
    })

    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: 'Unknown error' }))
      throw new ApiError(response.status, error.error || 'Request failed')
    }

    const data = await response.json()

    if (schema) {
      return parseResponse(schema, data, endpoint)
    }

    return data as T
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') {
      // See fetchApi: propagate caller-initiated cancellations untouched.
      if (!timedOut) {
        throw error
      }
      throw new ApiError(0, 'Request timed out')
    }
    throw error
  } finally {
    clearTimeout(timeoutId)
  }
}

// Schemas
export const SessionSchema = z.object({
  id: z.string().optional(),
  userDn: z.string(),
  userUid: z.string(),
  displayName: z.string(),
  mail: z.string().optional(),
  roleName: z.string(),
  permissions: z.array(z.string()),
  // How the session was opened; absent on sessions older than the field.
  authMethod: z.enum(['password', 'oidc']).optional(),
  expiresAt: z.string(),
})

// UserCreationOptionsSchema is what a new account may be made of here: the
// optional object classes configured for people, each with whether the
// directory can take it (see internal/ldap/user_classes.go).
export const UserCreationOptionsSchema = z.object({
  classes: z.array(z.object({
    name: z.string(),
    default: z.boolean(),
    available: z.boolean(),
    reason: z.string().optional(),
  })),
  sambaDomain: z.object({
    sid: z.string(),
    name: z.string().optional(),
    ridBase: z.number(),
    source: z.string(),
  }).optional(),
})
export type UserCreationOptions = z.infer<typeof UserCreationOptionsSchema>

// AuthMethodsSchema is how one may sign in, asked by the login page before
// anyone has a session.
export const AuthMethodsSchema = z.object({
  password: z.boolean(),
  oidc: z.object({ label: z.string() }).optional(),
})
export type AuthMethods = z.infer<typeof AuthMethodsSchema>

export const LoginResponseSchema = z.object({
  token: z.string(),
  session: SessionSchema,
})

// MeAvatarSchema is the current user's photo, fetched separately from the
// session (which no longer carries the base64 photo to keep session blobs lean).
export const MeAvatarSchema = z.object({
  jpegPhoto: z.string().optional(),
})

/**
 * What an entry's `pwdAccountLockedTime` means right now, resolved by the
 * backend against the policy that applies to the entry.
 *
 * `accountLocked` only says the attribute is present, and a ppolicy lockout
 * whose `pwdLockoutDuration` has elapsed leaves it present until the entry's
 * next bind — so the attribute alone cannot tell a lock in force from one the
 * directory has already stopped honouring.
 */
export const LockoutSchema = z.object({
  // manual: locked by an administrator, never lifts on its own.
  // active: a ppolicy lockout still in force (liftsAt, when the duration is not 0).
  // lifted: the duration has elapsed; the account authenticates again.
  // unknown: the applicable policy could not be read, so neither can be claimed.
  state: z.enum(['none', 'manual', 'active', 'lifted', 'unknown']),
  lockedAt: z.string().optional(),
  // When the lockout duration runs out, RFC 3339. In the past under 'lifted'.
  liftsAt: z.string().optional(),
  // The applicable pwdLockoutDuration; 0 means the lock never lifts by itself.
  durationSeconds: z.number().optional(),
  // The policy that governs this entry: its own pwdPolicySubentry, or the
  // configured LDAP_DEFAULT_POLICY_DN. Empty when neither is known.
  policyDn: z.string().optional(),
})

export type Lockout = z.infer<typeof LockoutSchema>

// How one userPassword value is stored. See ClassifyPasswordHash in
// internal/ldap/password_hash.go.
export const HashStrengthSchema = z.enum(['cleartext', 'prefix_disabled', 'weak', 'strong', 'external', 'unknown'])
export type HashStrength = z.infer<typeof HashStrengthSchema>

export const PasswordHashSchema = z.object({
  scheme: z.string(),
  algorithm: z.string(),
  strength: HashStrengthSchema,
})
export type PasswordHash = z.infer<typeof PasswordHashSchema>

export const UserSchema = z.object({
  dn: z.string(),
  uid: z.string(),
  cn: z.string(),
  givenName: z.string().optional(),
  sn: z.string(),
  displayName: z.string().optional(),
  mail: z.string().optional(),
  telephoneNumber: z.string().optional(),
  title: z.string().optional(),
  departmentNumber: z.string().optional(),
  o: z.string().optional(),
  employeeNumber: z.string().optional(),
  employeeType: z.string().optional(),
  initials: z.string().optional(),
  manager: z.string().optional(),
  uidNumber: z.number().optional(),
  gidNumber: z.number().optional(),
  homeDirectory: z.string().optional(),
  loginShell: z.string().optional(),
  gecos: z.string().optional(),
  description: z.string().optional(),
  jpegPhoto: z.string().optional(),
  sshPublicKey: z.array(z.string()).optional(),
  hasPassword: z.boolean().optional(),
  // How each userPassword value is stored — scheme and grade, never the value.
  passwordHashes: z.array(PasswordHashSchema).optional(),
  // A sambaNTPassword or sambaLMPassword is present: as good as the password.
  hasNtHash: z.boolean().optional(),
  accountLocked: z.boolean().optional(),
  objectClasses: z.array(z.string()).optional(),
  // Samba attributes
  sambaSID: z.string().optional(),
  sambaPrimaryGroupSID: z.string().optional(),
  sambaAcctFlags: z.string().optional(),
  sambaHomePath: z.string().optional(),
  sambaHomeDrive: z.string().optional(),
  sambaLogonScript: z.string().optional(),
  sambaProfilePath: z.string().optional(),
  sambaDomainName: z.string().optional(),
  sambaPwdLastSet: z.string().optional(),
  sambaPwdCanChange: z.string().optional(),
  sambaPwdMustChange: z.string().optional(),
  sambaKickoffTime: z.string().optional(),
  // Shadow attributes
  shadowLastChange: z.number().optional(),
  shadowMin: z.number().optional(),
  shadowMax: z.number().optional(),
  shadowWarning: z.number().optional(),
  shadowInactive: z.number().optional(),
  shadowExpire: z.number().optional(),
  shadowFlag: z.number().optional(),
  // Password policy operational attributes
  pwdAccountLockedTime: z.string().optional(),
  pwdEndTime: z.string().optional(),
  pwdFailureTime: z.array(z.string()).optional(),
  pwdChangedTime: z.string().optional(),
  pwdGraceUseTime: z.array(z.string()).optional(),
  pwdReset: z.boolean().optional(),
  pwdPolicySubentry: z.string().optional(),
  lockout: LockoutSchema.optional(),
})

// UserListItemSchema is the narrow projection returned by GET /users. It
// carries no photo and no password state: a row only needs these fields, and
// keeping the payload small is what makes paging worthwhile.
export const UserListItemSchema = z.object({
  dn: z.string(),
  uid: z.string(),
  cn: z.string(),
  displayName: z.string().optional(),
  mail: z.string().optional(),
  employeeType: z.string().optional(),
  hasPhoto: z.boolean().optional(),
  groupsCount: z.number().optional(),
  accountLocked: z.boolean().optional(),
  pwdAccountLockedTime: z.string().optional(),
  // The account's expiry. shadowExpire is deliberately absent: slapd ignores it,
  // so it cannot say whether the account still works.
  pwdEndTime: z.string().optional(),
  lockout: LockoutSchema.optional(),
})

export const UsersResponseSchema = z.object({
  data: z.array(UserListItemSchema),
  // Matches for the current search and status filter, across all pages.
  total: z.number(),
  // Locked/expired matches for the search term, whatever the status filter —
  // labels the "Show inactive" toggle without a second request.
  inactiveCount: z.number().optional(),
  limit: z.number().optional(),
  offset: z.number().optional(),
  truncated: z.boolean().optional(),
})

// Result of a bulk CSV import (POST /users/import, /groups/import).
export const ImportResultSchema = z.object({
  created: z.number(),
  failed: z.number(),
  results: z.array(
    z.object({
      index: z.number(),
      key: z.string(),
      status: z.enum(['created', 'error']),
      error: z.string().optional(),
    }),
  ),
})
export type ImportResult = z.infer<typeof ImportResultSchema>
export type ImportRow = Record<string, unknown>

// Result of renaming a user (POST /users/{dn}/change-uid): the renamed user
// plus any non-fatal reference-migration warnings.
export const ChangeUidResultSchema = z.object({
  user: UserSchema,
  // Tolerate null/omitted (a nil slice serialises as null) → treat as empty.
  warnings: z.array(z.string()).nullish().transform((v) => v ?? []),
})
export type ChangeUidResult = z.infer<typeof ChangeUidResultSchema>

// Result of POST /users/{dn}/change-posix-ids. The warnings are the point: the
// directory accepts the new numbers instantly, while every file on every host
// still carries the old ones and nothing here can reach them.
export const ChangePosixIDsResultSchema = z.object({
  user: UserSchema,
  warnings: z.array(z.string()).nullish().transform((v) => v ?? []),
})
export type ChangePosixIDsResult = z.infer<typeof ChangePosixIDsResultSchema>

// Result of a mutation that also had to clean up references (DELETE /users/{dn}).
// The operation itself succeeded; warnings name what it could not reach.
export const WarningsResultSchema = z.object({
  message: z.string().optional(),
  warnings: z.array(z.string()).nullish().transform((v) => v ?? []),
})

export const GroupSchema = z.object({
  dn: z.string(),
  cn: z.string(),
  gidNumber: z.number(),
  description: z.string().optional(),
  memberUid: z.array(z.string()).optional(),
  objectClasses: z.array(z.string()).optional(),
  // Samba attributes
  sambaSID: z.string().optional(),
  sambaGroupType: z.string().optional(),
  displayName: z.string().optional(),
})

// GroupsResponseSchema covers the endpoints that return whole groups
// (a user's or a group's memberships), where the member list is the point.
export const GroupsResponseSchema = z.object({
  data: z.array(GroupSchema),
  total: z.number(),
  truncated: z.boolean().optional(),
})
// Result of renaming a group (POST /groups/{dn}/change-cn): the renamed group
// plus any reference the rename could not migrate. Same shape as the user
// rename, for the same reason — sudo names a group by "%cn", a bare string the
// directory does not track.
export const ChangeGroupCNResultSchema = z.object({
  group: GroupSchema,
  warnings: z.array(z.string()).nullish().transform((v) => v ?? []),
})
export type ChangeGroupCNResult = z.infer<typeof ChangeGroupCNResultSchema>

// GroupListItemSchema is the projection returned by GET /groups: row fields
// plus a member count, instead of every group's full member list.
export const GroupListItemSchema = z.object({
  dn: z.string(),
  cn: z.string(),
  gidNumber: z.number(),
  description: z.string().optional(),
  membersCount: z.number().optional(),
})

// A group's membership, resolved server-side. The uid is the value the group
// entry stores; the rest is only present when a user entry carries that uid, so
// a dangling membership still renders instead of vanishing.
export const GroupMemberSchema = z.object({
  uid: z.string(),
  dn: z.string().optional(),
  cn: z.string().optional(),
  displayName: z.string().optional(),
  hasPhoto: z.boolean().optional(),
  // Enough to render AccountStatus: a membership list is where an account
  // nobody can use still looks like it holds every access the group grants.
  pwdAccountLockedTime: z.string().optional(),
  pwdEndTime: z.string().optional(),
  lockout: LockoutSchema.optional(),
})

export const GroupMembersResponseSchema = z.object({
  data: z.array(GroupMemberSchema),
})

export type GroupMember = z.infer<typeof GroupMemberSchema>

export const GroupListResponseSchema = z.object({
  data: z.array(GroupListItemSchema),
  total: z.number(),
  limit: z.number().optional(),
  offset: z.number().optional(),
  truncated: z.boolean().optional(),
})

export const AuditLogSchema = z.object({
  id: z.string(),
  actorDn: z.string(),
  actorUid: z.string(),
  action: z.string(),
  resourceType: z.string(),
  resourceDn: z.string().optional(),
  details: z.record(z.string(), z.unknown()).optional(),
  ipAddress: z.string().optional(),
  userAgent: z.string().optional(),
  createdAt: z.string(),
})

export const AuditLogsResponseSchema = z.object({
  data: z.array(AuditLogSchema),
  total: z.number(),
  limit: z.number(),
  offset: z.number(),
})

// Where a write the directory logged came from: this app (matched to an audit
// row), ppolicy's own bookkeeping during binds, or anything else — the writes
// nothing in the app records.
export const DirectoryChangeOriginSchema = z.enum(['external', 'ldapwarden', 'policy'])
export type DirectoryChangeOrigin = z.infer<typeof DirectoryChangeOriginSchema>

const valueList = z.array(z.string()).nullish().transform((v) => v ?? [])

export const DirectoryChangeSchema = z.object({
  id: z.string(),
  time: z.string(),
  type: z.string(),
  dn: z.string(),
  actor: z.string(),
  // add, delete, replace or increment; no values on a delete or replace means
  // the whole attribute. Redacted: a secret whose values are never shown.
  changes: z
    .array(z.object({ attribute: z.string(), op: z.string(), values: valueList, redacted: z.boolean().optional() }))
    .nullish()
    .transform((v) => v ?? []),
  old: z
    .array(z.object({ attribute: z.string(), values: valueList, redacted: z.boolean().optional() }))
    .nullish()
    .transform((v) => v ?? []),
  newRdn: z.string().optional(),
  deleteOldRdn: z.boolean().optional(),
  newSuperior: z.string().optional(),
  origin: DirectoryChangeOriginSchema.catch('external'),
  auditLogId: z.string().optional(),
})
export type DirectoryChange = z.infer<typeof DirectoryChangeSchema>

export const DirectoryChangesResponseSchema = z.object({
  // not-configured: LDAP_ACCESSLOG_BASE unset. unreadable: nothing at the base,
  // which is also what the directory says when an ACL hides it.
  status: z.enum(['ok', 'not-configured', 'unreadable']),
  base: z.string().optional(),
  bindDn: z.string(),
  from: z.string(),
  to: z.string(),
  data: z.array(DirectoryChangeSchema),
  total: z.number(),
  limit: z.number(),
  offset: z.number(),
  truncated: z.boolean(),
  counts: z.record(z.string(), z.number()),
})
export type DirectoryChangesResponse = z.infer<typeof DirectoryChangesResponseSchema>

export interface DirectoryChangesParams {
  // 'all' or one origin; the server defaults to 'external'.
  origin?: DirectoryChangeOrigin | 'all'
  type?: string
  search?: string
  from?: string
  to?: string
  limit?: number
  offset?: number
}

export const AuditActorsResponseSchema = z.object({
  data: z.array(z.string()),
})

// FieldChangeSchema is one entry of details.changes: the structured diff the
// handlers persist for update actions. A masked change (a password) reports the
// field but never a value.
export const FieldChangeSchema = z.object({
  field: z.string(),
  old: z.string().optional(),
  new: z.string().optional(),
  masked: z.boolean().optional(),
})
export type FieldChange = z.infer<typeof FieldChangeSchema>

// OverviewSchema is the dashboard payload: aggregates computed by the backend
// rather than by counting a full listing in the browser.
export const OverviewSchema = z.object({
  users: z.object({
    total: z.number(),
    active: z.number(),
    locked: z.number(),
    expired: z.number(),
    expiring: z
      .array(
        z.object({
          dn: z.string(),
          uid: z.string(),
          displayName: z.string().optional(),
          expiresAt: z.string(),
        }),
      )
      .nullish()
      .transform((v) => v ?? []),
  }),
  groups: z.number(),
  sudoRoles: z.number(),
  policies: z.number(),
  truncated: z.boolean().optional(),
})
export type Overview = z.infer<typeof OverviewSchema>

export const NextIDsSchema = z.object({
  nextUid: z.number(),
  nextGid: z.number(),
  minUid: z.number(),
  minGid: z.number(),
})

export const SudoRoleSchema = z.object({
  dn: z.string(),
  cn: z.string(),
  description: z.string().optional(),
  sudoUser: z.array(z.string()).optional(),
  sudoHost: z.array(z.string()).optional(),
  sudoCommand: z.array(z.string()).optional(),
  sudoRunAs: z.array(z.string()).optional(),
  sudoRunAsUser: z.array(z.string()).optional(),
  sudoRunAsGroup: z.array(z.string()).optional(),
  sudoOption: z.array(z.string()).optional(),
  sudoOrder: z.number().optional(),
  sudoNotBefore: z.string().optional(),
  sudoNotAfter: z.string().optional(),
})

// GET /api/server-info — which build is running, and what the UI may render.
// Readable by any authenticated session, unlike /admin/config: the readonly role
// has no settings:read, and gating the UI on that permission hid features the
// user was allowed to use.
export const ServerInfoSchema = z.object({
  version: z.object({
    version: z.string(),
    revision: z.string().optional(),
    modified: z.boolean().optional(),
  }),
  modules: z.array(z.string()).nullish().transform((v) => v ?? []),
  usersObjects: z.array(z.string()).nullish().transform((v) => v ?? []),
  groupsObjects: z.array(z.string()).nullish().transform((v) => v ?? []),
  capabilities: z.object({
    scheduledExpirySupported: z.boolean().optional(),
    policyEnforcement: z.string().optional(),
    netgroupsSupported: z.boolean().optional(),
  }),
  // The tabs: what each one manages, where, and under which label. See
  // internal/config/collections.go.
  collections: z.array(z.lazy(() => CollectionSchema)).nullish().transform((v) => v ?? []),
})
export type ServerInfo = z.infer<typeof ServerInfoSchema>

export const CollectionKindSchema = z.enum(['people', 'groups', 'sudo', 'netgroups', 'policies', 'services', 'hosts'])
export type CollectionKind = z.infer<typeof CollectionKindSchema>

export const CollectionSchema = z.object({
  key: z.string(),
  kind: CollectionKindSchema,
  label: z.string(),
  // Full DN, so an entry's DN can be matched to its collection.
  base: z.string(),
  objectClasses: z.array(z.string()).nullish().transform((v) => v ?? []),
})
export type Collection = z.infer<typeof CollectionSchema>

export const NetgroupTripleSchema = z.object({
  // Any slot may be empty, and empty means "any" — never "none". A netgroup
  // whose host slots are all empty matches every host; see the expansion's
  // openHost for why that cannot be read off an empty list.
  host: z.string(),
  user: z.string(),
  domain: z.string(),
})

export const NetgroupSchema = z.object({
  dn: z.string(),
  cn: z.string(),
  description: z.string().optional(),
  triples: z.array(NetgroupTripleSchema),
  // Stored values the server could not parse. Shown, never silently dropped:
  // they are also the ones a rename cannot migrate.
  malformed: z.array(z.string()).optional(),
  members: z.array(z.string()).optional(),
})

export const NetgroupsResponseSchema = z.object({
  data: z.array(NetgroupSchema),
  total: z.number(),
  limit: z.number().optional(),
  offset: z.number().optional(),
  truncated: z.boolean().optional(),
})

export const NetgroupMemberSchema = z.object({
  name: z.string(),
  // The nested netgroup that contributed this name; absent when named directly.
  via: z.string().optional(),
})

export const NetgroupExpansionSchema = z.object({
  root: z.string(),
  users: z.array(NetgroupMemberSchema),
  hosts: z.array(NetgroupMemberSchema),
  // Netgroups contributing a triple with that slot left open, i.e. matching
  // every name. Non-empty means "all", which an empty users/hosts list cannot
  // express on its own.
  openUser: z.array(z.string()).optional(),
  openHost: z.array(z.string()).optional(),
  cycles: z.array(z.string()).optional(),
  dangling: z.array(z.string()).optional(),
})

export const PolicyDeleteResponseSchema = z.object({
  message: z.string(),
  warnings: z.array(z.string()).default([]),
})

export const GroupDeleteResponseSchema = z.object({
  message: z.string(),
  warnings: z.array(z.string()).default([]),
})

export const NetgroupDeleteResponseSchema = z.object({
  message: z.string(),
  warnings: z.array(z.string()).default([]),
})

export const SudoRoleGrantSchema = SudoRoleSchema.extend({
  // The sudoUser values that matched: the uid itself, "ALL", "%group" or
  // "+netgroup". A role can be reached by more than one at once, and a role
  // reached through a group or a netgroup is edited somewhere other than the
  // user's page.
  via: z.array(z.string()).default([]),
})

export const SudoRoleGrantsResponseSchema = z.object({
  data: z.array(SudoRoleGrantSchema),
  total: z.number().optional(),
})

export const UserNetgroupsResponseSchema = z.object({
  data: z.array(
    z.object({
      cn: z.string(),
      // False when the user is only reached through a nesting parent, which is
      // not the netgroup to edit to remove them.
      direct: z.boolean(),
    }),
  ),
})

export const SudoRolesResponseSchema = z.object({
  data: z.array(SudoRoleSchema),
  total: z.number(),
  limit: z.number().optional(),
  offset: z.number().optional(),
  truncated: z.boolean().optional(),
})

export const PasswordPolicySchema = z.object({
  dn: z.string(),
  cn: z.string(),
  description: z.string().optional(),
  pwdAttribute: z.string().optional(),
  pwdMinAge: z.number().optional(),
  pwdMaxAge: z.number().optional(),
  pwdInHistory: z.number().optional(),
  pwdCheckQuality: z.number().optional(),
  pwdMinLength: z.number().optional(),
  pwdExpireWarning: z.number().optional(),
  pwdGraceAuthNLimit: z.number().optional(),
  pwdLockout: z.boolean().optional(),
  pwdLockoutDuration: z.number().optional(),
  pwdMaxFailure: z.number().optional(),
  pwdFailureCountInterval: z.number().optional(),
  pwdMustChange: z.boolean().optional(),
  pwdAllowUserChange: z.boolean().optional(),
  pwdSafeModify: z.boolean().optional(),
  pwdCheckModule: z.string().optional(),
})

export const PasswordPoliciesResponseSchema = z.object({
  data: z.array(PasswordPolicySchema),
  total: z.number(),
  limit: z.number().optional(),
  offset: z.number().optional(),
  truncated: z.boolean().optional(),
})

// Whether the directory actually enforces a password policy. "unknown" is the
// normal answer and means the app cannot tell from its bind identity — every
// readable signal is identical either way — not that anything is wrong. Only a
// self-test, or a readable cn=config, settles it. "lock-ignored": a policy applies
// and honours expiry, but not locks, because its pwdLockout is off.
export const PolicyEnforcementSchema = z
  .enum(['enforced', 'lock-ignored', 'not-enforced', 'unknown'])
  .catch('unknown')
export type PolicyEnforcement = z.infer<typeof PolicyEnforcementSchema>

// How much of the tree under the base an LDIF export covers.
export type ExportScope = 'sub' | 'one' | 'base'

// Outcome of POST /admin/policy-selftest.
export const PolicySelfTestSchema = z.object({
  result: PolicyEnforcementSchema,
  probeDn: z.string(),
  steps: z.array(z.string()).nullish().transform((v) => v ?? []),
  cleanedUp: z.boolean(),
  detail: z.string().optional(),
})
export type PolicySelfTest = z.infer<typeof PolicySelfTestSchema>

export const ConfigValueSchema = z.object({
  value: z.union([z.string(), z.number(), z.boolean(), z.array(z.string())]),
  // 'file': a secret read from the file its <VAR>_FILE variable names, or a value
  // from the collections file. envVar says which.
  source: z.enum(['env', 'file', 'default']),
  envVar: z.string().optional(),
})

export const ConfigResponseSchema = z.object({
  server: z.object({
    host: ConfigValueSchema,
    port: ConfigValueSchema,
  }),
  database: z.object({
    url: ConfigValueSchema,
  }),
  ldap: z.object({
    url: ConfigValueSchema,
    baseDn: ConfigValueSchema,
    bindDn: ConfigValueSchema,
    userOu: ConfigValueSchema,
    groupOu: ConfigValueSchema,
    sudoersOu: ConfigValueSchema,
    ppolicyOu: ConfigValueSchema,
    netgroupOu: ConfigValueSchema,
    serviceOus: ConfigValueSchema,
    hostOus: ConfigValueSchema,
    defaultPolicyDn: ConfigValueSchema,
    sambaDomainSid: ConfigValueSchema,
    minUid: ConfigValueSchema,
    minGid: ConfigValueSchema,
    tlsMode: ConfigValueSchema,
    tlsSkipVerify: ConfigValueSchema,
    tlsCaFile: ConfigValueSchema,
    tlsCertFile: ConfigValueSchema,
    tlsKeyFile: ConfigValueSchema,
  }),
  session: z.object({
    ttl: ConfigValueSchema,
  }),
  app: z.object({
    adminGroup: ConfigValueSchema,
    organization: ConfigValueSchema,
    publicUrl: ConfigValueSchema,
    modules: ConfigValueSchema,
    usersObjects: ConfigValueSchema,
    usersDefaultObjects: ConfigValueSchema,
    groupsObjects: ConfigValueSchema,
  }),
  // Probed from the directory, not configured — no env var behind these.
  capabilities: z
    .object({
      // Whether pwdEndTime can be written at all, not whether writing it will be
      // enforced — that is policyEnforcement, a genuinely different question.
      scheduledExpirySupported: z.boolean(),
      policyEnforcement: PolicyEnforcementSchema,
      // Whether the directory declares nisNetgroup. Says nothing about whether
      // sudo will honour a "+netgroup" grant — that is decided on each client by
      // NSS, ldap.conf or SSSD, and is not visible from the directory at all.
      // Defaulted so an older backend does not fail validation.
      netgroupsSupported: z.boolean().default(false),
    })
    .optional(),
  mail: z.object({
    host: ConfigValueSchema,
    port: ConfigValueSchema,
    user: ConfigValueSchema,
    password: ConfigValueSchema,
    from: ConfigValueSchema,
    ssl: ConfigValueSchema,
  }),
  oidc: z.object({
    enabled: z.boolean(),
    issuerUrl: ConfigValueSchema,
    clientId: ConfigValueSchema,
    clientSecret: ConfigValueSchema,
    redirectUrl: ConfigValueSchema,
    scopes: ConfigValueSchema,
    claim: ConfigValueSchema,
    ldapAttribute: ConfigValueSchema,
    passwordLogin: ConfigValueSchema,
  }),
})

export const PasswordResetInfoSchema = z.object({
  uid: z.string(),
  displayName: z.string(),
  organization: z.string(),
})

export const SchemaSchema = z.object({
  objectClasses: z.record(z.string(), z.object({
    oid: z.string(),
    name: z.string(),
    description: z.string().optional(),
    superior: z.array(z.string()).optional(),
    kind: z.string(),
    must: z.array(z.string()).optional(),
    may: z.array(z.string()).optional(),
  })),
  attributeTypes: z.record(z.string(), z.object({
    oid: z.string(),
    name: z.string(),
    description: z.string().optional(),
    syntax: z.string().optional(),
    singleValue: z.boolean(),
    noUserModification: z.boolean(),
    usage: z.string().optional(),
  })),
})

// Types
export type Session = z.infer<typeof SessionSchema>
export type LoginResponse = z.infer<typeof LoginResponseSchema>
export type User = z.infer<typeof UserSchema>
export type UserListItem = z.infer<typeof UserListItemSchema>
export type UsersResponse = z.infer<typeof UsersResponseSchema>
export type Group = z.infer<typeof GroupSchema>
export type GroupListItem = z.infer<typeof GroupListItemSchema>
export type GroupsResponse = z.infer<typeof GroupsResponseSchema>
export type GroupListResponse = z.infer<typeof GroupListResponseSchema>
export type AuditLog = z.infer<typeof AuditLogSchema>
export type AuditLogsResponse = z.infer<typeof AuditLogsResponseSchema>
export type NextIDs = z.infer<typeof NextIDsSchema>
export type SudoRole = z.infer<typeof SudoRoleSchema>
export type SudoRolesResponse = z.infer<typeof SudoRolesResponseSchema>
export type SudoRoleGrant = z.infer<typeof SudoRoleGrantSchema>
export type Netgroup = z.infer<typeof NetgroupSchema>
export type NetgroupTriple = z.infer<typeof NetgroupTripleSchema>
export type NetgroupsResponse = z.infer<typeof NetgroupsResponseSchema>
export type NetgroupExpansion = z.infer<typeof NetgroupExpansionSchema>
export type PasswordPolicy = z.infer<typeof PasswordPolicySchema>
export type PasswordPoliciesResponse = z.infer<typeof PasswordPoliciesResponseSchema>
export type ConfigValue = z.infer<typeof ConfigValueSchema>
export type ConfigResponse = z.infer<typeof ConfigResponseSchema>
export type PasswordResetInfo = z.infer<typeof PasswordResetInfoSchema>

// Scheduled Tasks schemas
export const TaskRunSchema = z.object({
  id: z.string(),
  taskName: z.string(),
  startedAt: z.string(),
  completedAt: z.string().nullable().optional(),
  status: z.string(),
  usersChecked: z.number(),
  notificationsSent: z.number(),
  errors: z.array(z.string()).nullable().optional(),
  triggeredBy: z.string(),
})

export const TaskRunsResponseSchema = z.object({
  data: z.array(TaskRunSchema),
  total: z.number(),
})

// One configured task's standing. `overdue` is the server comparing the schedule
// against the history: a run that never happened leaves no row to list.
export const TaskHealthSchema = z.object({
  taskName: z.string(),
  schedule: z.string(),
  lastRun: TaskRunSchema.nullable(),
  overdue: z.boolean(),
  expectedAt: z.string().optional(),
  nextRun: z.string(),
})

export type TaskHealth = z.infer<typeof TaskHealthSchema>

export const TaskHealthResponseSchema = z.object({
  data: z.array(TaskHealthSchema),
})

export const TriggerTaskResponseSchema = z.object({
  runId: z.string(),
  taskName: z.string(),
  usersChecked: z.number(),
  notificationsSent: z.number(),
  errors: z.array(z.string()).nullable().optional(),
})

export const ScheduledTasksConfigSchema = z.object({
  usersExpiration: ConfigValueSchema,
  passwordsExpiration: ConfigValueSchema,
  // The lockout scan runs far more often than the expiration tasks: it looks for
  // something the directory erases at the account's next sign-in.
  lockoutScan: ConfigValueSchema,
})

// --- Service accounts and hosts ---------------------------------------------

export const ServiceListItemSchema = z.object({
  dn: z.string(),
  uid: z.string(),
  description: z.string().optional(),
  pwdEndTime: z.string().optional(),
  lockout: LockoutSchema.optional(),
})
export type ServiceListItem = z.infer<typeof ServiceListItemSchema>

export const ServicesResponseSchema = z.object({
  data: z.array(ServiceListItemSchema).nullish().transform((v) => v ?? []),
  total: z.number(),
  truncated: z.boolean().optional(),
})

export const ServiceSchema = z.object({
  dn: z.string(),
  uid: z.string(),
  description: z.string().optional(),
  host: z.array(z.string()).nullish().transform((v) => v ?? []),
  objectClasses: z.array(z.string()).nullish().transform((v) => v ?? []),
  hasPassword: z.boolean(),
  passwordHashes: z.array(PasswordHashSchema).optional(),
  pwdAccountLockedTime: z.string().optional(),
  pwdEndTime: z.string().optional(),
  pwdChangedTime: z.string().optional(),
  pwdFailureTime: z.array(z.string()).optional(),
  pwdReset: z.boolean().optional(),
  pwdPolicySubentry: z.string().optional(),
  lockout: LockoutSchema.optional(),
})
export type Service = z.infer<typeof ServiceSchema>

export const ServiceUsageSchema = z.object({
  groups: z.array(z.object({ dn: z.string(), cn: z.string() })).nullish().transform((v) => v ?? []),
  sudoRoles: z
    .array(z.object({ dn: z.string(), cn: z.string(), via: z.array(z.string()).nullish().transform((v) => v ?? []) }))
    .nullish()
    .transform((v) => v ?? []),
  netgroups: z.array(z.object({ cn: z.string(), direct: z.boolean() })).nullish().transform((v) => v ?? []),
})
export type ServiceUsage = z.infer<typeof ServiceUsageSchema>

export const HostSchema = z.object({
  dn: z.string(),
  cn: z.string(),
  aliases: z.array(z.string()).nullish().transform((v) => v ?? []),
  ipHostNumber: z.array(z.string()).nullish().transform((v) => v ?? []),
  description: z.string().optional(),
  l: z.string().optional(),
  objectClasses: z.array(z.string()).nullish().transform((v) => v ?? []),
})
export type Host = z.infer<typeof HostSchema>

export const HostsResponseSchema = z.object({
  data: z.array(HostSchema).nullish().transform((v) => v ?? []),
  total: z.number(),
  truncated: z.boolean().optional(),
})

export const HostUsageSchema = z.object({
  netgroups: z.array(z.object({ cn: z.string(), direct: z.boolean() })).nullish().transform((v) => v ?? []),
  sudoRoles: z
    .array(z.object({ dn: z.string(), cn: z.string(), via: z.array(z.string()).nullish().transform((v) => v ?? []) }))
    .nullish()
    .transform((v) => v ?? []),
})
export type HostUsage = z.infer<typeof HostUsageSchema>

export interface HostInput {
  cn?: string
  aliases: string[]
  ipHostNumber: string[]
  description: string
  l: string
}

// --- Admin overview and reports ---------------------------------------------

export const FindingSeveritySchema = z.enum(['critical', 'warning', 'info'])
export type FindingSeverity = z.infer<typeof FindingSeveritySchema>

export const AttentionItemSchema = z.object({
  code: z.string(),
  severity: FindingSeveritySchema,
  params: z.record(z.string(), z.string()).optional(),
})
export type AttentionItem = z.infer<typeof AttentionItemSchema>

export const AttentionResponseSchema = z.object({ data: z.array(AttentionItemSchema) })

export const AdminHealthSchema = z.object({
  version: ServerInfoSchema.shape.version,
  goVersion: z.string(),
  startedAt: z.string(),
  uptimeSeconds: z.number(),
  checks: z.array(
    z.object({ name: z.string(), ok: z.boolean(), latencyMs: z.number(), error: z.string().optional() }),
  ),
  runtime: z.object({
    goroutines: z.number(),
    heapAllocBytes: z.number(),
    sysBytes: z.number(),
    numCpu: z.number(),
    numGc: z.number(),
  }),
  activeSessions: z.number(),
})
export type AdminHealth = z.infer<typeof AdminHealthSchema>

export const ReportAccountSchema = z.object({
  dn: z.string(),
  uid: z.string(),
  kind: z.enum(['user', 'service']).optional(),
  displayName: z.string().optional(),
  detail: z.string().optional(),
})

export const PasswordReportSchema = z.object({
  generatedAt: z.string(),
  accounts: z.number(),
  withPassword: z.number(),
  maxAgeDays: z.number(),
  schemes: z.array(
    z.object({ scheme: z.string(), algorithm: z.string(), strength: HashStrengthSchema, count: z.number() }),
  ),
  findings: z.array(
    z.object({
      code: z.string(),
      severity: FindingSeveritySchema,
      count: z.number(),
      accounts: z.array(ReportAccountSchema),
      truncated: z.boolean(),
    }),
  ),
})
export type PasswordReport = z.infer<typeof PasswordReportSchema>

export const HygieneItemSchema = z.object({
  dn: z.string(),
  name: z.string(),
  kind: z.enum(['user', 'service', 'group', 'sudorole', 'netgroup', 'host']),
  detail: z.string(),
})
export type HygieneItem = z.infer<typeof HygieneItemSchema>

export const HygieneReportSchema = z.object({
  generatedAt: z.string(),
  scanned: z.object({
    users: z.number(),
    services: z.number().optional(),
    groups: z.number(),
    sudoRoles: z.number(),
    netgroups: z.number(),
    hosts: z.number().optional(),
  }),
  findings: z.array(
    z.object({
      code: z.string(),
      severity: FindingSeveritySchema,
      count: z.number(),
      items: z.array(HygieneItemSchema),
      truncated: z.boolean(),
    }),
  ),
  skipped: z.array(z.string()),
})
export type HygieneReport = z.infer<typeof HygieneReportSchema>

export const ActiveSessionSchema = z.object({
  id: z.string(),
  userDn: z.string(),
  userUid: z.string(),
  displayName: z.string(),
  roleName: z.string(),
  authMethod: z.enum(['password', 'oidc']).optional(),
  createdAt: z.string(),
  expiresAt: z.string(),
  current: z.boolean(),
})
export type ActiveSession = z.infer<typeof ActiveSessionSchema>

export const SessionsResponseSchema = z.object({ data: z.array(ActiveSessionSchema) })

export type TaskRun = z.infer<typeof TaskRunSchema>
export type TaskRunsResponse = z.infer<typeof TaskRunsResponseSchema>
export type TriggerTaskResponse = z.infer<typeof TriggerTaskResponseSchema>
export type ScheduledTasksConfig = z.infer<typeof ScheduledTasksConfigSchema>
export type Schema = z.infer<typeof SchemaSchema>

// Paging, sorting and filtering accepted by the user and group list endpoints.
// Omitting `limit` returns every match up to LDAP_SEARCH_SIZE_LIMIT, silently:
// always pass one. Pickers go through usePickerSearch, which does.
export interface ListParams {
  search?: string
  sort?: string
  order?: 'asc' | 'desc'
  limit?: number
  offset?: number
  status?: 'active' | 'inactive'
}

function listQuery(params?: ListParams): string {
  if (!params) return ''
  const q = new URLSearchParams()
  const search = params.search?.trim()
  if (search) q.set('search', search)
  if (params.sort) q.set('sort', params.sort)
  if (params.order) q.set('order', params.order)
  if (params.limit) q.set('limit', String(params.limit))
  if (params.offset) q.set('offset', String(params.offset))
  if (params.status) q.set('status', params.status)
  const query = q.toString()
  return query ? `?${query}` : ''
}

// URL of a user's photo. Used as an <img> source in lists so the browser
// fetches and caches the visible rows' photos itself.
export function userPhotoUrl(dn: string): string {
  return `${API_BASE}/users/${encodeURIComponent(dn)}/photo`
}

// Filters accepted by the audit log listing and its CSV export. The two take
// the same set so an export always covers the view it was taken from.
export interface AuditLogParams {
  actorUid?: string
  resourceType?: string
  action?: string
  // Comma-separated actions to leave out.
  excludeActions?: string
  // Substring match over the actor uid and the resource DN.
  search?: string
  // Inclusive day bounds, YYYY-MM-DD.
  from?: string
  to?: string
}

function auditQuery(params?: AuditLogParams & { limit?: number; offset?: number }): string {
  if (!params) return ''
  const q = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '' && value !== 0) {
      q.set(key, String(value))
    }
  }
  const query = q.toString()
  return query ? `?${query}` : ''
}

// API functions
export const api = {
  auth: {
    login: (username: string, password: string) =>
      fetchApi('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      }, LoginResponseSchema),

    logout: () =>
      fetchApi('/auth/logout', { method: 'POST' }),

    methods: (signal?: AbortSignal) =>
      fetchApi('/auth/methods', {}, AuthMethodsSchema, signal),

    me: (signal?: AbortSignal) =>
      fetchApi('/auth/me', {}, SessionSchema, signal),

    avatar: (signal?: AbortSignal) =>
      fetchApi('/auth/me/avatar', {}, MeAvatarSchema, signal),

    changePassword: (currentPassword: string, password: string) =>
      fetchApi('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, password }),
      }),
  },

  users: {
    list: (params?: ListParams, signal?: AbortSignal) =>
      fetchApi(`/users${listQuery(params)}`, {}, UsersResponseSchema, signal),

    get: (dn: string, signal?: AbortSignal) =>
      fetchApi(`/users/${encodeURIComponent(dn)}`, {}, UserSchema, signal),

    create: (data: {
      uid: string
      givenName: string
      sn: string
      cn?: string
      displayName?: string
      mail?: string
      telephoneNumber?: string
      title?: string
      departmentNumber?: string
      o?: string
      employeeType?: string
      uidNumber: number
      gidNumber: number
      homeDirectory?: string
      loginShell?: string
      password?: string
      description?: string
      groups?: string[]  // Group CNs to add the user to
      createPrimaryGroup?: boolean  // If true, create a posixGroup with CN=UID and the given gidNumber
      expirationDate?: string  // ISO date format (YYYY-MM-DD) for account expiration
      objectClasses?: string[]  // The full list; omitted, the server's defaults
      sshPublicKeys?: string[]  // With ldapPublicKey, which requires one
      samba?: {  // With sambaSamAccount; the SID is derived server-side
        sambaAcctFlags?: string
        sambaHomePath?: string
        sambaHomeDrive?: string
        sambaLogonScript?: string
        sambaProfilePath?: string
      }
    }) =>
      fetchApi('/users', {
        method: 'POST',
        body: JSON.stringify(data),
      }, UserSchema.extend({ warnings: z.array(z.string()).optional() })),

    creationOptions: (signal?: AbortSignal) =>
      fetchApi('/users/creation-options', {}, UserCreationOptionsSchema, signal),

    update: (dn: string, data: Partial<User> & { password?: string }) =>
      fetchApi(`/users/${encodeURIComponent(dn)}`, {
        method: 'PUT',
        body: JSON.stringify(data),
      }, UserSchema),

    delete: (dn: string) =>
      fetchApi(`/users/${encodeURIComponent(dn)}`, { method: 'DELETE' }, WarningsResultSchema),

    import: (rows: ImportRow[]) =>
      fetchApi('/users/import', { method: 'POST', body: JSON.stringify({ rows }) }, ImportResultSchema),

    getGroups: (dn: string, signal?: AbortSignal) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/groups`, {}, GroupsResponseSchema, signal),

    changePosixIds: (dn: string, ids: { uidNumber?: number; gidNumber?: number }) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/change-posix-ids`, {
        method: 'POST',
        body: JSON.stringify(ids),
      }, ChangePosixIDsResultSchema),

    changeUid: (dn: string, newUid: string) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/change-uid`, {
        method: 'POST',
        body: JSON.stringify({ newUid }),
      }, ChangeUidResultSchema),

    lock: (dn: string) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/lock`, { method: 'POST' }),

    unlock: (dn: string) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/unlock`, { method: 'POST' }),

    setExpiration: (dn: string, expirationDate: string | null) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/expiration`, {
        method: 'PUT',
        body: JSON.stringify({ expirationDate: expirationDate || '' }),
      }),

    changePassword: (dn: string, password: string) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/password`, {
        method: 'POST',
        body: JSON.stringify({ password }),
      }),

    removePassword: (dn: string) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/password`, {
        method: 'DELETE',
      }),

    setSSHKeys: (dn: string, keys: string[]) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/ssh-keys`, {
        method: 'PUT',
        body: JSON.stringify({ keys }),
      }, UserSchema),

    addSSHKey: (dn: string, key: string) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/ssh-keys`, {
        method: 'POST',
        body: JSON.stringify({ key }),
      }, UserSchema),

    removeSSHKey: (dn: string, key: string) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/ssh-keys`, {
        method: 'DELETE',
        body: JSON.stringify({ key }),
      }, UserSchema),

    getSudoRoles: (dn: string, signal?: AbortSignal) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/sudo-roles`, {}, SudoRoleGrantsResponseSchema, signal),

    getNetgroups: (dn: string, signal?: AbortSignal) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/netgroups`, {}, UserNetgroupsResponseSchema, signal),

    sendPasswordReset: (dn: string) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/send-password-reset`, { method: 'POST' }),

    updateSamba: (dn: string, data: {
      sambaSID?: string
      sambaPrimaryGroupSID?: string
      sambaAcctFlags?: string
      sambaHomePath?: string
      sambaHomeDrive?: string
      sambaLogonScript?: string
      sambaProfilePath?: string
      sambaDomainName?: string
    }) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/samba`, {
        method: 'PUT',
        body: JSON.stringify(data),
      }, UserSchema),

    updateShadow: (dn: string, data: {
      shadowLastChange?: number
      shadowMin?: number
      shadowMax?: number
      shadowWarning?: number
      shadowInactive?: number
      shadowExpire?: number
      shadowFlag?: number
    }) =>
      fetchApi(`/users/${encodeURIComponent(dn)}/shadow`, {
        method: 'PUT',
        body: JSON.stringify(data),
      }, UserSchema),
  },

  groups: {
    list: (params?: ListParams, signal?: AbortSignal) =>
      fetchApi(`/groups${listQuery(params)}`, {}, GroupListResponseSchema, signal),

    get: (dn: string, signal?: AbortSignal) =>
      fetchApi(`/groups/${encodeURIComponent(dn)}`, {}, GroupSchema, signal),

    create: (data: {
      cn: string
      gidNumber: number
      description?: string
      memberUid?: string[]
    }) =>
      fetchApi('/groups', {
        method: 'POST',
        body: JSON.stringify(data),
      }, GroupSchema),

    update: (dn: string, data: { description?: string; memberUid?: string[] }) =>
      fetchApi(`/groups/${encodeURIComponent(dn)}`, {
        method: 'PUT',
        body: JSON.stringify(data),
      }, GroupSchema),

    // Answers with warnings: sudo grants to "%cn" and primary members hold the
    // gidNumber, and neither follows the entry when it is deleted.
    delete: (dn: string) =>
      fetchApi(`/groups/${encodeURIComponent(dn)}`, { method: 'DELETE' },
        GroupDeleteResponseSchema),

    import: (rows: ImportRow[]) =>
      fetchApi('/groups/import', { method: 'POST', body: JSON.stringify({ rows }) }, ImportResultSchema),

    changeCn: (dn: string, newCn: string) =>
      fetchApi(`/groups/${encodeURIComponent(dn)}/change-cn`, {
        method: 'POST',
        body: JSON.stringify({ newCn }),
      }, ChangeGroupCNResultSchema),

    addMember: (dn: string, memberUid: string) =>
      fetchApi(`/groups/${encodeURIComponent(dn)}/members`, {
        method: 'POST',
        body: JSON.stringify({ memberUid }),
      }),

    removeMember: (dn: string, memberUid: string) =>
      fetchApi(`/groups/${encodeURIComponent(dn)}/members`, {
        method: 'DELETE',
        body: JSON.stringify({ memberUid }),
      }),

    members: (dn: string, signal?: AbortSignal) =>
      fetchApi(`/groups/${encodeURIComponent(dn)}/members`, {}, GroupMembersResponseSchema, signal),

    getSudoRoles: (dn: string, signal?: AbortSignal) =>
      fetchApi(`/groups/${encodeURIComponent(dn)}/sudo-roles`, {}, SudoRolesResponseSchema, signal),

    updateSamba: (dn: string, data: {
      sambaSID?: string
      sambaGroupType?: string
      displayName?: string
    }) =>
      fetchApi(`/groups/${encodeURIComponent(dn)}/samba`, {
        method: 'PUT',
        body: JSON.stringify(data),
      }, GroupSchema),
  },

  // Service accounts and hosts, per collection: `collection` is its key.
  services: {
    list: (collection: string, params?: ListParams, signal?: AbortSignal) =>
      fetchApi(`/services/${collection}${listQuery(params)}`, {}, ServicesResponseSchema, signal),
    get: (collection: string, dn: string, signal?: AbortSignal) =>
      fetchApi(`/services/${collection}/${encodeURIComponent(dn)}`, {}, ServiceSchema, signal),
    usage: (collection: string, dn: string, signal?: AbortSignal) =>
      fetchApi(`/services/${collection}/${encodeURIComponent(dn)}/usage`, {}, ServiceUsageSchema, signal),
    create: (collection: string, data: { uid: string; description?: string; host?: string[]; password: string; pwdPolicySubentry?: string }) =>
      fetchApi(`/services/${collection}/`, { method: 'POST', body: JSON.stringify(data) }, ServiceSchema),
    update: (collection: string, dn: string, data: { description?: string; host?: string[]; pwdPolicySubentry?: string }) =>
      fetchApi(`/services/${collection}/${encodeURIComponent(dn)}`, { method: 'PUT', body: JSON.stringify(data) }, ServiceSchema),
    delete: (collection: string, dn: string) =>
      fetchApi(`/services/${collection}/${encodeURIComponent(dn)}`, { method: 'DELETE' }, WarningsResultSchema),
    lock: (collection: string, dn: string) =>
      fetchApi(`/services/${collection}/${encodeURIComponent(dn)}/lock`, { method: 'POST' }, ServiceSchema),
    unlock: (collection: string, dn: string) =>
      fetchApi(`/services/${collection}/${encodeURIComponent(dn)}/unlock`, { method: 'POST' }, ServiceSchema),
    setPassword: (collection: string, dn: string, password: string) =>
      fetchApi(`/services/${collection}/${encodeURIComponent(dn)}/password`, { method: 'POST', body: JSON.stringify({ password }) }, ServiceSchema),
    setExpiration: (collection: string, dn: string, expirationDate: string) =>
      fetchApi(`/services/${collection}/${encodeURIComponent(dn)}/expiration`, { method: 'PUT', body: JSON.stringify({ expirationDate }) }, ServiceSchema),
  },

  hosts: {
    list: (collection: string, params?: ListParams, signal?: AbortSignal) =>
      fetchApi(`/hosts/${collection}${listQuery(params)}`, {}, HostsResponseSchema, signal),
    get: (collection: string, dn: string, signal?: AbortSignal) =>
      fetchApi(`/hosts/${collection}/${encodeURIComponent(dn)}`, {}, HostSchema, signal),
    usage: (collection: string, dn: string, signal?: AbortSignal) =>
      fetchApi(`/hosts/${collection}/${encodeURIComponent(dn)}/usage`, {}, HostUsageSchema, signal),
    create: (collection: string, data: HostInput) =>
      fetchApi(`/hosts/${collection}/`, { method: 'POST', body: JSON.stringify(data) }, HostSchema),
    update: (collection: string, dn: string, data: HostInput) =>
      fetchApi(`/hosts/${collection}/${encodeURIComponent(dn)}`, { method: 'PUT', body: JSON.stringify(data) }, HostSchema),
    delete: (collection: string, dn: string) =>
      fetchApi(`/hosts/${collection}/${encodeURIComponent(dn)}`, { method: 'DELETE' }, WarningsResultSchema),
  },

  netgroups: {
    list: (params?: ListParams, signal?: AbortSignal) =>
      fetchApi(`/netgroups${listQuery(params)}`, {}, NetgroupsResponseSchema, signal),

    get: (dn: string, signal?: AbortSignal) =>
      fetchApi(`/netgroups/${encodeURIComponent(dn)}`, {}, NetgroupSchema, signal),

    // Nesting resolved. A separate call because it reads the whole collection —
    // a listing that expanded every row would pay for it once per row.
    expand: (dn: string, signal?: AbortSignal) =>
      fetchApi(`/netgroups/${encodeURIComponent(dn)}/expand`, {}, NetgroupExpansionSchema, signal),

    // The sudo rules naming "+cn", on either side. The reference is a bare
    // string the directory does not track, so this search is the only way back
    // from a netgroup to what it grants.
    getSudoRoles: (dn: string, signal?: AbortSignal) =>
      fetchApi(`/netgroups/${encodeURIComponent(dn)}/sudo-roles`, {}, SudoRolesResponseSchema, signal),

    create: (data: {
      cn: string
      description?: string
      triples?: NetgroupTriple[]
      members?: string[]
    }) =>
      fetchApi('/netgroups', { method: 'POST', body: JSON.stringify(data) }, NetgroupSchema),

    // Rows carry triples as their stored text, "(host,user,domain)"; the server
    // parses them with the same parser that reads them back off the directory.
    import: (rows: ImportRow[]) =>
      fetchApi('/netgroups/import', { method: 'POST', body: JSON.stringify({ rows }) }, ImportResultSchema),

    update: (dn: string, data: {
      description?: string
      triples?: NetgroupTriple[]
      members?: string[]
    }) =>
      fetchApi(`/netgroups/${encodeURIComponent(dn)}`, {
        method: 'PUT',
        body: JSON.stringify(data),
      }, NetgroupSchema),

    // Answers with warnings: sudo names a netgroup by "+name" and nothing ties
    // that string to the entry, so deleting one can leave rules matching nobody.
    delete: (dn: string) =>
      fetchApi(`/netgroups/${encodeURIComponent(dn)}`, { method: 'DELETE' },
        NetgroupDeleteResponseSchema),
  },

  sudoRoles: {
    list: (params?: ListParams, signal?: AbortSignal) =>
      fetchApi(`/sudo-roles${listQuery(params)}`, {}, SudoRolesResponseSchema, signal),

    get: (dn: string, signal?: AbortSignal) =>
      fetchApi(`/sudo-roles/${encodeURIComponent(dn)}`, {}, SudoRoleSchema, signal),

    create: (data: {
      cn: string
      description?: string
      sudoUser?: string[]
      sudoHost?: string[]
      sudoCommand?: string[]
      sudoRunAs?: string[]
      sudoRunAsUser?: string[]
      sudoRunAsGroup?: string[]
      sudoOption?: string[]
      sudoOrder?: number
      sudoNotBefore?: string
      sudoNotAfter?: string
    }) =>
      fetchApi('/sudo-roles', {
        method: 'POST',
        body: JSON.stringify(data),
      }, SudoRoleSchema),

    update: (dn: string, data: {
      description?: string
      sudoUser?: string[]
      sudoHost?: string[]
      sudoCommand?: string[]
      sudoRunAs?: string[]
      sudoRunAsUser?: string[]
      sudoRunAsGroup?: string[]
      sudoOption?: string[]
      sudoOrder?: number
      sudoNotBefore?: string
      sudoNotAfter?: string
    }) =>
      fetchApi(`/sudo-roles/${encodeURIComponent(dn)}`, {
        method: 'PUT',
        body: JSON.stringify(data),
      }, SudoRoleSchema),

    delete: (dn: string) =>
      fetchApi(`/sudo-roles/${encodeURIComponent(dn)}`, { method: 'DELETE' }),

    addUser: (dn: string, uid: string) =>
      fetchApi(`/sudo-roles/${encodeURIComponent(dn)}/users`, {
        method: 'POST',
        body: JSON.stringify({ uid }),
      }, SudoRoleSchema),

    removeUser: (dn: string, uid: string) =>
      fetchApi(`/sudo-roles/${encodeURIComponent(dn)}/users`, {
        method: 'DELETE',
        body: JSON.stringify({ uid }),
      }, SudoRoleSchema),

    addGroup: (dn: string, cn: string) =>
      fetchApi(`/sudo-roles/${encodeURIComponent(dn)}/groups`, {
        method: 'POST',
        body: JSON.stringify({ cn }),
      }, SudoRoleSchema),

    removeGroup: (dn: string, cn: string) =>
      fetchApi(`/sudo-roles/${encodeURIComponent(dn)}/groups`, {
        method: 'DELETE',
        body: JSON.stringify({ cn }),
      }, SudoRoleSchema),
  },

  passwordPolicies: {
    list: (params?: ListParams, signal?: AbortSignal) =>
      fetchApi(`/password-policies${listQuery(params)}`, {}, PasswordPoliciesResponseSchema, signal),

    get: (dn: string, signal?: AbortSignal) =>
      fetchApi(`/password-policies/${encodeURIComponent(dn)}`, {}, PasswordPolicySchema, signal),

    create: (data: {
      cn: string
      description?: string
      pwdAttribute?: string
      pwdMinAge?: number
      pwdMaxAge?: number
      pwdInHistory?: number
      pwdCheckQuality?: number
      pwdMinLength?: number
      pwdExpireWarning?: number
      pwdGraceAuthNLimit?: number
      pwdLockout?: boolean
      pwdLockoutDuration?: number
      pwdMaxFailure?: number
      pwdFailureCountInterval?: number
      pwdMustChange?: boolean
      pwdAllowUserChange?: boolean
      pwdSafeModify?: boolean
      pwdCheckModule?: string
    }) =>
      fetchApi('/password-policies', {
        method: 'POST',
        body: JSON.stringify(data),
      }, PasswordPolicySchema),

    update: (dn: string, data: {
      description?: string
      pwdAttribute?: string
      pwdMinAge?: number
      pwdMaxAge?: number
      pwdInHistory?: number
      pwdCheckQuality?: number
      pwdMinLength?: number
      pwdExpireWarning?: number
      pwdGraceAuthNLimit?: number
      pwdLockout?: boolean
      pwdLockoutDuration?: number
      pwdMaxFailure?: number
      pwdFailureCountInterval?: number
      pwdMustChange?: boolean
      pwdAllowUserChange?: boolean
      pwdSafeModify?: boolean
      pwdCheckModule?: string
    }) =>
      fetchApi(`/password-policies/${encodeURIComponent(dn)}`, {
        method: 'PUT',
        body: JSON.stringify(data),
      }, PasswordPolicySchema),

    // Answers with warnings: accounts naming the policy in pwdPolicySubentry,
    // a DN the directory does not follow, stop getting it in silence.
    delete: (dn: string) =>
      fetchApi(`/password-policies/${encodeURIComponent(dn)}`, { method: 'DELETE' },
        PolicyDeleteResponseSchema),
  },

  schema: {
    get: (signal?: AbortSignal) =>
      fetchApi('/schema', {}, SchemaSchema, signal),

    refresh: () =>
      fetchApi('/schema/refresh', { method: 'POST' }, SchemaSchema),
  },

  auditLogs: {
    list: (params?: AuditLogParams & { limit?: number; offset?: number }, signal?: AbortSignal) =>
      fetchApi(`/audit-logs${auditQuery(params)}`, {}, AuditLogsResponseSchema, signal),

    // Actors present in the log, for the actor filter.
    actors: (signal?: AbortSignal) =>
      fetchApi('/audit-logs/actors', {}, AuditActorsResponseSchema, signal),

    // URL of the CSV export for the current filters. Handed to the browser as a
    // download rather than fetched, so a large export never sits in JS memory.
    exportUrl: (params?: AuditLogParams) => `${API_BASE}/audit-logs/export${auditQuery(params)}`,
  },

  // Writes the directory itself logged (accesslog overlay), including the ones
  // that did not come through this app.
  directoryChanges: {
    list: (params: DirectoryChangesParams, signal?: AbortSignal) =>
      fetchApi(`/directory-changes${auditQuery(params)}`, {}, DirectoryChangesResponseSchema, signal),
  },

  nextIds: {
    get: (signal?: AbortSignal) =>
      fetchApi('/next-ids', {}, NextIDsSchema, signal),
  },

  overview: {
    get: (signal?: AbortSignal) =>
      fetchApi('/overview', {}, OverviewSchema, signal),
  },

  // Which build is running, and what this session may render. Not under
  // `admin`: it needs no permission, precisely so that a read-only session gets
  // the same answer as an administrator.
  serverInfo: (signal?: AbortSignal) =>
    fetchApi('/server-info', {}, ServerInfoSchema, signal),

  admin: {
    getConfig: (signal?: AbortSignal) =>
      fetchApi('/admin/config', {}, ConfigResponseSchema, signal),

    // Writes a throwaway entry to the directory to prove whether a password
    // policy is enforced. Explicit action, never automatic.
    policySelfTest: () =>
      fetchApi('/admin/policy-selftest', { method: 'POST' }, PolicySelfTestSchema),

    // URL of an LDIF export of the directory. A download link, like the audit
    // CSV: the server streams it, and a whole directory never sits in JS memory.
    exportUrl: (params: { base: string; scope: ExportScope; operational: boolean }) => {
      const q = new URLSearchParams({ base: params.base, scope: params.scope })
      if (params.operational) q.set('operational', 'true')
      return `${API_BASE}/admin/export?${q.toString()}`
    },

    // What needs an administrator: cheap checks only, polled by the navbar.
    attention: (signal?: AbortSignal) =>
      fetchApi('/admin/attention', {}, AttentionResponseSchema, signal),

    health: (signal?: AbortSignal) =>
      fetchApi('/admin/health', {}, AdminHealthSchema, signal),

    // Audited before it runs: the answer lists the accounts easiest to break into.
    passwordReport: (maxAgeDays: number, signal?: AbortSignal) =>
      fetchApi(`/admin/reports/passwords?maxAgeDays=${maxAgeDays}`, {}, PasswordReportSchema, signal),

    hygieneReport: (signal?: AbortSignal) =>
      fetchApi('/admin/reports/hygiene', {}, HygieneReportSchema, signal),

    sessions: {
      list: (signal?: AbortSignal) =>
        fetchApi('/admin/sessions', {}, SessionsResponseSchema, signal),
      revoke: (id: string) =>
        fetchApi(`/admin/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }, z.object({ revoked: z.string() })),
    },

    sendTestMail: () =>
      fetchApi('/admin/mail/test', { method: 'POST' }, z.object({ sentTo: z.string() })),

    scheduledTasks: {
      getConfig: (signal?: AbortSignal) =>
        fetchApi('/admin/scheduled-tasks/config', {}, ScheduledTasksConfigSchema, signal),

      getRuns: (taskName?: string, signal?: AbortSignal) =>
        fetchApi(`/admin/scheduled-tasks/runs${taskName ? `?taskName=${taskName}` : ''}`, {}, TaskRunsResponseSchema, signal),

      getHealth: (signal?: AbortSignal) =>
        fetchApi('/admin/scheduled-tasks/health', {}, TaskHealthResponseSchema, signal),

      triggerUsersExpiration: () =>
        fetchApi('/admin/scheduled-tasks/users-expiration/trigger', { method: 'POST' }, TriggerTaskResponseSchema),

      triggerPasswordsExpiration: () =>
        fetchApi('/admin/scheduled-tasks/passwords-expiration/trigger', { method: 'POST' }, TriggerTaskResponseSchema),

      triggerLockoutScan: () =>
        fetchApi('/admin/scheduled-tasks/lockout-scan/trigger', { method: 'POST' }, TriggerTaskResponseSchema),
    },
  },

  passwordReset: {
    getInfo: (token: string, signal?: AbortSignal) =>
      fetchApiPublic(`/password-reset/${token}`, {}, PasswordResetInfoSchema, signal),

    confirm: (token: string, password: string) =>
      fetchApiPublic(`/password-reset/${token}`, {
        method: 'POST',
        body: JSON.stringify({ password }),
      }),
  },
}
