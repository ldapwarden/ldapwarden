# LDAP Warden API Documentation

This document describes the REST API endpoints available in LDAP Warden.

## Base URL

```
http://localhost:8000/api
```

## Authentication

Most endpoints require authentication via session cookie. First, authenticate using the login endpoint to obtain a session.

### Login

```http
POST /api/auth/login
Content-Type: application/json

{
  "username": "admin",
  "password": "admin123"
}
```

**curl example:**
```bash
curl -X POST http://localhost:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -c cookies.txt \
  -d '{"username": "admin", "password": "admin123"}'
```

**Response:**
```json
{
  "userDn": "uid=admin,ou=People,dc=example,dc=org",
  "userUid": "admin",
  "displayName": "System Administrator",
  "mail": "admin@example.org",
  "roleName": "admin",
  "permissions": ["users:read", "users:write", "users:delete", "groups:read", "groups:write", "groups:delete", "audit:read", "schema:read", "schema:write", "settings:read"]
}
```

### Sign-in methods

```http
GET /api/auth/methods
```

Public. What the login page offers: `password` is `false` only when single
sign-on is configured with `OIDC_PASSWORD_LOGIN=false`, in which case
`POST /api/auth/login` answers `403`; `oidc` is absent when single sign-on is
not configured.

```json
{ "password": true, "oidc": { "label": "Sign in with SSO" } }
```

### Single sign-on (OIDC)

```http
GET /api/auth/oidc/login?redirect=/users
GET /api/auth/oidc/callback
```

Browser navigations, not API calls; both answer `404` when single sign-on is not
configured, and share the login rate limit.

`/oidc/login` sends the browser to the provider, with a short-lived signed cookie
(`ldapwarden_oidc`) holding the state, nonce and PKCE verifier. `redirect` is
where to land afterwards — a path on this site, anything else is replaced by `/`.

`/oidc/callback` is where the provider sends the browser back. On success it sets
the session cookie and redirects to `redirect`. On failure it redirects to
`/login?sso_error=<reason>`, keeping `redirect`, where `reason` is one of
`unavailable`, `denied`, `state`, `token`, `claim`, `email_unverified`,
`unknown_user`, `ambiguous_user`, `locked`, `expired`, `internal`. Both outcomes
are audited (`login` / `login.failed` with `method: "oidc"`).

The session is that of the directory entry the configured claim designates, with
the role its groups give it — exactly as after a password sign-in. Its
`authMethod` (`password` or `oidc`) appears in `/api/auth/me` and in
`/api/admin/sessions`.

### Logout

```http
POST /api/auth/logout
```

**curl example:**
```bash
curl -X POST http://localhost:8000/api/auth/logout \
  -b cookies.txt
```

### Get Current User

```http
GET /api/auth/me
```

**curl example:**
```bash
curl http://localhost:8000/api/auth/me \
  -b cookies.txt
```

### Change Own Password

```http
POST /api/auth/change-password
Content-Type: application/json

{
  "currentPassword": "oldpassword",
  "password": "newpassword123"
}
```

`currentPassword` is checked with a bind as the user, so a failed attempt counts
toward the account's ppolicy lockout; the endpoint shares the login rate limit.
A wrong value answers `403`. On success every other session of the account is
revoked (the one making the request stays valid), and so is any pending
password-reset link.

**curl example:**
```bash
curl -X POST http://localhost:8000/api/auth/change-password \
  -H "Content-Type: application/json" \
  -b cookies.txt \
  -d '{"currentPassword": "oldpassword", "password": "newpassword123"}'
```

---

## Health

Both probes are unauthenticated and live outside `/api`, so an orchestrator can
reach them without credentials.

### Liveness

```http
GET /healthz
```

`200` with `{"status": "ok"}` for as long as the process is answering HTTP. It
checks nothing else, on purpose: a liveness probe that fails because the directory
is slow gets the container restarted, which fixes nothing and drops everyone's
session. Point a `livenessProbe` and the image's `HEALTHCHECK` here.

This replaced `GET /health`, which no longer exists.

### Readiness

```http
GET /readyz
```

`200` with `{"status": "ready"}` when the app can serve traffic, `503` with
`{"status": "degraded"}` when it cannot. Point a `readinessProbe` or a load
balancer here so requests stop arriving while they would only come back as `500`s.

Each dependency is named, with the error quoted, so an operator does not have to
guess which one is down:

```json
{
  "status": "degraded",
  "checks": {
    "database": "failed to connect to `host=localhost user=ldapwarden database=ldapwarden`",
    "sessions": "failed to connect to `host=localhost user=ldapwarden database=ldapwarden`",
    "directory": "ok"
  }
}
```

- `database` — PostgreSQL. `auditMutating` refuses every mutation when the audit log
  is unavailable, so an app that cannot reach it is read-only.
- `sessions` — the session store, in PostgreSQL next to the audit log, so it fails
  with `database`. Kept as its own check because it gates something else: without
  it nobody can sign in.
- `directory` — LDAP: the configured base DN is read, which proves the bind
  credentials work *and* that the tree is reachable.

Each check is bounded by a three-second timeout.

---

## Users

### List Users

```http
GET /api/users
```

**Required permission:** `users:read`

**Query parameters:**

| Parameter | Description | Default |
|-----------|-------------|---------|
| `search` | Case-insensitive substring match on `uid`, `cn`, `mail`, `displayName` | (none) |
| `status` | `active` or `inactive` — filters on whether the account can currently log in (locked or past its expiration date counts as inactive) | both |
| `sort` | `uid`, `displayName`, `mail`, `employeeType`, `groupsCount` | `uid` |
| `order` | `asc` or `desc` | `asc` |
| `limit` | Page size, capped at 500. `0` or omitted returns every match | (no paging) |
| `offset` | Entries to skip. An offset past the end returns an empty page, not an error | `0` |

Sorting and paging are applied over the whole matching set, so page 1 of a
descending sort holds the last entries overall. The set itself is still bounded
by `LDAP_SEARCH_SIZE_LIMIT`, which is what `truncated` reports.

**Response fields:** this endpoint returns a deliberately narrow projection —
what a list row shows, plus what sorting and the status filter need. It does
**not** include the photo, password state, object classes or the Samba / shadow
attribute blocks; fetch a single user for those.

- `total` — matches for the current `search` and `status`, across all pages.
- `inactiveCount` — locked/expired matches for `search`, whatever `status` is.
- `hasPhoto` — whether the user has a `jpegPhoto`; fetch it from
  `GET /api/users/{dn}/photo`.
- `groupsCount` — number of groups listing the user in `memberUid`.
- `lockout` — what the entry's `pwdAccountLockedTime` means right now, resolved
  against the policy that governs the entry. `accountLocked` only reports that the
  attribute is set, which a lapsed ppolicy lockout also does; `status=active` /
  `status=inactive` filter on `lockout` instead. See *Account Expiry and Locking*.

**curl example:**
```bash
curl "http://localhost:8000/api/users?search=doe&sort=uid&limit=25&offset=0" \
  -b cookies.txt
```

**Response:**
```json
{
  "data": [
    {
      "dn": "uid=admin,ou=People,dc=example,dc=org",
      "uid": "admin",
      "cn": "System Administrator",
      "displayName": "System Administrator",
      "mail": "admin@example.org",
      "employeeType": "staff",
      "hasPhoto": false,
      "groupsCount": 1,
      "accountLocked": false,
      "lockout": { "state": "none", "durationSeconds": 0 }
    }
  ],
  "total": 1,
  "inactiveCount": 0,
  "limit": 25,
  "offset": 0,
  "truncated": false
}
```

### Get User Photo

```http
GET /api/users/{dn}/photo
```

**Required permission:** `users:read`

Returns the user's `jpegPhoto` as `image/jpeg`, or `404` when they have none.
Served as an image rather than base64 inside JSON so lists can point an `<img>`
at it and let the browser fetch and cache only the rows on screen. The response
is marked `Cache-Control: private` — it is only readable with a valid session.

### Get User

```http
GET /api/users/{dn}
```

**Required permission:** `users:read`

> **Note:** The DN must be URL-encoded.

**curl example:**
```bash
# URL-encode the DN
DN="uid=admin,ou=People,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl "http://localhost:8000/api/users/$ENCODED_DN" \
  -b cookies.txt
```

The answer describes how the password is stored, never the value:

```json
{
  "hasPassword": true,
  "passwordHashes": [{ "scheme": "SSHA", "algorithm": "Salted SHA-1", "strength": "weak" }],
  "hasNtHash": false
}
```

- `passwordHashes` has one item per `userPassword` value (the attribute is
  multi-valued, and a bind succeeds against any of them). `strength` is
  `cleartext` (no `{SCHEME}` prefix), `weak` (MD5, SHA-1, single-round SHA-2, DES
  or MD5 crypt), `strong` (bcrypt, sha-crypt, yescrypt, PBKDF2, Argon2),
  `external` (`{SASL}`, `{K5KEY}`) or `unknown`. It grades the *storage*: the
  strength of a password cannot be read back from its hash.
- `hasNtHash` reports a `sambaNTPassword` or `sambaLMPassword`, which is as good as
  the password to anyone who reads it (pass-the-hash).

### Create User

```http
POST /api/users
Content-Type: application/json

{
  "uid": "jsmith",
  "givenName": "John",
  "sn": "Smith",
  "displayName": "John Smith",
  "mail": "jsmith@example.org",
  "uidNumber": 1005,
  "gidNumber": 1000,
  "password": "secretpassword123",
  "groups": ["developers"]
}
```

**Required permission:** `users:write`

**Required fields:**
- `uid` - Username
- `givenName` - First name
- `sn` - Last name (surname)
- `uidNumber` - POSIX UID
- `gidNumber` - Primary POSIX GID

**Optional fields:**
- `cn` - Common name (defaults to "givenName sn")
- `displayName` - Display name (defaults to cn)
- `mail` - Email address
- `telephoneNumber` - Phone number
- `title` - Job title
- `departmentNumber` - Department
- `employeeNumber` - Employee ID
- `employeeType` - Employee type (e.g., "Full-Time", "Contractor")
- `initials` - User initials
- `manager` - Manager DN (e.g., "uid=jdoe,ou=People,dc=example,dc=org")
- `homeDirectory` - Home directory (defaults to /home/uid)
- `loginShell` - Login shell (defaults to /bin/bash)
- `gecos` - GECOS field (user information for finger command)
- `password` - Initial password
- `description` - Description
- `objectClasses` - The complete list of object classes. Omitted: `inetOrgPerson`,
  `posixAccount`, and the optional classes marked `default` in
  `GET /api/users/creation-options`. Given: each must be one of those two or an
  available option there, otherwise `400`; the two base classes are added if left out
- `sshPublicKeys` - Array of SSH public keys, one per value; required with
  `ldapPublicKey`, refused without it
- `samba` - With `sambaSamAccount` only: `sambaAcctFlags` (default `[U          ]`),
  `sambaHomePath`, `sambaHomeDrive`, `sambaLogonScript`, `sambaProfilePath`. The SID is
  derived from the domain and the uidNumber (`2 × uidNumber + RID base`); one already
  carried by another entry answers `409`
- `groups` - Array of group CNs to add the user to after creation

The response is the created user plus `warnings`, what is left for the operator to
do — for a Samba account, the NT hash only the `smbk5pwd` overlay writes.

**curl example:**
```bash
curl -X POST http://localhost:8000/api/users \
  -H "Content-Type: application/json" \
  -b cookies.txt \
  -d '{
    "uid": "jsmith",
    "givenName": "John",
    "sn": "Smith",
    "displayName": "John Smith",
    "mail": "jsmith@example.org",
    "telephoneNumber": "+1-555-0199",
    "title": "Software Engineer",
    "departmentNumber": "Engineering",
    "uidNumber": 1005,
    "gidNumber": 1000,
    "password": "secretpassword123",
    "groups": ["developers", "engineering"]
  }'
```

**Response:**
```json
{
  "dn": "uid=jsmith,ou=People,dc=example,dc=org",
  "uid": "jsmith",
  "cn": "John Smith",
  "sn": "Smith",
  "givenName": "John",
  "displayName": "John Smith",
  "mail": "jsmith@example.org",
  "telephoneNumber": "+1-555-0199",
  "title": "Software Engineer",
  "departmentNumber": "Engineering",
  "uidNumber": 1005,
  "gidNumber": 1000,
  "homeDirectory": "/home/jsmith",
  "loginShell": "/bin/bash",
  "accountLocked": false,
  "lockout": {
    "state": "lifted",
    "lockedAt": "20260817173435Z",
    "liftsAt": "2026-08-17T17:49:35Z",
    "durationSeconds": 900,
    "policyDn": "cn=default,ou=policies,dc=example,dc=org"
  },
  "objectClasses": ["inetOrgPerson", "posixAccount", "shadowAccount"]
}
```

### User creation options

```http
GET /api/users/creation-options
```

**Required permission:** `users:write`

The optional object classes a new account may be created with: those configured
for people (`LDAPWARDEN_USERS_OBJECTS` or the people collection) that the app knows
how to fill in. Each says whether the directory can take it, and if not, why
(`not_in_schema`, `no_samba_domain`, `several_samba_domains`). `default` marks the
ones a new account gets unless told otherwise (`LDAPWARDEN_USERS_DEFAULT_OBJECTS`, or
`defaultObjectClasses` of the people collection; `shadowAccount` if unset). `sambaDomain` is the
domain new Samba SIDs are derived from, when `sambaSamAccount` is offered.

```json
{
  "classes": [
    { "name": "shadowAccount", "default": true, "available": true },
    { "name": "ldapPublicKey", "default": false, "available": false, "reason": "not_in_schema" },
    { "name": "sambaSamAccount", "default": false, "available": true }
  ],
  "sambaDomain": { "sid": "S-1-5-21-1-2-3", "name": "EXAMPLE", "ridBase": 1000, "source": "directory" }
}
```

### Update User

```http
PUT /api/users/{dn}
Content-Type: application/json

{
  "displayName": "John D. Smith",
  "title": "Senior Software Engineer"
}
```

**Required permission:** `users:write`

**curl example:**
```bash
DN="uid=jsmith,ou=People,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl -X PUT "http://localhost:8000/api/users/$ENCODED_DN" \
  -H "Content-Type: application/json" \
  -b cookies.txt \
  -d '{
    "displayName": "John D. Smith",
    "title": "Senior Software Engineer"
  }'
```

### Change a user's POSIX numbers

```http
POST /api/users/{dn}/change-posix-ids
```

**Required permission:** `users:write`

```json
{ "uidNumber": 1500, "gidNumber": 1500 }
```

Either field may be omitted to leave that number alone. Its own route rather than
part of the update, because unlike every other attribute this app edits, these two
are the identity the *filesystem* uses and nothing here can follow them there.

A `uidNumber` already held by another account is refused with `409`: two accounts
on one number are the same user as far as the kernel is concerned. A `gidNumber`
matching no group is accepted — the kernel only needs the number — but reported.

The answer carries what the change did **not** do, and that is the point of the
endpoint:

```json
{
  "user": { "uidNumber": 1500 },
  "warnings": [
    "files owned by uid 1200 on every host still belong to that number, not to 1500; they must be reassigned there (for example find / -uid 1200 -exec chown 1500 {} +)"
  ]
}
```

An entry carrying a `sambaSID` is realigned when its RID came from the old uid
number — either equal to it, which is what this app writes by default, or Samba's
`rid = 2*uid + 1000`. Any other RID means the SID follows a scheme this app does
not know, so it is left untouched and reported: rewriting one allocated by a
domain would hand the account a different principal. Either way the outcome is in
`warnings`, because a Windows client holding the old SID sees a different account.

### Delete User

```http
DELETE /api/users/{dn}
```

Removes the entry and the references other entries kept to it: the uid in every
group's `memberUid`, the uid in any `sudoRole`'s `sudoUser`, and `manager`
attributes pointing at the DN. Neither `memberUid` nor `sudoUser` stores a DN the
directory could follow, so leaving them behind would hand the uid's groups and
sudo grants to whoever gets that username next.

Roles reached through `ALL` or a `%group` are left alone — they do not name this
user. A role that named only this user is emptied but kept, and reported in
`warnings`.

```json
{
  "message": "user deleted",
  "warnings": ["sudo role \"deploy\" now has no sudoUser: it applied to \"jsmith\" only"]
}
```

The entry is deleted first and the references are then migrated best-effort, so a
cleanup failure is reported in `warnings` rather than failing the request — the
account is gone either way, and the named leftovers are the operator's to
reconcile. `404` if there is no such entry.

**Required permission:** `users:delete`

**curl example:**
```bash
DN="uid=jsmith,ou=People,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl -X DELETE "http://localhost:8000/api/users/$ENCODED_DN" \
  -b cookies.txt
```

### Lock User

```http
POST /api/users/{dn}/lock
```

**Required permission:** `users:write`

Locks the user account by adding a `!` prefix to the password hash.

**curl example:**
```bash
DN="uid=jsmith,ou=People,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl -X POST "http://localhost:8000/api/users/$ENCODED_DN/lock" \
  -b cookies.txt
```

### Unlock User

```http
POST /api/users/{dn}/unlock
```

**Required permission:** `users:write`

Unlocks the user account by removing the `!` prefix from the password hash.

**curl example:**
```bash
DN="uid=jsmith,ou=People,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl -X POST "http://localhost:8000/api/users/$ENCODED_DN/unlock" \
  -b cookies.txt
```

### Change User Password

```http
POST /api/users/{dn}/password
Content-Type: application/json

{
  "password": "newpassword123"
}
```

**Required permission:** `users:write`

**curl example:**
```bash
DN="uid=jsmith,ou=People,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl -X POST "http://localhost:8000/api/users/$ENCODED_DN/password" \
  -H "Content-Type: application/json" \
  -b cookies.txt \
  -d '{"password": "newpassword123"}'
```

### Remove User Password

```http
DELETE /api/users/{dn}/password
```

**Required permission:** `users:write`

Removes the user's password by setting `userPassword` to `!`, preventing LDAP bind authentication. The user account remains active (not locked).

**curl example:**
```bash
DN="uid=jsmith,ou=People,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl -X DELETE "http://localhost:8000/api/users/$ENCODED_DN/password" \
  -b cookies.txt
```

### Get User Groups

```http
GET /api/users/{dn}/groups
```

**Required permission:** `users:read`

**curl example:**
```bash
DN="uid=admin,ou=People,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl "http://localhost:8000/api/users/$ENCODED_DN/groups" \
  -b cookies.txt
```

### Get User Sudo Roles

```http
GET /api/users/{dn}/sudo-roles
```

**Required permission:** `users:read`

**curl example:**
```bash
DN="uid=admin,ou=People,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl "http://localhost:8000/api/users/$ENCODED_DN/sudo-roles" \
  -b cookies.txt
```

### SSH Keys

#### Set All SSH Keys

```http
PUT /api/users/{dn}/ssh-keys
Content-Type: application/json

{
  "keys": [
    "ssh-rsa AAAAB3NzaC1yc2EAAAA... user@host",
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5... user@host2"
  ]
}
```

**Required permission:** `users:write`

#### Add SSH Key

```http
POST /api/users/{dn}/ssh-keys
Content-Type: application/json

{
  "key": "ssh-rsa AAAAB3NzaC1yc2EAAAA... user@host"
}
```

**Required permission:** `users:write`

#### Remove SSH Key

```http
DELETE /api/users/{dn}/ssh-keys
Content-Type: application/json

{
  "key": "ssh-rsa AAAAB3NzaC1yc2EAAAA... user@host"
}
```

**Required permission:** `users:write`

### Send Password Reset Email

```http
POST /api/users/{dn}/send-password-reset
```

**Required permission:** `users:write`

Sends a password reset email to the user (requires mail configuration).

The link is retired, before its 24-hour expiry, by anything that makes the
account no longer the one it was sent to: the user is deleted or renamed,
locked, given a new password or `mail` by an admin, has their password removed,
or changes their own password.

---

## Groups

### List Groups

```http
GET /api/groups
```

**Required permission:** `groups:read`

**Query parameters:**

| Parameter | Description | Default |
|-----------|-------------|---------|
| `search` | Case-insensitive substring match on `cn`, `description` | (none) |
| `sort` | `cn`, `description`, `gidNumber`, `members` | `cn` |
| `order` | `asc` or `desc` | `asc` |
| `limit` | Page size, capped at 500. `0` or omitted returns every match | (no paging) |
| `offset` | Entries to skip | `0` |

**Response fields:** like the user listing, this is a narrow projection. It
reports `membersCount` rather than the `memberUid` array — fetch a single group
for its members.

**curl example:**
```bash
curl "http://localhost:8000/api/groups?sort=members&order=desc&limit=25" \
  -b cookies.txt
```

**Response:**
```json
{
  "data": [
    {
      "dn": "cn=admins,ou=Groups,dc=example,dc=org",
      "cn": "admins",
      "gidNumber": 1000,
      "description": "System administrators",
      "membersCount": 2
    }
  ],
  "total": 1,
  "limit": 25,
  "offset": 0,
  "truncated": false
}
```

### Get Group

```http
GET /api/groups/{dn}
```

**Required permission:** `groups:read`

**curl example:**
```bash
DN="cn=admins,ou=Groups,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl "http://localhost:8000/api/groups/$ENCODED_DN" \
  -b cookies.txt
```

### Create Group

```http
POST /api/groups
Content-Type: application/json

{
  "cn": "developers",
  "gidNumber": 1004,
  "description": "Development team",
  "memberUid": ["jsmith", "jdoe"]
}
```

**Required permission:** `groups:write`

**Required fields:**
- `cn` - Group name

**Optional fields:**
- `gidNumber` - POSIX GID. Omitted or `0`, the next free number is allocated
  when the entry is written; a number that is given is refused with `409` if
  another group holds it
- `description` - Group description
- `memberUid` - Array of member usernames

**curl example:**
```bash
curl -X POST http://localhost:8000/api/groups \
  -H "Content-Type: application/json" \
  -b cookies.txt \
  -d '{
    "cn": "developers",
    "gidNumber": 1004,
    "description": "Development team",
    "memberUid": ["jsmith", "jdoe"]
  }'
```

### Update Group

```http
PUT /api/groups/{dn}
Content-Type: application/json

{
  "description": "Updated description"
}
```

**Required permission:** `groups:write`

**curl example:**
```bash
DN="cn=developers,ou=Groups,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl -X PUT "http://localhost:8000/api/groups/$ENCODED_DN" \
  -H "Content-Type: application/json" \
  -b cookies.txt \
  -d '{"description": "Software Development team"}'
```

### Rename a group

```http
POST /api/groups/{dn}/change-cn
```

**Required permission:** `groups:write`

```json
{ "newCn": "platform" }
```

The `cn` is the RDN, so this renames the entry and its DN changes. Members do
not move: a POSIX group is joined by `memberUid` (a username) and by `gidNumber`
for primary members, and neither follows the name.

Sudo does. A rule grants to a group as `%cn`, a bare string nothing in the
directory tracks, so every such rule is rewritten here. `sudoRunAsGroup` holds a
group name without the prefix, which is indistinguishable from a group local to
the hosts — those are reported in `warnings` rather than rewritten.

Refused with `409` for the group named by `LDAPWARDEN_ADMIN_GROUP`: administrator
access is decided by comparing group names against that setting, so renaming it
would remove admin from everyone, with no way to undo it from the app.

Answers with the renamed group and the references it could not migrate:

```json
{ "group": { "dn": "cn=platform,ou=Groups,dc=example,dc=org", "cn": "platform" },
  "warnings": [] }
```

### Delete Group

```http
DELETE /api/groups/{dn}
```

**Required permission:** `groups:delete`

**curl example:**
```bash
DN="cn=developers,ou=Groups,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl -X DELETE "http://localhost:8000/api/groups/$ENCODED_DN" \
  -b cookies.txt
```

Answers with `warnings` naming what is left pointing at nothing: sudo roles that
still grant to `%cn` or run as the group, and accounts whose primary group is
still its `gidNumber`. Collected before the delete; reported, not rewritten.

Refuses the group named by `LDAPWARDEN_ADMIN_GROUP` with `409 Conflict`: admin
is decided by that group's name, so deleting it would strip admin from everyone.

### List Group Members

```http
GET /api/groups/{dn}/members
```

Resolves the group's `memberUid` values to user entries, so a client does not
have to fetch the user collection to display names.

```json
{
  "data": [
    {
      "uid": "jdoe",
      "dn": "uid=jdoe,ou=People,dc=example,dc=org",
      "cn": "John Doe",
      "displayName": "John Doe",
      "hasPhoto": false
    },
    { "uid": "ghost", "hasPhoto": false }
  ]
}
```

`uid` is always present — it is the value the group entry stores. The other
fields are omitted when no user entry carries that uid, which is how a dangling
membership is reported rather than dropped. Sorted by uid.

**Required permission:** `groups:read`

**curl example:**
```bash
DN="cn=developers,ou=Groups,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl "http://localhost:8000/api/groups/$ENCODED_DN/members" -b cookies.txt
```

### Add Member to Group

```http
POST /api/groups/{dn}/members
Content-Type: application/json

{
  "memberUid": "jsmith"
}
```

**Required permission:** `groups:write`

**curl example:**
```bash
DN="cn=developers,ou=Groups,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl -X POST "http://localhost:8000/api/groups/$ENCODED_DN/members" \
  -H "Content-Type: application/json" \
  -b cookies.txt \
  -d '{"memberUid": "jsmith"}'
```

### Remove Member from Group

```http
DELETE /api/groups/{dn}/members
Content-Type: application/json

{
  "memberUid": "jsmith"
}
```

**Required permission:** `groups:write`

**curl example:**
```bash
DN="cn=developers,ou=Groups,dc=example,dc=org"
ENCODED_DN=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$DN', safe=''))")

curl -X DELETE "http://localhost:8000/api/groups/$ENCODED_DN/members" \
  -H "Content-Type: application/json" \
  -b cookies.txt \
  -d '{"memberUid": "jsmith"}'
```

### Get Group Sudo Roles

```http
GET /api/groups/{dn}/sudo-roles
```

**Required permission:** `groups:read`

---

## Sudo Roles

Sudo roles are governed by the **`users:*`** permissions, not by a permission of
their own: granting sudo is granting a user privileges, so the right to do it
follows the right to manage that user. The one exception is a role's *group*
grants (`%group` entries in `sudoUser`), which take `groups:write` because they
change what a group confers. This is deliberate — an operator who can edit sudo
rules but not the accounts they apply to could grant root to an account they
cannot see.

### List Sudo Roles

```http
GET /api/sudo-roles
```

**Required permission:** `users:read`

**Query parameters:**

| Parameter | Description | Default |
|-----------|-------------|---------|
| `search` | Case-insensitive substring match on `cn`, `description`, `sudoUser`, `sudoCommand` | (none) |
| `sort` | `cn` or `sudoOrder` | `cn` |
| `order` | `asc` or `desc` | `asc` |
| `limit` | Page size, capped at 500. `0` or omitted returns every match | (no paging) |
| `offset` | Entries to skip | `0` |

Entries keep their full attribute set — unlike users and groups there is nothing
heavy to project away — so the value here is a correct `total` and a page the
client did not have to compute.

**curl example:**
```bash
curl http://localhost:8000/api/sudo-roles \
  -b cookies.txt
```

**Response:**
```json
{
  "data": [
    {
      "dn": "cn=admin-all,ou=sudoers,dc=example,dc=org",
      "cn": "admin-all",
      "description": "Full admin access",
      "sudoUser": ["admin", "%admins"],
      "sudoHost": ["ALL"],
      "sudoCommand": ["ALL"],
      "sudoRunAs": ["ALL"],
      "sudoOption": ["!authenticate"]
    }
  ],
  "total": 1
}
```

### Get Sudo Role

```http
GET /api/sudo-roles/{dn}
```

**Required permission:** `users:read`

### Create Sudo Role

```http
POST /api/sudo-roles
Content-Type: application/json

{
  "cn": "docker-users",
  "description": "Allow docker commands",
  "sudoUser": ["%developers"],
  "sudoHost": ["ALL"],
  "sudoCommand": ["/usr/bin/docker"],
  "sudoOption": ["!authenticate"]
}
```

**Required permission:** `users:write`

**Required fields:**
- `cn` - Role name
- `sudoUser` - Users or groups (prefix groups with `%`)
- `sudoHost` - Hosts where rule applies
- `sudoCommand` - Allowed commands

**Optional fields:**
- `description` - Role description
- `sudoRunAs` - Run as user
- `sudoRunAsUser` - Run as specific user
- `sudoRunAsGroup` - Run as group
- `sudoOption` - Sudo options
- `sudoOrder` - Evaluation order
- `sudoNotBefore` - Rule not valid before (timestamp)
- `sudoNotAfter` - Rule not valid after (timestamp)

**curl example:**
```bash
curl -X POST http://localhost:8000/api/sudo-roles \
  -H "Content-Type: application/json" \
  -b cookies.txt \
  -d '{
    "cn": "docker-users",
    "description": "Allow docker commands",
    "sudoUser": ["%developers"],
    "sudoHost": ["ALL"],
    "sudoCommand": ["/usr/bin/docker", "/usr/bin/docker-compose"],
    "sudoOption": ["!authenticate"]
  }'
```

### Update Sudo Role

```http
PUT /api/sudo-roles/{dn}
Content-Type: application/json

{
  "sudoCommand": ["/usr/bin/docker", "/usr/bin/docker-compose", "/usr/bin/podman"]
}
```

**Required permission:** `users:write`

### Delete Sudo Role

```http
DELETE /api/sudo-roles/{dn}
```

**Required permission:** `users:delete`

### Add User to Sudo Role

```http
POST /api/sudo-roles/{dn}/users
Content-Type: application/json

{
  "uid": "jsmith"
}
```

**Required permission:** `users:write`

### Remove User from Sudo Role

```http
DELETE /api/sudo-roles/{dn}/users
Content-Type: application/json

{
  "uid": "jsmith"
}
```

**Required permission:** `users:write`

### Add Group to Sudo Role

```http
POST /api/sudo-roles/{dn}/groups
Content-Type: application/json

{
  "cn": "developers"
}
```

**Required permission:** `groups:write`

The group will be added with the `%` prefix (e.g., `%developers`).

### Remove Group from Sudo Role

```http
DELETE /api/sudo-roles/{dn}/groups
Content-Type: application/json

{
  "cn": "developers"
}
```

**Required permission:** `groups:write`

---

## Service accounts

One set of routes per configured services collection, `{collection}` being its
key (`services` by default). A service account is `account` +
`simpleSecurityObject`: a uid, a password, a description and the hosts it runs
on. Every `{dn}` must lie inside the collection's base (`400` otherwise), so these
routes cannot reach a person.

| Method | Path | Permission |
|--------|------|------------|
| `GET` | `/api/services/{collection}/` | `users:read` — takes `search`, `sort` (`uid`, `description`), `order`, `limit`, `offset` |
| `POST` | `/api/services/{collection}/` | `users:write` |
| `GET` | `/api/services/{collection}/{dn}` | `users:read` |
| `PUT` | `/api/services/{collection}/{dn}` | `users:write` — `description`, `host`, `pwdPolicySubentry`; absent fields are left alone |
| `DELETE` | `/api/services/{collection}/{dn}` | `users:delete` |
| `GET` | `/api/services/{collection}/{dn}/usage` | `users:read` — groups, sudo roles (with `via`) and netgroups naming its uid |
| `POST` | `/api/services/{collection}/{dn}/lock`, `/unlock` | `users:write` |
| `POST` | `/api/services/{collection}/{dn}/password` | `users:write` — `{"password": "..."}` |
| `PUT` | `/api/services/{collection}/{dn}/expiration` | `users:write` — `{"expirationDate": "YYYY-MM-DD"}`, empty to clear |

- **Creation requires a password** (`simpleSecurityObject` makes it mandatory). It
  goes through the Password Modify operation, so the directory hashes it with its
  own scheme; the entry is added with a random placeholder first, replaced at once.
- **A uid is unique across people and every services collection.** NSS, sudo
  and `memberUid` cannot tell two entries with one uid apart, so creating a
  service with a person's uid — or the reverse, or renaming onto one — answers
  `409`.
- **Deleting** removes the uid's `memberUid`, `sudoUser` and netgroup triple
  references, like deleting a person; what could not be cleaned is in `warnings`.
- Lock, expiry and policy mean what they mean for people; the lockout scan covers
  service accounts too.
- The uid is immutable here. A service account cannot sign in to LDAP Warden.

## Hosts

One set of routes per configured hosts collection. A host is `device` + `ipHost`,
named by its first `cn`; further `cn` values are aliases.

| Method | Path | Permission |
|--------|------|------------|
| `GET` | `/api/hosts/{collection}/` | `groups:read` — takes `search`, `sort` (`cn`, `l`, `description`), `order`, `limit`, `offset` |
| `POST` | `/api/hosts/{collection}/` | `groups:write` — `cn`, `aliases`, `ipHostNumber`, `description`, `l` |
| `GET` | `/api/hosts/{collection}/{dn}` | `groups:read` |
| `PUT` | `/api/hosts/{collection}/{dn}` | `groups:write` — the same fields but `cn` |
| `DELETE` | `/api/hosts/{collection}/{dn}` | `groups:delete` |
| `GET` | `/api/hosts/{collection}/{dn}/usage` | `groups:read` |

- `ipHostNumber` is checked to be an IP address, and required when the
  collection's classes include `ipHost` (`400` otherwise).
- **Search runs in Go**: `ipHostNumber` has no substring matching rule, so a
  directory-side filter would silently match nothing.
- `usage` lists the netgroups whose triples name the host by any of its names
  (nesting followed, `direct` false for the inherited ones) and the sudo roles
  whose `sudoHost` reaches it, with `via`: one of its names, `ALL`, or a
  `+netgroup` that contains it.
- **Deleting reports, and does not remove,** the `sudoHost` values and triples
  that still name the host: a name there may be a machine that exists outside the
  directory.
- The name is immutable here: nothing would follow a rename to `sudoHost` or the
  triples.

## Collections

`GET /api/server-info` (any session) lists the configured collections — the
tabs — with their `key`, `kind`, `label`, full `base` DN and `objectClasses`.
They come from `LDAPWARDEN_COLLECTIONS_FILE`, or from `LDAPWARDEN_MODULES` and the
`LDAP_*_OU` settings. See `docs/collections.example.yaml`.

---

## Netgroups

`nisNetgroup` entries, from `nis.schema`. Governed by the **`groups:*`**
permissions — a netgroup is a collection, and managing one is the same kind of
act as managing a group. Naming a netgroup *from a sudo role* stays under
`users:*`, like the rest of sudo.

Every route answers **501 Not Implemented** when the directory does not declare
`nisNetgroup`. An empty list would say "there are none", which is a different
answer from "this server cannot hold any".

### The triple, and its one trap

A netgroup stores members as `nisNetgroupTriple`, spelled `(host,user,domain)`.
The API exposes it parsed:

```json
{ "host": "web01", "user": "jdoe", "domain": "" }
```

**An empty slot means *any*, not *none*.** `(,jdoe,)` is jdoe on every host;
`(web01,,)` is every user on web01. The NIS marker `-` is the one that means
"matches nothing". A client that renders an empty slot as a blank, or reads an
empty host list as "no hosts", reports the opposite of the truth — see
`openHost` / `openUser` on the expansion below.

`nisNetgroupTriple` carries no matching rules, so it cannot be filtered
server-side; `?search=` is applied by the server in Go, over the name,
description, triples and nested names.

### List Netgroups

```http
GET /api/netgroups
```

**Required permission:** `groups:read`

Accepts `search`, `sort` (`cn`), `order`, `limit`, `offset`.

### Get Netgroup

```http
GET /api/netgroups/{dn}
```

**Required permission:** `groups:read`

`malformed` holds stored values the server could not parse. They are never
dropped: an update carries them through untouched, and a user rename reports
them as references it could not migrate.

### Expand Netgroup

```http
GET /api/netgroups/{dn}/expand
```

**Required permission:** `groups:read`

Resolves `memberNisNetgroup` and answers with what the netgroup contributes.

```json
{
  "root": "ops-oncall",
  "users": [{ "name": "jdoe", "via": "ops" }],
  "hosts": [],
  "openHost": ["ops", "ops-oncall"],
  "cycles": [],
  "dangling": []
}
```

- `via` names the nested netgroup a member came from; absent when named directly.
- `openHost` / `openUser` name the netgroups leaving that slot open. Non-empty
  means **every** host / user, which the empty `hosts` list above cannot say on
  its own.
- `cycles` and `dangling` are reported, not errors: `innetgr()` bounds a loop
  rather than failing, and a nested name pointing at nothing simply contributes
  nothing.

A separate endpoint rather than a field on the entry, because expanding reads
the whole collection.

### Sudo roles naming a netgroup

```http
GET /api/netgroups/{dn}/sudo-roles
```

**Required permission:** `groups:read`

The reverse lookup. A sudo rule names a netgroup as `+name`, in `sudoUser` or in
`sudoHost`, and nothing in the directory ties that string back to the entry — so
this searches the sudo tree for both spellings. Answers in the same shape as
`/users/{dn}/sudo-roles` and `/groups/{dn}/sudo-roles`.

Which side a rule names it on is left in the payload rather than summarised:
`sudoUser` reads only the netgroup's user slots and `sudoHost` only its host
slots, so the side is what decides whether the reference does anything at all.

### Create Netgroup

```http
POST /api/netgroups
```

**Required permission:** `groups:write`

```json
{
  "cn": "ops",
  "description": "Operators, on any host",
  "triples": [{ "host": "", "user": "jdoe", "domain": "" }],
  "members": ["ops-junior"]
}
```

A triple with all three fields empty is refused: it matches every user on every
host. Nothing else is — a triple with the host and user the wrong way round is
indistinguishable from a deliberate one.

### Import Netgroups

```http
POST /api/netgroups/import
```

**Required permission:** `groups:write`

Bulk create, up to 1000 rows. Triples travel as their stored text rather than as
parsed slots, because that is what a CSV cell can carry and what every other tool
produces:

```json
{
  "rows": [
    {
      "cn": "ops-oncall",
      "description": "On-call operators",
      "triples": ["(,jdoe,)", "(-,asmith,)"],
      "members": ["ops"]
    }
  ]
}
```

Each value is read with the same parser that reads the attribute back off the
directory, so an import is held to the same rules as an edit — including the one
that matters most here: an empty slot means *any* and `-` means *nothing*, and
both survive the round trip unchanged.

Rows are independent. A row that fails is reported and skipped, the rest are
created, and the request still answers `200`:

```json
{
  "created": 2,
  "failed": 1,
  "results": [
    { "index": 0, "key": "ops-oncall", "status": "created" },
    { "index": 1, "key": "ops", "status": "created" },
    { "index": 2, "key": "bad", "status": "error",
      "error": "netgroup triple \"(web01,jdoe)\" has 2 comma-separated fields, want 3 (host,user,domain)" }
  ]
}
```

A `members` entry naming a netgroup that does not exist yet is accepted: a file
may create it in a later row, and the directory does not resolve
`memberNisNetgroup` either. `POST /api/users/import` and
`POST /api/groups/import` answer in the same shape.

### Update Netgroup

```http
PUT /api/netgroups/{dn}
```

**Required permission:** `groups:write`

The `cn` cannot change: sudo rules and other netgroups reference it by name, and
nothing in the directory tracks those references.

### Delete Netgroup

```http
DELETE /api/netgroups/{dn}
```

**Required permission:** `groups:delete`

Answers with `warnings` naming what is left pointing at nothing — sudo roles
that still say `+name`, and netgroups that still nest it. Collected before the
delete, while the name still resolves. Reported rather than refused: removing a
netgroup is legitimate.

### Netgroups of a user

```http
GET /api/users/{dn}/netgroups
```

**Required permission:** `users:read`

```json
{ "data": [{ "cn": "ops", "direct": true }, { "cn": "ops-oncall", "direct": false }] }
```

`direct: false` means the user is reached only through a nesting parent — a sudo
rule naming it still grants to them, but it is not the netgroup to edit to take
that away.

### Using a netgroup in a sudo rule

Sudo names a netgroup `+name`, in `sudoUser` or in `sudoHost`. The two are the
same string and mean different things: `+name` in `sudoUser` reads only the
netgroup's user slots, in `sudoHost` only its host slots. **A netgroup of users
placed in `sudoHost` matches nothing at all**, with no error from sudo or from
the directory.

`GET /api/users/{dn}/sudo-roles` returns each role with a `via` array holding the
`sudoUser` values that matched — the uid itself, `ALL`, `%group` or `+netgroup` —
so a caller can tell a direct grant from an inherited one.

Writing the grant is necessary and not sufficient: sudo resolves netgroups on the
client, through NSS, `netgroup_base` in `ldap.conf`, or SSSD. None of that is
visible from the directory, so LDAP Warden cannot confirm a `+netgroup` rule has
any effect. `getent netgroup <name>` on a host is what settles it.

## Password Policies

Requires the ppolicy overlay on the directory (see the schema prerequisites in
the README). Create / update / delete mirror the other resources; the fields are
the `pwdPolicy` attributes (`pwdMaxAge`, `pwdMinLength`, `pwdInHistory`,
`pwdLockout`, …).

### List Password Policies

```http
GET /api/password-policies
```

**Required permission:** `settings:read`

**Query parameters:**

| Parameter | Description | Default |
|-----------|-------------|---------|
| `search` | Case-insensitive substring match on `cn`, `description` | (none) |
| `sort` | `cn`, `pwdMaxAge`, `pwdMinLength` | `cn` |
| `order` | `asc` or `desc` | `asc` |
| `limit` | Page size, capped at 500. `0` or omitted returns every match | (no paging) |
| `offset` | Entries to skip | `0` |

**curl example:**
```bash
curl "http://localhost:8000/api/password-policies?sort=pwdMinLength&order=desc" \
  -b cookies.txt
```

**Response:**
```json
{
  "data": [
    {
      "dn": "cn=default,ou=policies,dc=example,dc=org",
      "cn": "default",
      "description": "Default password policy",
      "pwdMaxAge": 7776000,
      "pwdMinLength": 12,
      "pwdInHistory": 5,
      "pwdLockout": true
    }
  ],
  "total": 1,
  "limit": 0,
  "offset": 0,
  "truncated": false
}
```

### Delete a Password Policy

```http
DELETE /api/password-policies/{dn}
```

**Required permission:** `settings:write`

Answers with `warnings` naming what is left pointing at nothing: accounts whose
`pwdPolicySubentry` still names the policy — a DN the directory does not follow,
so they stop getting it in silence — and `LDAP_DEFAULT_POLICY_DN` if it names it.
Collected before the delete; reported, not rewritten.

### Assigning a Policy to a User

A user's policy is the `pwdPolicySubentry` attribute, set through
`PUT /api/users/{dn}` like any other attribute.

---

## Schema

### Get LDAP Schema

```http
GET /api/schema
```

**Required permission:** `schema:read`

Returns the cached LDAP schema including object classes and attribute types.

**curl example:**
```bash
curl http://localhost:8000/api/schema \
  -b cookies.txt
```

### Refresh Schema Cache

```http
POST /api/schema/refresh
```

**Required permission:** `schema:write`

Forces a refresh of the cached LDAP schema.

---

## Overview

### Get Overview

```http
GET /api/overview
```

**Required permission:** `users:read`

The directory at a glance, as shown on the dashboard. Each figure is a count the
directory performs — one search per state, with no attributes requested — rather
than a length measured here after fetching every entry. On a 706-entry directory
that moved 55 kB where the fetch-and-tally version moved 82 kB while still being
wrong — though the saving narrows as the directory grows, since only the old
version was bounded. The filters name `pwdAccountLockedTime` and `pwdEndTime`,
which are unindexed by default; index them if the dashboard gets slow.

- `users.total` / `locked` / `expired` / `active` — an account is locked when a
  lock is *still refusing binds* (see *Account Expiry and Locking*: a ppolicy
  lockout past its `pwdLockoutDuration` is not counted, and needs
  `LDAP_DEFAULT_POLICY_DN` to be recognised for entries with no
  `pwdPolicySubentry`), and expired when its `pwdEndTime` has passed.
  The two are independent, so **`locked` + `expired` can exceed
  `total` − `active`**: an account that is both appears in each and is excluded
  from `active` once. `active` is the complement of the union, so
  `total` − `active` is the number of accounts that cannot log in.
- `users.expiring` — accounts expiring within 30 days, soonest first, capped at
  5. The window matches the expiration scheduler's first reminder, so the
  dashboard warns about the accounts admins are already emailed about. Empty on a
  directory without `pwdEndTime`.
- `groups` / `sudoRoles` / `policies` — collection sizes. A module whose schema
  is absent from the directory reports 0 rather than failing the request.
- `truncated` — the **server** stopped a count early, so the figures are lower
  bounds. This is not `LDAP_SEARCH_SIZE_LIMIT`, which bounds list payloads and is
  deliberately not applied to counts; it means a size limit applies to the bind
  identity (`olcSizeLimit` on OpenLDAP). A rootdn bind is normally unlimited, so
  this is usually `false`.

**Response:**
```json
{
  "users": {
    "total": 42,
    "active": 40,
    "locked": 1,
    "expired": 1,
    "expiring": [
      {
        "dn": "uid=jdoe,ou=People,dc=example,dc=org",
        "uid": "jdoe",
        "displayName": "John Doe",
        "expiresAt": "2026-02-01T23:59:59Z"
      }
    ]
  },
  "groups": 7,
  "sudoRoles": 3,
  "policies": 2,
  "truncated": false
}
```

---

## Audit Logs

### List Audit Logs

```http
GET /api/audit-logs?limit=50&offset=0
```

**Required permission:** `audit:read`

**Query parameters:**
- `limit` - Number of results (default: 50, max: 100)
- `offset` - Pagination offset
- `actorDn` - Filter by actor DN (exact)
- `actorUid` - Filter by actor uid (exact)
- `resourceType` - Filter by resource type (user, group, sudorole, pwdpolicy,
  netgroup, service, host, schema, directory, session)
- `action` - Filter by action
- `excludeActions` - Comma-separated actions to leave out, e.g. `login,logout`
- `search` - Case-insensitive substring match over the actor uid **and** the
  resource DN: "every entry mentioning jdoe", whether as actor or as target
- `from`, `to` - Inclusive day bounds (`YYYY-MM-DD`). `to` covers the whole day

**curl example:**
```bash
curl "http://localhost:8000/api/audit-logs?limit=10&from=2026-01-01&search=jdoe" \
  -b cookies.txt
```

**Response:**
```json
{
  "data": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "actorDn": "uid=admin,ou=People,dc=example,dc=org",
      "actorUid": "admin",
      "action": "user.create",
      "resourceType": "user",
      "resourceDn": "uid=jsmith,ou=People,dc=example,dc=org",
      "details": {"uid": "jsmith"},
      "createdAt": "2025-01-02T10:30:00Z"
    }
  ],
  "total": 1
}
```

**Action types:**
- `login`, `login.failed`, `logout`
- `user.create`, `user.update`, `user.delete`, `user.rename`, `user.lock`, `user.unlock`
- `user.lockout` — the *directory* locked the account after too many failed binds,
  found by the lockout scan (actor `system`); `user.lock` is an administrator doing
  it through the API
- `group.create`, `group.update`, `group.delete`
- `group.member.add`, `group.member.remove`
- `sudorole.create`, `sudorole.update`, `sudorole.delete`
- `sudorole.user.add`, `sudorole.user.remove`
- `sudorole.group.add`, `sudorole.group.remove`
- `pwdpolicy.create`, `pwdpolicy.update`, `pwdpolicy.delete`
- `netgroup.create`, `netgroup.update`, `netgroup.delete`
- `service.create`, `service.update`, `service.delete`, `service.lock`,
  `service.unlock`, `service.password`
- `host.create`, `host.update`, `host.delete`
- `schema.refresh`
- `notification.account_expiration`, `notification.password_expiration`

For update actions, `details.changes` holds the structured diff: one entry per
attribute with `field`, `old` and `new`. A `masked: true` entry (passwords)
records that the field changed without either value.

For `user.lockout`, `details` carries the evidence the directory does not keep:
`failedBinds` (the `pwdFailureTime` values as RFC 3339 instants), `attemptsCount`,
`attemptSpread`, `lockedAt`, `liftsAt`, `lockState` and `policyDn`. ppolicy prunes
`pwdFailureTime` to `pwdFailureCountInterval` and deletes it, with the lock, at the
account's next sign-in — so these rows are the lasting record of the attempts, and
`attemptsCount` is a lower bound whenever older attempts had already aged out.

### List Audit Actors

```http
GET /api/audit-logs/actors
```

**Required permission:** `audit:read`

Returns the actors present in the log, most recently active first (capped at
200), so a UI can offer them as a filter instead of asking for an exact uid.

```json
{ "data": ["admin", "jdoe"] }
```

### Export Audit Logs

```http
GET /api/audit-logs/export
```

**Required permission:** `audit:read`

Returns `text/csv` (as an attachment) for the same filters as the listing —
`actorDn`, `actorUid`, `resourceType`, `action`, `excludeActions`, `search`,
`from`, `to`. Entries come oldest first, the order an audit trail is read in, and are capped at 10 000
rows per request.

Columns: `timestamp` (RFC 3339, UTC), `actor_uid`, `actor_dn`, `action`,
`resource_type`, `resource_dn`, `changes` (the diff as `field: old → new` lines),
`details` (whatever else the action recorded, as JSON), `ip_address`,
`user_agent`.

**curl example:**
```bash
curl "http://localhost:8000/api/audit-logs/export?from=2026-01-01&to=2026-03-31" \
  -b cookies.txt -o audit-q1.csv
```

---

## Directory Changes

### List Directory Changes

```http
GET /api/directory-changes?origin=external&limit=50&offset=0
```

**Required permission:** `audit:read`

The writes the directory itself logged with the `accesslog` overlay, newest first —
including the ones that did not come through LDAP Warden. Needs
`LDAP_ACCESSLOG_BASE`.

**Query parameters:**
- `origin` - `external` (default), `ldapwarden`, `policy` or `all`
- `type` - `add`, `modify`, `delete` or `modrdn`
- `search` - Substring of the target DN or the actor DN
- `from`, `to` - Inclusive day bounds, `YYYY-MM-DD`. Without them, the last 24 hours
- `limit` - Number of results (default: 50, max: 100)
- `offset` - Pagination offset

**Origins.** `ldapwarden`: matched to an audit row recorded by the same identity
(the bind DN, or the user a self-service change was made for) within seconds of
the write; `auditLogId` names it. `policy`: ppolicy's own writes during a bind —
`pwdFailureTime`, and the `pwdAccountLockedTime` it sets or lifts with them.
`external`: everything else. The identity alone cannot decide: the app often binds
as the rootdn, the identity ppolicy's writes and an administrator's `ldapmodify`
are logged under too.

**Response (200):**
```json
{
  "status": "ok",
  "base": "cn=accesslog",
  "bindDn": "cn=admin,dc=example,dc=org",
  "from": "2026-10-13T15:51:35Z",
  "to": "2026-10-14T15:51:35Z",
  "data": [
    {
      "id": "20261014155135.000002Z",
      "time": "2026-10-14T15:51:35.000002Z",
      "type": "modify",
      "dn": "cn=developers,ou=Groups,dc=example,dc=org",
      "actor": "cn=admin,dc=example,dc=org",
      "changes": [{"attribute": "memberUid", "op": "add", "values": ["slee"]}],
      "old": [{"attribute": "memberUid", "values": ["jdoe", "asmith", "mjohnson"]}],
      "origin": "external"
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0,
  "truncated": false,
  "counts": {"external": 1, "ldapwarden": 12, "policy": 3}
}
```

- `status` - `ok`; `not-configured` when `LDAP_ACCESSLOG_BASE` is unset; `unreadable`
  when the directory answers "no such object" at the base, which it does both when
  the overlay is absent and when an ACL hides the log from the bind identity. The
  last two return no data.
- `changes[].op` - `add`, `delete`, `replace` or `increment`. A `delete` or `replace`
  without values removes the whole attribute. Bookkeeping attributes
  (`entryCSN`, `modifyTimestamp`…) are left out.
- `changes[].redacted`, `old[].redacted` - A secret (`userPassword`, `pwdHistory`,
  Samba hashes): reported as changed, values never returned.
- `old` - What a modify replaced and a delete removed, when the overlay keeps it
  (`olcAccessLogOld`).
- `truncated` - The window held more than 5000 writes; only the newest were
  examined. Narrow the dates.
- `counts` - Writes per origin across the whole window, before the `origin` filter.

---

## Next IDs

### Get Next Available IDs

```http
GET /api/next-ids
```

**Required permission:** `users:write`

Returns the next available UID and GID numbers.

**curl example:**
```bash
curl http://localhost:8000/api/next-ids \
  -b cookies.txt
```

**Response:**
```json
{
  "nextUid": 1006,
  "nextGid": 1005
}
```

---

## Admin

### Get Configuration

```http
GET /api/admin/config
```

**Required permission:** `settings:read`

Returns the current server configuration (passwords masked).

**curl example:**
```bash
curl http://localhost:8000/api/admin/config \
  -b cookies.txt
```

A secret read from a file reports `"source": "file"` and names the `_FILE`
variable in `envVar`. So does a value from the collections file, with
`LDAPWARDEN_COLLECTIONS_FILE`.

### Export the Directory as LDIF

```http
GET /api/admin/export?base=ou=People,dc=example,dc=org&scope=sub
```

**Required permission:** `settings:write` — it hands over every password hash in
the export. Recorded in the audit log as `directory.export` before anything is sent;
with the audit log unavailable, the export is refused.

**Query parameters:**
- `base` - Entry to export from (default: `LDAP_BASE_DN`)
- `scope` - `sub` (default), `one` or `base`
- `operational` - `true` to add every operational attribute (`+`), for a restore
  with `slapadd`; `ldapadd` refuses most of them

Streams `text/plain` LDIF as an attachment. Entries come parents first, so
`ldapadd` can replay the file; binary values are base64-encoded. Without
`operational`, the account state ppolicy keeps in operational attributes is still
included — `pwdPolicySubentry`, `pwdAccountLockedTime`, `pwdStartTime`, `pwdEndTime`,
`pwdReset` — since a restore without it unlocks every locked account.

A complete file ends with `# end of export: N entries`. If the directory fails part
way through, the connection is aborted, so the download fails instead of leaving
a truncated file that looks complete.

**Errors:** `400` for a base that is not a DN or an unknown scope, `404` when the
directory holds no entry at the base.

```bash
curl -b cookies.txt -OJ 'http://localhost:8000/api/admin/export?scope=sub'
```

### What needs attention

```http
GET /api/admin/attention
```

**Required permission:** `settings:read`

The cheap checks behind the dot on the navbar's admin icon, polled by the UI:
nothing here scans the directory.

```json
{ "data": [{ "code": "task.overdue", "severity": "warning", "params": { "task": "lockouts_scan" } }] }
```

`severity` is `critical`, `warning` or `info`; only the first two light the dot.
Codes: `database.unreachable`, `directory.unreachable`, `policy.not_enforced`, `policy.lock_ignored`,
`policy.unknown`, `policy.default_dn_unset`, `ldap.cleartext` (an `ldap://` URL to a
non-loopback host without StartTLS), `ldap.tls_skip_verify`, `app.dev_mode`,
`mail.disabled`, `task.overdue`, `task.failed`. The UI owns the sentences
(`web/src/lib/attention.ts`).

### Health

```http
GET /api/admin/health
```

**Required permission:** `settings:read`

`/readyz` with what an anonymous probe must not get: build version, Go version,
start time and uptime, each dependency's latency (and error), process figures
(goroutines, heap, GC cycles) and the number of live sessions.

### Password report

```http
GET /api/admin/reports/passwords?maxAgeDays=365
```

**Required permission:** `settings:read`. Recorded in the audit log as
`report.passwords` *before* it runs — the answer lists the accounts easiest to break
into — and refused when the audit log is unavailable.

Scans every account under the user base and every services collection (paged, so
it is not cut at the server's size limit) and returns:

- `accounts`, `withPassword` — zero `withPassword` with accounts present usually
  means an ACL hides `userPassword` from the bind identity;
- `schemes` — every `userPassword` value counted by scheme and algorithm, weakest
  first;
- `findings` — `cleartext`, `weak_hash`, `nt_hash`, `grace_logins`, `stale` (older
  than `maxAgeDays`, 1–3650, default 365), `unknown_hash`, `must_change`,
  `no_change_date` (no `pwdChangedTime`), `no_password`. Each lists up to 200
  accounts with an exact `count` and `truncated`.

No hash value is ever returned.

### Directory hygiene

```http
GET /api/admin/reports/hygiene
```

**Required permission:** `settings:read`

Cross-checks the references the directory does not keep consistent itself, and
lists the users and groups carrying object classes the app cannot edit. Names are
compared case-insensitively.

| Code | Severity | What |
|------|----------|------|
| `duplicate_uid_number` | critical | Accounts sharing a `uidNumber` |
| `dangling_sudo_user` | warning | `sudoUser` naming no account (`ALL`, `#uid`, `%#gid`, `%:group` are skipped) |
| `dangling_member_uid` | warning | `memberUid` naming no account |
| `dangling_sudo_group` | warning | `%group` in `sudoUser` naming no group |
| `dangling_sudo_netgroup` | warning | `+netgroup` in `sudoUser`/`sudoHost` naming no netgroup |
| `netgroup_wrong_side` | warning | A netgroup of hosts in `sudoUser`, or of users in `sudoHost` |
| `dangling_netgroup_member` | warning | `memberNisNetgroup` naming no netgroup |
| `duplicate_gid_number` | warning | Groups sharing a `gidNumber` |
| `missing_primary_group` | info | An account's `gidNumber` matching no group |
| `duplicate_uid` | critical | One uid on two accounts — a person and a service, say |
| `dangling_sudo_host` | info | `sudoHost` naming no host entry (only with the hosts module; addresses, networks and wildcards are skipped) |
| `dangling_triple_host` | info | A triple's host slot naming no host entry (only with the hosts module) |
| `hidden_object_class` | info | A user or group with a class the app has a tab for, but that is not in `LDAPWARDEN_USERS_OBJECTS` / `LDAPWARDEN_GROUPS_OBJECTS` (or the collection's `objectClasses`) |
| `unsupported_object_class` | info | A user or group with a class the app has no form for |

Sudo and netgroup checks run only when those modules are enabled (and the
directory declares `nisNetgroup`). A collection whose base is missing is listed
in `skipped` and its checks left out, rather than failing the whole report.

### Sessions

```http
GET    /api/admin/sessions
DELETE /api/admin/sessions/{id}
```

**Required permission:** `settings:read` to list, `settings:write` to revoke.

Lists live sessions, newest first, each with `current` set on the caller's own.
`id` is the stored token hash — not usable as a cookie. Revoking is audited as
`session.revoke`; the caller's own session is refused (`400`: sign out instead),
an unknown or expired one is `404`.

### Send a test message

```http
POST /api/admin/mail/test
```

**Required permission:** `settings:write`

Sends a test message to the caller's own `mail`. `400` when the account has none,
`409` when `MAIL_HOST` is empty (every notification silently does nothing then),
`502` with the SMTP error when sending fails.

---

## Password Reset (Public)

These endpoints do not require authentication.

### Get Password Reset Info

```http
GET /api/password-reset/{token}
```

Returns information about the password reset token (user display name, organization).

### Confirm Password Reset

```http
POST /api/password-reset/{token}
Content-Type: application/json

{
  "password": "newpassword123"
}
```

Resets the user's password using the token, and revokes every session the
account had open.

Both endpoints answer `404` when the token is unknown, used or expired — and also
when the entry it was issued for is gone, now carries a different `uid` or
`mail` than the link was sent with, or has been locked by an admin. These checks
read the directory itself, so they also cover changes made outside the app. A
confirm refused this way still spends the token.

---

## Error Responses

All errors return a JSON object with an `error` field:

```json
{
  "error": "user not found"
}
```

**Common HTTP status codes:**
- `400 Bad Request` - Invalid request body or parameters
- `401 Unauthorized` - Not authenticated
- `403 Forbidden` - Insufficient permissions, or a cross-origin mutation (see
  the CORS notes in the README)
- `404 Not Found` - Resource not found
- `409 Conflict` - The request is permitted in principle but conflicts with the
  caller's own state — see *Protecting the signed-in account* below
- `422 Unprocessable Entity` - The directory cannot do what was asked, e.g.
  setting an account expiry on OpenLDAP < 2.5, which has no `pwdEndTime`
- `500 Internal Server Error` - Server error

### Account Expiry and Locking

`POST /api/users/{dn}/lock` sets `pwdAccountLockedTime` to OpenLDAP's
permanent-lock value, so the directory refuses the account until
`POST /api/users/{dn}/unlock` removes it. Locking never touches the expiry.

`PUT /api/users/{dn}/expiration` sets `pwdEndTime` — the attribute slapd enforces
as a validity limit — from a `YYYY-MM-DD` date (a bare day becomes its last
second, so the named day is still usable). An empty `expirationDate` clears it.

```json
{ "expirationDate": "2026-12-31" }
```

The attribute exists only on OpenLDAP 2.5 and later; on an older directory this
endpoint returns `422` rather than writing something the server ignores. Clearing
is always accepted, so an entry carrying a value from a newer server stays fixable.

`GET /api/admin/config` reports two different things, and the difference matters:

```json
{
  "capabilities": {
    "scheduledExpirySupported": true,
    "policyEnforcement": "unknown"
  }
}
```

`scheduledExpirySupported` says `pwdEndTime` can be written. `policyEnforcement`
says whether writing it will have any effect — ppolicy enforces nothing unless a
policy applies to the entry, and the attributes stay writable regardless. With the
overlay loaded but no `olcPPolicyDefault` and no `pwdPolicySubentry`, locking an
account and expiring it both succeed, both do nothing, and the account keeps
authenticating.

| `policyEnforcement` | Meaning |
|---|---|
| `enforced` | A policy was seen to apply. |
| `lock-ignored` | Proven by a self-test: a policy applies and enforces `pwdEndTime`, but its `pwdLockout` is not `TRUE`, so a locked account keeps authenticating — one locked by an administrator included. |
| `not-enforced` | Proven: either `cn=config` was readable and carries no default policy, or a self-test locked and then expired an account and it authenticated anyway. Without `pwdEndTime` (OpenLDAP before 2.5) the self-test cannot rule out `lock-ignored`, and its `detail` says so. |
| `unknown` | The normal answer. The bind identity cannot read `cn=config`, and nothing else distinguishes the two states. Not a problem in itself. |

`unknown` is honest rather than lazy. With an ordinary bind identity, `cn=config`
answers "no such object", the monitor backend is usually absent, the server does
not synthesise an effective `pwdPolicySubentry`, the ppolicy control is advertised
by the module rather than by a policy, and `pwdChangedTime` is stamped either way.
`pwdFailureTime` does differ — but it tracks `pwdMaxFailure`, so a policy with
`pwdLockout: FALSE` looks exactly like no policy while still enforcing
`pwdEndTime`. Concluding from it would warn about a working directory.

### Verify Policy Enforcement

```http
POST /api/admin/policy-selftest
```

**Required permission:** `settings:write`

The only definitive answer, and the reason it is an explicit action: it **writes to
the directory**. It creates `uid=ldapwarden-policy-selftest` in the user OU, gives
it a random password, checks it can authenticate, locks it, checks whether the
directory now refuses it, and removes the entry. When the lock is ignored it also
sets a past `pwdEndTime` and tries again, which tells a policy with `pwdLockout`
off (`lock-ignored`) from no policy at all (`not-enforced`). `409` if that DN is already taken
— an entry the self-test did not create is never touched.

```json
{
  "result": "enforced",
  "probeDn": "uid=ldapwarden-policy-selftest,ou=People,dc=example,dc=org",
  "cleanedUp": true,
  "steps": [
    "created uid=ldapwarden-policy-selftest,ou=People,dc=example,dc=org",
    "set a password via PasswordModify",
    "bind succeeded before locking (control)",
    "wrote pwdAccountLockedTime = 000001010000Z",
    "bind refused after locking — the directory enforces the policy",
    "removed uid=ldapwarden-policy-selftest,ou=People,dc=example,dc=org"
  ]
}
```

`steps` is the evidence, so the verdict can be checked rather than trusted.
`cleanedUp: false` is the one outcome needing action: the probe entry is still
there and must be removed by hand.

The verdict covers **newly created entries in the user OU**. A policy attached
per-entry through `pwdPolicySubentry` applies to those entries and says nothing
about this one. The result is remembered in memory and surfaces as
`policyEnforcement` until the server restarts — re-run it after changing the
policy configuration.

A user's `accountLocked` (any `pwdAccountLockedTime`) and `pwdEndTime` are
independent: an account can be locked, expired, both, or neither. `shadowExpire`
is not consulted — slapd ignores it, so it cannot describe whether the account
still works.

#### Reading a lock: the `lockout` object

`accountLocked` answers "is the attribute there", which is not the same question
as "is this account locked". ppolicy has no timer: it re-reads
`pwdAccountLockedTime` when the entry is next bound to, and deletes it there once
`pwdLockoutDuration` has elapsed. A lockout posted after a run of failed binds
therefore sits in the entry long after it stopped refusing anything — a night, a
weekend, however long until someone tries to log in.

So every user payload carries `lockout`, resolved server-side:

| `state` | Meaning |
|---------|---------|
| `none` | No `pwdAccountLockedTime`. |
| `manual` | The permanent-lock value `000001010000Z`, written by `POST /lock`. ppolicy never lifts it. |
| `active` | A timestamped lockout still in force. `liftsAt` says when it ends; a `durationSeconds` of 0 means it never does. |
| `lifted` | A timestamped lockout past its duration. The account authenticates; the attribute is stale and the directory drops it at the next bind — or `POST /unlock` clears it now. |
| `unknown` | A timestamped lockout whose policy could not be read, so neither answer can be given. Treated as locked. |

`policyDn` is the policy the duration came from: the entry's own
`pwdPolicySubentry`, or `LDAP_DEFAULT_POLICY_DN`. That variable exists because
`olcPPolicyDefault` lives in `cn=config`, which an ordinary bind identity cannot
read — leave it unset and every lockout on an entry without its own policy
resolves to `unknown`.

### Scheduled Tasks

```http
GET  /api/admin/scheduled-tasks/config
GET  /api/admin/scheduled-tasks/runs?taskName=lockouts_scan
GET  /api/admin/scheduled-tasks/health
POST /api/admin/scheduled-tasks/users-expiration/trigger
POST /api/admin/scheduled-tasks/passwords-expiration/trigger
POST /api/admin/scheduled-tasks/lockout-scan/trigger
```

**Required permission:** `settings:read` for the first three, `settings:write` to
trigger. A trigger answers `409` when that task is already running.

`health` has one entry per task with a schedule configured (a disabled task is
left out): its `schedule`, its most recent run (`lastRun`, manual or scheduled,
`null` if it never ran), `nextRun`, and `overdue`. The run history cannot show a
run that never happened, so `overdue` compares the schedule against it: it is set
when the fire time following the last *scheduled* run — or following the
server's start, if there is none — is more than 10 minutes past, and
`expectedAt` names that missed fire time. A manual run does not clear it: it
proves the task works, not that the schedule fires. A fire time that fell while
the server was down counts as missed.

`lockout-scan` reports the accounts the directory locked by itself, which nothing
else in the app can see happening: ppolicy writes `pwdAccountLockedTime` during a
failed bind and deletes it, along with `pwdFailureTime`, at the first bind after
`pwdLockoutDuration` elapses. So a lockout is visible for that duration and no
longer — which makes the schedule
(`LDAPWARDEN_SCHEDULED_TASKS_LOCKOUT_SCAN`, default `*/5 * * * *`) a correctness
setting: run it less often than the shortest `pwdLockoutDuration` and lockouts pass
between two runs. The run reports that mismatch in `errors` rather than going quiet.

Each new lockout produces one `user.lockout` audit entry carrying the failed-bind
timestamps, and one digest email per run to `LDAPWARDEN_AUDIT_NOTIFY_EMAILS` (or the
admin group when unset). Locks an administrator applied through
`POST /api/users/{dn}/lock` are excluded: they are already audited and notified
where they happen.

`usersChecked` in the response counts the locked accounts examined, not the whole
directory — 0 is the healthy answer. `errors` is also where a run says that the mail
server was unreachable; the audit entries are written first and unconditionally, and
an unsent digest is retried by the next run rather than dropped.

### Protecting the signed-in account

An administrator holds `users:write` and `users:delete` over every entry,
including their own, so the following are refused with `409` when the target DN is
the caller's own account. Each one would otherwise cut the caller off from the
application — and if they are the only administrator, the way back is
`ldapmodify` against the directory.

| Endpoint | Refused on self |
|----------|-----------------|
| `POST /api/users/{dn}/lock` | always |
| `DELETE /api/users/{dn}` | always |
| `DELETE /api/users/{dn}/password` | always |
| `POST /api/users/{dn}/change-uid` | always — renaming changes the entry's identity, invalidating the caller's session |
| `PUT /api/users/{dn}/expiration` | when setting a date; clearing one is allowed |
| `PUT /api/users/{dn}/shadow` | when `shadowExpire` names an actual expiry; other shadow fields, and clearing, are allowed |

Unlocking your own account, and changing your own password
(`POST /api/auth/change-password`), are always available.

---

## Helper: URL Encoding DNs

Since LDAP DNs contain special characters, they must be URL-encoded when used in paths.

**Bash function:**
```bash
urlencode() {
  python3 -c "import urllib.parse; print(urllib.parse.quote('$1', safe=''))"
}

# Usage
DN="uid=admin,ou=People,dc=example,dc=org"
curl "http://localhost:8000/api/users/$(urlencode "$DN")" -b cookies.txt
```

**JavaScript:**
```javascript
const dn = "uid=admin,ou=People,dc=example,dc=org";
const encodedDn = encodeURIComponent(dn);
fetch(`/api/users/${encodedDn}`);
```
