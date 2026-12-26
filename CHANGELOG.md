# Changelog

Versions are date-based (`YYYY.MM.DD.HHMMSS`, UTC), cut by tagging — see
[Cutting a Release](CONTRIBUTING.md#cutting-a-release).

The topmost section here becomes the body of the GitHub release, so anything an
operator has to *do* before upgrading belongs in an **Upgrading** block at the top
of it.

## 2026.12.26.101945 — 2026-12-26

### Upgrading

- **Check `DATABASE_URL` if it uses `sslmode=verify-ca`.** Without a root
  certificate, the server's host name is now verified too, and the app does not
  start if it does not match. Set `sslrootcert` to keep checking the CA alone.
  Other modes are unchanged.
- **PostgreSQL 14 is no longer supported** by the database driver: use 15 or later.

### Added

- **The hygiene report lists object classes that cannot be edited here.** Users and
  groups carrying a class whose tab the configuration hides (`shadowAccount` left
  out of `LDAPWARDEN_USERS_OBJECTS`, say) are reported as `hidden_object_class`;
  those with a class the app has no form for, as `unsupported_object_class`.
- **Choose the classes new accounts get by default.**
  `LDAPWARDEN_USERS_DEFAULT_OBJECTS` (`defaultObjectClasses` in a collections file)
  says which of the managed classes are ticked at creation, so `shadowAccount` can
  stay editable on existing accounts without new ones getting it. Unset, nothing
  changes.

### Fixed

- The configuration page shows the netgroups, services and hosts OUs, which were
  missing next to the others. Values from `LDAPWARDEN_COLLECTIONS_FILE` are marked
  as coming from a file; they were shown as defaults.

### Security

- pgx 5.14.0, the PostgreSQL driver, fixes
  [GHSA-w722-7wvf-5whx](https://github.com/jackc/pgx/security/advisories/GHSA-w722-7wvf-5whx):
  a `DATABASE_URL` with `sslmode=verify-ca` and no root certificate accepted a
  certificate for any host, so someone on the network path could impersonate the
  database. See **Upgrading**.

## 2026.12.24.155649 — 2026-12-24

### Added

- **The policy self-test tells an ignored lock from a missing policy.** With
  `pwdLockout` off, slapd ignores every lock, one set by an administrator included,
  while still enforcing expiry. That was reported as *no password policy applies*,
  pointing at an `olcPPolicyDefault` that was fine. It is now `lock-ignored`, a new
  value of `policyEnforcement` and of the self-test's `result`, explained on the
  admin card, the dashboard and the user page.

- **Hide sign-ins in the audit log.** Successful sign-ins and sign-outs can be left
  out; failed ones always show. `excludeActions` does it on `GET /api/audit-logs`
  and its CSV export. The filters also list service accounts, hosts and the expiry
  emails, which were recorded but could not be selected.

### Changed

- **With OIDC configured, the sign-in page puts single sign-on first.** The password
  form is folded behind *Sign in with a local account*; `/login?local=true` opens it
  directly, a link worth keeping for when the provider is down. Without OIDC nothing
  changes.
- **Password policies are entered in days, hours or minutes** rather than seconds,
  and the quality check is chosen by name. A stored duration is never rounded.
- **A sudo rule's validity is picked as a date and time**, in local time, instead of
  typed as `YYYYMMDDHHmmssZ`.
- **The navbar keeps the names of the main sections.** Past five sections it showed
  icons only; the others are now in a *More* menu.
- **The user creation form is grouped** into identity, access and a folded Unix
  account that sums up its defaults. The UID number is left empty to have the next
  free one allocated.
- **Save stays in reach**: once a detail form has changes, its Save row sticks to the
  bottom of the window.
- **Sudo roles and password policies are deleted from their page's Danger Zone** or by
  selecting rows, no longer by a red bin on every row of the list.
- The user page's header shows the full account status, expiry included; the audit
  log names entries instead of spelling out their DN; the lists and the admin menu
  fit a phone.
- New logo and favicon, readable at small sizes.

### Fixed

- **A password policy holding explicit zeros could not be saved.** With, say,
  `pwdInHistory: 0` stored, raising it was refused as violating a constraint, and
  nothing in the form was saved.
- **An entry whose name goes beyond Latin-1 broke the pages linking to it**:
  `cn=Łukasz` took down the whole groups list. A malformed link now says that the
  entry does not exist instead of crashing.
- The dashboard no longer says that nothing needs attention above a warning.
- Search boxes, add buttons and a few fields had no name for a screen reader.

## 2026.12.10.214840 — 2026-12-10

### Added

- **Choose a new user's object classes.** The creation form shows the optional
  classes configured for people — `shadowAccount`, `ldapPublicKey` (with the SSH
  keys it requires) and `sambaSamAccount` (its SID derived from the domain and the
  UID number) — and disables, with the reason, those the directory's schema lacks
  or, for Samba, that have no domain to number them in. `GET
  /api/users/creation-options` serves the list. The Samba domain is the
  directory's one `sambaDomain` entry, or the new `LDAP_SAMBA_DOMAIN_SID`. The
  user page's Samba tab uses the same domain: adding a Samba account proposes the
  derived SID instead of `S-1-5-21-0-0-0-<uid>`, a domain that does not exist, and
  flags an existing SID outside the domain. A SID set there is now refused when
  malformed (`400`) or already carried by another entry (`409`).

- **Optional OIDC single sign-on.** Set `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID` and
  `OIDC_CLIENT_SECRET` and the login page offers a button that signs in through
  the provider (authorization code flow with PKCE). The identity is matched to
  one directory user (`OIDC_CLAIM` → `OIDC_LDAP_ATTRIBUTE`, `preferred_username`
  → `uid` by default); someone the directory does not hold is refused, the role
  still comes from `LDAPWARDEN_ADMIN_GROUP`, and a locked or expired account is
  refused even though no bind takes place. `OIDC_PASSWORD_LOGIN=false` makes the
  provider the only way in. Sign-ins are audited with their method, and the
  admin *Sessions* page shows it. See *Single sign-on (OIDC)* in the README.

### Fixed

- **A hash locked with a `!` was reported as a cleartext password.** Values such
  as `!{CRYPT}$6$…` or `!{SSHA}…`, written by tools that lock a password the
  `/etc/shadow` way, are now reported apart, with their real scheme: *Locked with
  a "!" before the hash*, still critical. slapd does not know the convention and
  compares the whole value as a cleartext password, so the user's password no
  longer works but the stored string does — whoever reads `userPassword` can sign
  in as the account, which the app shows as active. The report and the user's
  Security tab say so, and point at Lock and Remove password instead.

### Changed

- **`objectClasses` on `POST /api/users` and in the CSV import is now checked.**
  It used to be written as sent; a class that is neither `inetOrgPerson`,
  `posixAccount` nor an available creation option is refused with `400`, and the
  default no longer includes a configured class the directory's schema lacks.

## 2026.11.28.131726 — 2026-11-28

Read **Upgrading** first if you run the bundled compose stack, or set
`LDAPWARDEN_USERS_OBJECTS` yourself. And upgrade if you run any release from
2026.08.21.195259 onwards: on those, saving a detail form could write blank values
over the entry (see **Fixed**).

### Upgrading

**1. The compose stack enables the new `services` and `hosts` modules.** A fresh
volume carries `ou=services` and `ou=hosts` with a few examples; an existing
`directory_data` volume does not, and those two pages answer that the base entry
is missing (naming `LDAP_SERVICES_OU` / `LDAP_HOSTS_OU`) until you create them —
or take the modules out of `LDAPWARDEN_MODULES`. The binary's own default module
list is unchanged.

```bash
ldapadd -x -H ldap://localhost -D cn=admin,dc=example,dc=org -w admin <<'LDIF'
dn: ou=services,dc=example,dc=org
objectClass: organizationalUnit
ou: services

dn: ou=hosts,dc=example,dc=org
objectClass: organizationalUnit
ou: hosts
LDIF
```

**2. The bundled directory hashes passwords with Argon2id, on fresh volumes.**
An existing `directory_config` volume keeps slapd's default `{SSHA}` until you
apply `ldap/config/password-hash.ldif` to it (`ldapmodify -Y EXTERNAL -H ldapi:///
-f …`, inside the container). Either way, existing hashes stay as they are until
each password changes — the new password report shows how many are left.

**3. New accounts get `shadowAccount` only when `LDAPWARDEN_USERS_OBJECTS` lists
it.** The default list and the compose file both do, so nothing changes for them.
A deployment that set its own list without it used to see the class added to every
new account regardless; it no longer is.

**4. `LDAPWARDEN_COLLECTIONS_FILE` replaces the per-module settings.** Optional;
when it is set, `LDAPWARDEN_MODULES`, `LDAPWARDEN_*_OBJECTS` and every `LDAP_*_OU`
setting must be unset, or the server refuses to start rather than guess which one
you meant.

### Added

- **Administration overview** with a *Needs attention* list — directory or
  database unreachable, policy enforcement unproven or absent, the default policy
  undeclared, LDAP in clear or unverified, development mode, mail off, a scheduled
  task overdue or failing — each linking to where it is fixed. Warnings light a dot
  on the navbar's admin icon (`GET /api/admin/attention`) (`d94a99f`).
- **Password report**: every account's stored password by scheme — cleartext, fast
  hashes (MD5, SHA-1, single-round SHA-2, DES crypt), Samba NT hashes, unknown
  schemes — plus stale passwords, grace logins, accounts that must change theirs and
  accounts without one. It grades storage, never the passwords, returns no hash, and
  each view is audited (`report.passwords`) before it runs (`d94a99f`, `b5db052`).
- **Directory hygiene report**: duplicate `uidNumber`/`gidNumber`/uid, `memberUid`,
  `sudoUser`, `%group` and `+netgroup` references that name nobody, netgroups used
  from the wrong side of a sudo rule, primary groups not in the directory, and, with
  hosts managed, host names in `sudoHost` and triples that match no host
  (`d94a99f`, `b5db052`).
- **Sessions page**: everyone signed in, and signing someone else out (audited as
  `session.revoke`). **Health page**: versions, uptime, dependency latencies,
  process figures. **Test message** from the mail settings (`d94a99f`).
- **How a password is stored**, on the account's Security tab: scheme, grade, last
  change, and a warning when a Samba NT hash sits beside it (`d94a99f`).
- **Password strength by zxcvbn** on every new-password field, aware of the
  account's own names: the previous meter counted character classes and rated
  `Password1!` strong. Advice only — the policy panel beside it shows what the
  directory enforces (`d94a99f`).
- **Service accounts** (`account` + `simpleSecurityObject`): a uid and a password,
  locking, expiry, a password policy, and where the uid is used. Their uids share
  one namespace with people's — creating or renaming onto a taken one answers `409`
  — and deleting one cleans its references like deleting a person. They cannot sign
  in to LDAP Warden, and the lockout scan and password report cover them
  (`b5db052`).
- **Hosts** (`device` + `ipHost`): names, aliases and checked addresses, and on each
  host the netgroups and sudo rules that reach it, with why. Deleting one reports
  the references it leaves instead of removing them (`b5db052`).
- **Configurable collections** (`LDAPWARDEN_COLLECTIONS_FILE`): each tab is a kind,
  a label, a base and its object classes, with several services or hosts
  collections allowed. See `docs/collections.example.yaml` (`b5db052`).

### Changed

- **Administration is an icon in the navbar**, no longer an account-menu entry, and
  its single page became a sidebar of pages: overview, password report, hygiene,
  sessions, audit log, enforcement and export, health, scheduled tasks,
  configuration. The audit log moved there (`/admin/audit`); `/audit-logs`
  redirects with its filters (`d94a99f`, `b5db052`).
- **The theme is chosen in the account menu**, as a three-way switch, instead of a
  navbar button. Past five sections the navbar shows icons only below 2xl, each with
  its label as tooltip (`d94a99f`, `b5db052`).
- **Bundled directory: Argon2id** for every password it hashes, instead of `{SSHA}`
  (`ec26449`).
- Dependencies updated, taking only releases at least a week old; TypeScript stays
  on 6.0 until typescript-eslint accepts 7 (`11d4d82`).

### Fixed

- New accounts got `shadowAccount` whatever `LDAPWARDEN_USERS_OBJECTS` said, so
  leaving it out hid the tab but not the class (`2fab634`).
- **Detail forms loaded blank, and saving one could erase the entry.** Since
  2026.08.21.195259 a form adopted the server's copy only after a first sync that
  never came, so user, group, netgroup, sudo-role and policy pages opened with
  empty fields marked as changed — and a Save wrote those blanks back: a netgroup's
  description, triples and nested netgroups, for instance. The first load is
  adopted again (`d83d14d`). If an entry lost values in that window, its audit
  entry lists the old ones, and so does the accesslog on a bundled directory built
  since 2026.11.12.081554 (`reqOld`).

## 2026.11.12.081554 — 2026-11-12

Read **Upgrading** first: a contradictory LDAP TLS configuration now stops the
server, and the new directory-changes view needs a rebuilt bundled directory.

### Upgrading

**1. Check the LDAP TLS settings; a contradiction now stops the server.**
`LDAP_TLS_MODE=ssl` needs an `ldaps://` URL: on `ldap://` it used to connect in
clear, because go-ldap only encrypts the `ldaps` scheme. `starttls` needs an
`ldap://` URL. A CA file or client certificate set on an unencrypted connection,
or `LDAP_TLS_SKIP_VERIFY` together with `LDAP_TLS_CA_FILE`, is refused too. Run
`ldapwarden check-config` before upgrading to see whether any of this applies.

**2. The bundled directory logs every write, on fresh volumes only.** The image
built from `ldap/` now carries the `accesslog` overlay and the compose file sets
`LDAP_ACCESSLOG_BASE=cn=accesslog`. An existing `directory_config` volume keeps its
old `cn=config`, so the new "In the directory" tab on the audit page says the log
cannot be read until the directory is rebuilt (`docker compose down -v`, which
resets it to the seed). Nothing else depends on it.

### Added

- **Changes made outside the app** (`GET /api/directory-changes`, the audit page's
  "In the directory" tab): every write the directory logged with the `accesslog`
  overlay, labelled as made through ldapwarden (matched to its audit row), by the
  password policy during a bind, or outside ldapwarden — `ldapmodify`, scripts,
  other tools. Password hashes are never shown. Set `LDAP_ACCESSLOG_BASE`; when it
  is unset or unreadable, the tab shows the LDIF and the ACL to set it up.
- **LDIF export** (`GET /api/admin/export`, the admin page's "Directory export"
  card): a subtree streamed as LDIF that `ldapadd` can replay — parents before
  children, binary values base64-encoded, and each account's lock, expiry and
  policy (`pwdAccountLockedTime`, `pwdEndTime`, `pwdPolicySubentry`), which a dump of
  `*` leaves out. Admin-only and audited as `directory.export`.
- **`ldapwarden check-config`**: checks the configuration the server would start
  with — secret files, TLS files, cron specs, modules — and with `-connect` binds
  to the directory and checks the admin group, the default policy, the base
  entries and the access log. Exits 1 on any error; `-json` for pipelines.
- **TLS to the directory**: `LDAP_TLS_CA_FILE` for a private CA (replacing the
  system pool), `LDAP_TLS_CERT_FILE`/`LDAP_TLS_KEY_FILE` for a client certificate.
  Files are re-read at each reconnection, so a rotated certificate is picked up
  without a restart. A failed handshake now says which TLS settings were in play.
- **Secrets from files**: `SESSION_SECRET`, `LDAP_BIND_PASS`, `DATABASE_URL` and
  `MAIL_PASSWORD` can each be read from the file named by the same variable with a
  `_FILE` suffix (Docker and Kubernetes secrets). Setting both, or a file that is
  missing or empty, stops the server.
- **Browser RBAC matrix** (`make test-e2e`, and a CI job): for the admin and the
  read-only seed accounts, on a deployment with every module and one with users
  and groups only, checks that the UI offers exactly what the API lets that
  session do — nav, command palette, create/import/selection controls, read-only
  detail pages, redirects — and that no page makes an API call that fails. The
  expectations are asked of the API, not written in the test.

### Changed

- **A disabled module's pages redirect.** `LDAPWARDEN_MODULES` used to hide a
  section from the nav and the command palette only; its pages stayed usable by
  URL. They now redirect to the dashboard, like a page the session lacks the
  permission for. The API is unchanged: a module is what the operator chose to
  manage here, not a security boundary.
- **The frontend is split per route**: the first page loads 418 kB instead of
  988 kB (`c7ff6e4`).
- Migration 008 drops the `ldap_connections` and `schema_cache` tables, created by
  the first migration for a design never built and never used (`bd1d1e2`).

### Fixed

- **Pages stayed blank for 30 seconds after the directory connection went
  silent** — dropped without a reset, as after a laptop's sleep or a firewall's
  idle timeout. A request that timed out left the connection in use, so every
  later one waited out the LDAP timeout on it in turn, until the browser gave
  up. A connection whose request times out is now discarded and the next request
  dials a new one. The HTTP write timeout now outlasts the LDAP timeout, so such
  a failure reaches the browser as an error rather than a dropped connection,
  and a page waiting on its route guards shows a spinner instead of nothing.
- **A scheduled task could not be turned off.** Setting its
  `LDAPWARDEN_SCHEDULED_TASKS_*` variable to an empty string — the documented way
  — was read as "unset", so the task kept running on its default schedule. An
  empty value now disables the task; an absent one still means the default.
- **Requests failed at random after hanging for the whole LDAP timeout** (20s by
  default), whenever two arrived together — which any page loading more than one
  thing does. The shared directory connection was re-bound on every request as a
  liveness check, and a bind makes the server abandon the operations still in
  progress on that connection without answering them. The connection is now
  reused as long as it is open, and replaced when it closes.
- **A read-only session could open the password-policy pages by URL**, which then
  failed every request they made. They now redirect, as the other sections do.
- **StartTLS with certificate verification never connected**: go-ldap leaves the
  TLS `ServerName` empty and Go refuses to verify without one, so `starttls` only
  ever worked with `LDAP_TLS_SKIP_VERIFY`. The name now comes from `LDAP_URL`.
- **A user's sign-in had no LDAP timeout**: the connection a password is checked
  on carried its own copy of the dial code, without the dial timeout or the
  per-request deadline, so a directory that stopped answering hung the login
  request for good. Both connections now go through one dial.
- **Changing someone's rights or credentials did not always end their sessions**:
  admin-group membership replaced through `PUT`, a completed reset, a password set
  through `PUT /users/{dn}` or an expiry now all do. Changing one's own password
  requires the current one, and formula cells in the audit CSV export are
  neutralised (`303007b`).
- The password-reset page went blank when opened without a session, whenever its
  token check was slower than a background `401` (`4116354`).

## 2026.10.13.141036 — 2026-10-13

### Added

- **Drop a photo straight onto the one shown** on the user page; the Upload button
  is gone (`416750b`).

### Changed

- Go and web dependencies updated (`127189f`).

## 2026.09.26.080439 — 2026-09-26

Read **Upgrading** first: sessions move to PostgreSQL and Redis goes. Everyone is
signed out once.

### Upgrading

**1. Redis is no longer used.** It held the sessions and nothing else; they now
live in PostgreSQL, in a `sessions` table migration 007 creates on startup. Stop
the Redis service and drop `REDIS_URL` — the app logs a notice while it is still
set, and ignores it. Everyone signs in again once after the upgrade, since the
sessions in Redis are not carried over. Expired sessions are purged by the
existing hourly cleanup (`LDAPWARDEN_SCHEDULED_TASKS_TOKENS_CLEANUP`). The bundled
compose file no longer has a `redis` service; its old volume is left in place
(`docker volume rm ldapwarden_redis_data`).

### Added

- **Filter the users list on locked or expired accounts**; the dashboard's card
  links to exactly those (`3fdb743`).
- **Missed scheduled runs are reported**: `GET /api/admin/scheduled-tasks/health`
  compares each schedule with the run history, since a task that stops running
  leaves no row (`f41eb55`). The dashboard warns when lock and expiry enforcement is
  unknown or absent (`3098aa9`) and links recent activity to its resource
  (`d84e344`).
- Forms: Save stays disabled until something changed, with a Discard beside it
  (`c69bfc6`); locking and unlocking ask first, and deleting a user or a policy asks
  for its name typed (`e51a00a`); creating an entry lands on it (`9854796`). A
  missing entry is explained and a DN can be copied (`2d1d475`).

### Changed

- The nav bar, the mobile menu and the command palette are derived from one list of
  sections (`11d64a2`); the browser tab names the entry (`6e0882f`); a back arrow
  returns to the list as it was left (`2672019`).
- What an operation leaves for the operator to do stays on screen until dismissed,
  instead of in a toast (`f8b1f8f`), bulk deletes included (`3392713`).

### Fixed

- **The admin group could be deleted**, stripping administrator access from
  everyone; it is refused like its rename, and a group delete reports the sudo grants
  and primary members it leaves (`3413081`).
- Creating a group sent the gidNumber read when the page loaded, so two people
  creating groups at once sent the same number and the second was refused; an
  untouched field now asks the server to allocate one (`e68ea6c`).
- The SPA handler could follow a symlink out of `web/dist`; it is confined with
  `os.Root` (`c9c3480`).
- A manual lock showed "Locked at: 000001010000Z" (`24139b7`); the sign-in card was
  unreadable in dark mode (`1ec75ef`); badges and success text missed AA contrast
  (`a07049f`); some controls had no accessible name (`4ded110`); blocked browser
  storage broke the theme (`d2c7a5c`); bulk delete was offered without the delete
  permission (`d89dbf4`).

## 2026.08.31.055850 — 2026-08-31

The tags 2026.08.30.205455 and 2026.08.30.211706 point at the same commit; their
release runs did not publish.

### Added

- **A user's `uidNumber` and `gidNumber` can be changed**, on their own control
  rather than in the form they sit in. Every other attribute this app edits lives
  only in the directory; these two are the identity the filesystem uses, and
  nothing here can follow them there — files on every host keep the old numbers,
  the account loses access to its own data, and whoever is issued the old number
  next inherits it. So the change reports what it did not do, including the
  `chown` left to run. A `sambaSID` whose RID came from the old number is
  realigned; one allocated by a domain is left alone and reported, since its RID
  belongs to a different principal. A
  `uidNumber` another account already holds is refused: to the kernel that is one
  user, not two.

### Fixed

- **A failed lookup on a netgroup page rendered as a spinner that never
  stopped.** The expansion views had two states, data and skeleton, and read only
  `data` from the query — so once it had failed and stopped retrying, the panel
  went on promising an answer that was never coming. The sudo-usage panel was
  worse than that: a failed search rendered as its empty state, telling an
  operator that no sudo rule names the netgroup when in fact nobody had looked.
  All three now say what went wrong and offer to try again, and the empty state
  means only what it says.
- **A search that read a whole collection had no time limit**, so a slow
  directory left the request hanging until the connection deadline with nothing
  to report. Searches now carry a server-side time limit just inside that
  deadline: the server giving up and saying so is an answer. The size limit is
  deliberately still absent on these reads — a truncated collection would produce
  confidently wrong answers, since a netgroup missing from the set reads as a
  dangling reference.
- **Adding a host to a netgroup answered `500`** whenever that netgroup nested no
  other netgroup — which is most of them. The page posts every field it manages,
  so `members` arrived as an empty list, and the update asked the directory to
  *delete* an attribute the entry never had. LDAP calls that `noSuchAttribute`,
  result code 16. The same defect hit groups: clearing a description a group did
  not have, or emptying an already-empty membership. Clearing an attribute is now
  a replace with no values, which removes it if present and does nothing if not,
  so no caller has to know whether it is there. Users, sudo roles and password
  policies already guarded against it by checking the current entry — the two that
  did not were the ones written later.
- **Two accounts could be created on the same `uidNumber`**, and two groups on the
  same `gidNumber`. Nothing checked whether a number was in use — `validatePOSIXID`
  tests only the range — and OpenLDAP enforces no uniqueness on these attributes
  unless the `unique` overlay is configured, which the bundled stack does not do.
  Every creation path was affected: a number typed into the form, a CSV listing one
  twice, and two people creating accounts at once, since the form replayed a number
  read when the page loaded. To the kernel two accounts on one number are one user —
  same files, same access, and nothing afterwards can tell them apart. Occupancy is
  now checked immediately before the write, an omitted number is allocated
  server-side at that moment, and a taken one is refused with `409` naming the
  holder. It remains a check-then-write: see the README for the overlay that makes
  it a constraint.

## 2026.08.30.143621 — 2026-08-30

The same commit as 2026.08.29.204553, built again; nothing changed. So does
the tag 2026.08.30.190802, whose release run did not publish.

## 2026.08.29.204553 — 2026-08-29

### Added

- **Renaming a group**, on its own control like the user rename, with the sudo
  grants that name it as `%cn` rewritten. Members are untouched: a POSIX group is
  joined by `memberUid` and by `gidNumber`, neither of which follows the name.
  Renaming the group named by `LDAPWARDEN_ADMIN_GROUP` is refused — admin is
  decided by comparing group names to that setting, so it would strip admin from
  everyone including whoever ran it (`20444b0`).
- **The running build, in a footer**: version and short commit, stamped into the
  binary at release and read from the server rather than from the bundle, so a
  browser holding a stale page still reports what it is talking to. A build from a
  modified tree says so, since it is not the commit it names (`ae5e1e0`).
- **`GET /api/server-info`**, readable by any authenticated session: the enabled
  modules, the configured object classes and the directory capabilities — the
  things the UI needs to decide what to render. See Fixed for why (`1408097`).

### Changed

- **The UI no longer decides what to render from `/api/admin/config`.** That
  endpoint keeps its `settings:read` permission and still backs the settings page;
  everything about *what this deployment can do* moved to `/api/server-info` — see
  Fixed (`1408097`).

### Fixed

- **Read-only users were served a UI missing features they were allowed to use.**
  Everything the frontend used to decide what to render came from
  `/api/admin/config`, which takes `settings:read` — a permission the `readonly`
  role does not have. The 403 left every answer undefined and every gate defaulted
  to off: no Netgroups tab, no membership section, no netgroup panels on sudo
  rules, and the wrong tabs on the user and group pages, since the configured
  object classes fell back to a hardcoded guess instead of the deployment's own.
  Nothing reported any of it. `/api/server-info` answers the same questions for any
  authenticated session (`1408097`).
- **A missing base entry answered `500 internal server error`.** Pointing the app
  at a directory with no `ou=netgroups` — or no `ou=sudoers`, or no `ou=policies`,
  which is the normal state of a directory that never needed them — failed every
  request for that collection while naming the wrong culprit: the fix is an
  `ldapadd` or one line of configuration, not a bug report. LDAP result code 32
  now answers `501` naming the setting to change, and the same for a create, whose
  parent is what is missing. A missing *entry* stays an ordinary `404`. Startup
  logs each base the directory does not hold, which is when an operator can still
  act (`c66daf6`).

## 2026.08.29.111026 — 2026-08-29

Read **Upgrading** first: the netgroups module is on by default.

### Upgrading

**1. `LDAPWARDEN_MODULES` gains `netgroups`.** The default is now
`users,groups,sudo,policies,netgroups`, so a directory that declares `nisNetgroup`
grows a Netgroups tab on upgrade. Nothing is created and nothing changes in the
directory; where the object class is absent the tab hides itself rather than
leading to a dead page. Set the variable explicitly to keep the old set. If you
already set it, it is honoured as before — add `netgroups` to it to get the tab
(`9835390`).

### Added

- **Netgroups**, a module of its own: `nisNetgroup` entries with full CRUD, nesting
  through `memberNisNetgroup` resolved on demand, CSV import, and the memberships
  that reach a user shown on their page — direct and inherited kept apart, because
  an inherited one still confers what a sudo rule grants but is not the entry to
  edit to take it away. Off unless the directory declares the object class; see
  Upgrading for the module default.

  The feature is shaped around three properties of the NIS schema that make silent
  wrongness the default, and every one of them is surfaced rather than smoothed
  over. An empty slot in a `(host,user,domain)` triple means **any**, never *none*
  — `-` is the marker for "matches nothing" — so the UI spells each slot out in
  prose and the expansion carries `openUser`/`openHost` alongside the name lists,
  since an empty list and an open slot mean opposite things. `nisNetgroupTriple`
  declares no matching rules, so the directory cannot evaluate a filter over it and
  OpenLDAP answers *success with zero entries* rather than refusing: everything but
  a presence test is filtered in Go over parsed triples. And a netgroup is named by
  string from two places nothing tracks — `+name` in sudo and `memberNisNetgroup`
  in other netgroups — so deleting one reports the references it leaves pointing at
  nothing, and a netgroup's `cn` cannot be changed here at all: renaming one would
  have to rewrite every `+name` and `memberNisNetgroup` that reaches it, and
  nothing in the directory can find them.

  Renaming or deleting a user rewrites the triples that name them, best-effort,
  reporting what it could not reach — the uid in a triple is a plain string like
  `memberUid` and `sudoUser`, so the directory will not follow it either
  (`76a8296`, `e961b1d`, `61eb7a6`, `1b941c3`, `8685626`, `ae026ee`, `22bbc8d`,
  `af31ca9`, `d062cee`).
- **Sudo grants to a netgroup**, written as `+name`, with the two things that
  string cannot say on its own. Which side it is named from decides which half of
  the netgroup applies — `sudoUser` reads only its user slots, `sudoHost` only its
  hosts — so a netgroup on the wrong side matches nobody, silently, and the rule
  now says so. And the rule shows who it actually reaches, resolved through
  nesting, instead of leaving the reader to open the netgroup. A netgroup naming
  both users and hosts is reported as *partly* applying, not as broken: half of it
  still works. Sudo resolves netgroups on the client — NSS, `netgroup_base`, SSSD —
  none of which is visible from here, so the app says the grant is necessary and
  not sufficient rather than implying the job is done
  (`045e0aa`, `a95a03f`, `857a251`, `dbd0090`, `0b9a8ba`).
- **Group membership lists flag accounts that cannot use what the group grants.**
  A membership review is where dead access is meant to be spotted, and a locked
  account looked exactly like one in daily use (`c312790`).
- A frontend test harness (vitest, in CI as `make test-web`), covering the pure
  logic in `src/lib` (`f591094`).

### Changed

- **Netgroup changes are recorded with what they did to the grant.** Create,
  update, delete and import write a per-attribute diff like users and groups
  always have; before, the journal said only that something had been modified. Each
  triple is recorded with its meaning beside its stored spelling, as
  `(,jdoe,) — jdoe on any host`, because an audit diff is exactly where
  `(,jdoe,)` and `(-,jdoe,)` sit one character apart and mean opposite things. A
  delete records the whole contents, since nothing else will hold them afterwards
  (`62cc2bc`).
- Dependencies updated, and four that nothing imported were dropped
  (`ae15a3c`, `ec340bc`), including a move off the deprecated `httprate.LimitByIP`
  (`b50ec5d`); the runtime base moved to Alpine 3.24 (`0d15d40`); CI
  gained a static-analysis job and runs the integration suite under `-race`
  (`3550d03`).

### Fixed

- **The dashboard's numbers could vanish and never come back.** The capability
  probe held its lock across unbounded directory searches, so one slow or silent
  LDAP server wedged every later caller for the life of the process — taking out
  the dashboard and the admin page while everything backed by PostgreSQL kept
  working, which made it look like anything but a lock. Every operation is bounded
  now (`1016185`).
- **`GET /users/{dn}/sudo-roles` and `/groups/{dn}/sudo-roles` answered `400` for
  every request**, having resolved the DN against the sudoers base instead of the
  user's or group's own (`87f5390`).
- A sudo rule reported a netgroup as non-existent when it merely sat outside the
  page that was searched — condemning a working rule on the one screen whose job is
  to say when a rule matches nobody. Absence is now claimed only from a complete
  result set (`91b9155`).
- Raw Zod errors reached the user (`f56522e`); a rejected password did not say
  which rule it broke (`af2aaa9`); lockout-scan runs were reported as password
  expiration on the admin page (`fdbeabb`); a row did not say which kind of lock it
  was reporting (`0f12ed6`); the sudo roles search box ignored the `/` hotkey
  (`004f73f`).

## 2026.08.21.195259 — 2026-08-21

Read **Upgrading** first: `/health` is replaced, the lockout scan starts by itself,
and the default password policy now has to be declared.

### Upgrading

**1. `/health` has been replaced by `/healthz`.** The old path is gone, so move any
`livenessProbe`, `HEALTHCHECK` or uptime monitor pointing at it — a probe left on
`/health` gets a `404`, and a failing liveness probe restarts the container. Point
load balancers and `readinessProbe`s at the new `/readyz` instead, which checks
PostgreSQL and the directory rather than only that the process answers.

**2. Set `LDAP_DEFAULT_POLICY_DN`** to whatever `olcPPolicyDefault` names on the
ppolicy overlay — for the bundled stack,
`cn=default,ou=policies,dc=example,dc=org`. Without it, ldapwarden cannot know how
long a lockout lasts for entries that carry no `pwdPolicySubentry`, and reports
every lock on them as `unknown`, i.e. still locked. `cn=config` is not readable
with an ordinary bind identity, which is why this has to be told rather than
discovered.

**3. The lockout scan starts by itself.** `lockouts_scan` defaults to
`*/5 * * * *`, so after upgrading, the accounts your directory locks will start
producing `user.lockout` audit entries and digest emails — to
`LDAPWARDEN_AUDIT_NOTIFY_EMAILS`, or to the admin group when that is unset. Set
`LDAPWARDEN_SCHEDULED_TASKS_LOCKOUT_SCAN=""` to keep it off, and check the cadence
against your shortest `pwdLockoutDuration`: slower than that, and lockouts start and
expire between two runs.

### Added

- **Lock states, instead of "the attribute is there"**: every user payload carries
  a `lockout` object resolving `pwdAccountLockedTime` against the policy that
  governs the entry — `none` / `manual` / `active` (with the instant it lifts) /
  `lifted` / `unknown`. ppolicy has no timer: it clears a lapsed lockout when the
  entry is next bound to, so the attribute outlived the lock and the UI reported an
  account as locked for as long as nobody tried to log in. The user page, the list
  status column, the `status=active` filter and the dashboard's `locked` figure all
  answer from the resolved state now, and a lapsed lockout says so instead of
  reading as a lock. Needs the new `LDAP_DEFAULT_POLICY_DN` for entries without
  their own policy — see Upgrading.
- **Lockout notifications** (`lockouts_scan`, every 5 minutes by default): the
  accounts the *directory* locked after too many failed sign-ins now get reported,
  where previously only administrator actions did. Each one produces a
  `user.lockout` audit entry **carrying the failed-bind timestamps and their
  spread** — ppolicy prunes `pwdFailureTime` to `pwdFailureCountInterval` and
  deletes it at the account's next sign-in, so that row is the lasting record —
  plus one digest email per run, listing each account with the window it is locked
  in. Recipients are `LDAPWARDEN_AUDIT_NOTIFY_EMAILS`, or the admin group when that
  is unset. Recorded and emailed are tracked separately, so an unreachable mail
  server delays an alert rather than losing it or repeating the audit entry. The
  schedule is a correctness setting, not a preference: a lockout is only visible for
  `pwdLockoutDuration`, and the run says so when the cadence is slower than the
  shortest policy's.
- **The applicable password policy is stated on the user page**, and changing it is
  confirmed rather than saved silently (`6afc0d9`).
- An expiring session is explained and warned about before it lapses (`2fc2cc1`),
  a skip link reaches the main content (`acd8f58`), and `prefers-reduced-motion` is
  honoured (`8123966`).
- The CSV import shows its four steps, offers a template with the column names, and
  lists every error on a row instead of the first (`afc6018`).
- **`GET /healthz` and `GET /readyz`**, the Kubernetes names, split the way the
  convention intends: liveness reports only that the process answers, readiness
  pings PostgreSQL, the session store and the directory and returns `503` naming whichever is
  down. `/healthz` replaces `/health`, which answered `200` whatever had failed
  underneath it — see Upgrading.

### Changed

- **The dashboard counts instead of fetching.** Each figure is now one search with
  no attributes requested, so the numbers are exact — and on a 706-entry directory
  the payload is smaller too (55 kB against 82 kB), though that saving narrows as
  the directory grows. Consider indexing `pwdAccountLockedTime` and `pwdEndTime`,
  which these filters name and slapd does not index by default.
  `LDAP_SEARCH_SIZE_LIMIT` no longer bounds them — it exists to keep list payloads
  small — so the permanent "these counts are lower bounds" warning is gone from
  every directory of more than 500 entries. It now appears only when the *server*
  limits the bind identity, which is something an operator can act on.
- Selection and bulk delete are one model across all four lists (`37e3b22`), and
  bulk lock/unlock asks for confirmation, shows progress and keeps its bar in view
  (`efe91cb`).
- The unused sqlc layer is gone: every query in the tree is hand-written against
  pgx, and the generated code had stopped compiling (`690ea77`, `56a0633`,
  `6912ce0`).

### Fixed

- **The `lockout_events` migration was not embedded in the binary**, so a release
  ran without the table the lockout scan writes to (`9d5860e`).
- The destructive colour failed contrast as text in both themes (`d86fad3`); an
  over-tall dialog would not scroll (`581d123`); form field rows overflowed narrow
  screens (`ee86baa`); switches had no accessible name (`9b8ec1d`); list avatars
  were announced to screen readers (`a6f8053`).
- Detail forms stopped adopting the server's copy after the first save, so a
  background refetch left the field stale and claimed unsaved changes that were
  someone else's edit (`35be26d`).

## 2026.08.02.104245 — 2026-08-02

Read **Upgrading** first: this release changes where an account's expiry is
stored, and the bundled Docker Compose stack moves to OpenLDAP 2.6. Neither is
automatic. It is the first release with a changelog; the earlier ones are
summarised from their commits.

### Upgrading

**1. Migrate account expirations.** Earlier versions stored a scheduled expiry in
`pwdAccountLockedTime`, which OpenLDAP reads as *when a lockout began* — so a
future date disabled the account immediately on 2.4 and was ignored on 2.6. The
expiry now lives in `pwdEndTime`, which the directory enforces as a validity
window. Existing data does not move on its own:

```bash
ldapwarden migrate-account-expiry          # report what would change (default)
ldapwarden migrate-account-expiry -apply   # move future lock timestamps across
```

The default run migrates only the accounts that are broken right now — a
`pwdAccountLockedTime` in the future. Two cases are reported and deliberately left
alone, because migrating them would start refusing accounts that currently work:

- **Lock timestamps in the past.** ppolicy lifted them once `pwdLockoutDuration`
  elapsed, so those accounts authenticate today, and the attribute stays on the
  entry until their next successful bind makes ppolicy clear it. With
  `LDAP_DEFAULT_POLICY_DN` set (from 2026.08.21.195259; see its **Upgrading**) the UI reports these as *lockout
  expired* rather than as locked. Unlock them from the UI to clear the attribute
  now, or pass `-include-past-locks` if the dates were meant as expiries.
- **`shadowExpire`.** slapd never read it; only PAM/SSSD on your hosts do. Pass
  `-include-shadow-expire` to move enforcement to the directory, which also means
  taking it away from the hosts.

**2. The bundled directory is now OpenLDAP 2.6, on new volumes.** The compose
volumes were renamed (`openldap_data`/`openldap_config` →
`directory_data`/`directory_config`) because the old `cn=config`, written by the
retired `osixia` image, points at module paths that do not exist in the new one.
`docker compose up -d` therefore starts from empty volumes and rebuilds the
directory from `ldap/seed.ldif` — which looks like a reset. The old volumes are
untouched; move real data across yourself (`slapcat` out, `ldapadd` in) or pin the
old names in a `compose.override.yaml`. To discard them:

```bash
docker volume rm ldapwarden_openldap_data ldapwarden_openldap_config
```

**3. Two API responses changed shape.** `GET /api/admin/config` renames
`capabilities.scheduledAccountExpiry` to `capabilities.scheduledExpirySupported`
and adds `capabilities.policyEnforcement`; `DELETE /api/users/{dn}` now returns
`{message, warnings}`. Both are consumed only by the bundled frontend.

**Prerequisite, unchanged but easy to miss:** ppolicy enforces neither locking nor
expiry unless a policy applies to the entry (`olcPPolicyDefault` on the overlay,
or `pwdPolicySubentry` on the entry) — and the attributes stay writable either
way, so an unenforced directory reports accounts as locked while letting them
authenticate. The admin page now says what it knows, and
`POST /api/admin/policy-selftest` proves it.

### Added

- **Dashboard** on the landing page: counts, accounts expiring soon, recent
  activity (`814a198`).
- **Command palette** (⌘K / Ctrl-K) and `/` to focus the search box (`3119a48`).
- **Audit log rework**: per-attribute diffs, filters by actor / resource / action /
  date range, and CSV export (`60165ef`).
- **Account expiry on `pwdEndTime`**, with schema detection: the UI hides the
  controls and the API answers `422` on a directory without it rather than writing
  an attribute the server ignores. The scheduler and the expiry notifications read
  the same attribute (`af9f212`).
- **`ldapwarden migrate-account-expiry`**, dry-run by default (`af9f212`).
- **Policy enforcement reporting and self-test**: three states
  (`enforced`/`not-enforced`/`unknown`, never guessed) plus
  `POST /api/admin/policy-selftest`, which creates a throwaway entry, locks it,
  tries to authenticate as it and removes it — the only definitive answer
  (`f79f44c`).
- **`GET /api/groups/{dn}/members`**, resolving `memberUid` to names server-side
  (`69ecea2`).
- Password fields that can be revealed, with a generator and a strength meter
  (`c6ccef0`).
- Skeleton loaders, actionable empty states, and list/tab state kept in the URL so
  every view is a shareable link (`67d5819`, `2d63f78`, `902c640`).
- Bulk actions report every failure, not just the first (`182fa6d`).

### Changed

- **Bundled directory: OpenLDAP 2.6**, built from `ldap/` with the ppolicy overlay
  and `olcPPolicyDefault` wired up. `osixia/openldap` has been unmaintained since
  2021 and stuck on 2.4.57, and the `bitnami` namespace was withdrawn from Docker
  Hub in August 2025 (`507a02b`).
- **Lists page, sort and filter server-side** — users, groups, sudo roles and
  password policies. The browser receives one page of a narrow projection
  (`3a09547`, `55f046f`).
- **Pickers search the directory** instead of downloading the collection and
  filtering it locally, which silently stopped working past
  `LDAP_SEARCH_SIZE_LIMIT` (`69ecea2`).
- Locking writes `000001010000Z`, the value ppolicy never lifts, instead of the
  current time — which ppolicy lifted after `pwdLockoutDuration`, turning "Locked"
  into "unlocked" half an hour later with nothing recorded (`af9f212`).
- `shadowExpire` no longer drives account status, the dashboard or the
  notifications; slapd ignores it. It stays editable as a raw attribute
  (`af9f212`).
- CI runs the frontend checks (`tsc`, `eslint`, `vite build`) and the database
  migrations, so a broken frontend fails the PR rather than the release
  (`eb31244`).
- Frontend dependencies updated in-range: the Radix primitives, `lucide-react`,
  `react-hook-form`, Vite 8.2, ESLint 10.8, `@vitejs/plugin-react`, `postcss` and
  `globals`; `pnpm audit` reports no known vulnerabilities. Go modules were already
  current. TypeScript stays on 6: it builds under 7, but `typescript-eslint`
  refuses to load against it, so linting stops working
  ([typescript-eslint#10940](https://github.com/typescript-eslint/typescript-eslint/issues/10940))
  (`cfe2905`).

### Fixed

- **Deleting a user left their uid in every group's `memberUid` and in any
  `sudoRole`'s `sudoUser`.** Recreating an account with the same username — routine
  when one is recycled — silently inherited the previous holder's groups and sudo
  grants (`1c44313`).
- **Same-origin mutations were refused**, so the deployment described in the README
  could read but not write (`dbec0bf`).
- **An administrator could lock themselves out** via lock, delete, remove-password,
  rename, expiration or `shadowExpire` on their own account. All six are refused
  with `409`; clearing an expiry stays available (`55f1281`, `d7cc8fc`).
- An expiry date displayed a day late anywhere east of UTC: the field said the
  20th, the page said the 21st (`8611a1c`).
- The theme bootstrap was blocked by the Content-Security-Policy, so the app
  always started in light mode (`ef6619a`).
- The dashboard grid overflowed a 390 px screen (`ef6619a`).
- Deep links to permission-gated routes bounced to `/users` because the router
  mounted before the session probe resolved (`902c640`).
- `?size=10` rendered 25 rows (`902c640`).
- Status colours only worked in light mode; sorting, account status and tabs were
  unusable without sight or a mouse (`1f5e953`, `f282393`).
- Unsaved-changes prompts are the app's own dialog with wording that matches the
  move, and now cover the creation forms and the group information tab — the places
  where losing the work costs the most (`295a9e8`, `69ecea2`).
- Deleting an absent user answered `500` instead of `404` (`1c44313`).
- `docs/API.md` documented a `uid` field on the group members endpoints where the
  handler reads `memberUid` (`1c44313`).

## 2026.07.27.152915 — 2026-07-27

### Added

- **Rename a user's uid**, migrating the references that store it — `memberUid`
  and `sudoUser` — and reporting what could not be reached (`4480607`).

## 2026.07.24.155731 — 2026-07-24

### Added

- **CSV import** of users and groups (`cbc57d1`, `480c4d8`), and **bulk actions** on
  the users and groups lists (`6b3d57b`, `a6b4187`).
- A copy button for SSH public keys (`b3bd991`).

### Changed

- Directory errors an operator can act on — a missing schema, a duplicate entry, a
  refused write — answer with a message and a `4xx` instead of an opaque `500`
  (`bc2f5da`, `7a1d907`). The README documents the sudo and ppolicy schema
  prerequisites (`b47947a`).

## 2026.07.10.194719 — 2026-07-10

### Added

- **Sign in with a username or an email address** (`8f5c80b`).
- Filter the audit log by resource type and action (`ad3fb60`).

### Changed

- Detail forms follow the server's data and warn about unsaved changes
  (`e2c841e`); destructive removals ask first, with an error boundary and
  accessibility fixes (`84f057d`, `a9f5149`, `c2d10d7`).

### Fixed

- `%` was refused in a sudo role's cn (`f89d489`); the favicon is the LDAP Warden
  logo (`76703c8`).

## 2026.07.07.100133 — 2026-07-07

### Added

- **`MAIL_FROM_NAME`**, an optional sender display name (`96abc20`).

### Changed

- Audit notification emails name resources and actors by their identifier, are
  coloured by action, and humanise the User-Agent (`b502859`, `dc5b2d3`, `8903c4c`).

### Fixed

- A session that expired mid-visit left the page broken instead of returning to
  the sign-in (`988c490`); the header avatar came back without bloating the session
  (`2d2fead`).

## 2026.06.30.212422 — 2026-06-30

### Fixed

- The audit log failed to list entries whose IP address was null (`c25932f`); the
  sign-in form was unreadable in dark mode (`513a407`).

## 2026.06.30.195234 — 2026-06-30

### Upgrading

**1. Production deployments must set their own secrets.** The server refuses to
start with the in-repo defaults for `SESSION_SECRET` or `LDAP_BIND_PASS`, a
wildcard in `LDAPWARDEN_CORS_ORIGINS`, or a plain `http://`
`LDAPWARDEN_PUBLIC_URL`. `LDAPWARDEN_DEV_MODE=1` lifts these checks for the bundled
demo stack only (`8fa72e9`, `861fb2a`).

**2. Behind a reverse proxy, set `LDAPWARDEN_TRUSTED_PROXIES`.** Forwarded-for
headers are honoured only from those CIDRs; otherwise the audit log records the
proxy's address (`b0bf1bf`).

**3. Sessions move to an HttpOnly cookie**, with an origin check on mutations;
everyone signs in again (`8d1533f`, `d6103ee`). The container runs as UID/GID 10001
(`af39368`), and the compose stack publishes its datastores on `127.0.0.1` only,
with phpLDAPadmin behind a `debug` profile (`31c0fa8`).

### Added

- **Email notifications** of every modification made through the UI, to
  `LDAPWARDEN_AUDIT_NOTIFY_EMAILS` (`b1ce267`, `86bf6f1`); the audit log records the
  caller's IP and User-Agent (`f0645b0`).
- **Light, dark and system themes** (`0ea3dbb`); server-side search on the list
  pages (`c55d517`, `ccf6f90`); a 404 page (`1d3d802`).
- Integration tests against the compose stack, in CI (`d7f65db`, `6092413`,
  `177838f`).

### Changed

- **Security hardening**: login and password-reset rate limits (`0eb38fb`),
  security headers (`84fe8b7`), request body caps (`c67e2ab`), internal errors
  redacted from responses (`71f48d7`), the audit row written before each change
  (`2631380`), DN parameters scope-checked and RDN values validated (`1c2541f`,
  `d5df0a5`), sessions revoked when an account or the admin group changes
  (`be57bbe`), reset tokens consumed atomically and capped (`6e82907`, `84ace8e`),
  mail headers checked for injection (`3dfc6f7`).
- Passwords are written through the Password Modify operation, so the directory
  hashes them (`df12dc0`); locking uses `pwdAccountLockedTime` instead of
  prefixing `userPassword` with `!` (`a17a914`).
- Tailwind 4, Zod 4, Vite 8, ESLint 10 and TypeScript 6 (`5121474`, `d58eb8d`,
  `9ccad7f`, `f765001`, `e193a41`); migration 004 drops the unused roles tables
  (`ce96843`).

## 2026.02.13.105708 — 2026-02-13

### Added

- First release: users and groups with form-based editing, sudo roles and password
  policies, LDAP bind sign-in, admin and read-only roles, an audit log, scheduled
  expiry notifications and password reset by email, and a Docker Compose stack.
