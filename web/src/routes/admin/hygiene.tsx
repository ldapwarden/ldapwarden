import { createFileRoute, Link } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { CheckCircle, ChevronRight, RefreshCw } from 'lucide-react'
import { api, type HygieneItem } from '@/lib/api'
import { encodeDN } from '@/lib/utils'
import { collectionForDN, useCollections } from '@/lib/collections'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Callout } from '@/components/ui/callout'
import { DetailSkeleton } from '@/components/ui/skeleton'
import { AdminPageHeader } from '@/components/admin/admin-page-header'
import { SeverityIcon } from '@/components/admin/severity'

export const Route = createFileRoute('/admin/hygiene')({
  component: HygienePage,
})

// What each finding means: references the directory does not keep consistent by
// itself (see "Directory Semantics" in CLAUDE.md), and object classes no page
// here can edit.
const FINDINGS: Record<string, { title: string; description: string }> = {
  duplicate_uid_number: {
    title: 'Accounts sharing a uidNumber',
    description:
      'To the kernel they are one user: same files, same processes, same access on every host. Nothing in the directory keeps the number unique unless the unique overlay is configured.',
  },
  dangling_sudo_user: {
    title: 'Sudo grants to accounts that do not exist',
    description:
      'sudoUser holds a plain username. The next account created with that name gets the grant. Remove the value, or check it names a local account on purpose.',
  },
  dangling_member_uid: {
    title: 'Group members that do not exist',
    description:
      'memberUid holds a plain username, so the next account created with that name joins the group. Local accounts (in /etc/passwd) also show up here.',
  },
  dangling_sudo_group: {
    title: 'Sudo grants to groups that do not exist',
    description: '%group in sudoUser is a name the directory does not track: the next group created with it gets the grant.',
  },
  dangling_sudo_netgroup: {
    title: 'Sudo rules naming netgroups that do not exist',
    description: '+netgroup in sudoUser or sudoHost names nobody, so the rule matches no one — in silence.',
  },
  netgroup_wrong_side: {
    title: 'Netgroups used from the wrong side',
    description:
      'Sudo reads only the user slots of a netgroup named in sudoUser, and only the host slots in sudoHost. A netgroup of users in sudoHost matches nothing, with no error anywhere.',
  },
  dangling_netgroup_member: {
    title: 'Nested netgroups that do not exist',
    description: 'memberNisNetgroup names a netgroup that is not there; whatever it was meant to bring in is missing.',
  },
  duplicate_gid_number: {
    title: 'Groups sharing a gidNumber',
    description: 'Members of either are members of both, as far as file permissions go.',
  },
  duplicate_uid: {
    title: 'Accounts sharing a uid',
    description:
      'A person and a service account, or two services, with one username. To NSS, sudo and memberUid they are one name: whichever is found first gets the other\'s groups and grants. The app refuses to create such a pair now.',
  },
  dangling_sudo_host: {
    title: 'Sudo rules naming hosts that are not here',
    description:
      'sudoHost names a machine no host entry has as a name or an alias. Fine for a machine managed elsewhere; otherwise a typo, or a host that was removed.',
  },
  dangling_triple_host: {
    title: 'Netgroups naming hosts that are not here',
    description: 'A triple\'s host slot names a machine no host entry has as a name or an alias.',
  },
  missing_primary_group: {
    title: 'Primary groups not in the directory',
    description:
      'The account\'s gidNumber matches no group here. Fine when it is a group defined locally on the hosts (users, 100); otherwise files are created with a group nobody can name.',
  },
  hidden_object_class: {
    title: 'Entries with object classes hidden by the configuration',
    description:
      'The app can edit these classes, but this deployment does not show their tab, so the attributes are on the entry and nobody sees them here. Add the class to LDAPWARDEN_USERS_OBJECTS or LDAPWARDEN_GROUPS_OBJECTS (or to the objectClasses of the collection), or remove it from the entries if nothing uses it.',
  },
  unsupported_object_class: {
    title: 'Entries with object classes this app cannot edit',
    description:
      'There is no form for these classes: their attributes can only be read and changed with another LDAP tool. Fine when another application owns them.',
  },
}

const DETAIL_ROUTES = {
  user: '/users/$dn',
  group: '/groups/$dn',
  sudorole: '/sudo-roles/$dn',
  netgroup: '/netgroups/$dn',
} as const

function ItemLink({ item }: { item: HygieneItem }) {
  const collections = useCollections()
  if (item.kind === 'service' || item.kind === 'host') {
    // Several collections can hold either: the DN says which.
    const collection = collectionForDN(collections, item.dn, item.kind === 'service' ? 'services' : 'hosts')
    if (!collection) return <span className="font-medium">{item.name}</span>
    return (
      <Link
        to={item.kind === 'service' ? '/services/$collection/$dn' : '/hosts/$collection/$dn'}
        params={{ collection: collection.key, dn: encodeDN(item.dn) }}
        className="font-medium hover:underline"
      >
        {item.name}
      </Link>
    )
  }
  return (
    <Link to={DETAIL_ROUTES[item.kind]} params={{ dn: encodeDN(item.dn) }} className="font-medium hover:underline">
      {item.name}
    </Link>
  )
}

function HygienePage() {
  const { data: report, isLoading, error, refetch, isFetching } = useQuery({
    queryKey: ['admin', 'reports', 'hygiene'],
    queryFn: ({ signal }) => api.admin.hygieneReport(signal),
    // A full scan of four collections: run on arrival and on demand, not on focus.
    staleTime: 5 * 60 * 1000,
    refetchOnWindowFocus: false,
  })

  return (
    <div className="space-y-6">
      <AdminPageHeader
        title="Directory hygiene"
        description="References by name or number that the directory does not keep consistent, and that this app could not have prevented — they were written by another tool, or before it checked. Also lists the object classes that cannot be edited from here."
      >
        <Button variant="outline" size="sm" onClick={() => refetch()} disabled={isFetching}>
          <RefreshCw className={`h-4 w-4 mr-1 ${isFetching ? 'animate-spin' : ''}`} aria-hidden="true" />
          Scan again
        </Button>
      </AdminPageHeader>

      {isLoading ? (
        <DetailSkeleton cards={2} />
      ) : error ? (
        <Callout variant="error">Could not scan the directory: {error.message}</Callout>
      ) : report ? (
        <>
          <p className="text-sm text-muted-foreground">
            Scanned {report.scanned.users} accounts
            {(report.scanned.services ?? 0) > 0 && <>, {report.scanned.services} service accounts</>}, {report.scanned.groups} groups
            {report.scanned.sudoRoles > 0 && <>, {report.scanned.sudoRoles} sudo roles</>}
            {report.scanned.netgroups > 0 && <>, {report.scanned.netgroups} netgroups</>}
            {(report.scanned.hosts ?? 0) > 0 && <>, {report.scanned.hosts} hosts</>} —{' '}
            {new Date(report.generatedAt).toLocaleString()}.
          </p>

          {report.skipped.length > 0 && (
            <Callout variant="warning">
              <p className="font-medium">Some collections could not be read; their checks were left out.</p>
              <ul className="mt-1 list-disc pl-5 text-xs">
                {report.skipped.map((s) => (
                  <li key={s} className="break-words">{s}</li>
                ))}
              </ul>
            </Callout>
          )}

          <Card>
            <CardHeader>
              <CardTitle>Findings</CardTitle>
              <CardDescription>Most severe first. Each list stops at 200 entries; counts are exact.</CardDescription>
            </CardHeader>
            <CardContent>
              {report.findings.length === 0 ? (
                <p className="flex items-center gap-2 text-sm text-success">
                  <CheckCircle className="h-4 w-4" aria-hidden="true" />
                  Every reference resolves, and every object class of users and groups can be edited here.
                </p>
              ) : (
                <div className="space-y-2">
                  {report.findings.map((finding) => {
                    const text = FINDINGS[finding.code] ?? { title: finding.code, description: '' }
                    return (
                      <details key={finding.code} className="group rounded-md border">
                        <summary className="flex cursor-pointer list-none items-center gap-3 p-3 [&::-webkit-details-marker]:hidden">
                          <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-90" aria-hidden="true" />
                          <SeverityIcon severity={finding.severity} />
                          <span className="flex-1 text-sm font-medium">{text.title}</span>
                          <span className="rounded-full bg-muted px-2 text-xs tabular-nums">{finding.count}</span>
                        </summary>
                        <div className="space-y-3 border-t p-3">
                          {text.description && <p className="text-sm text-muted-foreground">{text.description}</p>}
                          <ul className="divide-y text-sm">
                            {finding.items.map((item, i) => (
                              <li key={`${item.dn}-${i}`} className="flex flex-wrap items-baseline justify-between gap-x-4 py-1.5">
                                <ItemLink item={item} />
                                <span className="break-all font-mono text-xs text-muted-foreground">{item.detail}</span>
                              </li>
                            ))}
                          </ul>
                          {finding.truncated && (
                            <p className="text-xs text-muted-foreground">
                              {finding.count - finding.items.length} more not listed.
                            </p>
                          )}
                        </div>
                      </details>
                    )
                  })}
                </div>
              )}
            </CardContent>
          </Card>
        </>
      ) : null}
    </div>
  )
}
