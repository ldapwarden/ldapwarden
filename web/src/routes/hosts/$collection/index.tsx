import { useCallback, useRef } from 'react'
import { createFileRoute, Link, redirect } from '@tanstack/react-router'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Plus, Search, Server } from 'lucide-react'
import { api } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { requireCollection, useCollection } from '@/lib/collections'
import { useRememberListSearch } from '@/lib/list-memory'
import { listSearchValidator, listSearchValues, nextSort, type ListSearch } from '@/lib/list-search'
import { useSearchHotkey } from '@/lib/use-hotkey'
import { requireModule } from '@/lib/use-server-info'
import { useUrlSearchInput } from '@/lib/use-url-search-input'
import { encodeDN } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Callout } from '@/components/ui/callout'
import { TableEmptyState } from '@/components/ui/empty-state'
import { Input } from '@/components/ui/input'
import { Pagination } from '@/components/ui/pagination'
import { TableSkeletonRows } from '@/components/ui/skeleton'
import { SortableHeader } from '@/components/ui/sortable-header'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

const SORT_FIELDS = ['cn', 'l', 'description'] as const
type SortField = (typeof SORT_FIELDS)[number]

export const Route = createFileRoute('/hosts/$collection/')({
  beforeLoad: async ({ context, params }) => {
    if (!context.auth.isAuthenticated) {
      throw redirect({ to: '/login' })
    }
    if (!context.auth.hasPermission('groups:read')) {
      throw redirect({ to: '/' })
    }
    await requireModule(context.queryClient, 'hosts')
    await requireCollection(context.queryClient, params.collection, 'hosts')
  },
  validateSearch: listSearchValidator(SORT_FIELDS),
  component: HostsPage,
})

function HostsPage() {
  const { collection: key } = Route.useParams()
  const collection = useCollection(key)
  const label = collection?.label ?? 'Hosts'
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('groups:write')
  const searchParams = Route.useSearch()
  useRememberListSearch('/hosts/$collection', searchParams, { collection: key })
  const navigate = Route.useNavigate()
  const { q, sort: sortField, dir: sortDirection, page: currentPage, size: pageSize } =
    listSearchValues<SortField>(searchParams, 'cn')

  const patchSearch = useCallback(
    (patch: Partial<ListSearch<SortField>>, replace = true) => {
      navigate({ search: (prev) => ({ ...prev, ...patch }), replace })
    },
    [navigate],
  )
  const [searchInput, setSearchInput] = useUrlSearchInput(
    q,
    useCallback((value: string) => patchSearch({ q: value || undefined, page: undefined }), [patchSearch]),
  )
  const searchRef = useRef<HTMLInputElement>(null)
  useSearchHotkey(searchRef)
  const sort = (f: SortField) => patchSearch(nextSort({ sort: sortField, dir: sortDirection }, f))

  const { data, isLoading, isFetching, error } = useQuery({
    queryKey: ['hosts', key, { q, sortField, sortDirection, currentPage, pageSize }],
    queryFn: ({ signal }) =>
      api.hosts.list(
        key,
        { search: q, sort: sortField, order: sortDirection, limit: pageSize, offset: (currentPage - 1) * pageSize },
        signal,
      ),
    placeholderData: keepPreviousData,
  })
  const hosts = data?.data ?? []
  const total = data?.total ?? 0
  const totalPages = Math.max(1, Math.ceil(total / pageSize))

  const header = (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div>
        <h1 className="text-2xl font-bold">{label}</h1>
        <p className="text-sm text-muted-foreground">
          The machines sudo rules and netgroups name. A host here is what those names can be checked against.
        </p>
      </div>
      {canWrite && (
        <Link to="/hosts/$collection/new" params={{ collection: key }}>
          <Button>
            <Plus className="h-4 w-4 mr-1" />
            New host
          </Button>
        </Link>
      )}
    </div>
  )

  if (error) {
    return (
      <div className="space-y-4">
        {header}
        <Callout variant="error">Failed to load {label.toLowerCase()}: {error.message}</Callout>
      </div>
    )
  }

  return (
    <div className="space-y-4">
      {header}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-48 max-w-sm flex-1">
          <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input
            ref={searchRef}
            aria-label={`Search ${label.toLowerCase()}`}
            placeholder={`Search ${label.toLowerCase()}...`}
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            className="pl-8"
          />
        </div>
        <span className="text-sm text-muted-foreground">
          {total} host{total !== 1 ? 's' : ''}
        </span>
      </div>

      {data?.truncated && (
        <Callout variant="warning">
          Showing the first {data.total} matches. Refine your search to narrow the results.
        </Callout>
      )}

      <div className={`rounded-lg border ${isFetching && !isLoading ? 'opacity-60 transition-opacity' : ''}`}>
        <Table>
          <TableHeader>
            <TableRow>
              <SortableHeader field="cn" activeField={sortField} direction={sortDirection} onSort={sort}>
                Name
              </SortableHeader>
              <TableHead>Addresses</TableHead>
              <SortableHeader field="l" activeField={sortField} direction={sortDirection} onSort={sort} className="hidden md:table-cell">
                Location
              </SortableHeader>
              <SortableHeader field="description" activeField={sortField} direction={sortDirection} onSort={sort} className="hidden md:table-cell">
                Description
              </SortableHeader>
            </TableRow>
          </TableHeader>
          <TableBody>
            {isLoading ? (
              <TableSkeletonRows rows={Math.min(pageSize, 8)} columns={4} hideBelowMd={[2, 3]} />
            ) : hosts.length === 0 ? (
              q ? (
                <TableEmptyState colSpan={4} icon={Search} title={`No hosts match “${q}”`} description="Search matches names, aliases, addresses, location and description.">
                  <Button variant="outline" size="sm" onClick={() => setSearchInput('')}>
                    Clear search
                  </Button>
                </TableEmptyState>
              ) : (
                <TableEmptyState colSpan={4} icon={Server} title="No hosts yet" description="Add the machines your sudo rules and netgroups refer to.">
                  {canWrite && (
                    <Link to="/hosts/$collection/new" params={{ collection: key }}>
                      <Button size="sm">
                        <Plus className="h-4 w-4 mr-1" />
                        New host
                      </Button>
                    </Link>
                  )}
                </TableEmptyState>
              )
            ) : (
              hosts.map((host) => (
                <TableRow key={host.dn}>
                  <TableCell>
                    <Link
                      to="/hosts/$collection/$dn"
                      params={{ collection: key, dn: encodeDN(host.dn) }}
                      className="flex items-center gap-2 font-medium hover:underline"
                    >
                      <Server className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                      {host.cn}
                    </Link>
                    {host.aliases.length > 0 && (
                      <p className="pl-6 text-xs text-muted-foreground">{host.aliases.join(', ')}</p>
                    )}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{host.ipHostNumber.join(', ') || '-'}</TableCell>
                  <TableCell className="hidden md:table-cell">{host.l || '-'}</TableCell>
                  <TableCell className="hidden md:table-cell">{host.description || '-'}</TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        {total > 0 && (
          <Pagination
            currentPage={currentPage}
            totalPages={totalPages}
            pageSize={pageSize}
            totalItems={total}
            onPageChange={(page) => patchSearch({ page: page > 1 ? page : undefined }, false)}
            onPageSizeChange={(size) => patchSearch({ size, page: undefined })}
          />
        )}
      </div>
    </div>
  )
}
