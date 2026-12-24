import { useCallback, useRef } from 'react'
import { createFileRoute, Link, redirect } from '@tanstack/react-router'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Bot, Plus, Search } from 'lucide-react'
import { api } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { requireCollection, useCollection } from '@/lib/collections'
import { useRememberListSearch } from '@/lib/list-memory'
import { listSearchValidator, listSearchValues, nextSort, type ListSearch } from '@/lib/list-search'
import { useSearchHotkey } from '@/lib/use-hotkey'
import { requireModule } from '@/lib/use-server-info'
import { useUrlSearchInput } from '@/lib/use-url-search-input'
import { encodeDN, formatExpiryDate } from '@/lib/utils'
import { AccountStatus } from '@/components/account-status'
import { Button } from '@/components/ui/button'
import { Callout } from '@/components/ui/callout'
import { TableEmptyState } from '@/components/ui/empty-state'
import { Input } from '@/components/ui/input'
import { Pagination } from '@/components/ui/pagination'
import { TableSkeletonRows } from '@/components/ui/skeleton'
import { SortableHeader } from '@/components/ui/sortable-header'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

const SORT_FIELDS = ['uid', 'description'] as const
type SortField = (typeof SORT_FIELDS)[number]

export const Route = createFileRoute('/services/$collection/')({
  beforeLoad: async ({ context, params }) => {
    if (!context.auth.isAuthenticated) {
      throw redirect({ to: '/login' })
    }
    if (!context.auth.hasPermission('users:read')) {
      throw redirect({ to: '/' })
    }
    await requireModule(context.queryClient, 'services')
    await requireCollection(context.queryClient, params.collection, 'services')
  },
  validateSearch: listSearchValidator(SORT_FIELDS),
  component: ServicesPage,
})

function ServicesPage() {
  const { collection: key } = Route.useParams()
  const collection = useCollection(key)
  const label = collection?.label ?? 'Services'
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('users:write')
  const searchParams = Route.useSearch()
  useRememberListSearch('/services/$collection', searchParams, { collection: key })
  const navigate = Route.useNavigate()
  const { q, sort: sortField, dir: sortDirection, page: currentPage, size: pageSize } =
    listSearchValues<SortField>(searchParams, 'uid')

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

  const { data, isLoading, isFetching, error } = useQuery({
    queryKey: ['services', key, { q, sortField, sortDirection, currentPage, pageSize }],
    queryFn: ({ signal }) =>
      api.services.list(
        key,
        { search: q, sort: sortField, order: sortDirection, limit: pageSize, offset: (currentPage - 1) * pageSize },
        signal,
      ),
    placeholderData: keepPreviousData,
  })
  const services = data?.data ?? []
  const total = data?.total ?? 0
  const totalPages = Math.max(1, Math.ceil(total / pageSize))

  const header = (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div>
        <h1 className="text-2xl font-bold">{label}</h1>
        <p className="text-sm text-muted-foreground">
          Accounts for machines: a uid and a password, nothing personal. They cannot sign in to this app.
        </p>
      </div>
      {canWrite && (
        <Link to="/services/$collection/new" params={{ collection: key }}>
          <Button>
            <Plus className="h-4 w-4 mr-1" />
            New service account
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
          {total} account{total !== 1 ? 's' : ''}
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
              <SortableHeader field="uid" activeField={sortField} direction={sortDirection} onSort={(f: SortField) => patchSearch(nextSort({ sort: sortField, dir: sortDirection }, f))}>
                Username
              </SortableHeader>
              <SortableHeader
                field="description"
                activeField={sortField}
                direction={sortDirection}
                onSort={(f: SortField) => patchSearch(nextSort({ sort: sortField, dir: sortDirection }, f))}
                className="hidden md:table-cell"
              >
                Description
              </SortableHeader>
              <TableHead>Status</TableHead>
              <TableHead className="hidden md:table-cell">Expires</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {isLoading ? (
              <TableSkeletonRows rows={Math.min(pageSize, 8)} columns={4} hideBelowMd={[1, 3]} />
            ) : services.length === 0 ? (
              q ? (
                <TableEmptyState colSpan={4} icon={Search} title={`No accounts match “${q}”`} description="Search matches the username and the description.">
                  <Button variant="outline" size="sm" onClick={() => setSearchInput('')}>
                    Clear search
                  </Button>
                </TableEmptyState>
              ) : (
                <TableEmptyState
                  colSpan={4}
                  icon={Bot}
                  title="No service accounts yet"
                  description="A service account gives a job or an application its own identity, instead of a person's password."
                >
                  {canWrite && (
                    <Link to="/services/$collection/new" params={{ collection: key }}>
                      <Button size="sm">
                        <Plus className="h-4 w-4 mr-1" />
                        New service account
                      </Button>
                    </Link>
                  )}
                </TableEmptyState>
              )
            ) : (
              services.map((service) => (
                <TableRow key={service.dn}>
                  <TableCell>
                    <Link
                      to="/services/$collection/$dn"
                      params={{ collection: key, dn: encodeDN(service.dn) }}
                      className="flex items-center gap-2 font-medium hover:underline"
                    >
                      <Bot className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                      {service.uid}
                    </Link>
                  </TableCell>
                  <TableCell className="hidden md:table-cell">{service.description || '-'}</TableCell>
                  <TableCell>
                    <AccountStatus user={service} withText />
                  </TableCell>
                  <TableCell className="hidden whitespace-nowrap text-sm md:table-cell">
                    {service.pwdEndTime ? formatExpiryDate(service.pwdEndTime) : '-'}
                  </TableCell>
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
