import type { QueryClient } from '@tanstack/react-query'
import { redirect } from '@tanstack/react-router'
import type { Collection, CollectionKind, ServerInfo } from './api'
import { serverInfoQuery, useServerInfo } from './use-server-info'

/**
 * The configured collections — the tabs. Each one is a kind of entry (which
 * code manages it), a label, a base and its object classes; services and hosts
 * can have several. See internal/config/collections.go.
 */
export function useCollections(): Collection[] {
  return useServerInfo()?.collections ?? []
}

export function collectionsOfKind(info: ServerInfo | undefined, kind: CollectionKind): Collection[] {
  return (info?.collections ?? []).filter((c) => c.kind === kind)
}

/** The label the navigation gives a kind, when its collection is configured. */
export function labelOf(info: ServerInfo | undefined, kind: CollectionKind, fallback: string): string {
  return collectionsOfKind(info, kind)[0]?.label ?? fallback
}

/**
 * The collection an entry belongs to, by its DN: the one whose base is an
 * ancestor of it. For the links of reports and audit rows, which carry a DN and
 * a kind but not which of several services collections it came from.
 */
export function collectionForDN(collections: Collection[], dn: string, kind?: CollectionKind): Collection | undefined {
  const lower = dn.toLowerCase()
  return collections
    .filter((c) => !kind || c.kind === kind)
    .find((c) => lower.endsWith(',' + c.base.toLowerCase()))
}

/**
 * Route guard for a collection's pages: the key must name a configured
 * collection of this kind. As with requireModule, an unreadable server-info
 * lets the page through to report its own failure.
 */
export async function requireCollection(
  queryClient: QueryClient,
  key: string,
  kind: CollectionKind,
): Promise<void> {
  let info: ServerInfo
  try {
    info = await queryClient.ensureQueryData(serverInfoQuery)
  } catch {
    return
  }
  if (!info.collections.some((c) => c.key === key && c.kind === kind)) {
    throw redirect({ to: '/' })
  }
}

/** The collection a page was opened for, once server-info has answered. */
export function useCollection(key: string): Collection | undefined {
  return useCollections().find((c) => c.key === key)
}
