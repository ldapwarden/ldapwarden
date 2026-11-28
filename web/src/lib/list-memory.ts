import { useEffect } from 'react'

/** The list pages a detail or create page can lead back to. */
export type ListPath =
  | '/users'
  | '/groups'
  | '/netgroups'
  | '/sudo-roles'
  | '/password-policies'
  | '/services/$collection'
  | '/hosts/$collection'

/** The path parameters of a list path: the collection, for services and hosts. */
export type ListParams = { collection: string } | undefined

// One memory per list, and per collection: two services collections are two lists.
function memoryKey(path: ListPath, params: ListParams): string {
  return params ? `${path}#${params.collection}` : path
}

// The last view of each list in this tab: its search, sort, page and filters,
// exactly as the list keeps them in its URL. In memory, not storage: it only
// has to outlive the trip to a detail page and back, and a reload that forgets
// it lands on the list's default view, which is what a fresh visit expects.
const remembered = new Map<string, Record<string, unknown>>()

/** Called by a list page with its validated search, on every change. */
export function useRememberListSearch(path: ListPath, search: object, params?: ListParams) {
  const key = memoryKey(path, params)
  useEffect(() => {
    remembered.set(key, { ...search })
  }, [key, search])
}

/** The view to return to, or undefined for the list's defaults. */
export function recallListSearch(path: ListPath, params?: ListParams): Record<string, unknown> | undefined {
  return remembered.get(memoryKey(path, params))
}
