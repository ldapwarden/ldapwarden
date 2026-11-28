import { createFileRoute, redirect } from '@tanstack/react-router'

/**
 * The audit log moved into the admin area (/admin/audit). This keeps the links
 * people saved or pasted working, filters included: the search is carried over
 * untouched and validated by the new route.
 */
export const Route = createFileRoute('/audit-logs')({
  beforeLoad: ({ search }) => {
    throw redirect({ to: '/admin/audit', search: search as never, replace: true })
  },
})
