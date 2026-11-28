/** The title block of an admin page: one h1 per page, the layout carries none. */
export function AdminPageHeader({
  title,
  description,
  children,
}: {
  title: string
  description?: React.ReactNode
  /** Actions shown at the right of the title: refresh, run. */
  children?: React.ReactNode
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div className="min-w-0 space-y-1">
        <h1 className="text-2xl font-bold">{title}</h1>
        {description && <p className="text-muted-foreground">{description}</p>}
      </div>
      {children && <div className="flex shrink-0 items-center gap-2">{children}</div>}
    </div>
  )
}
