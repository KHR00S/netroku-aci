export function WarehouseSkeleton() {
  return (
    <div aria-busy="true" aria-label="Loading warehouse stock" className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-3">
        {Array.from({ length: 3 }).map((_, card) => (
          <div key={card} className="h-24 animate-pulse rounded-2xl border border-border bg-card" />
        ))}
      </div>
      <div className="h-96 animate-pulse rounded-2xl border border-border bg-card" />
    </div>
  )
}
