import { Suspense } from 'react'
import { LegacyPageShell } from '@/components/legacy/legacy-page-shell'
import { CATALOG_CHECKED_AT } from '@/lib/legacy/lifecycle/catalog'
import type { LifecyclePageParams } from '@/lib/legacy/lifecycle/params'
import { getLifecycleReport } from '@/lib/legacy/lifecycle/query'
import { LifecycleContent } from './lifecycle-content'
import { LifecycleSkeleton } from './lifecycle-skeleton'

export function LifecycleShell({ paramsPromise }: { paramsPromise: Promise<LifecyclePageParams> }) {
  return (
    <LegacyPageShell
      title="Lifecycle"
      description="Cisco end-of-sale and last date of support (LDoS) for active legacy devices"
    >
      <Suspense fallback={<LifecycleSkeleton />}>
        <LifecycleContent paramsPromise={paramsPromise} reportPromise={getLifecycleReport()} />
      </Suspense>
      <p className="text-xs text-subtle">
        Dates come from public Cisco bulletins, last checked {CATALOG_CHECKED_AT}. Newer
        announcements are not included until the catalog is updated.
      </p>
    </LegacyPageShell>
  )
}
