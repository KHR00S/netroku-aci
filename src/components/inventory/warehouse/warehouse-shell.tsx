import { Suspense } from 'react'
import type { WarehouseParams } from '@/lib/inventory/warehouse/params'
import { getWarehouseStock } from '@/lib/inventory/warehouse/query'
import { WarehouseContent } from './warehouse-content'
import { WarehouseSkeleton } from './warehouse-skeleton'

export function WarehouseShell({ paramsPromise }: { paramsPromise: Promise<WarehouseParams> }) {
  return (
    <div className="min-h-full bg-background">
      <div className="z-10 border-b border-border bg-background/90 backdrop-blur-sm md:sticky md:top-0">
        <div className="flex h-16 items-center px-4 md:px-8">
          <div>
            <h1 className="font-serif text-[18px] font-semibold text-foreground">
              Warehouse Stock
            </h1>
            <p className="mt-0.5 text-xs text-subtle">
              Spare devices by model, serial number and location
            </p>
          </div>
        </div>
      </div>
      <div className="space-y-4 px-4 py-6 md:px-8">
        <Suspense fallback={<WarehouseSkeleton />}>
          <WarehouseContent paramsPromise={paramsPromise} resultPromise={getWarehouseStock()} />
        </Suspense>
      </div>
    </div>
  )
}
