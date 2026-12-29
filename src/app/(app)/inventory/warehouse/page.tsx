import type { Metadata } from 'next'
import { WarehouseShell } from '@/components/inventory/warehouse/warehouse-shell'
import { parseWarehouseParams } from '@/lib/inventory/warehouse/params'

export const metadata: Metadata = {
  title: 'Warehouse Stock',
  description: 'Spare devices, serial numbers and storage locations.',
}

export default function Page({ searchParams }: PageProps<'/inventory/warehouse'>) {
  return <WarehouseShell paramsPromise={searchParams.then(parseWarehouseParams)} />
}
