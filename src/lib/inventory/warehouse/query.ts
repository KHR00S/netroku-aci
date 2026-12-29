import 'server-only'

import { unstable_cache } from 'next/cache'
import { requireSession } from '@/lib/auth'
import { parseStock, type WarehouseStock } from './stock'

export type WarehouseResult =
  { kind: 'ready'; stock: WarehouseStock } | { kind: 'not-configured' } | { kind: 'unavailable' }

function source() {
  const url = process.env.WAREHOUSE_STOCK_URL?.trim()
  const token = process.env.WAREHOUSE_STOCK_TOKEN?.trim()
  return url?.startsWith('https://') && token ? { url, token } : null
}

const readStock = unstable_cache(
  async (): Promise<WarehouseStock> => {
    const { url, token } = source()!
    // Only the read function is ever requested. Failures are not cached.
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, fn: 'api_load' }),
      cache: 'no-store',
      signal: AbortSignal.timeout(30_000),
    })
    if (!response.ok) throw new Error(`Stock source answered ${response.status}`)
    return parseStock(await response.json())
  },
  ['inventory', 'warehouse-stock'],
  { tags: ['warehouse-stock'], revalidate: 300 },
)

export async function getWarehouseStock(): Promise<WarehouseResult> {
  await requireSession()
  if (!source()) return { kind: 'not-configured' }
  try {
    return { kind: 'ready', stock: await readStock() }
  } catch (error) {
    // The URL and token must not reach the log.
    console.error('[warehouse] failed to read stock', error instanceof Error ? error.name : '')
    return { kind: 'unavailable' }
  }
}
