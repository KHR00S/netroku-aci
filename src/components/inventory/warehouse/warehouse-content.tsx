import Form from 'next/form'
import Link from 'next/link'
import { IconPackageOff, IconPlugConnectedX, IconSearch } from '@tabler/icons-react'
import { LegacyEmptyState } from '@/components/legacy/legacy-empty-state'
import { Button } from '@/components/ui/button'
import {
  buildWarehouseUrl,
  STOCK_VIEWS,
  type StockView,
  type WarehouseParams,
} from '@/lib/inventory/warehouse/params'
import type { WarehouseResult } from '@/lib/inventory/warehouse/query'
import { filterUnits, type WarehouseStock } from '@/lib/inventory/warehouse/stock'
import {
  DENSE_TABLE_HEAD_CLS,
  SEARCH_INPUT_CLS,
  SELECT_CLS,
  TABLE_SCROLL_CLS,
} from '@/lib/ui-classes'
import { cn } from '@/lib/utils'

const CARD = 'rounded-2xl border border-border bg-card shadow-sm'
const CELL = 'px-4 py-2.5'
const PAGE_SIZE = 100

function Head({ labels }: { labels: string[] }) {
  return (
    <thead>
      <tr>
        {labels.map((label) => (
          <th key={label} scope="col" className={DENSE_TABLE_HEAD_CLS}>
            {label}
          </th>
        ))}
      </tr>
    </thead>
  )
}

function Models({ stock }: { stock: WarehouseStock }) {
  return (
    <section className={cn(CARD, 'overflow-hidden')} aria-labelledby="stock-models">
      <h2 id="stock-models" className="border-b border-border p-4 text-sm font-semibold">
        Models in stock <span className="font-normal text-subtle">· {stock.models.length}</span>
      </h2>
      <div
        className="max-h-[70vh] overflow-auto"
        tabIndex={0}
        role="region"
        aria-label="Models in stock"
      >
        <table className="w-full text-xs">
          <Head labels={['Model', 'Type', 'Units']} />
          <tbody>
            {stock.models.map(({ name, kind, count }) => (
              <tr key={name} className="border-t border-border hover:bg-muted/50">
                <th scope="row" className={cn(CELL, 'text-left font-medium')}>
                  <Link
                    href={buildWarehouseUrl({ query: name })}
                    scroll={false}
                    className="text-primary underline"
                  >
                    {name || 'Not recorded'}
                  </Link>
                </th>
                <td className={CELL}>{kind || '-'}</td>
                <td className={cn(CELL, 'tabular-nums')}>{count}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

export async function WarehouseContent({
  paramsPromise,
  resultPromise,
}: {
  paramsPromise: Promise<WarehouseParams>
  resultPromise: Promise<WarehouseResult>
}) {
  const [params, result] = await Promise.all([paramsPromise, resultPromise])
  if (result.kind === 'not-configured')
    return (
      <LegacyEmptyState
        icon={<IconPlugConnectedX size={24} />}
        title="Stock source not connected"
        description="An administrator can set WAREHOUSE_STOCK_URL and WAREHOUSE_STOCK_TOKEN on the server."
      />
    )
  if (result.kind === 'unavailable')
    return (
      <div role="alert" className={cn(CARD, 'flex flex-wrap items-center gap-4 px-4 py-5')}>
        <div className="mr-auto">
          <p className="text-sm font-medium">Could not read the stock source</p>
          <p className="mt-1 text-xs text-subtle">
            Check that the server can reach it and that its token is still valid.
          </p>
        </div>
        <Button asChild size="sm" variant="outline">
          <a href={buildWarehouseUrl(params)}>Try again</a>
        </Button>
      </div>
    )
  const { stock } = result
  if (!stock.units.length)
    return (
      <LegacyEmptyState
        icon={<IconPackageOff size={24} />}
        title="No stock recorded"
        description="Units appear here after they are added to the stock source."
      />
    )
  const found = filterUnits(stock.units, params)
  const pages = Math.max(1, Math.ceil(found.length / PAGE_SIZE))
  const page = Math.min(params.page, pages)
  const totals: Record<StockView, number> = {
    in: stock.inStock,
    duplicate: stock.duplicates,
    out: stock.units.length - stock.inStock,
  }

  return (
    <>
      <nav aria-label="Filter stock" className="grid grid-cols-3 gap-3">
        {(Object.entries(STOCK_VIEWS) as [StockView, string][]).map(([show, label]) => (
          <Link
            key={show}
            href={buildWarehouseUrl({ ...params, show, page: 1 })}
            aria-current={params.show === show ? 'true' : undefined}
            scroll={false}
            className={cn(
              CARD,
              'flex flex-col justify-between gap-2 p-4 hover:border-primary/40',
              params.show === show && 'border-primary ring-1 ring-primary',
            )}
          >
            <span className="text-xs text-subtle">{label}</span>
            <span className="text-2xl font-semibold tabular-nums">{totals[show]}</span>
          </Link>
        ))}
      </nav>
      <div className="grid items-start gap-4 xl:grid-cols-[1fr_22rem]">
        <section className={cn(CARD, 'min-w-0 overflow-hidden')} aria-labelledby="stock-units">
          <div className="flex flex-wrap items-center gap-3 border-b border-border p-4">
            <h2 id="stock-units" className="mr-auto text-sm font-semibold">
              Units <span className="font-normal text-subtle">· {found.length}</span>
            </h2>
            <Form
              action="/inventory/warehouse"
              scroll={false}
              className="flex w-full flex-wrap gap-2 sm:w-auto"
            >
              {params.show !== 'in' && <input type="hidden" name="show" value={params.show} />}
              <select
                key={params.location}
                name="location"
                aria-label="Location"
                defaultValue={params.location}
                className={cn(SELECT_CLS, 'w-full sm:w-44')}
              >
                <option value="">All locations</option>
                {stock.locations.map((location) => (
                  <option key={location}>{location}</option>
                ))}
              </select>
              <label className="relative flex-1 sm:w-60">
                <span className="sr-only">Search stock</span>
                <IconSearch size={13} className="absolute top-1/2 left-2.5 -translate-y-1/2" />
                <input
                  key={params.query}
                  type="search"
                  name="query"
                  defaultValue={params.query}
                  placeholder="Serial number, model or note"
                  className={SEARCH_INPUT_CLS}
                />
              </label>
              <Button size="sm" variant="outline">
                Search
              </Button>
            </Form>
          </div>
          <div className={TABLE_SCROLL_CLS} tabIndex={0} role="region" aria-label="Units">
            <table className="w-full text-xs">
              <Head labels={['Serial number', 'Model', 'Type', 'Location', 'Note', 'Updated']} />
              <tbody>
                {found.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE).map((unit, index) => (
                  <tr key={unit.id || index} className="border-t border-border hover:bg-muted/50">
                    <th scope="row" className={cn(CELL, 'text-left font-medium whitespace-nowrap')}>
                      {unit.serial || 'Not recorded'}
                      {unit.duplicate && (
                        <span className="ml-2 rounded-md border border-warning-border bg-warning-bg px-1.5 py-0.5 text-[11px] text-[var(--warning-text)]">
                          Duplicate
                        </span>
                      )}
                    </th>
                    <td className={cn(CELL, 'whitespace-nowrap')}>{unit.model || '-'}</td>
                    <td className={CELL}>{unit.kind || '-'}</td>
                    <td className={CELL}>{unit.location || '-'}</td>
                    <td className={cn(CELL, 'min-w-40')}>{unit.note || '-'}</td>
                    <td className={cn(CELL, 'whitespace-nowrap')}>{unit.updated || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!found.length && (
              <p className="p-6 text-center text-xs text-subtle">No matching units.</p>
            )}
          </div>
          {pages > 1 && (
            <nav
              aria-label="Stock pages"
              className="flex items-center gap-4 border-t border-border p-4 text-xs"
            >
              <span className="mr-auto tabular-nums">
                Page {page} of {pages}
              </span>
              {page > 1 && (
                <Link className="underline" href={buildWarehouseUrl({ ...params, page: page - 1 })}>
                  Previous
                </Link>
              )}
              {page < pages && (
                <Link className="underline" href={buildWarehouseUrl({ ...params, page: page + 1 })}>
                  Next
                </Link>
              )}
            </nav>
          )}
        </section>
        <Models stock={stock} />
      </div>
      <p className="text-xs text-subtle">
        Read-only copy, refreshed at most every five minutes. Change stock in its source.
      </p>
    </>
  )
}
