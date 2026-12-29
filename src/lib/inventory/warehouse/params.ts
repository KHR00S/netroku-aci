export const STOCK_VIEWS = {
  in: 'In stock',
  duplicate: 'Duplicate serials',
  out: 'Taken out',
} as const
export type StockView = keyof typeof STOCK_VIEWS

export type WarehouseParams = { query: string; location: string; show: StockView; page: number }

type RawParam = string | string[] | undefined

function first(value: RawParam): string {
  return (Array.isArray(value) ? value[0] : value)?.trim().slice(0, 200) ?? ''
}

export function parseWarehouseParams(input: {
  query?: RawParam
  location?: RawParam
  show?: RawParam
  page?: RawParam
}): WarehouseParams {
  const show = first(input.show)
  const page = Number(first(input.page))
  return {
    query: first(input.query),
    location: first(input.location),
    show: Object.hasOwn(STOCK_VIEWS, show) ? (show as StockView) : 'in',
    page: Number.isInteger(page) && page > 1 && page < 10_000 ? page : 1,
  }
}

export function buildWarehouseUrl(params: Partial<WarehouseParams>): string {
  const search = new URLSearchParams()
  if (params.query) search.set('query', params.query)
  if (params.location) search.set('location', params.location)
  if (params.show && params.show !== 'in') search.set('show', params.show)
  if (params.page && params.page > 1) search.set('page', String(params.page))
  const value = search.toString()
  return `/inventory/warehouse${value ? `?${value}` : ''}`
}
