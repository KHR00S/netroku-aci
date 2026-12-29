import { z } from 'zod'

export type StockUnit = {
  id: string
  serial: string
  model: string
  kind: string
  location: string
  inStock: boolean
  note: string
  updated: string
  duplicate: boolean
}

export type WarehouseStock = {
  units: StockUnit[]
  locations: string[]
  models: { name: string; kind: string; count: number }[]
  inStock: number
  duplicates: number
}

const text = z.union([z.string(), z.number(), z.null()]).optional()
const sourceSchema = z.object({
  items: z
    .array(
      z.object({
        id: text,
        sn: text,
        model: text,
        loc: text,
        status: text,
        note: text,
        updated: text,
      }),
    )
    .max(50_000),
  models: z.array(z.object({ name: text, kind: text })).default([]),
  locations: z.array(z.object({ key: text, name: text })).default([]),
})

const clean = (value: unknown) =>
  String(value ?? '')
    .trim()
    .slice(0, 300)

/** Turns the stock source response into the page data. Unknown fields are dropped. */
export function parseStock(body: unknown): WarehouseStock {
  const source = sourceSchema.parse(body)
  const places = new Map(source.locations.map(({ key, name }) => [clean(key), clean(name)]))
  const kinds = new Map(source.models.map(({ name, kind }) => [clean(name), clean(kind)]))
  const serials = new Map<string, number>()
  for (const item of source.items) {
    const serial = clean(item.sn).toUpperCase()
    if (serial && item.status !== 'out') serials.set(serial, (serials.get(serial) ?? 0) + 1)
  }
  const units = source.items.map((item): StockUnit => {
    const serial = clean(item.sn).toUpperCase()
    const model = clean(item.model)
    const location = clean(item.loc)
    const inStock = item.status !== 'out'
    return {
      id: clean(item.id),
      serial,
      model,
      kind: kinds.get(model) ?? '',
      location: places.get(location) || location,
      inStock,
      note: clean(item.note),
      updated: clean(item.updated),
      duplicate: inStock && (serials.get(serial) ?? 0) > 1,
    }
  })
  const present = units.filter((unit) => unit.inStock)
  const counts = new Map<string, number>()
  for (const { model } of present) counts.set(model, (counts.get(model) ?? 0) + 1)
  return {
    units,
    locations: [...new Set(units.map((unit) => unit.location).filter(Boolean))].sort(),
    models: [...counts]
      .map(([name, count]) => ({ name, kind: kinds.get(name) ?? '', count }))
      .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)),
    inStock: present.length,
    duplicates: present.filter((unit) => unit.duplicate).length,
  }
}

export function filterUnits(
  units: StockUnit[],
  { query, location, show }: { query: string; location: string; show: 'in' | 'out' | 'duplicate' },
): StockUnit[] {
  const wanted = query.toLowerCase()
  return units.filter(
    (unit) =>
      (show === 'out' ? !unit.inStock : unit.inStock) &&
      (show !== 'duplicate' || unit.duplicate) &&
      (!location || unit.location === location) &&
      [unit.serial, unit.model, unit.kind, unit.location, unit.note]
        .join('\n')
        .toLowerCase()
        .includes(wanted),
  )
}
