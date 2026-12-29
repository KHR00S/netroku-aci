import type { LifecycleBulletin } from './catalog'
import type { LifecyclePageParams } from './params'
import {
  iosXeTrain,
  LIFECYCLE_STATUSES,
  lifecycleFor,
  normalizeModel,
  softwareFor,
  type LifecycleStatus,
} from './status'

export type LifecycleGroup = {
  model: string | null
  softwareVersion: string | null
  count: number
}

export type LifecycleModelRow = {
  model: string
  /** The spelling stored by the collector, so device links match. */
  reported: string
  count: number
  status: LifecycleStatus
  bulletin?: LifecycleBulletin
  replacement?: string
}

export type LifecycleReport = ReturnType<typeof buildLifecycleReport>

const ORDER = Object.keys(LIFECYCLE_STATUSES) as LifecycleStatus[]

export function buildLifecycleReport(groups: LifecycleGroup[], today: string) {
  const models = new Map<string, LifecycleModelRow>()
  const trains = new Map<string, number>()
  for (const group of groups) {
    const model = normalizeModel(group.model)
    const row = models.get(model)
    if (row) {
      row.count += group.count
      // Several spellings share one row. Their common text finds all of them.
      if (row.reported !== (group.model ?? '')) row.reported = model
    } else {
      models.set(model, {
        model,
        reported: group.model ?? '',
        count: group.count,
        ...lifecycleFor(model, today),
      })
    }
    const train = iosXeTrain(group.softwareVersion)
    if (train) trains.set(train, (trains.get(train) ?? 0) + group.count)
  }
  const rows = [...models.values()].sort(
    (a, b) =>
      ORDER.indexOf(a.status) - ORDER.indexOf(b.status) ||
      b.count - a.count ||
      a.model.localeCompare(b.model),
  )
  const totals = Object.fromEntries(ORDER.map((status) => [status, 0])) as Record<
    LifecycleStatus,
    number
  >
  const years = new Map<string, number>()
  for (const row of rows) {
    totals[row.status] += row.count
    const year = row.bulletin?.lastSupport.slice(0, 4)
    if (year) years.set(year, (years.get(year) ?? 0) + row.count)
  }
  return {
    today,
    total: rows.reduce((sum, row) => sum + row.count, 0),
    totals,
    rows,
    years: [...years].sort(([a], [b]) => a.localeCompare(b)),
    software: [...trains]
      .map(([train, count]) => ({ train, count, ...softwareFor(train, today) }))
      .sort((a, b) => a.train.localeCompare(b.train, 'en', { numeric: true })),
  }
}

export function filterLifecycleRows(
  rows: LifecycleModelRow[],
  { query, status }: LifecyclePageParams,
): LifecycleModelRow[] {
  const needle = query.toLowerCase()
  return rows.filter(
    (row) =>
      (!status || row.status === status) &&
      [row.model, row.reported, row.replacement ?? ''].some((value) =>
        value.toLowerCase().includes(needle),
      ),
  )
}
