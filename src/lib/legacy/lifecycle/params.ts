import { LIFECYCLE_STATUSES, type LifecycleStatus } from './status'

export type LifecyclePageParams = { query: string; status?: LifecycleStatus }

type RawParam = string | string[] | undefined

function first(value: RawParam): string {
  return (Array.isArray(value) ? value[0] : value)?.trim() ?? ''
}

export function parseLifecyclePageParams(input: {
  query?: RawParam
  status?: RawParam
}): LifecyclePageParams {
  const status = first(input.status)
  return {
    query: first(input.query).slice(0, 200),
    ...(Object.hasOwn(LIFECYCLE_STATUSES, status) ? { status: status as LifecycleStatus } : {}),
  }
}

export function buildLifecyclePageUrl(params: LifecyclePageParams): string {
  const search = new URLSearchParams()
  if (params.query) search.set('query', params.query)
  if (params.status) search.set('status', params.status)
  const value = search.toString()
  return `/legacy/lifecycle${value ? `?${value}` : ''}`
}
