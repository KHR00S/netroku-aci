import {
  BULLETINS,
  IOS_XE_RELEASES,
  NOT_ANNOUNCED,
  type LifecycleBulletin,
  type SoftwareLifecycle,
} from './catalog'

export const LIFECYCLE_STATUSES = {
  expired: 'Past LDoS',
  soon: 'LDoS within 12 months',
  'end-of-sale': 'End of sale, supported',
  announced: 'EoL announced',
  current: 'No EoL announced',
  unknown: 'Not in catalog',
} as const

export type LifecycleStatus = keyof typeof LIFECYCLE_STATUSES

const MODELS = new Map<string, LifecycleBulletin>(
  BULLETINS.flatMap((bulletin) =>
    Object.keys(bulletin.models).map((model) => [model, bulletin] as const),
  ),
)

/** Collectors spell one product several ways. Only a spelling that maps to one
 *  exact catalog entry is rewritten; anything ambiguous stays as reported. */
export function normalizeModel(value: string | null | undefined): string {
  const model = (value ?? '').trim().replace(/^cisco\s+/i, '')
  const upper = model.toUpperCase()
  const candidates = [upper, upper.replace(/-[AE]$/, ''), `${upper}/K9`, `C${upper}`]
  return candidates.find((item) => MODELS.has(item) || NOT_ANNOUNCED.has(item)) ?? model
}

function inTwelveMonths(today: string): string {
  return `${Number(today.slice(0, 4)) + 1}${today.slice(4)}`
}

export function lifecycleFor(
  model: string,
  today: string,
): { status: LifecycleStatus; bulletin?: LifecycleBulletin; replacement?: string } {
  const bulletin = MODELS.get(model)
  if (!bulletin) return { status: NOT_ANNOUNCED.has(model) ? 'current' : 'unknown' }
  const status =
    bulletin.lastSupport < today
      ? 'expired'
      : bulletin.lastSupport <= inTwelveMonths(today)
        ? 'soon'
        : bulletin.endOfSale < today
          ? 'end-of-sale'
          : 'announced'
  return { status, bulletin, replacement: bulletin.models[model] || undefined }
}

/** IOS XE 16/17 release train. Classic IOS (12.x, 15.x) and NX-OS return null. */
export function iosXeTrain(version: string | null | undefined): string | null {
  const match = /^v?(16|17)\.0*(\d+)(?:\.|$)/i.exec((version ?? '').trim())
  return match ? `${match[1]}.${match[2]}` : null
}

export type SoftwareStatus = 'expired' | 'security-ended' | 'supported' | 'unknown'

export function softwareFor(
  train: string,
  today: string,
): { status: SoftwareStatus; dates?: SoftwareLifecycle } {
  const dates = IOS_XE_RELEASES[train]
  if (!dates) return { status: 'unknown' }
  if (dates.lastSupport < today) return { status: 'expired', dates }
  return { status: dates.endOfSecurity < today ? 'security-ended' : 'supported', dates }
}
