import 'server-only'

import { unstable_cache } from 'next/cache'
import { requireSession } from '@/lib/auth'
import { prisma } from '@/lib/prisma'
import { buildLifecycleReport, type LifecycleGroup, type LifecycleReport } from './report'

const readGroups = unstable_cache(
  async (): Promise<LifecycleGroup[]> => {
    const groups = await prisma.legacyDevice.groupBy({
      by: ['model', 'softwareVersion'],
      where: { active: true },
      _count: { _all: true },
    })
    return groups.map(({ model, softwareVersion, _count }) => ({
      model,
      softwareVersion,
      count: _count._all,
    }))
  },
  ['legacy-devices', 'lifecycle'],
  { tags: ['legacy-devices:all'], revalidate: 28_800 },
)

/** Dates are compared outside the cache so a status never lags behind the day. */
export async function getLifecycleReport(): Promise<LifecycleReport> {
  await requireSession()
  return buildLifecycleReport(await readGroups(), new Date().toISOString().slice(0, 10))
}
