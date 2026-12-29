import type { Metadata } from 'next'
import { LifecycleShell } from '@/components/legacy/lifecycle/lifecycle-shell'
import { parseLifecyclePageParams } from '@/lib/legacy/lifecycle/params'

export const metadata: Metadata = {
  title: 'Lifecycle',
  description: 'Cisco end-of-sale and end-of-support dates for legacy devices.',
}

export default function Page({ searchParams }: PageProps<'/legacy/lifecycle'>) {
  return <LifecycleShell paramsPromise={searchParams.then(parseLifecyclePageParams)} />
}
