import type { ReactNode } from 'react'
import Form from 'next/form'
import Link from 'next/link'
import { IconCalendarOff, IconSearch } from '@tabler/icons-react'
import { LegacyEmptyState } from '@/components/legacy/legacy-empty-state'
import { Button } from '@/components/ui/button'
import { buildLegacyDevicePageUrl, parseLegacyDevicePageParams } from '@/lib/legacy/devices/params'
import { buildLifecyclePageUrl, type LifecyclePageParams } from '@/lib/legacy/lifecycle/params'
import { filterLifecycleRows, type LifecycleReport } from '@/lib/legacy/lifecycle/report'
import {
  LIFECYCLE_STATUSES,
  type LifecycleStatus,
  type SoftwareStatus,
} from '@/lib/legacy/lifecycle/status'
import { DENSE_TABLE_HEAD_CLS, SEARCH_INPUT_CLS, TABLE_SCROLL_CLS } from '@/lib/ui-classes'
import { cn } from '@/lib/utils'
import { LifecycleRegionError } from './lifecycle-region-error'

const NEUTRAL = 'border-border bg-muted text-muted-foreground'
const DANGER = 'border-destructive/30 bg-destructive/10 text-destructive'
const WARNING = 'border-warning-border bg-warning-bg text-[var(--warning-text)]'
const SUCCESS = 'border-transparent bg-success-bg text-[var(--success-text)]'

const TONES: Record<LifecycleStatus, string> = {
  expired: DANGER,
  soon: WARNING,
  'end-of-sale': NEUTRAL,
  announced: NEUTRAL,
  current: SUCCESS,
  unknown: NEUTRAL,
}

const SOFTWARE: Record<SoftwareStatus, [string, string]> = {
  expired: ['Past LDoS', DANGER],
  'security-ended': ['Security fixes ended', WARNING],
  supported: ['Security fixes available', SUCCESS],
  unknown: ['Not in catalog', NEUTRAL],
}

const CARD = 'rounded-2xl border border-border bg-card shadow-sm'
const CELL = 'px-4 py-2.5 whitespace-nowrap'

function Badge({ tone, children }: { tone: string; children: ReactNode }) {
  return (
    <span className={cn('rounded-md border px-1.5 py-0.5 text-[11px] font-medium', tone)}>
      {children}
    </span>
  )
}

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

function deviceUrl(query: string) {
  return buildLegacyDevicePageUrl(parseLegacyDevicePageParams({ query }))
}

function SupportYears({ report }: { report: LifecycleReport }) {
  const peak = Math.max(...report.years.map(([, count]) => count))
  const current = report.today.slice(0, 4)
  return (
    <section className={cn(CARD, 'p-4')} aria-labelledby="support-years">
      <h2 id="support-years" className="text-sm font-semibold text-foreground">
        Devices by LDoS year
      </h2>
      <ol className="mt-4 flex items-end gap-2 overflow-x-auto pb-1 text-center text-xs tabular-nums">
        {report.years.map(([year, count]) => (
          <li key={year} className="min-w-11 flex-1">
            <span className="text-foreground">{count}</span>
            <div
              className={cn(
                'mx-auto mt-1 w-7 rounded-t-sm',
                year < current ? 'bg-destructive' : 'bg-muted-foreground/50',
              )}
              style={{ height: Math.max(2, Math.round((count / peak) * 110)) }}
            />
            <span
              className={cn(
                'block border-t border-border pt-1',
                year === current ? 'font-semibold text-foreground' : 'text-subtle',
              )}
            >
              {year}
            </span>
          </li>
        ))}
      </ol>
      <p className="mt-3 text-xs text-subtle">Red marks years that have already passed.</p>
    </section>
  )
}

export async function LifecycleContent({
  paramsPromise,
  reportPromise,
}: {
  paramsPromise: Promise<LifecyclePageParams>
  reportPromise: Promise<LifecycleReport>
}) {
  const params = await paramsPromise
  let report: LifecycleReport
  try {
    report = await reportPromise
  } catch (error) {
    console.error('[legacy-lifecycle] failed to load report', error)
    return <LifecycleRegionError />
  }
  if (!report.total)
    return (
      <LegacyEmptyState
        icon={<IconCalendarOff size={24} />}
        title="No legacy devices yet"
        description="Lifecycle dates appear after the legacy collector reports device models."
      />
    )
  const rows = filterLifecycleRows(report.rows, params)

  return (
    <>
      <nav
        aria-label="Filter by lifecycle status"
        className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6"
      >
        {(Object.entries(LIFECYCLE_STATUSES) as [LifecycleStatus, string][]).map(
          ([status, label]) => {
            const selected = params.status === status
            return (
              <Link
                key={status}
                href={buildLifecyclePageUrl({
                  query: params.query,
                  status: selected ? undefined : status,
                })}
                aria-current={selected ? 'true' : undefined}
                scroll={false}
                className={cn(
                  CARD,
                  'flex flex-col justify-between gap-2 p-4 hover:border-primary/40',
                  selected && 'border-primary ring-1 ring-primary',
                )}
              >
                <span className="text-xs text-subtle">{label}</span>
                <span className="text-2xl font-semibold text-foreground tabular-nums">
                  {report.totals[status]}
                </span>
              </Link>
            )
          },
        )}
      </nav>

      {report.years.length > 0 && <SupportYears report={report} />}

      <section className={cn(CARD, 'overflow-hidden')} aria-labelledby="hardware-lifecycle">
        <div className="flex flex-wrap items-center gap-3 border-b border-border p-4">
          <h2 id="hardware-lifecycle" className="mr-auto text-sm font-semibold text-foreground">
            Hardware{' '}
            <span className="font-normal text-subtle">
              · {rows.length} of {report.rows.length} models
            </span>
          </h2>
          <Form action="/legacy/lifecycle" scroll={false} className="flex w-full gap-2 sm:w-auto">
            {params.status && <input type="hidden" name="status" value={params.status} />}
            <label className="relative flex-1 sm:w-60">
              <span className="sr-only">Search models</span>
              <IconSearch size={13} className="absolute top-1/2 left-2.5 -translate-y-1/2" />
              <input
                key={params.query}
                type="search"
                name="query"
                defaultValue={params.query}
                placeholder="Model or replacement"
                className={SEARCH_INPUT_CLS}
              />
            </label>
            <Button size="sm" variant="outline">
              Search
            </Button>
          </Form>
        </div>
        <div className={TABLE_SCROLL_CLS} tabIndex={0} role="region" aria-label="Hardware models">
          <table className="w-full text-xs">
            <Head
              labels={[
                'Model',
                'Devices',
                'Status',
                'End of sale',
                'Security support ends',
                'LDoS',
                'Replacement',
                'Bulletin',
              ]}
            />
            <tbody>
              {rows.map(({ model, reported, count, status, bulletin, replacement }) => (
                <tr key={model} className="border-t border-border hover:bg-muted/50">
                  <th scope="row" className={cn(CELL, 'text-left font-medium text-foreground')}>
                    {model || 'Model not reported'}
                  </th>
                  <td className={cn(CELL, 'tabular-nums')}>
                    {reported ? (
                      <Link href={deviceUrl(reported)} className="text-primary underline">
                        {count}
                        <span className="sr-only"> devices, open list</span>
                      </Link>
                    ) : (
                      count
                    )}
                  </td>
                  <td className={CELL}>
                    <Badge tone={TONES[status]}>{LIFECYCLE_STATUSES[status]}</Badge>
                  </td>
                  <td className={cn(CELL, 'tabular-nums')}>{bulletin?.endOfSale || '-'}</td>
                  <td className={cn(CELL, 'tabular-nums')}>{bulletin?.endOfSecurity || '-'}</td>
                  <td className={cn(CELL, 'font-medium tabular-nums')}>
                    {bulletin?.lastSupport || '-'}
                  </td>
                  <td className="min-w-48 px-4 py-2.5">
                    {replacement ?? '-'}
                    {bulletin?.note && <p className="mt-0.5 text-subtle">{bulletin.note}</p>}
                  </td>
                  <td className={CELL}>
                    {bulletin?.url ? (
                      <a
                        href={bulletin.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-primary underline"
                      >
                        {bulletin.id}
                      </a>
                    ) : (
                      '-'
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!rows.length && (
            <p className="p-6 text-center text-xs text-subtle">No matching models.</p>
          )}
        </div>
      </section>

      {report.software.length > 0 && (
        <section className={cn(CARD, 'overflow-hidden')} aria-labelledby="software-lifecycle">
          <h2
            id="software-lifecycle"
            className="border-b border-border p-4 text-sm font-semibold text-foreground"
          >
            IOS XE releases
          </h2>
          <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="IOS XE releases">
            <table className="w-full text-xs">
              <Head
                labels={[
                  'Release',
                  'Devices',
                  'Status',
                  'End of sale',
                  'Security support ends',
                  'LDoS',
                  'Bulletin',
                ]}
              />
              <tbody>
                {report.software.map(({ train, count, status, dates }) => (
                  <tr key={train} className="border-t border-border">
                    <th scope="row" className={cn(CELL, 'text-left font-medium text-foreground')}>
                      {train}
                    </th>
                    <td className={cn(CELL, 'tabular-nums')}>{count}</td>
                    <td className={CELL}>
                      <Badge tone={SOFTWARE[status][1]}>{SOFTWARE[status][0]}</Badge>
                    </td>
                    <td className={cn(CELL, 'tabular-nums')}>{dates?.endOfSale ?? '-'}</td>
                    <td className={cn(CELL, 'tabular-nums')}>{dates?.endOfSecurity ?? '-'}</td>
                    <td className={cn(CELL, 'tabular-nums')}>{dates?.lastSupport ?? '-'}</td>
                    <td className={CELL}>
                      {dates ? (
                        <a
                          href={dates.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-primary underline"
                        >
                          {dates.bulletin}
                        </a>
                      ) : (
                        '-'
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  )
}
