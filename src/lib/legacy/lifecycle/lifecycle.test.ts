import { describe, expect, it } from 'bun:test'
import { BULLETINS, IOS_XE_RELEASES, NOT_ANNOUNCED } from './catalog'
import { buildLifecyclePageUrl, parseLifecyclePageParams } from './params'
import { buildLifecycleReport, filterLifecycleRows } from './report'
import { iosXeTrain, lifecycleFor, normalizeModel, softwareFor } from './status'

describe('lifecycle catalog', () => {
  it('lists each model once with ordered ISO dates', () => {
    const models = [...BULLETINS.flatMap((item) => Object.keys(item.models)), ...NOT_ANNOUNCED]
    expect(new Set(models).size).toBe(models.length)
    for (const item of [...BULLETINS, ...Object.values(IOS_XE_RELEASES)]) {
      expect(item.endOfSale).toMatch(/^\d{4}-\d\d-\d\d$/)
      expect(item.lastSupport > item.endOfSale).toBe(true)
      if (item.url) expect(item.url).toStartWith('https://www.cisco.com/')
    }
  })
})

describe('lifecycle status', () => {
  it('moves through each status on the published boundary', () => {
    // C1111-8P: end of sale 2026-07-28, LDoS 2031-07-31.
    expect(lifecycleFor('C1111-8P', '2026-07-28').status).toBe('announced')
    expect(lifecycleFor('C1111-8P', '2026-07-29').status).toBe('end-of-sale')
    expect(lifecycleFor('C1111-8P', '2030-07-30').status).toBe('end-of-sale')
    expect(lifecycleFor('C1111-8P', '2030-07-31').status).toBe('soon')
    expect(lifecycleFor('C1111-8P', '2031-07-31').status).toBe('soon')
    expect(lifecycleFor('C1111-8P', '2031-08-01').status).toBe('expired')
    expect(lifecycleFor('C9300-48P', '2026-12-29').status).toBe('current')
    expect(lifecycleFor('OTHER', '2026-12-29')).toEqual({ status: 'unknown' })
  })

  it('normalizes only spellings with an exact catalog match', () => {
    expect(normalizeModel(' cisco c1111-8p ')).toBe('C1111-8P')
    expect(normalizeModel('ISR4321')).toBe('ISR4321/K9')
    expect(normalizeModel('C9300-48P-A')).toBe('C9300-48P')
    expect(normalizeModel('C9300')).toBe('C9300')
    expect(normalizeModel(null)).toBe('')
  })

  it('reads IOS XE trains without claiming classic IOS or NX-OS', () => {
    expect(iosXeTrain('17.09.04a')).toBe('17.9')
    expect(iosXeTrain('17.12.4')).toBe('17.12')
    for (const value of ['15.2(7)E3', '10.3(5)', '', null]) expect(iosXeTrain(value)).toBeNull()
    expect(softwareFor('17.6', '2026-12-29').status).toBe('expired')
    expect(softwareFor('17.9', '2026-12-29').status).toBe('security-ended')
    expect(softwareFor('17.15', '2026-12-29').status).toBe('supported')
    expect(softwareFor('17.99', '2026-12-29').status).toBe('unknown')
  })
})

describe('lifecycle report', () => {
  const report = buildLifecycleReport(
    [
      { model: 'C1111-8P', softwareVersion: '17.12.4', count: 3 },
      { model: 'c1111-8p', softwareVersion: '17.9.5', count: 2 },
      { model: 'WS-C2960-24TT-L', softwareVersion: '15.0(2)SE', count: 1 },
      { model: null, softwareVersion: null, count: 1 },
    ],
    '2026-12-29',
  )

  it('merges spellings, counts every device once and puts expired models first', () => {
    expect(report.total).toBe(7)
    expect(Object.values(report.totals).reduce((a, b) => a + b)).toBe(7)
    expect(report.rows.map((row) => [row.model, row.count, row.status])).toEqual([
      ['WS-C2960-24TT-L', 1, 'expired'],
      ['C1111-8P', 5, 'end-of-sale'],
      ['', 1, 'unknown'],
    ])
    expect(report.years).toEqual([
      ['2019', 1],
      ['2031', 5],
    ])
    expect(report.software.map((item) => [item.train, item.count])).toEqual([
      ['17.9', 2],
      ['17.12', 3],
    ])
  })

  it('filters by status and text, and ignores unknown URL statuses', () => {
    expect(
      filterLifecycleRows(report.rows, { query: 'c1121', status: 'end-of-sale' }),
    ).toHaveLength(1)
    expect(filterLifecycleRows(report.rows, { query: '', status: 'soon' })).toHaveLength(0)
    expect(parseLifecyclePageParams({ status: 'toString', query: [' 2960 '] })).toEqual({
      query: '2960',
    })
    expect(buildLifecyclePageUrl({ query: 'C1111 8P', status: 'expired' })).toBe(
      '/legacy/lifecycle?query=C1111+8P&status=expired',
    )
  })
})
