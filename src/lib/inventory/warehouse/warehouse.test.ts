import { describe, expect, it } from 'bun:test'
import { buildWarehouseUrl, parseWarehouseParams } from './params'
import { filterUnits, parseStock } from './stock'

const source = {
  items: [
    { id: 1, sn: 'serial0001', model: 'C9300-48P', loc: 'A', status: 'in', note: '', updated: '' },
    { id: 2, sn: 'SERIAL0001', model: 'C9300-48P', loc: 'B', status: 'in', note: 'spare' },
    { id: 3, sn: 'SERIAL0003', model: 'C1111-8P', loc: 'A', status: 'out' },
    { id: 4, sn: '', model: 'C1111-8P', loc: 'Z', status: 'in' },
    { id: 5, sn: '', model: 'C1111-8P', loc: 'Z', status: 'in' },
  ],
  models: [{ name: 'C9300-48P', kind: 'Switch' }],
  locations: [
    { key: 'A', name: 'Rack A' },
    { key: 'B', name: 'Rack B' },
  ],
  me: { email: 'person@example.com' },
  moves: [{ who: 'person@example.com' }],
}

describe('warehouse stock', () => {
  const stock = parseStock(source)
  it('names locations, flags duplicate serials and drops personal data', () => {
    expect(stock.inStock).toBe(4)
    expect(stock.duplicates).toBe(2)
    expect(stock.locations).toEqual(['Rack A', 'Rack B', 'Z'])
    expect(stock.models[0]).toEqual({ name: 'C1111-8P', kind: '', count: 2 })
    expect(stock.units[0]).toMatchObject({
      serial: 'SERIAL0001',
      kind: 'Switch',
      location: 'Rack A',
    })
    // Units without a serial are not duplicates of each other.
    expect(stock.units[3].duplicate).toBe(false)
    expect(JSON.stringify(stock)).not.toContain('person@example.com')
  })
  it('filters units', () => {
    const base = { query: '', location: '', show: 'in' as const }
    expect(filterUnits(stock.units, { ...base, query: 'switch' })).toHaveLength(2)
    expect(filterUnits(stock.units, { ...base, location: 'Rack B' })).toHaveLength(1)
    expect(filterUnits(stock.units, { ...base, show: 'out' })).toHaveLength(1)
    expect(filterUnits(stock.units, { ...base, show: 'duplicate' })).toHaveLength(2)
  })
  it('rejects a source error instead of showing an empty warehouse', () => {
    expect(() => parseStock({ _fail: 'token rejected', code: 401 })).toThrow()
  })
  it('round trips params', () => {
    const params = parseWarehouseParams({
      query: ' c93 ',
      show: 'out',
      page: '2',
      location: 'Rack A',
    })
    expect(buildWarehouseUrl(params)).toBe(
      '/inventory/warehouse?query=c93&location=Rack+A&show=out&page=2',
    )
    expect(parseWarehouseParams({ show: 'constructor', page: '-1' })).toEqual({
      query: '',
      location: '',
      show: 'in',
      page: 1,
    })
  })
})
