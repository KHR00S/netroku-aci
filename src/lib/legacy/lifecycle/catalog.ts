/** Cisco end-of-life dates copied from public Cisco bulletins. Cisco does not
 *  offer an anonymous EoX API, so update this file by hand from the bulletin and
 *  then move CATALOG_CHECKED_AT. An empty date is not listed in the bulletin. */
export const CATALOG_CHECKED_AT = '2026-12-29'

export type LifecycleDates = {
  announced: string
  endOfSale: string
  endOfSecurity: string
  lastSupport: string
}

export type LifecycleBulletin = LifecycleDates & {
  id: string
  url: string
  /** Model to the replacement named by Cisco. */
  models: Record<string, string>
  note?: string
}

const COLLATERAL = 'https://www.cisco.com/c/en/us/products/collateral/'

export const BULLETINS: LifecycleBulletin[] = [
  {
    id: 'EOL15719',
    url:
      COLLATERAL +
      'routers/1000-series-integrated-services-routers-isr/isr-1111-series-ethernet-routers-eol.html',
    announced: '2025-07-28',
    endOfSale: '2026-07-28',
    endOfSecurity: '2029-07-27',
    lastSupport: '2031-07-31',
    models: { 'C1111-4P': 'C1121-4P', 'C1111-8P': 'C1121-8P', 'C1111X-8P': 'C1121X-8P' },
  },
  {
    id: 'EOL15268',
    url:
      COLLATERAL +
      'routers/1000-series-integrated-services-routers-isr/select-isr-1000-routers-integrated-cat-6-lte-eol.html',
    announced: '2024-08-01',
    endOfSale: '2025-01-30',
    endOfSecurity: '2028-01-30',
    lastSupport: '2030-01-31',
    models: { 'C1111-8PLTELA': 'C1121-8PLTEP' },
  },
  {
    id: 'EOL14896',
    url:
      COLLATERAL +
      'routers/4000-series-integrated-services-routers-isr/select-isr4k-series-platform-eol.html',
    announced: '2022-11-07',
    endOfSale: '2023-11-07',
    endOfSecurity: '2028-11-30',
    lastSupport: '2028-11-30',
    models: {
      'ISR4221/K9': 'C8200L-1N-4T',
      'ISR4321/K9': 'C8200-1N-4T',
      'ISR4451-X/K9': 'C8300-2N2S-4T2X / C8300-2N2S-6T',
    },
  },
  {
    id: 'EOL14911',
    url: COLLATERAL + 'routers/800-series-routers/select-800bb-products-eol.html',
    announced: '2022-11-21',
    endOfSale: '2023-11-21',
    endOfSecurity: '2028-11-30',
    lastSupport: '2028-11-30',
    models: { 'C892FSP-K9': 'C1121-8P / C1121X-8P / C921-4P', 'C891F-K9': 'C1121-8P' },
  },
  {
    id: 'EOL13227',
    url: COLLATERAL + 'routers/800-series-routers/eos-eol-notice-c51-743084.html',
    announced: '2019-10-30',
    endOfSale: '2020-04-29',
    endOfSecurity: '2023-04-29',
    lastSupport: '2025-04-30',
    models: { 'C899G-LTE-LA-K9': 'C1121-8PLTEP' },
  },
  {
    id: 'EOL9589',
    url: COLLATERAL + 'routers/800-series-routers/eos-eol-notice-c51-731104.html',
    announced: '2014-02-21',
    endOfSale: '2014-08-22',
    endOfSecurity: '',
    lastSupport: '2019-08-31',
    models: { 'CISCO891-K9': 'C891F-K9', 'CISCO892-K9': 'C891F-K9' },
  },
  {
    id: 'EOL12141',
    url:
      COLLATERAL +
      'routers/1900-series-integrated-services-routers-isr/eos-eol-notice-c51-740520.html',
    announced: '2018-03-31',
    endOfSale: '2018-09-29',
    endOfSecurity: '2021-09-28',
    lastSupport: '2023-09-30',
    models: { 'CISCO1921/K9': 'ISR4221/K9 / C1111-8P' },
  },
  {
    id: 'EOL15582',
    url:
      COLLATERAL +
      'routers/asr-1000-series-aggregation-services-routers/asr1001-hx-and-miscellaneous-parts-eol.html',
    announced: '2025-01-30',
    endOfSale: '2025-07-31',
    endOfSecurity: '2028-07-30',
    lastSupport: '2030-07-31',
    models: { 'ASR1001-HX': '' },
  },
  {
    id: 'EOL14624',
    url:
      COLLATERAL + 'routers/asr-1000-series-aggregation-services-routers/asr1001-x-1002-x-eol.html',
    announced: '2022-01-31',
    endOfSale: '2022-08-01',
    endOfSecurity: '2025-07-31',
    lastSupport: '2027-07-31',
    models: { 'ASR1002-X': 'C8500-12X / C8500L-8S4X' },
  },
  {
    id: 'EOL15086',
    url:
      COLLATERAL +
      'routers/asr-1000-series-aggregation-services-routers/asr1006-1000-esp100-200-eol.html',
    announced: '2023-05-31',
    endOfSale: '2023-11-29',
    endOfSecurity: '2028-11-30',
    lastSupport: '2028-11-30',
    models: { ASR1006: 'ASR1006-X / C8500-12X4QC / C8500-20X6C' },
  },
  {
    id: 'EOL15949',
    url:
      COLLATERAL +
      'networking/sdwan-routers/catalyst-8000-edge-platforms/catalyst-c8500-12x-c8500-12x4qc-eol.html',
    announced: '2026-07-29',
    endOfSale: '2027-01-31',
    endOfSecurity: '2032-01-31',
    lastSupport: '2032-01-31',
    models: { 'C8500-12X': 'C8550-G2' },
  },
  {
    id: 'EOL15950',
    url:
      COLLATERAL +
      'networking/sdwan-routers/catalyst-8000-edge-platforms/catalyst-c8500l-8s4x-4t2x-c8300-1n1s-6t-eol.html',
    announced: '2026-07-27',
    endOfSale: '2027-01-31',
    endOfSecurity: '2032-01-31',
    lastSupport: '2032-01-31',
    models: { 'C8300-1N1S-4T2X': 'C8375-E-G2' },
  },
  {
    id: 'EOL15390',
    url:
      COLLATERAL + 'switches/catalyst-1000-series-switches/catalyst-1000-series-switches-eol.html',
    announced: '2024-04-30',
    endOfSale: '2025-04-30',
    endOfSecurity: '2028-04-30',
    lastSupport: '2030-04-30',
    models: { 'C1000-24T-4G-L': 'C1300-24T-4G', 'C1000-48T-4G-L': 'C1300-48T-4G' },
  },
  {
    id: 'EOL9449',
    url: COLLATERAL + 'switches/catalyst-2960-series-switches/eos-eol-notice-c51-730121.html',
    announced: '2013-10-31',
    endOfSale: '2014-10-31',
    endOfSecurity: '2017-10-30',
    lastSupport: '2019-10-31',
    models: {
      'WS-C2960-24-S': 'WS-C2960+24TC-S',
      'WS-C2960-24PC-S': 'WS-C2960+24PC-S',
      'WS-C2960-24TC-L': 'WS-C2960+24TC-L',
      'WS-C2960-24TC-S': 'WS-C2960+24TC-S',
      'WS-C2960-24TT-L': 'WS-C2960+24TC-L',
      'WS-C2960-48TC-L': 'WS-C2960+48TC-L',
      'WS-C2960-48TC-S': 'WS-C2960+48TC-S',
      'WS-C2960-48TT-L': 'WS-C2960+48TC-L',
    },
    note: 'The listed 2960+ replacements are also past LDoS.',
  },
  {
    id: 'EOL13612',
    url: COLLATERAL + 'switches/catalyst-2960-plus-series-switches/eos-eol-notice-c51-744423.html',
    announced: '2020-10-31',
    endOfSale: '2021-10-31',
    endOfSecurity: '2026-10-31',
    lastSupport: '2026-10-31',
    models: {
      'WS-C2960+24TC-L': 'C1000-24T-4G-L',
      'WS-C2960+24TC-S': 'C1000-24T-4G-L / C1000FE-24T-4G-L',
    },
    note: 'The listed C1000 replacement is also past end of sale.',
  },
  {
    id: 'EOL13611',
    url: COLLATERAL + 'switches/catalyst-2960-l-series-switches/eos-eol-notice-c51-744433.html',
    announced: '2020-10-31',
    endOfSale: '2021-10-31',
    endOfSecurity: '2026-10-31',
    lastSupport: '2026-10-31',
    models: { 'WS-C2960L-48TS-LL': 'C1000-48T-4G-L' },
    note: 'The listed C1000 replacement is also past end of sale.',
  },
  {
    id: 'EOL10043',
    url: COLLATERAL + 'switches/catalyst-2960-series-switches/eos-eol-notice-c51-733348.html',
    announced: '2014-11-06',
    endOfSale: '2015-11-06',
    endOfSecurity: '2018-11-05',
    lastSupport: '2020-11-30',
    models: { 'WS-C2960S-24TS-L': 'WS-C2960X-24TS-L', 'WS-C2960S-48FPD-L': 'WS-C2960X-48FPD-L' },
    note: 'The listed 2960-X replacement is also past end of sale.',
  },
  {
    id: 'EOL13603',
    url: COLLATERAL + 'switches/catalyst-2960-x-series-switches/eos-eol-notice-c51-744432.html',
    announced: '2020-10-31',
    endOfSale: '2022-10-31',
    endOfSecurity: '2027-10-31',
    lastSupport: '2027-10-31',
    models: {
      'WS-C2960X-24TS-LL': 'C9200L-24T-4G',
      'WS-C2960X-48FPD-L': 'C9200L-48P-4X',
      'WS-C2960X-48FPS-L': 'C9200L-48P-4G',
      'WS-C2960X-48TS-L': 'C9200L-48T-4G',
    },
  },
  {
    id: 'EOL13188',
    url: COLLATERAL + 'switches/catalyst-3850-series-switches/eos-eol-notice-c51-743072.html',
    announced: '2019-10-31',
    endOfSale: '2020-10-30',
    endOfSecurity: '2025-10-31',
    lastSupport: '2025-10-31',
    models: { 'WS-C3850-24T-E': 'C9300-24T-A' },
  },
  {
    id: 'EOL10623',
    url: COLLATERAL + 'switches/catalyst-3560-x-series-switches/eos-eol-notice-c51-736139.html',
    announced: '2015-10-31',
    endOfSale: '2016-10-30',
    endOfSecurity: '2019-10-30',
    lastSupport: '2021-10-31',
    models: {
      'WS-C3560X-24P-S': 'WS-C3650-24PD-S',
      'WS-C3560X-24T-S': 'WS-C3650-24TD-S',
      'WS-C3560X-48P-E': 'WS-C3650-48PD-E',
    },
  },
  {
    id: 'EOL8044',
    url: COLLATERAL + 'switches/catalyst-3750-series-switches/eol_c51-696372.html',
    announced: '2012-01-31',
    endOfSale: '2013-01-30',
    endOfSecurity: '2016-01-30',
    lastSupport: '2018-01-31',
    models: { 'WS-C3750E-48PD-S': 'WS-C3750X-48P-S', 'WS-C3750E-48PD-SF': 'WS-C3750X-48PF-S' },
  },
  {
    id: 'EOL6926',
    url: COLLATERAL + 'switches/catalyst-3750-series-switches/end_of_life_notice_c51-574778.html',
    announced: '2010-01-04',
    endOfSale: '2010-07-05',
    endOfSecurity: '',
    lastSupport: '2015-07-31',
    models: { 'WS-C3560-24TS-S': 'WS-C3560V2-24TS-S' },
  },
  {
    id: 'EOL15621',
    url:
      COLLATERAL +
      'switches/catalyst-9500-series-switches/c9500-16x-switch-nm-c9500-nm-8x-nm-2q-eol.html',
    announced: '2025-04-30',
    endOfSale: '2026-04-30',
    endOfSecurity: '2031-04-30',
    lastSupport: '2031-04-30',
    models: { 'C9500-16X': '' },
    note: 'See Product Migration Options in the bulletin.',
  },
  {
    id: 'EOL15039',
    url:
      COLLATERAL + 'switches/catalyst-9500-series-switches/c9500-12q-c9500-24q-c9500-40x-eol.html',
    announced: '2023-04-30',
    endOfSale: '2024-04-30',
    endOfSecurity: '2029-04-30',
    lastSupport: '2029-04-30',
    models: { 'C9500-40X': '' },
    note: 'See Product Migration Options in the bulletin.',
  },
  {
    id: 'EOL15855',
    url:
      COLLATERAL +
      'wireless/catalyst-9100ax-access-points/meraki-wi-fi-6-indoor-access-points-eol.html',
    announced: '2026-03-30',
    endOfSale: '2026-11-23',
    endOfSecurity: '2031-12-31',
    lastSupport: '2031-12-31',
    models: { 'C9130AXI-F': 'Cisco Wireless 9178I' },
    note: 'Cisco moved end of sale forward from 2026-12-31 because stock ran out.',
  },
  {
    id: 'EOL15855',
    url:
      COLLATERAL +
      'wireless/catalyst-9100ax-access-points/meraki-wi-fi-6-indoor-access-points-eol.html',
    announced: '2026-03-30',
    endOfSale: '2026-07-31',
    endOfSecurity: '2031-12-31',
    lastSupport: '2031-12-31',
    models: { 'C9120AXI-F': 'Cisco Wireless 9176I' },
    note: 'Cisco moved end of sale forward from 2026-12-31 because stock ran out.',
  },
  {
    id: 'EOL14530',
    url:
      COLLATERAL +
      'wireless/aironet-2800-series-access-points/aironet-2800-series-access-points-eol.html',
    announced: '2021-10-31',
    endOfSale: '2022-10-31',
    endOfSecurity: '2027-10-31',
    lastSupport: '2027-10-31',
    models: { 'AIR-AP2802I-F-K9': '' },
    note: 'See Product Migration Options in the bulletin.',
  },
  {
    id: 'EOL14531',
    url:
      COLLATERAL +
      'wireless/aironet-1850-series-access-points/aironet-1850-series-access-points-eol.html',
    announced: '2021-10-31',
    endOfSale: '2022-05-01',
    endOfSecurity: '2027-04-30',
    lastSupport: '2027-04-30',
    models: { 'AIR-AP1852I-F-K9': '' },
    note: 'See Product Migration Options in the bulletin.',
  },
  {
    id: 'EOL14537',
    url: COLLATERAL + 'wireless/aironet-active-sensor/aironet-active-sensor-eol.html',
    announced: '2023-02-15',
    endOfSale: '2023-07-31',
    endOfSecurity: '2028-07-31',
    lastSupport: '2028-07-31',
    models: { 'AIR-AP1800S-F-K9': '' },
  },
  {
    id: 'EOL15987',
    url:
      COLLATERAL +
      'wireless/catalyst-9800-series-wireless-controllers/catalyst-9800-l-wireless-controller-eol.html',
    announced: '2026-12-18',
    endOfSale: '2027-06-30',
    endOfSecurity: '2032-06-30',
    lastSupport: '2032-06-30',
    models: { 'C9800-L-F-K9': 'CW9800L' },
  },
  {
    id: 'EOL13657',
    url: COLLATERAL + 'wireless/5520-wireless-controller/eos-eol-notice-c51-744430.html',
    announced: '2021-01-31',
    endOfSale: '2021-12-10',
    endOfSecurity: '2025-01-30',
    lastSupport: '2027-01-31',
    models: { 'AIR-CT5520-K9': 'Catalyst 9800' },
    note: 'Hardware dates. AireOS software support ended 2025-01-31.',
  },
  {
    id: 'EOL11923',
    url: COLLATERAL + 'switches/nexus-9000-series-switches/eos-eol-notice-c51-739452.html',
    announced: '2017-08-05',
    endOfSale: '2018-05-01',
    endOfSecurity: '2023-04-30',
    lastSupport: '2023-04-30',
    models: { 'N9K-C9396PX': '' },
    note: 'See Product Migration Options in the bulletin.',
  },
  {
    id: 'EOL11766',
    url: COLLATERAL + 'switches/nexus-9000-series-switches/eos-eol-notice-c51-738968.html',
    announced: '2017-05-01',
    endOfSale: '2017-10-30',
    endOfSecurity: '2020-10-29',
    lastSupport: '2022-10-31',
    models: { 'N9K-C93128TX': '' },
    note: 'See Product Migration Options in the bulletin.',
  },
  {
    id: 'EOL11922',
    url: COLLATERAL + 'switches/nexus-9000-series-switches/eos-eol-notice-c51-739451.html',
    announced: '2017-08-05',
    endOfSale: '2018-02-03',
    endOfSecurity: '2023-02-28',
    lastSupport: '2023-02-28',
    models: { 'N9K-C9372PX': '', 'N9K-C9372TX': '' },
    note: 'See Product Migration Options in the bulletin.',
  },
  {
    id: 'EOL15110',
    url:
      COLLATERAL +
      'switches/nexus-9000-series-switches/nexus-c93180yc-fx-c93108tc-fx-fixed-switches-eol.html',
    announced: '2023-08-01',
    endOfSale: '2024-07-31',
    endOfSecurity: '2029-07-31',
    lastSupport: '2029-07-31',
    models: { 'N9K-C93180YC-FX': 'N9K-C93180YC-FX3' },
  },
  {
    id: '',
    url: '',
    announced: '',
    endOfSale: '2008-10-21',
    endOfSecurity: '',
    lastSupport: '2013-10-20',
    models: { 'WS-C2950-24': '', 'WS-C2950G-24-EI': '' },
    note: 'Series-level dates from a retired Cisco notice. Treat as approximate.',
  },
  {
    id: '',
    url: '',
    announced: '',
    endOfSale: '2012-09-29',
    endOfSecurity: '',
    lastSupport: '2017-09-29',
    models: { CISCO7206VXR: '', CISCO7204VXR: '' },
    note: 'Series-level dates from a retired Cisco notice. Treat as approximate.',
  },
]

/** Models whose series listing had no announcement on CATALOG_CHECKED_AT. */
export const NOT_ANNOUNCED = new Set([
  'C9300-24T',
  'C9300-48T',
  'C9300-48P',
  'C9300-48UXM',
  'C9300X-24Y',
  'C9300X-48HX',
  'C9200-24T',
  'C9200-48P',
  'C9200L-24T-4G',
  'C9200L-48T-4X',
  'C9500-24Y4C',
  'C9500-48Y4C',
  'C9500X-60L4D',
  'N9K-C93180YC-FX3',
  'N9K-C93108TC-FX3P',
  'N9K-C9336C-FX2',
  'N9K-C93240YC-FX2',
  'N9K-C9504',
  'N9K-C9508',
  'APIC-SERVER-L4',
])

export type SoftwareLifecycle = {
  bulletin: string
  url: string
  endOfSale: string
  endOfSecurity: string
  lastSupport: string
}

export const IOS_XE_RELEASES: Record<string, SoftwareLifecycle> = {
  '17.3': {
    bulletin: 'EOL14513',
    url: COLLATERAL + 'ios-nx-os-software/ios-xe-17/ios-xe-17-3-x-eol.html',
    endOfSale: '2022-03-31',
    endOfSecurity: '2023-09-30',
    lastSupport: '2027-03-31',
  },
  '17.6': {
    bulletin: 'EOL14878',
    url: COLLATERAL + 'ios-nx-os-software/ios-xe-17/ios-xe-17-6-x-eol.html',
    endOfSale: '2023-04-01',
    endOfSecurity: '2024-09-30',
    lastSupport: '2026-03-31',
  },
  '17.9': {
    bulletin: 'EOL15188',
    url: COLLATERAL + 'ios-nx-os-software/ios-xe-17/ios-xe-17-9-x-eol.html',
    endOfSale: '2024-03-30',
    endOfSecurity: '2026-09-30',
    lastSupport: '2027-03-31',
  },
  '17.12': {
    bulletin: 'EOL15518',
    url: COLLATERAL + 'ios-nx-os-software/ios-xe-17/ios-xe-17-12-x-eol.html',
    endOfSale: '2025-03-30',
    endOfSecurity: '2027-09-30',
    lastSupport: '2028-03-31',
  },
  '17.15': {
    bulletin: 'EOL15772',
    url: COLLATERAL + 'ios-nx-os-software/ios-xe-17/ios-xe-17-15-x-eol.html',
    endOfSale: '2026-03-30',
    endOfSecurity: '2028-09-30',
    lastSupport: '2029-03-31',
  },
  '17.18': {
    bulletin: 'EOL15995',
    url: COLLATERAL + 'ios-nx-os-software/ios-xe-17/ios-xe-17-18-x-eol.html',
    endOfSale: '2027-04-30',
    endOfSecurity: '2029-09-30',
    lastSupport: '2030-03-30',
  },
}
