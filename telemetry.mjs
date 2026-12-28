// ─── airlock/telemetry — 유닛 텔레메트리 표준 JSON 내보내기 훅 (오픈코어) ────────────────────
// 오픈코어 원칙: 이 모듈은 비공개 제어 평면(private control plane) 코어를 import 하지 않고, 네트워크도 쓰지 않는다.
// `scripts/unit-end-adapter.mjs --unit mcp-airlock --telemetry <file>` 가 그대로 읽는 표준
// 텔레메트리 JSON 을 만든다 — 계약은 여섯 측정치(windowDays·views·conversions·revenueUsd·
// costUsd·daysSinceLaunch)와 unitId 뿐이다(코어 `unit-telemetry-adapter` 의
// `buildDailyUnitDecisionInput` 입력과 같은 이름·같은 경계).
//
// - 미측정은 `null` — 0 으로 지어내지 않는다(`missing` 에 나열). 코어 어댑터는 null 을
//   MISSING_MEASUREMENT 로 fail-closed 차단한다(정직한 거절).
// - 음수 · NaN · Infinity · 비정수(정수 요구 필드) · 범위 초과 · conversions > views 는
//   fail-closed: ok:false · code UNIT_TELEMETRY_INVALID · 페이로드 없음. 단락 없이 모든 이슈를
//   한 번에 보고한다.
// - 결정론: 같은 입력 → 같은 digest(정규화 JSON 의 sha256). 시계·난수 없음.
// - zero-dep (node 내장 + 같은 패키지 ledger.mjs 뿐) · no-LLM · no-network.
import { hashEntry } from './ledger.mjs'

export const UNIT_TELEMETRY_SCHEMA = 'mcp-airlock/unit-telemetry/v1'
export const DEFAULT_UNIT_ID = 'airlock'

export const UNIT_TELEMETRY_CODES = Object.freeze({
  READY: 'UNIT_TELEMETRY_READY',
  INVALID: 'UNIT_TELEMETRY_INVALID',
})

/** 코어 어댑터(`unit-telemetry-adapter`)와 같은 필드 이름·순서. */
export const TELEMETRY_FIELDS = Object.freeze([
  'windowDays', 'views', 'conversions', 'revenueUsd', 'costUsd', 'daysSinceLaunch',
])

/** 코어와 같은 sanity 경계 — 넘으면 코어가 OUT_OF_RANGE 로 거절하므로 여기서 먼저 fail-closed. */
export const TELEMETRY_BOUNDS = Object.freeze({
  windowDays: Object.freeze({ integer: true, min: 1, max: 3660 }),
  views: Object.freeze({ integer: true, min: 0, max: 1e12 }),
  conversions: Object.freeze({ integer: true, min: 0, max: 1e12 }),
  revenueUsd: Object.freeze({ integer: false, min: 0, max: 1e9 }),
  costUsd: Object.freeze({ integer: false, min: 0, max: 1e9 }),
  daysSinceLaunch: Object.freeze({ integer: true, min: 0, max: 36500 }),
})

export const TELEMETRY_ISSUES = Object.freeze({
  INVALID_INPUT: 'INVALID_INPUT',
  INVALID_UNIT_ID: 'INVALID_UNIT_ID',
  NON_NUMERIC_MEASUREMENT: 'NON_NUMERIC_MEASUREMENT',
  NON_FINITE_MEASUREMENT: 'NON_FINITE_MEASUREMENT',
  NEGATIVE_MEASUREMENT: 'NEGATIVE_MEASUREMENT',
  NON_INTEGER_MEASUREMENT: 'NON_INTEGER_MEASUREMENT',
  INVALID_WINDOW: 'INVALID_WINDOW',
  OUT_OF_RANGE_MEASUREMENT: 'OUT_OF_RANGE_MEASUREMENT',
  CONVERSIONS_EXCEED_VIEWS: 'CONVERSIONS_EXCEED_VIEWS',
})

// 코어 어댑터의 unitId 규칙과 동일 — worker 자산 id.
const UNIT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,79}$/

const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v)
const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k)

function deepFreeze(value, seen = new WeakSet()) {
  if (value === null || typeof value !== 'object') return value
  if (seen.has(value)) return value
  seen.add(value)
  for (const key of Object.keys(value)) deepFreeze(value[key], seen)
  return Object.freeze(value)
}

function validateUnitId(raw, issues) {
  if (raw === undefined || raw === null) return DEFAULT_UNIT_ID
  if (typeof raw !== 'string') {
    issues.push({ field: 'unitId', code: TELEMETRY_ISSUES.INVALID_UNIT_ID, detail: `unitId must be a string (got ${typeof raw})` })
    return null
  }
  const id = raw.trim()
  if (!id || !UNIT_ID_RE.test(id) || id.includes('..') || id.endsWith('/') || id.includes('//')) {
    issues.push({
      field: 'unitId', code: TELEMETRY_ISSUES.INVALID_UNIT_ID,
      detail: `unitId must match [A-Za-z0-9][A-Za-z0-9._/-]{0,79} with no '..' or empty segment (got ${JSON.stringify(raw)})`,
    })
    return null
  }
  return id
}

/** 한 측정치 검증 — 미측정(undefined/null)은 null 유지, 나머지는 코어와 같은 순서로 fail-closed 검사. */
function validateField(field, raw, issues) {
  const b = TELEMETRY_BOUNDS[field]
  if (raw === undefined || raw === null) return null // 미측정 — 정직한 null(0 으로 지어내지 않는다)
  const add = (code, detail) => issues.push({ field, code, detail })
  if (typeof raw !== 'number' || Number.isNaN(raw)) {
    add(TELEMETRY_ISSUES.NON_NUMERIC_MEASUREMENT, `${field} must be a number (got ${typeof raw === 'number' ? 'NaN' : typeof raw})`)
    return null
  }
  if (!Number.isFinite(raw)) {
    add(TELEMETRY_ISSUES.NON_FINITE_MEASUREMENT, `${field} must be finite (got ${raw})`)
    return null
  }
  if (raw < b.min) {
    if (field === 'windowDays') add(TELEMETRY_ISSUES.INVALID_WINDOW, `windowDays must be an integer >= 1 (got ${raw})`)
    else add(TELEMETRY_ISSUES.NEGATIVE_MEASUREMENT, `${field} must be >= ${b.min} (got ${raw})`)
    return null
  }
  if (b.integer && !Number.isInteger(raw)) {
    add(TELEMETRY_ISSUES.NON_INTEGER_MEASUREMENT, `${field} must be an integer (got ${raw})`)
    return null
  }
  if (raw > b.max) {
    add(TELEMETRY_ISSUES.OUT_OF_RANGE_MEASUREMENT, `${field} must be <= ${b.max} (got ${raw})`)
    return null
  }
  return raw
}

function blockedResult(unitId, issues) {
  const reasons = [...new Set(issues.map((i) => i.code))]
  return deepFreeze({
    ok: false,
    code: UNIT_TELEMETRY_CODES.INVALID,
    schema: UNIT_TELEMETRY_SCHEMA,
    unitId: typeof unitId === 'string' ? unitId : null,
    issues: issues.map((i) => ({ field: i.field, code: i.code, detail: i.detail })),
    reasons,
    digest: null,
  })
}

/**
 * 유닛 텔레메트리 표준 JSON 을 내보낸다.
 *
 * @param {object} input
 *   unitId           optional — 기본 'airlock' (그 밖에는 코어와 같은 unitId 규칙)
 *   windowDays       정수 >= 1 (필수 측정치 — 미측정이면 null)
 *   views            정수 >= 0
 *   conversions      정수 >= 0, views 이하
 *   revenueUsd       유한수 >= 0 (USD)
 *   costUsd          유한수 >= 0 (USD)
 *   daysSinceLaunch  정수 >= 0
 *   (각 측정치는 undefined/null 이면 미측정 null 로 유지 — `missing` 에 나열)
 * @returns deep-frozen 결과
 *   ready  → { ok:true, code:'UNIT_TELEMETRY_READY', schema, unitId, windowDays, views, conversions,
 *              revenueUsd, costUsd, daysSinceLaunch, missing:[…], digest }
 *   blocked→ { ok:false, code:'UNIT_TELEMETRY_INVALID', schema, unitId, issues:[{field,code,detail}],
 *              reasons:[…], digest:null }
 *
 * ready 결과는 그대로 `unit-end-adapter.mjs --unit mcp-airlock --telemetry <file>` 의 입력 JSON 이다
 * (top-level 여섯 측정치를 코어 어댑터가 읽고, 추가 필드 ok/code/schema/missing/digest 는 무시한다).
 */
export function exportUnitTelemetry(input = {}) {
  const issues = []
  if (!isPlainObject(input)) {
    issues.push({
      field: '(input)', code: TELEMETRY_ISSUES.INVALID_INPUT,
      detail: 'input must be an object carrying unitId, windowDays, views, conversions, revenueUsd, costUsd, daysSinceLaunch',
    })
    return blockedResult(null, issues)
  }

  const unitId = validateUnitId(input.unitId, issues)

  const values = {}
  for (const field of TELEMETRY_FIELDS) {
    values[field] = hasOwn(input, field) ? validateField(field, input[field], issues) : null
  }

  if (values.views !== null && values.conversions !== null && values.conversions > values.views) {
    issues.push({
      field: 'conversions', code: TELEMETRY_ISSUES.CONVERSIONS_EXCEED_VIEWS,
      detail: `conversions (${values.conversions}) cannot exceed views (${values.views})`,
    })
  }

  if (issues.length > 0) return blockedResult(unitId, issues)

  const record = {
    schema: UNIT_TELEMETRY_SCHEMA,
    unitId,
    windowDays: values.windowDays,
    views: values.views,
    conversions: values.conversions,
    revenueUsd: values.revenueUsd,
    costUsd: values.costUsd,
    daysSinceLaunch: values.daysSinceLaunch,
  }
  const missing = TELEMETRY_FIELDS.filter((f) => values[f] === null)
  // 결정론 digest — 정규화(canonical) JSON 의 sha256. 추가 필드(missing)는 파생값이라 제외.
  const digest = hashEntry(record)

  return deepFreeze({
    ok: true,
    code: UNIT_TELEMETRY_CODES.READY,
    ...record,
    missing,
    digest,
  })
}
