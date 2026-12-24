// The one form of LDAP generalized time the picker can edit without losing
// anything: UTC, to the second. The syntax also allows offsets, fractions and
// missing minutes.
const UTC_SECONDS = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/

const pad = (n: number, width = 2) => String(n).padStart(width, '0')

/**
 * "20260101120000Z" as the local "YYYY-MM-DDTHH:mm" a datetime-local input takes,
 * with seconds only when there are some. Null when the value is in another form
 * or is no real date.
 */
export function generalizedTimeToLocalInput(value: string): string | null {
  const match = UTC_SECONDS.exec(value)
  if (!match) return null
  const [year, month, day, hour, minute, second] = match.slice(1).map(Number)
  const date = new Date(0)
  // Not Date.UTC, which reads the years 0-99 passed through while typing as 19xx.
  date.setUTCFullYear(year, month - 1, day)
  date.setUTCHours(hour, minute, second)
  if (localInputToGeneralizedTime(date) !== value) return null
  const local =
    `${pad(date.getFullYear(), 4)}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}`
  return date.getSeconds() === 0 ? local : `${local}:${pad(date.getSeconds())}`
}

/** The reverse. An empty or unusable input is an empty value: no limit. */
export function localInputToGeneralizedTime(input: string | Date): string {
  const date = typeof input === 'string' ? new Date(input) : input
  if (Number.isNaN(date.getTime())) return ''
  return (
    `${pad(date.getUTCFullYear(), 4)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}` +
    `${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`
  )
}
