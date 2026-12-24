/** The units a policy duration is entered in; the directory stores seconds. */
export const DURATION_UNITS = [
  { value: 'days', label: 'days', seconds: 86400 },
  { value: 'hours', label: 'hours', seconds: 3600 },
  { value: 'minutes', label: 'minutes', seconds: 60 },
  { value: 'seconds', label: 'seconds', seconds: 1 },
] as const

export type DurationUnit = (typeof DURATION_UNITS)[number]['value']

export function unitSeconds(unit: DurationUnit): number {
  return DURATION_UNITS.find((u) => u.value === unit)!.seconds
}

/**
 * The unit to show a stored number of seconds in: the preferred one when the
 * value is a whole number of it, otherwise the largest that is. Never rounds, so
 * opening a policy and saving it cannot change a duration.
 */
export function durationUnit(seconds: number, preferred?: DurationUnit): DurationUnit {
  if (preferred && seconds % unitSeconds(preferred) === 0) return preferred
  return DURATION_UNITS.find((u) => seconds % u.seconds === 0)!.value
}
