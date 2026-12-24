import { describe, expect, it } from 'vitest'
import { durationUnit } from './duration'

describe('durationUnit', () => {
  it('picks the largest unit that divides the value', () => {
    expect(durationUnit(7776000)).toBe('days')
    expect(durationUnit(129600)).toBe('hours')
    expect(durationUnit(900)).toBe('minutes')
    expect(durationUnit(90)).toBe('seconds')
  })

  it('keeps the preferred unit while the value fits it', () => {
    // 24 typed in an hours field must not turn into "1 day" under the cursor.
    expect(durationUnit(86400, 'hours')).toBe('hours')
    expect(durationUnit(0, 'minutes')).toBe('minutes')
  })

  it('leaves a preferred unit that would round the value', () => {
    expect(durationUnit(900, 'days')).toBe('minutes')
  })
})
