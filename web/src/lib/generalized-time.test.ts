import { describe, expect, it } from 'vitest'
import { generalizedTimeToLocalInput, localInputToGeneralizedTime } from './generalized-time'

describe('generalized time in a datetime-local input', () => {
  it.each(['20260115120000Z', '20260715120000Z', '20251231235959Z', '20240229000000Z'])(
    'round-trips %s in whatever zone this runs',
    (value) => {
      const local = generalizedTimeToLocalInput(value)
      expect(local).not.toBeNull()
      expect(localInputToGeneralizedTime(local!)).toBe(value)
    },
  )

  it('shows seconds only when there are some', () => {
    expect(generalizedTimeToLocalInput('20260115120000Z')).toMatch(/T\d{2}:\d{2}$/)
    expect(generalizedTimeToLocalInput('20251231235959Z')).toMatch(/:59$/)
  })

  it('declines forms it would have to rewrite, and dates that do not exist', () => {
    expect(generalizedTimeToLocalInput('20260115120000+0200')).toBeNull()
    expect(generalizedTimeToLocalInput('2026011512Z')).toBeNull()
    expect(generalizedTimeToLocalInput('20260231120000Z')).toBeNull()
  })

  it('reads an emptied input as no limit', () => {
    expect(localInputToGeneralizedTime('')).toBe('')
  })
})
