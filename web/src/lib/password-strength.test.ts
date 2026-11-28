import { describe, expect, it } from 'vitest'
import { estimateStrength } from './password-strength'

describe('estimateStrength', () => {
  it('rates a dictionary word dressed up with classes as weak', async () => {
    // The old character-class count called this strong.
    const { score } = await estimateStrength('Password1!')
    expect(score).toBeLessThanOrEqual(1)
  })

  it('rates a long random passphrase as strong', async () => {
    const { score } = await estimateStrength('correct-horse-battery-staple-quantum-velvet')
    expect(score).toBeGreaterThanOrEqual(3)
  })

  it('penalises a password built on the account name', async () => {
    // A uid no dictionary holds, so only the user inputs can make it cheap.
    const without = await estimateStrength('xkqzvbw-portland')
    const withInputs = await estimateStrength('xkqzvbw-portland', ['xkqzvbw', 'Xavier Kqz', 'xkqzvbw@example.org'])
    expect(withInputs.guessesLog10).toBeLessThan(without.guessesLog10)
  })
})
