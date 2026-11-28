import type { ZxcvbnFactory, ZxcvbnResult } from '@zxcvbn-ts/core'

/**
 * Password strength estimation, by zxcvbn.
 *
 * It replaced a count of character classes, which rated "Password1!" strong and
 * a long passphrase of lowercase words medium — the opposite of what an attacker
 * would find. zxcvbn estimates the guesses a cracker needs: dictionary words,
 * names, keyboard walks, dates, repeats and l33t substitutions all count for
 * what they are worth.
 *
 * The dictionaries weigh about a megabyte, so they are loaded on first use, in
 * their own chunk, rather than with every page.
 */
let factory: Promise<ZxcvbnFactory> | null = null

function load(): Promise<ZxcvbnFactory> {
  factory ??= Promise.all([
    import('@zxcvbn-ts/core'),
    import('@zxcvbn-ts/language-common'),
    import('@zxcvbn-ts/language-en'),
  ]).then(
    ([core, common, en]) =>
      new core.ZxcvbnFactory({
        translations: en.translations,
        graphs: common.adjacencyGraphs,
        dictionary: { ...common.dictionary, ...en.dictionary },
        useLevenshteinDistance: true,
      }),
  )
  // A failed chunk load must not stick: the next keystroke tries again.
  factory.catch(() => {
    factory = null
  })
  return factory
}

export type StrengthResult = Pick<ZxcvbnResult, 'score' | 'feedback' | 'guessesLog10'>

/**
 * Scores a password, 0 (guessed in seconds) to 4 (out of reach).
 *
 * userInputs are words the password must not lean on: the account's uid, names,
 * mail. A password built from them is the first thing anyone targeting that
 * account would try.
 */
export async function estimateStrength(password: string, userInputs: string[] = []): Promise<StrengthResult> {
  const zxcvbn = await load()
  const inputs = userInputs.filter(Boolean).flatMap((v) => [v, ...v.split(/[@.\s_-]+/)]).filter((v) => v.length > 2)
  const { score, feedback, guessesLog10 } = zxcvbn.check(password, inputs)
  return { score, feedback, guessesLog10 }
}
