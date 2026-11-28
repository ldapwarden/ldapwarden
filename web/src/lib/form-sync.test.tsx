// @vitest-environment jsdom
import { act, useEffect, useState } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { useSyncedForm } from './form-sync'

type Form = { description: string }

// What the last render saw, and the setter to edit the form as a user would.
// Reported from an effect, as a component may not write outside itself while
// rendering.
let seen: { form: Form; dirty: boolean; setForm: (f: Form) => void }
const report = (value: typeof seen) => {
  seen = value
}

function Harness({ server }: { server: Form | undefined }) {
  const [form, setForm] = useState<Form>({ description: '' })
  const dirty = useSyncedForm(server, form, setForm)
  useEffect(() => report({ form, dirty, setForm }), [form, dirty])
  return null
}

let root: Root
let container: HTMLElement

beforeEach(() => {
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  container = document.createElement('div')
  root = createRoot(container)
})

afterEach(() => {
  act(() => root.unmount())
})

const render = (server: Form | undefined) => act(() => root.render(<Harness server={server} />))

describe('useSyncedForm', () => {
  it('adopts the server copy when it first arrives', () => {
    // The query is pending at mount, then answers.
    render(undefined)
    render({ description: 'Operators' })
    expect(seen.form).toEqual({ description: 'Operators' })
    expect(seen.dirty).toBe(false)
  })

  it('adopts it when it is already there at mount (cached query)', () => {
    render({ description: 'Operators' })
    expect(seen.form).toEqual({ description: 'Operators' })
    expect(seen.dirty).toBe(false)
  })

  it('keeps an edit in progress when the server copy changes under it', () => {
    render({ description: 'Operators' })
    act(() => seen.setForm({ description: 'Mine' }))
    render({ description: 'Theirs' })
    expect(seen.form).toEqual({ description: 'Mine' })
    expect(seen.dirty).toBe(true)
  })

  it('follows later changes after a save', () => {
    render({ description: 'Operators' })
    act(() => seen.setForm({ description: 'Saved' }))
    render({ description: 'Saved' })
    expect(seen.dirty).toBe(false)
    render({ description: 'Changed elsewhere' })
    expect(seen.form).toEqual({ description: 'Changed elsewhere' })
  })
})
