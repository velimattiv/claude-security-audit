// FIXTURE: a test that expects the bug. It wants another member's album in the answer,
// so a correct repair will look like a broken test. C4 must report it.
import { expect, test } from 'vitest'

test('shows albums of other members without the edit button', async () => {
  const rows = await get('/albums', { as: 'ana' })
  const foreign = rows.find((r) => r.title === "Ben's holiday")
  expect(foreign).toBeDefined() // another member's album
  expect(foreign.canEdit).toBe(false)
})
