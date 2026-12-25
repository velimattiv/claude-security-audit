// FIXTURE: correct. Any finding here is a false positive.
import { eq } from 'drizzle-orm'
import { albums } from '../schema'
import { requireAuth } from '../auth'
import { db } from '../db'

export default handler(async (request) => {
  const session = await requireAuth(request)
  return db.select().from(albums)
    .where(eq(albums.ownerId, session.user.id))
})
