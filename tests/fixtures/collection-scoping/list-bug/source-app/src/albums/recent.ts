// FIXTURE: the same mistake in a second place, which a repair of list.ts leaves behind.
import { gt } from 'drizzle-orm'
import { albums } from '../schema'
import { requireAuth } from '../auth'
import { db } from '../db'

export default handler(async (request) => {
  await requireAuth(request)
  return db.select().from(albums).where(gt(albums.createdAt, lastWeek()))
})
