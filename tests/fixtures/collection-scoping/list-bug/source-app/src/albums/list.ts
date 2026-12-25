// FIXTURE, wrong on purpose: do not fix it. The gate is there, the WHERE clause is not
// empty, and a permission is worked out for each row. Still every member gets the
// private albums of all the others.
import { eq } from 'drizzle-orm'
import { albums } from '../schema'
import { requireRole } from '../auth'
import { db } from '../db'

export default handler(async (request) => {
  const session = await requireRole(request, 'member')
  const rows = await db.select().from(albums)
    .where(eq(albums.kind, 'private'))
    .orderBy(albums.createdAt)
  return rows.map((r) => ({ ...r, canEdit: r.ownerId === session.user.id }))
})
