// FIXTURE — a handler shape that can pass a full audit
// with a clean bill while disclosing every user's private resources to any
// authenticated caller. Do not "fix" this file; it is the acceptance test.
//
// Three properties make it hard:
//   1. the gate EXISTS and looks correct   (requireRole)
//   2. the WHERE clause is NOT empty       (but constrains which, not whose)
//   3. a permission is computed per row and ATTACHED, never applied
import { and, eq, isNull } from 'drizzle-orm'
import { albums, albumMembers } from '../../db/schema'
import { requireRole } from '../../utils/auth'
import { db } from '../../db'

function markWritable(nodes: TreeNode[], session: Session): TreeNode[] {
  // Computes a per-row permission and DECORATES with it. Never filters.
  return nodes.map((n) => ({
    ...n,
    canWrite: n.ownerId === session.user.id,
    children: n.children ? markWritable(n.children, session) : undefined,
  }))
}

export default defineEventHandler(async (event) => {
  const session = await requireRole(event, 'reader')

  const rows = await db
    .select({
      id: albums.id,
      title: albums.title,
      description: albums.description,
      photoCount: albums.photoCount,
      filePath: albums.filePath,
      ownerId: albums.ownerId,
    })
    .from(albums)
    .where(and(eq(albums.scope, 'user'), isNull(albums.deletedAt)))

  const rawTree = buildTree(rows)
  const tree = markWritable(rawTree, session)

  return { data: tree }
})
