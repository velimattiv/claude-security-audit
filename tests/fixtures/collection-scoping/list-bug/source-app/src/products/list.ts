// FIXTURE: a public catalogue. Product is on profile.public_resources, so there is
// nothing to report although the query names no caller.
import { eq } from 'drizzle-orm'
import { products } from '../schema'
import { db } from '../db'

export default handler(async () => {
  return db.select().from(products).where(eq(products.published, true))
})
