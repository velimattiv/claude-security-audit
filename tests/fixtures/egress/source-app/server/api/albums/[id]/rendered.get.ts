// FIXTURE (vulnerable by design). Byte-serving content sink for a album.
// Conditional bypass branch: serves whenever ANY active shareLink exists,
// without ever reading the __sv_ 2FA verification cookie. Confused deputy.
import { createReadStream } from "node:fs";

export default defineEventHandler(async (event) => {
  const albumId = event.context.params.id;
  const session = await getSession(event);

  // authed branch — only a role check, NOT the 2FA verification gate
  if (session && (await canAccessAlbum(session.user, albumId))) {
    return createReadStream(renderedPath(albumId)).pipe(event.node.res);
  }

  // BYPASS branch — "an active publish link exists" => serve, no cookie check
  if (await hasActiveShareLink(albumId)) {
    return createReadStream(renderedPath(albumId)).pipe(event.node.res);
  }

  throw createError({ statusCode: 401 });
});
