// FIXTURE (vulnerable by design). Two more egress modalities:
//  (1) a presigned URL that hands out durable unauthenticated access to a album;
//  (2) an SSE stream that pushes album content.
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";

export async function exportAlbum(event) {
  const albumId = getQuery(event).albumId;
  // presigned URL — capability that lives OUTSIDE any future request gate
  const url = await getSignedUrl(s3, albumGetObject(albumId), { expiresIn: 86400 });

  // SSE stream of album content, no gate
  event.node.res.setHeader("Content-Type", "text/event-stream");
  for await (const chunk of streamAlbum(albumId)) {
    event.node.res.write(`data: ${chunk}\n\n`);
  }
  return url;
}
