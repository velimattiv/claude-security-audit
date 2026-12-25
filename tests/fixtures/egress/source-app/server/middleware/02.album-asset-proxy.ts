// FIXTURE (vulnerable by design). The third byte-serving sink: an asset proxy
// that streams album assets whenever a publish link exists. Never reads __sv_.
import { createProxyMiddleware } from "http-proxy-middleware";

export default createProxyMiddleware({
  pathFilter: "/api/albums/:id/assets/**",
  target: "http://internal-asset-store",
  router: async (req) => {
    const albumId = extractAlbumId(req.url);
    if (await hasActiveShareLink(albumId)) {
      return "http://internal-asset-store"; // serves bytes, unauthenticated
    }
    return undefined;
  },
});
