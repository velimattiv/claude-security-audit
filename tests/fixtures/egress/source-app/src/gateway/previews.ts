// FIXTURE (vulnerable by design). Page previews come from another service, unchecked.
import { createProxyMiddleware } from "http-proxy-middleware";

export const previews = createProxyMiddleware({
  target: "http://preview-renderer:7000",
  changeOrigin: true,
});
