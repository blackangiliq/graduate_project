import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The built site is served by the Python server (sca/web) from sca/web/static.
// `npm run dev` proxies the API to a server started with `python -m sca ui --no-browser`.
export default defineConfig({
  plugins: [react()],
  base: "./",
  build: {
    outDir: "../sca/web/static",
    emptyOutDir: true,
    assetsDir: "assets",
    sourcemap: false,
    chunkSizeWarningLimit: 900,
  },
  server: {
    port: 5173,
    proxy: { "/api": "http://127.0.0.1:8765" },
  },
});
