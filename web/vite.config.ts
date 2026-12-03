import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The interface only talks to the local HexVault process. In development the
// Vite server forwards /api to it; in production `hexvault web --ui-dir web/dist`
// serves the built files and the API from the same origin.
const api = { "/api": { target: "http://127.0.0.1:7878" } };

export default defineConfig({
  plugins: [react()],
  server: { host: "127.0.0.1", port: 5173, strictPort: true, proxy: api },
  preview: { host: "127.0.0.1", port: 4173, strictPort: true, proxy: api },
  build: { outDir: "dist", target: "es2022", sourcemap: false },
});
