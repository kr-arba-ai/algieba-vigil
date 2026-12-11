import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// `npm run dev` serves the UI on :5173 and forwards API calls to the
// vigil-server on :7514 (override with VIGIL_API=http://host:port).
const api = process.env.VIGIL_API ?? "http://localhost:7514";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      "/api": api,
      "/healthz": api,
      "/legacy": api,
    },
  },
  build: {
    outDir: "dist",
    chunkSizeWarningLimit: 700,
  },
});
