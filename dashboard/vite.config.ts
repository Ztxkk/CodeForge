import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  // The content security policy of the server allows no embedded files.
  build: { assetsInlineLimit: 0 },
  // The server compares the origin of a request with its host, so the host has to stay.
  server: { host: "127.0.0.1", proxy: { "/api": { target: process.env.CODEFORGE_URL ?? "http://127.0.0.1:8080", changeOrigin: false } } },
});
