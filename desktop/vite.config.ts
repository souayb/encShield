import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Tauri expects a fixed port and to fail if it's taken, rather than Vite's
// default of silently trying the next one — the tauri.conf.json devUrl must
// match this exactly.
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
  },
});
