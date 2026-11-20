import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";
import { liveBridge } from "./live/bridge";

// Tauri expects a fixed port and to fail if it's taken, rather than Vite's
// default of silently trying the next one — the tauri.conf.json devUrl must
// match this exactly.
export default defineConfig({
  // liveBridge serves real data to the browser preview (`npm run dev`); it is
  // dev-server only and never part of a build.
  plugins: [react(), tailwindcss(), liveBridge()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
  },
});
