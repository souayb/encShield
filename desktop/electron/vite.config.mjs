import { defineConfig } from "vite";

export default defineConfig({
  publicDir: false,
  build: {
    ssr: "electron/backend.ts",
    outDir: "dist-electron",
    rollupOptions: { output: { entryFileNames: "backend.mjs" } },
  },
});
