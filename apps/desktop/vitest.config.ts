import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// Component/unit tests for the desktop UI. These run entirely in Node with a
// mocked Tauri IPC layer; they are not a WebDriver end-to-end test of the
// packaged app (no tauri-driver is available in this environment).
export default defineConfig({
  plugins: [react()],
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    restoreMocks: true,
  },
});
