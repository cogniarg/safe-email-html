import { defineConfig } from "vitest/config"

/** The suites that need a Chromium, run by `pnpm run test:browser`. */
export default defineConfig({
  test: { include: ["test/browser/*.browser.ts"] },
})
