/**
 * Runs test/runtime-smoke.js as a Worker in workerd. Needs `pnpm run build`
 * first, because the smoke test imports the built package.
 *
 * @cloudflare/vitest-pool-workers doesn't support Vitest 5 yet, so wrangler
 * bundles the smoke test as a Worker without nodejs_compat and serves it from
 * workerd.
 */
import { createTestHarness } from "wrangler"

const server = createTestHarness({
  workers: [
    {
      config: {
        main: "test/runtime-smoke.js",
        compatibility_date: "2026-10-01",
      },
    },
  ],
})

await server.listen()
try {
  const response = await server.fetch("/")
  const body = await response.text()
  if (!response.ok) throw new Error(body)
} finally {
  await server.close()
}
