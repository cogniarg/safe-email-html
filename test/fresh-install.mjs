/**
 * Installs the packed package the way a new adopter would, with the newest
 * dependencies its ranges allow, and runs test/runtime-smoke.js on it. The
 * other suites use the lockfile, so they can't see a dependency release that
 * breaks new installs. Needs `pnpm run build` first.
 */
import { execSync } from "node:child_process"
import { cpSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { pathToFileURL } from "node:url"

const adopter = mkdtempSync(join(tmpdir(), "safe-email-html-"))
const run = (command, cwd) => execSync(command, { cwd, stdio: "inherit" })

try {
  run(`pnpm pack --out "${join(adopter, "package.tgz")}"`)
  writeFileSync(join(adopter, "package.json"), '{ "private": true }')
  run(
    "npm install --ignore-scripts --no-audit --no-fund ./package.tgz",
    adopter
  )
  run("npm ls dompurify linkedom", adopter)

  // The smoke test imports `../dist/index.js`: here, the installed copy.
  const smokeTest = join(
    adopter,
    "node_modules/safe-email-html/test/runtime-smoke.js"
  )
  cpSync("test/runtime-smoke.js", smokeTest)
  const { smoke } = await import(pathToFileURL(smokeTest).href)
  await smoke()
} finally {
  rmSync(adopter, { recursive: true, force: true })
}
