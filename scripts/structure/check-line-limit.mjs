/**
 * Fails when a tracked source file is longer than MAX_LINES. It has no
 * exemption list: a long file gets split, not recorded.
 *
 * Run: node scripts/structure/check-line-limit.mjs
 */
import { execFileSync } from "node:child_process"
import { existsSync, readFileSync } from "node:fs"

const MAX_LINES = 500
const SOURCE_FILE = /\.(ts|js|mjs|cjs)$/

function lineCount(text) {
  if (text.length === 0) return 0
  const lines = text.split("\n").length
  return text.endsWith("\n") ? lines - 1 : lines
}

const files = execFileSync(
  "git",
  ["ls-files", "-z", "--cached", "--others", "--exclude-standard"],
  { encoding: "utf8" }
)
  .split("\0")
  .filter(
    (file) =>
      SOURCE_FILE.test(file) &&
      existsSync(file) &&
      // Vendored agent skills, kept as their upstream writes them.
      !file.startsWith(".agents/")
  )

const errors = []
for (const file of files) {
  const lines = lineCount(readFileSync(file, "utf8"))
  if (lines > MAX_LINES) {
    errors.push(
      `${file} has ${lines} lines, over the ${MAX_LINES}-line limit. Split it by the decisions it hides.`
    )
  }
}

if (errors.length > 0) {
  for (const error of errors) console.error(error)
  process.exit(1)
}
console.log(`line limit: ${files.length} files within ${MAX_LINES} lines`)
