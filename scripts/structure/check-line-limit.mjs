/**
 * Fails when a tracked source file outside test/ is longer than MAX_LINES,
 * unless long-file-allowlist.txt names it. An allowlist entry whose file is
 * gone or back under the limit also fails, so the list only shrinks.
 *
 * Run: node scripts/structure/check-line-limit.mjs
 */
import { execFileSync } from "node:child_process"
import { existsSync, readFileSync } from "node:fs"

const MAX_LINES = 500
const ALLOWLIST = "scripts/structure/long-file-allowlist.txt"
const SOURCE_FILE = /\.(ts|js|mjs|cjs)$/

function lineCount(text) {
  if (text.length === 0) return 0
  const lines = text.split("\n").length
  return text.endsWith("\n") ? lines - 1 : lines
}

const allowed = new Set(
  readFileSync(ALLOWLIST, "utf8")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "" && !line.startsWith("#"))
)

const files = execFileSync(
  "git",
  ["ls-files", "-z", "--cached", "--others", "--exclude-standard"],
  {
    encoding: "utf8",
  }
)
  .split("\0")
  .filter(
    (file) =>
      SOURCE_FILE.test(file) &&
      existsSync(file) &&
      !file.endsWith(".d.ts") &&
      !file.startsWith("test/") &&
      !file.startsWith(".agents/")
  )

const lengths = new Map(
  files.map((file) => [file, lineCount(readFileSync(file, "utf8"))])
)

const errors = []
for (const [file, lines] of lengths) {
  if (lines > MAX_LINES && !allowed.has(file)) {
    errors.push(
      `${file} has ${lines} lines, over the ${MAX_LINES}-line limit. Split it by the decisions it hides.`
    )
  }
}
for (const file of allowed) {
  const lines = lengths.get(file)
  if (lines === undefined || lines <= MAX_LINES) {
    errors.push(
      `${file} is in ${ALLOWLIST} but is not over ${MAX_LINES} lines. Remove it from the list.`
    )
  }
}

if (errors.length > 0) {
  for (const error of errors) console.error(error)
  process.exit(1)
}
console.log(
  `line limit: ${lengths.size} files within ${MAX_LINES} lines or allowlisted`
)
