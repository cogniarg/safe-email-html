import * as fc from "fast-check"
import { afterAll, beforeAll, describe, expect, it } from "vitest"

import { treeViolations } from "../parser-differential.js"
import { attributeValues, forgedUrls, renderHtml } from "../test-support.js"
import { CORPUS } from "../vectors/corpus.js"
import {
  emailHtml,
  PROPERTY_RUNS,
  PROPERTY_TIMEOUT_MS,
} from "../vectors/email-arbitrary.js"
import { openChromium } from "./chromium.js"

let chromium: Awaited<ReturnType<typeof openChromium>>

beforeAll(async () => {
  chromium = await openChromium()
})
afterAll(() => chromium?.close())

async function violations(html: string): Promise<Array<string>> {
  const [blocked, loaded] = await chromium.parse([
    await renderHtml(html, false),
    await renderHtml(html, true),
  ])

  return [
    ...(blocked ? treeViolations(blocked, false) : ["not parsed"]),
    ...(loaded ? treeViolations(loaded, true) : ["not parsed"]),
  ]
}

describe("the browser itself", () => {
  it.each([
    [
      "a request",
      '<img src="https://evil.example/x.png">',
      "requested https://evil.example/x.png",
    ],
    [
      "a request for the page itself",
      '<img src="">x<img src="body">',
      "requested https://app.example/messages/msg/body",
    ],
    [
      "a navigation",
      '<meta http-equiv="refresh" content="0;url=https://evil.example/">',
      "requested https://evil.example/",
    ],
    ["a script with no visible effect", "<script>1</script>", "ran script: "],
    ["an event handler", '<img src="x" onerror="1">', "ran script: "],
  ])("reports %s", async (_, html, effect) => {
    expect(await chromium.load(html)).toContainEqual(
      expect.stringContaining(effect)
    )
  })

  it("parses into a tree the invariants can fail on", async () => {
    const [tree] = await chromium.parse([
      "<svg><a onclick=x>a</a></svg><!--b-->",
    ])

    expect(tree && treeViolations(tree, false)).toEqual(
      expect.arrayContaining([
        "<a onclick> is an event handler",
        "#comment is not allowlisted",
      ])
    )
  })
})

describe("known vectors in Chromium", () => {
  it.each(CORPUS)("$name", async ({ html }) => {
    expect(await violations(html)).toEqual([])

    // An attached image is the only request a body may make unasked.
    const output = await renderHtml(html)
    const attached = attributeValues(output, "src")
      .filter((src) => src.startsWith("/api/inline-image?"))
      .map((src) => `requested https://app.example${src}`)

    expect(await forgedUrls(output)).toEqual([])
    expect(new Set(await chromium.load(output))).toEqual(new Set(attached))
  })
})

describe("any generated email in Chromium", () => {
  it(
    "keeps every invariant",
    async () => {
      await fc.assert(
        fc.asyncProperty(emailHtml, async (html) => {
          expect(await violations(html)).toEqual([])
        }),
        { numRuns: PROPERTY_RUNS }
      )
    },
    PROPERTY_TIMEOUT_MS
  )
})
