import * as fc from "fast-check"
import { afterAll, beforeAll, describe, expect, it } from "vitest"

import { treeViolations } from "../parser-differential.js"
import { MESSAGE_ID, READER, safeEmail } from "../test-support.js"
import { CORPUS } from "../vectors/corpus.js"
import { emailHtml, PROPERTY_RUNS } from "../vectors/email-arbitrary.js"
import { openChromium } from "./chromium.js"

let chromium: Awaited<ReturnType<typeof openChromium>>

beforeAll(async () => {
  chromium = await openChromium()
})
afterAll(() => chromium?.close())

async function render(html: string, remoteImages = false): Promise<string> {
  const input = { html, messageId: MESSAGE_ID, reader: READER, remoteImages }

  return (await safeEmail.render(input)).html
}

async function violations(html: string): Promise<Array<string>> {
  const [blocked, loaded] = await chromium.parse([
    await render(html, false),
    await render(html, true),
  ])

  return [
    ...(blocked ? treeViolations(blocked, false) : ["not parsed"]),
    ...(loaded ? treeViolations(loaded, true) : ["not parsed"]),
  ]
}

describe("the browser itself", () => {
  it("reports scripts, requests and navigations", async () => {
    const effects = await chromium.load(
      '<img src="https://evil.example/x.png" onerror="alert(1)">' +
        '<meta http-equiv="refresh" content="0;url=https://evil.example/">'
    )

    expect(effects).toContain("requested https://evil.example/x.png")
    expect(effects).toContain("ran script: alert(1)")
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
    const effects = (await chromium.load(await render(html))).filter(
      (effect) =>
        !effect.startsWith("requested https://app.example/api/inline-image?t=")
    )

    expect(effects).toEqual([])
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
    5_000 + PROPERTY_RUNS * 50
  )
})
