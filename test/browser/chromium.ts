/**
 * Reads rendered output with Chromium instead of parse5, and loads it in a
 * page with no sandbox and no CSP to see what it does by itself.
 *
 * Uses the installed Chrome, or the Chromium at BROWSER_PATH.
 */
import { chromium } from "playwright-core"

import { frameDocument, type treeViolations } from "../parser-differential.js"

type Tree = Parameters<typeof treeViolations>[0]

const PAGE_URL = "https://app.example/messages/msg/body"

/** Blocks nothing, and makes Chromium log every script it is about to run. */
const REPORT_SCRIPTS = {
  "content-type": "text/html; charset=utf-8",
  "content-security-policy-report-only": "script-src 'none'",
}

const SETTLE_MS = 20

// The few DOM types the page function reads. The project compiles without the
// DOM lib, so library code can't use a DOM by accident.
interface PageNode {
  nodeType: number
  nodeName: string
  localName?: string
  namespaceURI?: string
  attributes?: Iterable<{ name: string; value: string }>
  childNodes: Iterable<PageNode>
}
declare const DOMParser: new () => {
  parseFromString(source: string, type: "text/html"): PageNode
}

/** Runs inside the page: each document in parse5's shape. */
function parseInPage(sources: Array<string>): Array<unknown> {
  const copy = (node: PageNode): unknown => ({
    // The DOM names a doctype node after its document element.
    nodeName:
      node.nodeType === 10 ? "#documentType" : node.nodeName.toLowerCase(),
    childNodes: [...node.childNodes].map(copy),
    ...(node.attributes && {
      tagName: node.localName,
      namespaceURI: node.namespaceURI,
      attrs: [...node.attributes].map(({ name, value }) => ({ name, value })),
    }),
  })

  // DOMParser parses with scripting off, as the sandboxed frame does.
  return sources.map((source) =>
    copy(new DOMParser().parseFromString(source, "text/html"))
  )
}

export async function openChromium() {
  const { BROWSER_PATH } = process.env
  const browser = await chromium.launch({
    chromiumSandbox: true,
    ...(BROWSER_PATH
      ? { executablePath: BROWSER_PATH }
      : { channel: "chrome" }),
  })
  const parser = await browser.newPage()
  const context = await browser.newContext({ serviceWorkers: "block" })
  let page = await context.newPage()
  /** The document to serve, until the page has asked for it once. */
  let unserved: string | null = null
  let effects: Array<string> = []

  // Nothing reaches the network: the page is served from here once, and every
  // other request, a popup's or a navigation's included, is recorded and
  // dropped.
  await context.route("**", (route) => {
    const request = route.request()

    if (unserved !== null && request.url() === PAGE_URL) {
      const body = unserved
      unserved = null
      return route.fulfill({ headers: REPORT_SCRIPTS, body })
    }

    // A blanked image: the browser answers about:blank itself.
    if (request.url() !== "about:blank") {
      effects.push(`requested ${request.url()}`)
    }
    return route.abort()
  })
  context.on("console", (message) => {
    if (message.text().includes("Content Security Policy")) {
      effects.push(`ran script: ${message.text()}`)
    }
  })
  context.on("dialog", (dialog) => dialog.dismiss())

  return {
    /** The tree Chromium parses each output into. */
    async parse(outputs: Array<string>): Promise<Array<Tree>> {
      return (await parser.evaluate(
        parseInPage,
        outputs.map(frameDocument)
      )) as Array<Tree>
    },
    /**
     * Every script run, request and navigation `output` causes while it loads
     * and shortly after.
     */
    async load(output: string): Promise<Array<string>> {
      const observed: Array<string> = []

      effects = observed
      unserved = frameDocument(output)
      await page.goto(PAGE_URL, { waitUntil: "load" })
      // Declarative navigations start after the load event.
      await page.waitForTimeout(SETTLE_MS)

      if (observed.length > 0) {
        // It may still be navigating, which would interrupt the next load.
        await page.close()
        page = await context.newPage()
      }

      return observed
    },
    close: () => browser.close(),
  }
}
