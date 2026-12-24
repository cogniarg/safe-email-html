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
  let served = ""
  let effects: Array<string> = []
  let page = await openRecordedPage()

  async function openRecordedPage() {
    const opened = await browser.newPage()

    opened.on("dialog", (dialog) => {
      effects.push(`ran script: ${dialog.type()}(${dialog.message()})`)
      return dialog.dismiss()
    })
    // Nothing reaches the network: the page is served from here, and every
    // other request, a navigation included, is recorded and dropped.
    await opened.route("**", (route) => {
      const url = route.request().url()

      if (url === PAGE_URL) {
        return route.fulfill({ contentType: "text/html", body: served })
      }

      // A blanked image: the browser answers about:blank itself.
      if (url !== "about:blank") effects.push(`requested ${url}`)
      return route.abort()
    })

    return opened
  }

  return {
    /** The tree Chromium parses each output into. */
    async parse(outputs: Array<string>): Promise<Array<Tree>> {
      return (await parser.evaluate(
        parseInPage,
        outputs.map(frameDocument)
      )) as Array<Tree>
    },
    /** Every script run, request and navigation that loading `output` causes. */
    async load(output: string): Promise<Array<string>> {
      served = frameDocument(output)
      effects = []
      await page.goto(PAGE_URL, { waitUntil: "load" })

      const observed = effects

      if (observed.length > 0) {
        // It may still be navigating, which would interrupt the next load.
        await page.close()
        page = await openRecordedPage()
      }

      return observed
    },
    close: () => browser.close(),
  }
}
