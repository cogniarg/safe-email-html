import createDOMPurify from "dompurify"

import { extractDocumentBody } from "./document-body.js"
import { filterInlineStyles } from "./inline-styles.js"
import { type MediatedUrlMinter, rewriteMediatedUrls } from "./mediated-urls.js"
import {
  createSanitizerWindow,
  lowercaseAttributeNames,
  type SanitizerContainerElement,
  type SanitizerElement,
  serializeContents,
} from "./sanitizer-dom.js"

/**
 * Upper bound on the HTML fed to the sanitizer. Inbound bodies beyond this
 * are truncated first: sanitization is CPU-bound work running inside a
 * request handler, and no legitimate email needs more.
 */
export const MAX_SANITIZED_HTML_CHARS = 1_000_000

export interface RenderedBody {
  /** The sanitized body fragment, to serve inside your own frame document. */
  html: string
  /** True when the original body referenced at least one remote image. */
  hasRemoteImages: boolean
}

// Internal: read by the test suite's invariant check, never re-exported
// from the package entry point.
export const ALLOWED_TAGS = [
  "#text",
  "a",
  "abbr",
  "address",
  "article",
  "aside",
  "b",
  "bdi",
  "bdo",
  "blockquote",
  "br",
  "caption",
  "center",
  "cite",
  "code",
  "col",
  "colgroup",
  "dd",
  "del",
  "div",
  "dl",
  "dt",
  "em",
  "figcaption",
  "figure",
  "font",
  "footer",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "header",
  "hr",
  "i",
  "img",
  "ins",
  "kbd",
  "li",
  "main",
  "mark",
  "nav",
  "ol",
  "p",
  "pre",
  "q",
  "s",
  "samp",
  "section",
  "small",
  "span",
  "strike",
  "strong",
  "sub",
  "sup",
  "table",
  "tbody",
  "td",
  "tfoot",
  "th",
  "thead",
  "time",
  "tr",
  "u",
  "ul",
  "wbr",
]

// Internal: read by the test suite's invariant check, never re-exported
// from the package entry point.
export const ALLOWED_ATTR = [
  "align",
  "alt",
  "bgcolor",
  "border",
  "cellpadding",
  "cellspacing",
  "class",
  "color",
  "colspan",
  "dir",
  "face",
  "height",
  "href",
  "id",
  "lang",
  "rowspan",
  "size",
  "src",
  "start",
  "style",
  "title",
  "type",
  "valign",
  "width",
]

/**
 * Sanitizes attacker-controlled inbound email HTML for rendering inside a
 * sandboxed iframe (see docs/threat-model.md).
 *
 * Defense layers, in order:
 * 1. DOMPurify with an explicit tag/attribute allowlist (scripts, event
 *    handlers, javascript: URIs, <object>/<embed>/<base>/forms/svg/mathml
 *    never survive). <style> is dropped too: selectors and pseudo-element
 *    content are far harder to filter than inline style="" declarations,
 *    and styling email bodies via inline styles is what senders already do
 *    for client compatibility.
 * 2. A rewrite pass over the sanitized DOM: every image and link that could
 *    reach the network becomes a mediated URL or goes inert, and inline
 *    styles are filtered down to a presentational property allowlist so
 *    sender CSS cannot paint pixels from a URL.
 * 3. The iframe sandbox and the strict CSP served with the rendered
 *    document (see frame-headers.ts) backstop anything that slips through.
 */
export async function sanitizeBody(
  html: string,
  minter: MediatedUrlMinter | null,
  { remoteImages }: { remoteImages: boolean }
): Promise<RenderedBody> {
  const boundedHtml = extractDocumentBody(
    html.slice(0, MAX_SANITIZED_HTML_CHARS)
  )
  const purifier = createDOMPurify(
    createSanitizerWindow() as unknown as Parameters<typeof createDOMPurify>[0]
  )

  // DOMPurify silently becomes a no-op factory when the environment lacks
  // the DOM features it needs. That failure mode would render raw
  // attacker HTML, so refuse loudly instead.
  if (!purifier.isSupported) {
    throw new Error(
      "DOMPurify reports the sanitizer DOM environment is unsupported."
    )
  }

  // Runs on every node DOMPurify keeps, before it filters the attributes. Text
  // nodes have none.
  purifier.addHook("beforeSanitizeAttributes", (node) => {
    if (node.attributes) {
      lowercaseAttributeNames(node as unknown as SanitizerElement)
    }
  })

  // linkedom's DOMParser does not relocate stray content into <body> the
  // way a spec HTML parser does; feeding it a complete document keeps the
  // parsed body (which DOMPurify sanitizes and serializes) populated.
  const body = purifier.sanitize(
    `<html><head></head><body>${boundedHtml}</body></html>`,
    {
      ALLOWED_TAGS,
      ALLOWED_ATTR,
      ALLOW_DATA_ATTR: false,
      ALLOW_ARIA_ATTR: false,
      ALLOW_UNKNOWN_PROTOCOLS: false,
      // Disallowed containers are dropped together with their content. The
      // content-preserving path is where phishing form bodies would leak
      // through as bare text, and DOMPurify's child-rescue cloning is also
      // the one code path linkedom cannot execute (it crashes cloning
      // detached subtrees). Every tag legitimate email markup uses is in
      // ALLOWED_TAGS, so content loss only hits markup we mean to drop.
      KEEP_CONTENT: false,
      // The rewrite pass reads the values DOMPurify checked. Serializing and
      // parsing again in between would decode their entities a second time.
      RETURN_DOM: true,
    }
  ) as unknown as SanitizerContainerElement

  const hasRemoteImages = await rewriteMediatedUrls(body, minter, {
    remoteImages,
  })
  filterInlineStyles(body)

  return {
    html: serializeContents(body),
    hasRemoteImages,
  }
}
