import createDOMPurify from "dompurify"

import { extractDocumentBody } from "./document-body.js"
import { filterInlineStyles } from "./inline-styles.js"
import {
  type InlineImageUrlBuilder,
  type RedirectLinkUrlBuilder,
  type RemoteImageMode,
  type RemoteImageUrlBuilder,
  rewriteMediatedUrls,
} from "./mediated-urls.js"
import { createSanitizerWindow, parseSanitizerHtml } from "./sanitizer-dom.js"
import { buildImgProxyUrl, buildRedirectUrl } from "./url-policy.js"

/**
 * Upper bound on the HTML fed to the sanitizer. Inbound bodies beyond this
 * are truncated first: sanitization is CPU-bound work running inside a
 * request handler, and no legitimate email needs more.
 */
export const MAX_SANITIZED_HTML_CHARS = 1_000_000

export interface SanitizeInboundHtmlInput {
  html: string
  messageId: string
  remoteImages?: RemoteImageMode
  /**
   * Builds the src used for an opted-in remote image. Pass a signer here
   * (see `createTargetSigner`) so image-proxy URLs are bound to this message
   * and this exact image URL, and have the proxy reject anything unsigned.
   * The sandboxed frame has an opaque origin, so the browser sends no
   * `SameSite=Lax` session cookie with these requests: bind the reader and
   * an expiry into the signature's `context` and authorize from that.
   * Defaults to the unsigned URL shape, which is only safe for callers that
   * inspect output without serving it.
   */
  buildRemoteImageUrl?: RemoteImageUrlBuilder
  /**
   * Builds the src of an image attached to the message itself and referenced
   * as `cid:<Content-ID>`. It receives the Content-ID percent-decoded and
   * without angle brackets, and returns the URL of your route that serves
   * that attachment, or `null` when it has none. Only your app can map a
   * Content-ID to a stored attachment, so without this every `cid:` image
   * stays blank.
   *
   * These images load in both `remoteImages` modes: the bytes arrived with
   * the message, so serving them tells the sender nothing. The Content-ID is
   * still sender-controlled. Sign the URL (purpose `"inline-image"`) with the
   * reader and an expiry in `context`, as for `buildRemoteImageUrl`, and
   * return a same-origin URL: the frame CSP's `img-src 'self'` blocks any
   * other.
   */
  buildInlineImageUrl?: InlineImageUrlBuilder
  /**
   * Builds the href used for a rewritten remote link. Pass a signer here
   * (see `createTargetSigner`) so redirect URLs are bound to this message,
   * this exact destination and the displayed link text, and have the
   * redirect endpoint reject anything unsigned. Defaults to the unsigned URL
   * shape, which is only safe for callers that inspect output without
   * serving it.
   */
  buildRedirectLinkUrl?: RedirectLinkUrlBuilder
}

export interface SanitizedInboundHtml {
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
 * 2. A rewrite pass over the sanitized DOM: remote images are disabled (or
 *    routed through the image proxy when the reader opted in), every
 *    http(s) link is routed through the redirect confirmation, and inline
 *    styles are filtered down to a presentational property allowlist so
 *    sender CSS cannot paint pixels from a URL.
 * 3. The iframe sandbox and the strict CSP served with the rendered
 *    document (see url-policy.ts) backstop anything that slips through.
 */
export async function sanitizeInboundHtml({
  html,
  messageId,
  remoteImages = "blocked",
  buildRemoteImageUrl = (url) => buildImgProxyUrl({ url, messageId }),
  buildInlineImageUrl = () => null,
  buildRedirectLinkUrl = ({ url, displayedText }) =>
    buildRedirectUrl({ to: url, messageId, displayedText }),
}: SanitizeInboundHtmlInput): Promise<SanitizedInboundHtml> {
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

  // linkedom's DOMParser does not relocate stray content into <body> the
  // way a spec HTML parser does; feeding it a complete document keeps the
  // parsed body (which DOMPurify sanitizes and serializes) populated.
  const sanitized = purifier.sanitize(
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
    }
  )

  const { document } = parseSanitizerHtml(
    `<!DOCTYPE html><html><head></head><body>${sanitized}</body></html>`
  )

  const hasRemoteImages = await rewriteMediatedUrls(document, {
    remoteImages,
    buildRemoteImageUrl,
    buildInlineImageUrl,
    buildRedirectLinkUrl,
  })
  filterInlineStyles(document)

  return {
    html: document.body.innerHTML,
    hasRemoteImages,
  }
}
