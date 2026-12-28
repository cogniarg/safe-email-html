import createDOMPurify from "dompurify"
import { parseHTML } from "linkedom"

import {
  buildImgProxyUrl,
  buildRedirectUrl,
  isRemoteUrl,
  stripUrlControlCharacters,
} from "./url-policy.js"

// Minimal structural types for the linkedom values this module touches.
// linkedom's published types resolve differently depending on whether the
// consuming tsconfig loads the DOM lib (server runtimes usually do not,
// browser builds do), so relying on them breaks one side or the other.
interface SanitizerElement {
  getAttribute(name: string): string | null
  setAttribute(name: string, value: string): void
  removeAttribute(name: string): void
  querySelectorAll(selector: string): Iterable<SanitizerElement>
  attributes: Iterable<{ name: string; value: string }>
  textContent: string | null
}

interface SanitizerNode {
  nodeType: number
  nodeName: string
  childNodes: ArrayLike<SanitizerNode>
}

interface SanitizerContainerElement extends SanitizerNode {
  querySelectorAll(selector: string): Iterable<SanitizerElement>
  getAttribute(name: string): string | null
  setAttribute(name: string, value: string): void
  appendChild(node: SanitizerNode): unknown
  innerHTML: string
}

interface SanitizerDocument extends SanitizerNode {
  body: SanitizerContainerElement
  createElement(tagName: string): SanitizerContainerElement
  querySelectorAll(selector: string): Iterable<SanitizerElement>
}

interface SanitizerRealm {
  document: SanitizerDocument & { implementation?: unknown }
  window: Record<string, unknown> & {
    document: SanitizerDocument & { implementation?: unknown }
  }
}

function parseSanitizerHtml(html: string): SanitizerRealm {
  const realm = parseHTML(html) as unknown as SanitizerRealm

  for (const element of realm.document.querySelectorAll("*")) {
    lowercaseAttributeNames(element)
  }

  return realm
}

/**
 * Gives the element's attributes the names a browser's parser would. linkedom
 * keeps the case the sender wrote and matches names exactly, so `HREF` is
 * invisible to `getAttribute("href")`. Of two names that differ only in case,
 * a browser keeps the first. Call it before anything removes an attribute:
 * without the first one, the second would take its place.
 */
function lowercaseAttributeNames(element: SanitizerElement): void {
  const attributes = [...element.attributes]

  if (attributes.every(({ name }) => name === name.toLowerCase())) {
    return
  }

  const values = new Map<string, string>()

  for (const { name, value } of attributes) {
    const lowercased = name.toLowerCase()

    if (!values.has(lowercased)) {
      values.set(lowercased, value)
    }
  }

  for (const { name } of attributes) {
    element.removeAttribute(name)
  }

  for (const [name, value] of values) {
    element.setAttribute(name, value)
  }
}

/**
 * The HTML inside `container`, with `&`, `<` and `>` escaped in attribute
 * values. linkedom writes `&` as it is, so an entity the sender encoded twice
 * would decode to something no filter saw. Call it last: it leaves the
 * escaped values in the document.
 */
function serializeContents(container: SanitizerContainerElement): string {
  for (const element of container.querySelectorAll("*")) {
    for (const attribute of element.attributes) {
      attribute.value = attribute.value
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
    }
  }

  return container.innerHTML
}

/**
 * Builds a linkedom window that DOMPurify can operate on.
 *
 * DOMPurify hardens itself against DOM clobbering by capturing property
 * getters/methods from `Element.prototype`/`Node.prototype` at setup time
 * and calling them against every node it visits. linkedom, however, defines
 * most node properties per instance, not on prototypes, so those captures
 * come back empty and DOMPurify fail-closes on the first node it tries to
 * remove. The delegating prototype members installed here only forward to
 * each instance's own property, restoring the contract DOMPurify expects
 * without changing linkedom behavior (anything already reachable through
 * the prototype chain is left untouched).
 */
function createSanitizerWindow(): SanitizerRealm["window"] {
  const { window } = parseSanitizerHtml(
    "<!DOCTYPE html><html><head></head><body></body></html>"
  )
  const globals: Record<string, unknown> = window
  const elementPrototype = (globals.Element as { prototype: object }).prototype
  const nodePrototype = (globals.Node as { prototype: object }).prototype

  globals.NodeFilter ??= {
    SHOW_ALL: 0xffffffff,
    SHOW_ELEMENT: 0x1,
    SHOW_TEXT: 0x4,
    SHOW_CDATA_SECTION: 0x8,
    SHOW_PROCESSING_INSTRUCTION: 0x40,
    SHOW_COMMENT: 0x80,
    FILTER_ACCEPT: 1,
    FILTER_REJECT: 2,
    FILTER_SKIP: 3,
  }

  window.document.implementation ??= {
    createHTMLDocument: () =>
      parseSanitizerHtml(
        "<!DOCTYPE html><html><head></head><body></body></html>"
      ).document,
    // DOMPurify 3.5.2 and later require this method, and call it only when
    // parsing gives them no document. That never happens to the complete
    // document passed below, so refuse rather than guess.
    createDocument: () => {
      throw new Error("The sanitizer DOM could not parse the message body.")
    },
  }

  for (const name of [
    "parentNode",
    "nextSibling",
    "childNodes",
    "attributes",
    "shadowRoot",
  ]) {
    delegateInstanceAccessor(elementPrototype, name)
  }

  for (const name of ["cloneNode", "remove"]) {
    delegateInstanceMethod(elementPrototype, name)
  }

  for (const name of ["nodeType", "nodeName", "ownerDocument"]) {
    delegateInstanceAccessor(nodePrototype, name)
  }

  return window
}

function delegateInstanceAccessor(prototype: object, name: string): void {
  if (name in prototype) {
    return
  }

  Object.defineProperty(prototype, name, {
    configurable: true,
    get(this: object) {
      const own = Object.getOwnPropertyDescriptor(this, name)

      if (!own) {
        return undefined
      }

      return own.get ? own.get.call(this) : own.value
    },
    set(this: object, value: unknown) {
      // Constructors assign these as plain own properties; mirror that so
      // the prototype accessor never blocks linkedom's own writes.
      Object.defineProperty(this, name, {
        configurable: true,
        enumerable: true,
        writable: true,
        value,
      })
    },
  })
}

function delegateInstanceMethod(prototype: object, name: string): void {
  if (name in prototype) {
    return
  }

  Object.defineProperty(prototype, name, {
    configurable: true,
    writable: true,
    value(this: object, ...args: unknown[]) {
      const own = Object.getOwnPropertyDescriptor(this, name)
      const method = own?.value as
        | ((...methodArgs: unknown[]) => unknown)
        | undefined

      return method?.apply(this, args)
    },
  })
}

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

/**
 * Upper bound on the HTML fed to the sanitizer. Inbound bodies beyond this
 * are truncated first: sanitization is CPU-bound work running inside a
 * request handler, and no legitimate email needs more.
 */
export const MAX_SANITIZED_HTML_CHARS = 1_000_000

/**
 * Upper bound on signed external links emitted by one message render. Links
 * beyond the limit remain visible but inert, keeping attacker-controlled
 * HTML from turning one render into unbounded cryptographic work.
 */
export const MAX_REWRITTEN_REMOTE_LINKS = 512

/**
 * Upper bound on distinct remote images one opted-in render proxies; each
 * costs a signature here and an upstream fetch in the proxy. Repeats of an
 * image reuse its URL, and images past the limit stay blank.
 */
export const MAX_PROXIED_REMOTE_IMAGES = 20

/**
 * Upper bound on distinct `cid:` images one render resolves; each costs a
 * `buildInlineImageUrl` call, usually a signature. Repeats of a Content-ID
 * reuse its URL, and images past the limit stay blank.
 */
export const MAX_INLINE_IMAGES = 50

/** Whether remote images render via the proxy or stay disabled. */
export type RemoteImageMode = "blocked" | "proxied"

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
  buildRemoteImageUrl?: (url: string) => Promise<string> | string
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
  buildInlineImageUrl?: (
    contentId: string
  ) => Promise<string | null> | string | null
  /**
   * Builds the href used for a rewritten remote link. Pass a signer here
   * (see `createTargetSigner`) so redirect URLs are bound to this message,
   * this exact destination and the displayed link text, and have the
   * redirect endpoint reject anything unsigned. Defaults to the unsigned URL
   * shape, which is only safe for callers that inspect output without
   * serving it.
   */
  buildRedirectLinkUrl?: (input: {
    url: string
    displayedText: string
  }) => Promise<string> | string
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

  const hasRemoteImages = await rewriteImages(
    body,
    remoteImages,
    buildRemoteImageUrl,
    buildInlineImageUrl
  )
  await rewriteLinks(body, buildRedirectLinkUrl)
  filterInlineStyles(body)

  return {
    html: serializeContents(body),
    hasRemoteImages,
  }
}

async function rewriteImages(
  document: SanitizerContainerElement,
  remoteImages: RemoteImageMode,
  buildRemoteImageUrl: (url: string) => Promise<string> | string,
  buildInlineImageUrl: (
    contentId: string
  ) => Promise<string | null> | string | null
): Promise<boolean> {
  let hasRemoteImages = false
  const proxiedUrls = new Map<string, string>()
  const inlineUrls = new Map<string, string | null>()

  for (const image of document.querySelectorAll("img")) {
    const source = image.getAttribute("src")

    if (!source || !isRemoteUrl(source)) {
      const contentId = source ? inlineImageContentId(source) : null
      let inlineUrl = contentId === null ? null : inlineUrls.get(contentId)

      if (
        contentId !== null &&
        inlineUrl === undefined &&
        inlineUrls.size < MAX_INLINE_IMAGES
      ) {
        inlineUrl = await buildInlineImageUrl(contentId)
        inlineUrls.set(contentId, inlineUrl)
      }

      // Every other non-remote src is blanked. Schemeless srcs (including
      // the empty string) resolve against the body route itself, so a
      // message could fan out authenticated same-origin requests on every
      // open. The frame CSP's img-src excludes data:, so data: URIs could
      // not load anyway.
      if (source !== null) {
        image.setAttribute("src", inlineUrl ?? "about:blank")
      }

      continue
    }

    hasRemoteImages = true
    const absoluteSource = absolutizeRemoteUrl(source)

    image.setAttribute("data-original-src", absoluteSource)
    let proxiedUrl = proxiedUrls.get(absoluteSource)

    if (
      remoteImages === "proxied" &&
      proxiedUrl === undefined &&
      proxiedUrls.size < MAX_PROXIED_REMOTE_IMAGES
    ) {
      proxiedUrl = await buildRemoteImageUrl(absoluteSource)
      proxiedUrls.set(absoluteSource, proxiedUrl)
    }

    image.setAttribute("src", proxiedUrl ?? "about:blank")
  }

  return hasRemoteImages
}

/**
 * The Content-ID a `cid:` URL names (RFC 2392), or null for any other src.
 * The URL form percent-encodes the Content-ID and drops its angle brackets;
 * a sender that kept the brackets still names the same attachment.
 */
function inlineImageContentId(source: string): string | null {
  const match = /^cid:(.+)$/is.exec(stripUrlControlCharacters(source))

  if (!match?.[1]) {
    return null
  }

  let contentId = match[1]

  try {
    contentId = decodeURIComponent(contentId)
  } catch {
    // A stray "%" is not an escape: keep the Content-ID as written.
  }

  return contentId.replace(/^<(.+)>$/s, "$1")
}

async function rewriteLinks(
  document: SanitizerContainerElement,
  buildRedirectLinkUrl: (input: {
    url: string
    displayedText: string
  }) => Promise<string> | string
): Promise<void> {
  let rewrittenRemoteLinks = 0

  for (const anchor of document.querySelectorAll("a")) {
    const href = anchor.getAttribute("href")

    if (href && isRemoteUrl(href)) {
      // Everything navigable to a remote authority — including scheme-relative
      // `//host/...` URLs, which the browser resolves to https — goes through
      // the interstitial.
      if (rewrittenRemoteLinks >= MAX_REWRITTEN_REMOTE_LINKS) {
        anchor.removeAttribute("href")
      } else {
        anchor.setAttribute(
          "href",
          await buildRedirectLinkUrl({
            url: absolutizeRemoteUrl(href),
            displayedText: displayedLinkLabel(anchor),
          })
        )
        rewrittenRemoteLinks += 1
      }
    } else if (href !== null && !isAllowedDirectLink(href)) {
      // Only the explicitly non-web mail and telephone schemes may navigate
      // directly. Relative references could re-enter this route, while other
      // external schemes such as ftp: would bypass the signed interstitial.
      // That includes an empty href (DOMPurify trims whitespace-only ones to
      // empty), which resolves to the body document itself.
      anchor.removeAttribute("href")
    }

    // Sandboxed frames cannot navigate the top-level page; links must open
    // as popups that escape the sandbox into a normal browsing context.
    anchor.setAttribute("target", "_blank")
    anchor.setAttribute("rel", "noopener noreferrer")
  }
}

/**
 * The link text shown on the confirmation page: the anchor's textContent
 * plus its image alt text, which an image-only anchor renders while remote
 * images are blocked. textContent includes CSS-hidden text, so this is not
 * the label the browser displays, and nothing decides on it.
 */
function displayedLinkLabel(anchor: SanitizerElement): string {
  const parts = [anchor.textContent ?? ""]

  for (const image of anchor.querySelectorAll("img")) {
    parts.push(image.getAttribute("alt") ?? "")
  }

  return parts.filter((part) => part.trim().length > 0).join(" ")
}

const ELEMENT_NODE = 1
const TEXT_NODE = 3

/** The elements a document wraps its content in. */
const DOCUMENT_WRAPPERS = new Set(["HTML", "HEAD", "BODY"])

/**
 * Document metadata a browser never renders as content. Skipped while
 * unwrapping rather than left to DOMPurify: linkedom serializes the text of
 * <title> raw, so an escaped `&lt;/title&gt;` in it would turn into markup
 * once moved into the body.
 */
const DOCUMENT_METADATA = new Set([
  "BASE",
  "LINK",
  "META",
  "NOSCRIPT",
  "SCRIPT",
  "STYLE",
  "TEMPLATE",
  "TITLE",
])

/**
 * Real inbound email is almost always a complete HTML document. linkedom
 * parses a document nested inside the sanitizer's own <body> as a literal
 * <html> child (a spec parser would relocate the content instead), and
 * DOMPurify with KEEP_CONTENT: false then drops that disallowed element
 * together with the entire mail. Unwrap the document up front: keep the
 * content, and carry the body's own presentational attributes over on a
 * wrapper <div> so background/font declarations survive. The wrapper goes
 * through the same sanitization as everything else afterwards.
 *
 * linkedom does not create omitted <body> tags or move stray content into
 * the body, so a document without <body>, or with content before or after
 * it, leaves content outside any <body>. Collect it the way a spec parser
 * would place it: every node in document order, with the <html>, <head>
 * and <body> wrappers flattened and head metadata skipped.
 */
function extractDocumentBody(html: string): string {
  if (!/<(?:html|body)[\s>]/i.test(html)) {
    return html
  }

  const { document } = parseSanitizerHtml(html)
  const content: Array<SanitizerNode> = []
  let body: SanitizerContainerElement | undefined

  // An explicit stack rather than recursion: the input limit bounds
  // characters, not depth, so nested wrappers must not grow the call stack.
  // Children go on in reverse, so they come off in document order.
  const pending: Array<SanitizerNode> = []
  const pushChildren = (parent: SanitizerNode): void => {
    const children = parent.childNodes

    for (let index = children.length - 1; index >= 0; index -= 1) {
      pending.push(children[index] as SanitizerNode)
    }
  }

  pushChildren(document)

  for (let node = pending.pop(); node !== undefined; node = pending.pop()) {
    const name = node.nodeName.toUpperCase()

    if (node.nodeType === TEXT_NODE) {
      content.push(node)
    } else if (node.nodeType !== ELEMENT_NODE) {
      // Doctypes and comments render nothing.
    } else if (DOCUMENT_WRAPPERS.has(name)) {
      if (name === "BODY") {
        body ??= node as SanitizerContainerElement
      }

      pushChildren(node)
    } else if (!DOCUMENT_METADATA.has(name)) {
      content.push(node)
    }
  }

  const style = body?.getAttribute("style") ?? null
  const bgcolor = body?.getAttribute("bgcolor") ?? null
  // bgcolor first: it is a presentational hint, so the style attribute's
  // own declarations must win the last-declaration-wins tiebreak.
  const wrapperStyle = [
    ...(bgcolor === null ? [] : [`background-color: ${bgcolor}`]),
    ...(style === null ? [] : [style]),
  ].join("; ")

  const wrapper = document.createElement("div")

  for (const node of content) {
    wrapper.appendChild(node)
  }

  if (wrapperStyle === "") {
    return serializeContents(wrapper)
  }

  wrapper.setAttribute("style", wrapperStyle)

  const container = document.createElement("div")
  container.appendChild(wrapper)

  return serializeContents(container)
}

/**
 * Inline style properties allowed to survive sanitization: the
 * presentational set real email uses, including the display/opacity/
 * visibility trio the hidden-preheader idiom relies on. Sender CSS only
 * reaches sender content inside the frame, and every external link is
 * confirmed with its real destination, so a misleading label cannot send
 * the reader anywhere unannounced.
 *
 * Internal: read by the test suite's invariant check, never re-exported
 * from the package entry point.
 */
export const ALLOWED_STYLE_PROPERTIES = new Set([
  "background",
  "background-color",
  "border",
  "border-bottom",
  "border-bottom-color",
  "border-bottom-style",
  "border-bottom-width",
  "border-collapse",
  "border-color",
  "border-left",
  "border-left-color",
  "border-left-style",
  "border-left-width",
  "border-radius",
  "border-right",
  "border-right-color",
  "border-right-style",
  "border-right-width",
  "border-spacing",
  "border-style",
  "border-top",
  "border-top-color",
  "border-top-style",
  "border-top-width",
  "border-width",
  "box-shadow",
  "box-sizing",
  "caption-side",
  "color",
  "cursor",
  "direction",
  "display",
  "font",
  "font-family",
  "font-size",
  "font-style",
  "font-variant",
  "font-weight",
  "height",
  "letter-spacing",
  "line-height",
  "list-style",
  "list-style-position",
  "list-style-type",
  "margin",
  "margin-bottom",
  "margin-left",
  "margin-right",
  "margin-top",
  "max-height",
  "max-width",
  "min-height",
  "min-width",
  "opacity",
  "overflow",
  "overflow-wrap",
  "padding",
  "padding-bottom",
  "padding-left",
  "padding-right",
  "padding-top",
  "table-layout",
  "text-align",
  "text-decoration",
  "text-decoration-color",
  "text-decoration-line",
  "text-decoration-style",
  "text-transform",
  "vertical-align",
  "visibility",
  "white-space",
  "width",
  "word-break",
  "word-wrap",
])

/**
 * Rejected anywhere in a declaration value. url()/image-set()/cross-fade()
 * paint sender-controlled pixels, and a remote background would bypass the
 * image proxy. Comments and backslash escapes could smuggle those functions past
 * this check (a comment split inside `url(` or a `\75rl(...)` identifier
 * escape), so they are rejected outright. The frame CSP's img-src (self
 * only, no data:) backstops whatever CSS image syntax this misses.
 */
const FORBIDDEN_STYLE_VALUE =
  /url\s*\(|image-set|cross-fade|expression|\/\*|[\\<>]/i

/**
 * Removed from a value before it is tested against FORBIDDEN_STYLE_VALUE, so
 * a function name split by a tab, newline, form feed or other control
 * (`ur<TAB>l(`) is still caught. The browser's tokenizer already rejects
 * such a split name; this keeps the filter from depending on that. Only
 * the test sees the stripped value. The space is kept, since removing it
 * could join ordinary words into a false match.
 */
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching controls is the point
const STYLE_VALUE_CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/g

/**
 * Filters one style attribute down to the allowlisted declarations, or
 * `null` when nothing survives.
 */
function sanitizeStyleAttribute(css: string): string | null {
  const kept: Array<string> = []

  for (const declaration of css.split(";")) {
    const colon = declaration.indexOf(":")

    if (colon === -1) {
      continue
    }

    const property = declaration.slice(0, colon).trim().toLowerCase()
    const value = declaration.slice(colon + 1).trim()

    if (
      value === "" ||
      !ALLOWED_STYLE_PROPERTIES.has(property) ||
      FORBIDDEN_STYLE_VALUE.test(
        value.replace(STYLE_VALUE_CONTROL_CHARACTERS, "")
      )
    ) {
      continue
    }

    kept.push(`${property}: ${value}`)
  }

  return kept.length > 0 ? kept.join("; ") : null
}

function filterInlineStyles(document: SanitizerContainerElement): void {
  for (const styled of document.querySelectorAll("[style]")) {
    const filtered = sanitizeStyleAttribute(styled.getAttribute("style") ?? "")

    if (filtered === null) {
      styled.removeAttribute("style")
    } else {
      styled.setAttribute("style", filtered)
    }
  }
}

function isAllowedDirectLink(href: string): boolean {
  return /^(?:mailto|tel):/i.test(stripUrlControlCharacters(href))
}

function absolutizeRemoteUrl(url: string): string {
  // Strip the same characters a browser's URL parser would, so the URL we
  // rewrite (and sign) is the one the browser would have navigated.
  const trimmed = stripUrlControlCharacters(url)

  if (trimmed.startsWith("//")) {
    return `https:${trimmed}`
  }

  // Slashless `http:host/path` is still an absolute remote URL to a spec
  // URL parser; normalize to the canonical `http://host/path` form so
  // policy checks and signatures see what the browser would fetch.
  if (/^https?:(?!\/\/)/i.test(trimmed)) {
    try {
      return new URL(trimmed).href
    } catch {
      return trimmed
    }
  }

  return trimmed
}
