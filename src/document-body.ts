import {
  parseSanitizerHtml,
  type SanitizerContainerElement,
  type SanitizerNode,
  serializeContents,
} from "./sanitizer-dom.js"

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
export function extractDocumentBody(html: string): string {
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
