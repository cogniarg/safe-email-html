/**
 * Parser-differential check for sanitized output (see docs/threat-model.md).
 *
 * The sanitizer parses with linkedom, but a browser reads its output with a
 * spec HTML parser. This re-parses each output with parse5, the way the
 * frame document is parsed, checks the allowlist invariants on that tree,
 * and parses parse5's own serialization again: a tree that changes between
 * the two parses is the mutation-XSS shape the threat model warns about.
 */
import { isDeepStrictEqual } from "node:util"
import {
  type DefaultTreeAdapterTypes,
  parse,
  html as parse5Html,
  serialize,
} from "parse5"

import type { SafeEmail } from "../src/index.js"
import { ALLOWED_STYLE_PROPERTIES } from "../src/inline-styles.js"
import { ALLOWED_ATTR, ALLOWED_TAGS } from "../src/sanitize.js"

type Node = DefaultTreeAdapterTypes.Node
type Element = DefaultTreeAdapterTypes.Element

/** Where an integrator serves the frame document; relative URLs resolve here. */
const FRAME_URL = new URL("https://app.example/messages/msg/body")

/** Elements the document parse creates around the body, never the sender. */
const DOCUMENT_ELEMENTS = new Set(["html", "head", "body"])

/** Attributes the rewrite pass adds after the allowlist ran. */
const REWRITE_ATTRIBUTES = new Map<string, (value: string) => boolean>([
  ["a target", (value) => value === "_blank"],
  ["a rel", (value) => value === "noopener noreferrer"],
  ["img data-original-src", () => true],
])

/** The frame is sandboxed without scripts, so `<noscript>` parses as markup. */
const FRAME_PARSE = { scriptingEnabled: false }

/** The schemes the sanitizer lets navigate without the link confirmation. */
const DIRECT_LINK_PROTOCOLS = new Set(["mailto:", "tel:"])

/** The default route of each mediated URL kind. */
const LINK_PATH = "/api/redirect"
const IMAGE_PATH = "/api/img-proxy"
const INLINE_IMAGE_PATH = "/api/inline-image"

/**
 * Renders a body through an instance with the default paths, every link and
 * image minted, and checks the output.
 */
export async function renderChecked(
  safeEmail: SafeEmail,
  html: string,
  input: { messageId: string; reader: string; remoteImages: boolean }
) {
  const result = await safeEmail.render({ html, ...input })

  checkSanitizedHtml(result.html, input.remoteImages)

  return result
}

/**
 * Throws unless `sanitized` (a `render` output) keeps every
 * allowlist invariant under a spec parse, and parses to the same tree again.
 */
export function checkSanitizedHtml(
  sanitized: string,
  remoteImages: boolean
): void {
  const { first, reserialized, second } = parseTwice(sanitized)
  const violations = treeViolations(first, remoteImages)

  if (!isDeepStrictEqual(snapshot(first), snapshot(second))) {
    violations.push(`the tree changes when reparsed: ${reserialized}`)
  }

  if (violations.length > 0) {
    throw new Error(
      `Sanitized output breaks an invariant:\n- ${violations.join("\n- ")}\nOutput: ${sanitized}`
    )
  }
}

/** The document an integrator serves in the frame, without its `<meta charset>`. */
export function frameDocument(sanitized: string): string {
  return `<!DOCTYPE html>${sanitized}`
}

/** The frame document's tree, and the tree its own serialization parses to. */
function parseTwice(sanitized: string) {
  const first = parse(frameDocument(sanitized), FRAME_PARSE)
  const reserialized = serialize(first)

  return { first, reserialized, second: parse(reserialized, FRAME_PARSE) }
}

/**
 * The allowlist invariants `sanitized` breaks in either parse. Unlike
 * `checkSanitizedHtml` it accepts a tree that changes between the two:
 * misnested but allowlisted markup does that and is harmless.
 */
export function outputViolations(
  sanitized: string,
  remoteImages: boolean
): Array<string> {
  const { first, second } = parseTwice(sanitized)

  return [first, second].flatMap((root) => treeViolations(root, remoteImages))
}

/** The allowlist invariants broken under `root`, a tree in parse5's shape. */
export function treeViolations(
  root: Node,
  remoteImages: boolean
): Array<string> {
  return [...descendants(root)].flatMap((node) =>
    nodeViolations(node, remoteImages)
  )
}

function nodeViolations(node: Node, remoteImages: boolean): Array<string> {
  if (!("tagName" in node)) {
    return node.nodeName === "#text" || node.nodeName === "#documentType"
      ? []
      : [`${node.nodeName} is not allowlisted`]
  }

  const tag = node.tagName
  const violations: Array<string> = []

  if (node.namespaceURI !== parse5Html.NS.HTML) {
    violations.push(`<${tag}> is in the ${node.namespaceURI} namespace`)
  }

  if (DOCUMENT_ELEMENTS.has(tag)) {
    for (const { name } of node.attrs) {
      violations.push(`<${tag} ${name}> reaches the document element`)
    }

    return violations
  }

  if (!ALLOWED_TAGS.includes(tag)) {
    violations.push(`<${tag}> is not allowlisted`)
  }

  for (const { name, value } of node.attrs) {
    violations.push(...attributeViolations(node, name, value, remoteImages))
  }

  return violations
}

function attributeViolations(
  { tagName: tag }: Element,
  name: string,
  value: string,
  remoteImages: boolean
): Array<string> {
  const isExpectedRewrite = REWRITE_ATTRIBUTES.get(`${tag} ${name}`)

  if (/^on/i.test(name)) {
    return [`<${tag} ${name}> is an event handler`]
  }

  if (isExpectedRewrite) {
    return isExpectedRewrite(value)
      ? []
      : [`<${tag} ${name}="${value}"> is unexpected`]
  }

  // DOMPurify cannot remove `is` from an element, so it empties it.
  if (name === "is" && value === "") {
    return []
  }

  if (!ALLOWED_ATTR.includes(name)) {
    return [`<${tag} ${name}> is not allowlisted`]
  }

  // Only `<a>` navigates and only `<img>` loads among the allowlisted
  // elements; on any other, `href` and `src` do nothing.
  if (tag === "a" && name === "href" && !isMintedOrDirectLink(value)) {
    return [`<${tag} href="${value}"> is not a minted link`]
  }

  if (
    tag === "img" &&
    name === "src" &&
    !isAllowedImageSource(value, remoteImages)
  ) {
    return [
      `<${tag} src="${value}"> is not allowed when remote images are ${remoteImages ? "on" : "off"}`,
    ]
  }

  // Read from the parsed value, so nothing the parser decodes can hide it.
  if (
    name === "style" &&
    /(?:url|image-set|cross-fade|expression)\s*\(/i.test(value)
  ) {
    return [`<${tag} style="${value}"> calls a forbidden CSS function`]
  }

  if (name === "style") {
    // ponytail: splits on ";" like the sanitizer does, so it cannot catch a
    // CSS-parser differential; swap in a CSS tokenizer if one is suspected.
    return value
      .split(";")
      .flatMap((declaration) => {
        const colon = declaration.indexOf(":")

        // A declaration without a colon is invalid CSS and ignored.
        return colon === -1
          ? []
          : [declaration.slice(0, colon).trim().toLowerCase()]
      })
      .filter(
        (property) => property !== "" && !ALLOWED_STYLE_PROPERTIES.has(property)
      )
      .map((property) => `<${tag} style> sets ${property}`)
  }

  return []
}

function isMintedOrDirectLink(href: string): boolean {
  const url = resolveInFrame(href)

  return (
    (url !== null && DIRECT_LINK_PROTOCOLS.has(url.protocol)) ||
    isMintedRoute(url, LINK_PATH)
  )
}

function isAllowedImageSource(src: string, remoteImages: boolean): boolean {
  const url = resolveInFrame(src)

  return (
    src === "about:blank" ||
    isMintedRoute(url, INLINE_IMAGE_PATH) ||
    (remoteImages && isMintedRoute(url, IMAGE_PATH))
  )
}

function isMintedRoute(url: URL | null, path: string): boolean {
  return (
    url !== null &&
    url.origin === FRAME_URL.origin &&
    url.pathname === path &&
    Boolean(url.searchParams.get("t"))
  )
}

/** Resolves a URL the way the browser does inside the frame document. */
function resolveInFrame(value: string): URL | null {
  try {
    return new URL(value, FRAME_URL)
  } catch {
    return null
  }
}

function* descendants(node: Node): Generator<Node> {
  for (const child of "childNodes" in node ? node.childNodes : []) {
    yield child
    yield* descendants(child)
  }
}

/** A plain-data copy of a parse5 tree, comparable with deep equality. */
function snapshot(node: Node): unknown {
  return [
    node.nodeName,
    "namespaceURI" in node ? node.namespaceURI : null,
    "attrs" in node ? node.attrs.map(({ name, value }) => [name, value]) : [],
    "value" in node ? node.value : "data" in node ? node.data : null,
    "childNodes" in node ? node.childNodes.map(snapshot) : [],
  ]
}
