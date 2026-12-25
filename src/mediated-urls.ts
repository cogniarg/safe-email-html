/**
 * Rewrites a sanitized document so every image and link that could reach the
 * network becomes a mediated URL: remote images are blanked or minted, `cid:`
 * images are minted, remote links are minted, and every other href is
 * dropped. The work per message is bounded, so attacker-controlled HTML
 * cannot turn one render into unbounded cryptographic work.
 */

import type { SanitizerDocument, SanitizerElement } from "./sanitizer-dom.js"
import { boundLinkText, parseUrl, remoteUrl } from "./url-policy.js"

/** Links past this many per message stay visible but inert. */
export const MAX_REWRITTEN_REMOTE_LINKS = 512

/**
 * Distinct remote images one opted-in render mints; each costs a MAC here
 * and an upstream fetch at the image route. Repeats of an image reuse its
 * URL, and images past the limit stay blank.
 */
export const MAX_PROXIED_REMOTE_IMAGES = 20

/**
 * Distinct `cid:` images one render mints. Repeats of a Content-ID reuse its
 * URL, and images past the limit stay blank.
 */
export const MAX_INLINE_IMAGES = 50

/** Mints the mediated URL for each kind of reference a body can make. */
export interface MediatedUrlMinter {
  link(target: string, linkText: string): Promise<string>
  remoteImage(target: string): Promise<string>
  inlineImage(contentId: string): Promise<string>
}

/**
 * Rewrites every image and link in the document in place, and returns
 * whether it referenced at least one remote image. Without a minter, images
 * stay blank and links inert. Remote images are minted only when
 * `remoteImages` is set; inline images carry their bytes with the message,
 * so loading them tells the sender nothing.
 */
export async function rewriteMediatedUrls(
  document: SanitizerDocument,
  minter: MediatedUrlMinter | null,
  { remoteImages }: { remoteImages: boolean }
): Promise<boolean> {
  const [hasRemoteImages] = await Promise.all([
    rewriteImages(document, minter, remoteImages),
    rewriteLinks(document, minter),
  ])

  return hasRemoteImages
}

async function rewriteImages(
  document: SanitizerDocument,
  minter: MediatedUrlMinter | null,
  remoteImages: boolean
): Promise<boolean> {
  let hasRemoteImages = false
  const inline = new BoundedMints(MAX_INLINE_IMAGES)
  const remote = new BoundedMints(MAX_PROXIED_REMOTE_IMAGES)
  const sources: Array<[SanitizerElement, Promise<string> | undefined]> = []

  for (const image of document.querySelectorAll("img")) {
    const source = image.getAttribute("src")

    if (source === null) {
      continue
    }

    const target = remoteUrl(source)

    if (target !== null) {
      hasRemoteImages = true
      image.setAttribute("data-original-src", target)
      sources.push([
        image,
        minter && remoteImages
          ? remote.mint(target, () => minter.remoteImage(target))
          : undefined,
      ])
    } else {
      // Every other src is blanked unless it names an inline image.
      // Schemeless srcs (including the empty string) resolve against the body
      // route itself, so a message could fan out authenticated same-origin
      // requests on every open. The frame CSP's img-src excludes data:, so
      // data: URIs could not load anyway.
      const contentId = inlineImageContentId(source)

      sources.push([
        image,
        minter && contentId !== null
          ? inline.mint(contentId, () => minter.inlineImage(contentId))
          : undefined,
      ])
    }
  }

  await Promise.all(
    sources.map(async ([image, url]) =>
      image.setAttribute("src", (await url) ?? "about:blank")
    )
  )

  return hasRemoteImages
}

/**
 * Mints each distinct key once, concurrently, up to a bound; keys past the
 * bound get no URL.
 */
class BoundedMints {
  readonly #urls = new Map<string, Promise<string>>()

  constructor(private readonly limit: number) {}

  mint(key: string, build: () => Promise<string>): Promise<string> | undefined {
    let url = this.#urls.get(key)

    if (url === undefined && this.#urls.size < this.limit) {
      url = build()
      this.#urls.set(key, url)
    }

    return url
  }
}

async function rewriteLinks(
  document: SanitizerDocument,
  minter: MediatedUrlMinter | null
): Promise<void> {
  const minted: Array<Promise<void>> = []

  for (const anchor of document.querySelectorAll("a")) {
    const href = anchor.getAttribute("href")
    const target = href === null ? null : remoteUrl(href)

    if (target !== null) {
      // Everything navigable to a remote authority, including scheme-relative
      // `//host/...` URLs, which the browser resolves to https, goes through
      // the link confirmation.
      if (minter === null || minted.length >= MAX_REWRITTEN_REMOTE_LINKS) {
        anchor.removeAttribute("href")
      } else {
        const linkText = boundLinkText(displayedLinkLabel(anchor))

        minted.push(
          minter
            .link(target, linkText)
            .then((url) => anchor.setAttribute("href", url))
        )
      }
    } else if (href !== null && !isAllowedDirectLink(href)) {
      // Only the explicitly non-web mail and telephone schemes may navigate
      // directly. Relative references could re-enter this route, while other
      // external schemes such as ftp: would bypass the link confirmation.
      // That includes an empty href (DOMPurify trims whitespace-only ones to
      // empty), which resolves to the body document itself.
      anchor.removeAttribute("href")
    }

    // Sandboxed frames cannot navigate the top-level page; links must open
    // as popups that escape the sandbox into a normal browsing context.
    anchor.setAttribute("target", "_blank")
    anchor.setAttribute("rel", "noopener noreferrer")
  }

  await Promise.all(minted)
}

/**
 * The Content-ID a `cid:` URL names (RFC 2392), or null for any other src.
 * The URL form percent-encodes the Content-ID and drops its angle brackets;
 * a sender that kept the brackets still names the same attachment.
 */
function inlineImageContentId(source: string): string | null {
  const url = parseUrl(source)

  if (url?.protocol !== "cid:" || url.href === "cid:") {
    return null
  }

  // A "%" that starts no escape is part of the Content-ID as written.
  let contentId = url.href
    .slice("cid:".length)
    .replace(/%(?![\da-f]{2})/gi, "%25")

  try {
    contentId = decodeURIComponent(contentId)
  } catch {
    // Escapes that aren't UTF-8 name no text: keep them.
  }

  return contentId.replace(/^<(.+)>$/s, "$1")
}

/**
 * The link text shown on the link confirmation: the anchor's textContent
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

function isAllowedDirectLink(href: string): boolean {
  const protocol = parseUrl(href)?.protocol

  return protocol === "mailto:" || protocol === "tel:"
}
