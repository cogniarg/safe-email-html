/**
 * The configured instance callers hold: it renders message bodies with every
 * mediated URL minted as an opaque token, and opens those tokens again when
 * the reader follows one. Configuration, paths, token kinds, the image grant's
 * expiry and the image host blocklist all stay behind it.
 */
import { frameHeaders } from "./frame-headers.js"
import {
  createTokenCodec,
  type TokenClaims,
  type TokenCodec,
} from "./mediated-url-token.js"
import type { MediatedUrlMinter } from "./mediated-urls.js"
import { type RenderedBody, sanitizeBody } from "./sanitize.js"
import {
  evaluateDestination,
  isBlockedHost,
  parseDomainList,
} from "./url-policy.js"

export type { RenderedBody }

export interface SafeEmailConfig {
  /** Keys every token. Required, and the same on every server instance. */
  secret: string
  /** Where your routes live. Each mediated URL is `<path>?t=<token>`. */
  paths?: {
    /** Serves the link confirmation. Default `/api/redirect`. */
    link?: string
    /** Fetches a remote image. Default `/api/img-proxy`. */
    image?: string
    /** Serves an image attached to the message. Default `/api/inline-image`. */
    inlineImage?: string
  }
  images?: {
    /**
     * Image grants expire between one and two windows after the render.
     * Rounding to a window keeps a message's image URLs identical across
     * renders in that window, so the browser cache serves reopens.
     * Default 900 (15 minutes).
     */
    grantWindowSeconds?: number
    /**
     * Hosts `openImage` refuses, with their subdomains: comma-separated (for
     * example an environment variable) or as entries.
     */
    blockedDomains?: string | Iterable<string>
  }
  /** Adds a report-only CSP that reports to this URI to `frameHeaders`. */
  cspReportUri?: string
}

export interface RenderInput {
  html: string
  messageId: string
  /**
   * Who the body is rendered for. Image grants name this reader alone, since
   * the sandboxed frame sends no session cookie with image requests: check
   * that this reader may read the message before serving an image.
   */
  reader: string
  /** Mint remote images instead of blanking them. Default false. */
  remoteImages?: boolean
}

/**
 * What a followed link may do. The token proves this instance minted the
 * link; check that the signed-in reader may read `messageId` before showing
 * the link confirmation.
 */
export type LinkDecision =
  | {
      kind: "confirm"
      messageId: string
      destination: URL
      /** The link's whole text, CSS-hidden parts included: show it as information. */
      linkText: string
    }
  | { kind: "refused"; reason: "invalid-token" | "unsafe-destination" }

/**
 * What an image request may load. Check that `reader` may read `messageId`
 * before fetching `target` or serving the attachment named `contentId`.
 */
export type ImageDecision =
  | { kind: "remote"; messageId: string; reader: string; target: URL }
  | { kind: "inline"; messageId: string; reader: string; contentId: string }
  | {
      kind: "refused"
      reason: "invalid-token" | "expired" | "blocked-host"
    }

const DEFAULT_PATHS = {
  link: "/api/redirect",
  image: "/api/img-proxy",
  inlineImage: "/api/inline-image",
}
const DEFAULT_GRANT_WINDOW_SECONDS = 15 * 60
// Any absolute base works: only the `t` parameter of a URL is read.
const URL_BASE = "https://safe-email-html.invalid"

/** Build one with {@link createSafeEmail}. */
export class SafeEmail {
  /** The headers to serve with the frame document that holds a body. */
  readonly frameHeaders: Readonly<Record<string, string>>
  readonly #tokens: TokenCodec
  readonly #paths: typeof DEFAULT_PATHS
  readonly #grantWindowMs: number
  readonly #blockedDomains: ReadonlySet<string>

  constructor(config: SafeEmailConfig) {
    if (!config.secret) {
      throw new TypeError("createSafeEmail needs a non-empty secret.")
    }

    this.#tokens = createTokenCodec(config.secret)
    this.#paths = {
      link: config.paths?.link ?? DEFAULT_PATHS.link,
      image: config.paths?.image ?? DEFAULT_PATHS.image,
      inlineImage: config.paths?.inlineImage ?? DEFAULT_PATHS.inlineImage,
    }
    const grantWindowSeconds =
      config.images?.grantWindowSeconds ?? DEFAULT_GRANT_WINDOW_SECONDS
    if (!(Number.isFinite(grantWindowSeconds) && grantWindowSeconds > 0)) {
      throw new TypeError(
        "createSafeEmail needs a positive, finite images.grantWindowSeconds."
      )
    }
    this.#grantWindowMs = grantWindowSeconds * 1000
    this.#blockedDomains = parseDomainList(config.images?.blockedDomains)
    this.frameHeaders = Object.freeze(
      frameHeaders({ cspReportUri: config.cspReportUri })
    )
  }

  /** Sanitizes a body and mints every link and image in it for `reader`. */
  render({
    html,
    messageId,
    reader,
    remoteImages = false,
  }: RenderInput): Promise<RenderedBody> {
    const expiresAt =
      (Math.floor(Date.now() / this.#grantWindowMs) + 2) * this.#grantWindowMs
    const mint = async (path: string, claims: TokenClaims) =>
      `${path}?t=${await this.#tokens.seal(claims)}`
    const minter: MediatedUrlMinter = {
      link: (target, linkText) =>
        mint(this.#paths.link, { kind: "link", messageId, target, linkText }),
      remoteImage: (target) =>
        mint(this.#paths.image, {
          kind: "image",
          messageId,
          target,
          reader,
          expiresAt,
        }),
      inlineImage: (contentId) =>
        mint(this.#paths.inlineImage, {
          kind: "inline",
          messageId,
          contentId,
          reader,
          expiresAt,
        }),
    }

    return sanitizeBody(html, minter, { remoteImages })
  }

  /**
   * Whether a body references remote images, without rendering it for
   * anyone. Runs the same sanitizer and mints nothing.
   */
  async hasRemoteImages(html: string): Promise<boolean> {
    return (await sanitizeBody(html, null, { remoteImages: false }))
      .hasRemoteImages
  }

  /** Opens the token of a followed link, given the request URL. */
  async openLink(url: string | URL): Promise<LinkDecision> {
    const claims = await this.#open(url)

    if (claims?.kind !== "link") {
      return { kind: "refused", reason: "invalid-token" }
    }

    const destination = evaluateDestination(claims.target)

    return destination === null
      ? { kind: "refused", reason: "unsafe-destination" }
      : {
          kind: "confirm",
          messageId: claims.messageId,
          destination,
          linkText: claims.linkText,
        }
  }

  /** Opens the token of an image request, given the request URL. */
  async openImage(
    url: string | URL,
    { now = Date.now() }: { now?: number } = {}
  ): Promise<ImageDecision> {
    const claims = await this.#open(url)

    if (claims === null || claims.kind === "link") {
      return { kind: "refused", reason: "invalid-token" }
    }

    if (claims.expiresAt <= now) {
      return { kind: "refused", reason: "expired" }
    }

    const { messageId, reader } = claims

    if (claims.kind === "inline") {
      return { kind: "inline", messageId, reader, contentId: claims.contentId }
    }

    const target = evaluateDestination(claims.target)

    if (target === null) {
      return { kind: "refused", reason: "invalid-token" }
    }

    return isBlockedHost(target.hostname, this.#blockedDomains)
      ? { kind: "refused", reason: "blocked-host" }
      : { kind: "remote", messageId, reader, target }
  }

  async #open(url: string | URL) {
    let token: string | null

    try {
      token = new URL(url, URL_BASE).searchParams.get("t")
    } catch {
      return null
    }

    return token === null ? null : this.#tokens.open(token)
  }
}

/** Builds an instance. Cheap and synchronous: the key is derived on first use. */
export function createSafeEmail(config: SafeEmailConfig): SafeEmail {
  return new SafeEmail(config)
}
