/**
 * The opaque `?t=` token every mediated URL carries: a payload naming the one
 * thing the URL may open, and a MAC over it. Routes hand the whole token back
 * and get the claims, so none can check one field and then act on another.
 *
 * Wire format: `base64url(JSON payload) "." base64url(HMAC-SHA256)`, with the
 * MAC over `"v1." + payload`. The payload is signed, not encrypted: it holds
 * nothing the reader cannot already see. The HMAC key comes from the secret
 * through HKDF, so every server instance derives the same key with no
 * storage, and the key never exposes the secret. Uses only Web Crypto.
 */

export type TokenClaims =
  | { kind: "link"; messageId: string; target: string; linkText: string }
  | {
      kind: "image"
      messageId: string
      target: string
      reader: string
      expiresAt: number
    }
  | {
      kind: "inline"
      messageId: string
      contentId: string
      reader: string
      expiresAt: number
    }

export interface TokenCodec {
  seal(claims: TokenClaims): Promise<string>
  /** The claims a token carries, or null for any token this codec did not seal. */
  open(token: string): Promise<TokenClaims | null>
}

const VERSION = "v1"
// A salt of its own, so a 0.2.x link signature can never pass as a token.
const HKDF_SALT = "safe-email-html/token/v1"

const encoder = new TextEncoder()
const decoder = new TextDecoder()

/** Derives the key on first use and keeps it, so building a codec is free. */
export function createTokenCodec(secret: string): TokenCodec {
  let key: Promise<CryptoKey> | undefined
  const macKey = () => {
    key ??= deriveKey(secret)
    return key
  }

  return {
    async seal(claims) {
      const payload = toBase64Url(encoder.encode(JSON.stringify(wire(claims))))
      const mac = await crypto.subtle.sign(
        "HMAC",
        await macKey(),
        encoder.encode(`${VERSION}.${payload}`)
      )

      return `${payload}.${toBase64Url(new Uint8Array(mac))}`
    },

    async open(token) {
      const [payload, mac, extra] = token.split(".")
      const macBytes = mac === undefined ? null : fromBase64Url(mac)

      if (!payload || macBytes === null || extra !== undefined) {
        return null
      }

      // crypto.subtle.verify compares in constant time.
      const valid = await crypto.subtle.verify(
        "HMAC",
        await macKey(),
        macBytes,
        encoder.encode(`${VERSION}.${payload}`)
      )
      const bytes = valid ? fromBase64Url(payload) : null

      return bytes === null ? null : claimsFrom(bytes)
    },
  }
}

/** Short keys keep mediated URLs short; the codec is their only reader. */
function wire(claims: TokenClaims): Record<string, string | number> {
  switch (claims.kind) {
    case "link":
      return {
        k: "link",
        m: claims.messageId,
        u: claims.target,
        x: claims.linkText,
      }
    case "image":
      return {
        k: "image",
        m: claims.messageId,
        u: claims.target,
        r: claims.reader,
        e: claims.expiresAt,
      }
    case "inline":
      return {
        k: "inline",
        m: claims.messageId,
        u: claims.contentId,
        r: claims.reader,
        e: claims.expiresAt,
      }
  }
}

function claimsFrom(bytes: Uint8Array): TokenClaims | null {
  let fields: Record<string, unknown>

  try {
    fields = JSON.parse(decoder.decode(bytes))
  } catch {
    return null
  }

  const { k, m, u, x, r, e } = fields

  if (typeof m !== "string" || typeof u !== "string") {
    return null
  }

  if (k === "link" && typeof x === "string") {
    return { kind: "link", messageId: m, target: u, linkText: x }
  }

  if (typeof r !== "string" || typeof e !== "number") {
    return null
  }

  if (k === "image") {
    return { kind: "image", messageId: m, target: u, reader: r, expiresAt: e }
  }

  return k === "inline"
    ? { kind: "inline", messageId: m, contentId: u, reader: r, expiresAt: e }
    : null
}

async function deriveKey(secret: string): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    "HKDF",
    false,
    ["deriveKey"]
  )

  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: encoder.encode(HKDF_SALT),
      info: encoder.encode("hmac-sha256"),
    },
    baseKey,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign", "verify"]
  )
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = ""

  for (const byte of bytes) {
    binary += String.fromCharCode(byte)
  }

  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "")
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[\w-]*$/.test(text)) {
    return null
  }

  try {
    const binary = atob(text.replaceAll("-", "+").replaceAll("_", "/"))

    return Uint8Array.from(binary, (char) => char.charCodeAt(0))
  } catch {
    return null
  }
}
