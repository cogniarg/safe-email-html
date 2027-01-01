# Changelog

## Unreleased (0.3.0)

This release replaces the whole interface (ADR-0001). Callers hold one
configured instance, and every mediated URL carries one opaque token, so no
caller signs, verifies or builds URLs any more.

- **`createSafeEmail(config)`** returns an instance with `render`,
  `openLink`, `openImage`, `hasRemoteImages` and `frameHeaders`. The
  config takes `secret` (required), `paths`, `images.grantWindowSeconds`,
  `images.blockedDomains` and `cspReportUri`.
- **`render({ html, messageId, reader, remoteImages? })`** replaces
  `sanitizeInboundHtml`. It returns the body fragment, as before, and mints
  every link, remote image and `cid:` image as `<path>?t=<token>`.
  `remoteImages` is now a boolean.
- **`openLink(url)`** and **`openImage(url, { now? })`** take the request
  URL and return a decision. They replace `verifyTargetSignature`,
  `evaluateRedirectTarget` and the per-caller context rules. Image tokens
  carry the reader and an expiry rounded to a window, so callers no longer
  build image grants, and `openImage` refuses hosts in
  `images.blockedDomains`.
- **`cid:` images are always minted** to `paths.inlineImage`. The
  `buildInlineImageUrl` hook, and its `null` for "leave blank", are gone;
  your route answers 404 for a Content-ID the message lacks.
- **Removed:** `sanitizeInboundHtml`, `createTargetSigner`, `signTarget`,
  `verifyTargetSignature`, `buildRedirectUrl`, `buildImgProxyUrl`,
  `boundDisplayedLinkText`, `evaluateRedirectTarget`,
  `buildMessageFrameCsp`, `buildMessageFrameCspReportOnly`,
  `parseDomainList`, `canonicalizeHost`, `hostMatchesDomain`,
  `hostMatchesAnyDomain`, `isRemoteUrl`, `stripUrlControlCharacters`, the
  `DEFAULT_*` paths and `MAX_*` limits, and their types. The unsigned default
  URLs are gone with them. `isExecutableAttachment` is unchanged.
- **Tokens use a new key derivation salt,** so URLs minted by 0.2.x stop
  opening after the upgrade. Rendered bodies already open in a browser need a
  reload.
- **Security: attribute names match in any case, and values are escaped in the
  output** (also fixed in 0.2.4). A name in capitals (`HREF`, `SRC`, `STYLE`)
  skipped link confirmation, image blocking and the style filter, and an entity
  encoded more than once could reach the browser as CSS the style filter never
  saw. Of two names that differ only in case, the first counts, as in a browser,
  even when it is then removed. Values in the output now escape `&`, `<` and
  `>`.

## 0.2.3

- **Images attached to the message can now render.** An `<img>` whose `src`
  is `cid:<Content-ID>` names an image sent inside the message. Every one
  was blanked, because only your app can map a Content-ID to a stored
  attachment. `sanitizeInboundHtml` now takes `buildInlineImageUrl`, which
  receives the Content-ID (percent-decoded, without angle brackets) and
  returns the URL of your route that serves it, or `null`. Without the hook
  these images stay blank, as before.
- Attached images load whether or not remote images are allowed, and they
  don't set `hasRemoteImages`: serving them makes no request to the sender.
- At most `MAX_INLINE_IMAGES` (50) distinct Content-IDs are resolved per
  render. Repeats reuse their URL and the rest stay blank.
- `TargetPurpose` gains `"inline-image"`, so a signature for an attached
  image can't be replayed against the image proxy or the redirect.

## 0.2.2

- **Mail inside HTML5 structural elements now renders.** `<section>`,
  `<article>`, `<header>`, `<footer>`, `<main>`, `<nav>` and `<aside>` were
  missing from the tag allowlist, so a body wrapped in one sanitized to
  nothing. They are allowed now, with the same attributes as every other tag.
- **Documents without `<body>` tags now render.** `<html><p>…</p></html>`
  sanitized to nothing, and content before or after the `<body>` element was
  dropped. The sanitizer now keeps all of a document's content in order, as a
  browser would, and still drops `<head>` metadata such as `<title>`,
  `<style>` and `<script>` with its text.
- CI now runs the built package on Deno and workerd as well as Node.js and
  Bun, so every runtime the README lists is tested.
- **The frame CSP now sandboxes the body itself.** `buildMessageFrameCsp()`
  adds `sandbox allow-popups allow-popups-to-escape-sandbox`, the flags the
  README already prescribes for the iframe, so the header you serve on the
  body route changes. Inside a correctly configured iframe nothing changes.
  Opened any other way, such as a top-level tab, the body now gets an opaque
  origin and the frame's restrictions instead of running on your origin.
  `buildMessageFrameCspReportOnly()` leaves the directive out, since browsers
  ignore `sandbox` in a report-only header; serve the enforced policy too.
- Links with an empty or whitespace-only `href`, which resolve to the body
  route itself, lose the `href` like other relative links.
- Inline style values are checked for `url(`, `image-set`, `cross-fade` and
  `expression` with control characters removed, so a name split by a tab,
  newline or form feed (`ur<TAB>l(`) is rejected. Browsers already treated
  such a value as inert.
- Deeply nested `<html>`, `<head>` or `<body>` wrappers no longer overflow
  the call stack. About 10,000 nested wrappers (60 KB, under the input limit)
  made the sanitizer throw; it now unwraps them without recursion.

Breaking changes:

- Requires Node.js 22 or later (`engines.node` is `>=22`). Node.js 20 reached
  end of life in April 2026 and is no longer tested.

## 0.2.1

No code changes from 0.2.0. First release published from CI:

- Published through npm trusted publishing (OIDC) with a provenance
  attestation, so you can check the tarball was built from this repository
  (`npm audit signatures`).
- Releases are staged and go live only after a maintainer approves them with
  2FA, so a pushed tag alone can't publish.

## 0.2.0

Security release. Brings the library in line with Cogniar's email workspace,
which fixed these after 0.1.x was extracted. Upgrade from 0.1.x.

- **Every external link is now confirmed.** In 0.1.x `evaluateRedirectTarget`
  returned `allow`, a direct redirect, unless the link text named a different
  host. Hidden text defeats that check: `bank.com<span
  style="display:none">.evil.example</span>` linking to
  `bank.com.evil.example` reads as `bank.com` and was let through. The label
  scan is gone, and every http(s) link gets a confirmation page.
- **Removes a quadratic host scan** over the sender-controlled link text that
  took about 7 seconds for a 64,000-character label.
- **Signs at most 20 distinct remote images per render**
  (`MAX_PROXIED_REMOTE_IMAGES`), reusing the URL for repeats.
- Images inside links load like any other once the reader opts in.
- Inline styles may use negative margins again. The documentation no longer
  claims sender CSS can't overlap a link; it can, which is why every link is
  confirmed.
- Documents how to authorize the image proxy from the signed URL (the
  sandboxed frame sends no session cookie) and how to harden it.

Breaking changes:

- `evaluateRedirectTarget(to: string)` takes the destination only and
  returns `{ kind: "confirm", destination }` or `{ kind: "refused", reason }`.
  The `allow` and `warn` kinds, `RedirectWarnReason` and `alwaysWarnDomains`
  are removed.
- `boundDisplayedLinkText(text)` drops its second argument and only
  truncates. Links signed by 0.1.x with a re-appended host no longer verify;
  re-rendering the body signs them again.
- `extractDisplayedHosts` is removed.

## 0.1.1

- Package metadata identifies contributors by GitHub profile instead of
  email address. No code changes.
- 0.1.0 was unpublished: its `package.json` listed a personal email address.

## 0.1.0

First public release, extracted from Cogniar's internal email workspace.

- `sanitizeInboundHtml`: DOMPurify allowlist on linkedom, full-document
  unwrapping, remote image blocking with an opt-in proxy mode, link rewriting
  through a redirect interstitial, and inline-style filtering by property
  allowlist.
- `createTargetSigner`, `signTarget`, `verifyTargetSignature`: HKDF-derived
  HMAC-SHA256 signatures that bind URLs to a message, a target and the
  displayed link text.
- `evaluateRedirectTarget`: label/destination mismatch detection and an
  always-warn domain list.
- `buildMessageFrameCsp`, `isExecutableAttachment` and the URL helpers the
  policy is built from.
- Endpoint paths and the CSP report URI are configurable.
