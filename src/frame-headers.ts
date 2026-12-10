/**
 * The headers to serve with a message body: what the frame document may
 * load and run (a strict CSP whose `sandbox` restates the iframe's flags, see
 * docs/adr/0002-fixed-sandbox-flags-in-the-frame-csp.md), plus nosniff and
 * no-referrer.
 */
export function frameHeaders({
  cspReportUri,
}: {
  cspReportUri?: string
}): Record<string, string> {
  return {
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": [
      ...messageFrameDirectives(),
      MESSAGE_FRAME_SANDBOX,
    ].join("; "),
    // CSP ignores `sandbox` in a report-only header, so it is left out there.
    ...(cspReportUri === undefined
      ? {}
      : {
          "content-security-policy-report-only": [
            ...messageFrameDirectives(),
            `report-uri ${cspReportUri}`,
          ].join("; "),
        }),
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
  }
}

const MESSAGE_FRAME_SANDBOX =
  "sandbox allow-popups allow-popups-to-escape-sandbox"

/**
 * The directives of the strict CSP for the sandboxed message body: no
 * scripts of any kind, no network access except same-origin images (the
 * image route), inline styles only. data: images are excluded on purpose: a
 * sender-supplied data: SVG can paint a trusted-looking link label that never
 * entered the link token, and no heuristic over the DOM can see what an image
 * renders. Excluding them fail-closes every current and future "paint a fake
 * label with CSS or images" vector at the platform layer.
 */
function messageFrameDirectives(): Array<string> {
  return [
    "default-src 'none'",
    "img-src 'self'",
    "style-src 'unsafe-inline'",
    "connect-src 'none'",
    "script-src 'none'",
    "form-action 'none'",
    "base-uri 'none'",
    "frame-ancestors 'self'",
  ]
}
