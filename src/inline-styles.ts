import type { SanitizerContainerElement } from "./sanitizer-dom.js"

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

export function filterInlineStyles(document: SanitizerContainerElement): void {
  for (const styled of document.querySelectorAll("[style]")) {
    const filtered = sanitizeStyleAttribute(styled.getAttribute("style") ?? "")

    if (filtered === null) {
      styled.removeAttribute("style")
    } else {
      styled.setAttribute("style", filtered)
    }
  }
}
