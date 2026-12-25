/**
 * The linkedom document DOMPurify runs on: structural types for the nodes the
 * sanitizer touches, and the shims DOMPurify needs to work on linkedom.
 */
import { parseHTML } from "linkedom"

// Minimal structural types for the linkedom values the sanitizer touches.
// linkedom's published types resolve differently depending on whether the
// consuming tsconfig loads the DOM lib (server runtimes usually do not,
// browser builds do), so relying on them breaks one side or the other.
export interface SanitizerElement {
  getAttribute(name: string): string | null
  setAttribute(name: string, value: string): void
  removeAttribute(name: string): void
  querySelectorAll(selector: string): Iterable<SanitizerElement>
  textContent: string | null
}

export interface SanitizerNode {
  nodeType: number
  nodeName: string
  childNodes: ArrayLike<SanitizerNode>
}

export interface SanitizerContainerElement extends SanitizerNode {
  getAttribute(name: string): string | null
  setAttribute(name: string, value: string): void
  appendChild(node: SanitizerNode): unknown
  innerHTML: string
  outerHTML: string
}

export interface SanitizerDocument extends SanitizerNode {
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

export function parseSanitizerHtml(html: string): SanitizerRealm {
  return parseHTML(html) as unknown as SanitizerRealm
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
export function createSanitizerWindow(): SanitizerRealm["window"] {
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
    // document sanitizeBody passes, so refuse rather than guess.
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
