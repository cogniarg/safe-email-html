import { describe, expect, it } from "vitest"

import { isExecutableAttachment } from "../src/index.js"

describe("isExecutableAttachment", () => {
  it("flags executable MIME types", () => {
    expect(
      isExecutableAttachment({
        contentType: "application/x-msdownload",
        filename: "invoice.pdf",
      })
    ).toBe(true)
  })

  it("flags executable filename extensions even when mislabeled", () => {
    expect(
      isExecutableAttachment({
        contentType: "application/octet-stream",
        filename: "totally-a-document.EXE",
      })
    ).toBe(true)
    expect(
      isExecutableAttachment({
        contentType: "application/octet-stream; name=x",
        filename: "run.ps1",
      })
    ).toBe(true)
  })

  it("flags executables hiding behind trailing dots", () => {
    expect(
      isExecutableAttachment({
        contentType: "application/octet-stream",
        filename: "invoice.exe.",
      })
    ).toBe(true)
  })

  it("does not flag ordinary documents", () => {
    expect(
      isExecutableAttachment({
        contentType: "application/pdf",
        filename: "invoice.pdf",
      })
    ).toBe(false)
    expect(isExecutableAttachment({ contentType: null, filename: null })).toBe(
      false
    )
  })
})
