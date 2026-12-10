const EXECUTABLE_CONTENT_TYPES = new Set([
  "application/x-msdownload",
  "application/x-msdos-program",
  "application/x-msi",
  "application/x-bat",
  "application/x-sh",
  "application/x-shellscript",
  "application/x-executable",
  "application/x-elf",
  "application/x-mach-binary",
  "application/x-ms-shortcut",
  "application/x-apple-diskimage",
  "application/vnd.microsoft.portable-executable",
  "application/vnd.android.package-archive",
  "application/java-archive",
  "application/hta",
])

const EXECUTABLE_FILENAME_EXTENSIONS = new Set([
  "exe",
  "msi",
  "bat",
  "cmd",
  "com",
  "scr",
  "pif",
  "cpl",
  "hta",
  "jar",
  "js",
  "jse",
  "vbs",
  "vbe",
  "ws",
  "wsf",
  "wsh",
  "ps1",
  "psm1",
  "reg",
  "sh",
  "apk",
  "dmg",
  "app",
  "lnk",
])

/**
 * Flags attachments that need an explicit confirmation before download.
 * Checks both the stored MIME type and the filename extension because
 * senders routinely mislabel executables as octet-stream.
 */
export function isExecutableAttachment({
  contentType,
  filename,
}: {
  contentType: string | null
  filename: string | null
}): boolean {
  const normalizedType = contentType?.split(";")[0]?.trim().toLowerCase()

  if (normalizedType && EXECUTABLE_CONTENT_TYPES.has(normalizedType)) {
    return true
  }

  // Windows strips trailing dots/spaces when saving, so "invoice.exe." is
  // opened as "invoice.exe"; normalize the same way before extracting.
  const extension = filename
    ?.replace(/[. ]+$/, "")
    .split(".")
    .pop()
    ?.trim()
    .toLowerCase()

  return (
    extension !== undefined && EXECUTABLE_FILENAME_EXTENSIONS.has(extension)
  )
}
