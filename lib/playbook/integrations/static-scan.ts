/*
 * Local static analysis of attachment bytes. Nothing is executed, rendered,
 * decompressed to disk, or sent anywhere. It identifies the true file type
 * from magic bytes and looks for structural indicators of risk. Finding
 * nothing is "no static indicators", never proof that a file is safe.
 */

export type StaticFinding = {
  id: string;
  severity: "LOW" | "MEDIUM" | "HIGH";
  detail: string;
};

export type StaticScanResult = {
  trueType: string;
  declaredExtension: string;
  declaredMime: string;
  typeMismatch: boolean;
  findings: StaticFinding[];
};

const EXECUTABLE_EXTENSIONS =
  /\.(exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|msi|dll|jar|lnk|cpl|reg|iso|img|vhd)$/i;

function startsWith(bytes: Buffer, signature: number[], offset = 0) {
  return signature.every((value, index) => bytes[offset + index] === value);
}

/** Lists entry names from ZIP local file headers without decompressing anything. */
export function zipEntryNames(bytes: Buffer, limit = 500) {
  const names: string[] = [];
  let encrypted = false;
  let offset = 0;
  while (names.length < limit) {
    const index = bytes.indexOf("PK\u0003\u0004", offset, "latin1");
    if (index < 0 || index + 30 > bytes.length) break;
    const flags = bytes.readUInt16LE(index + 6);
    if (flags & 0x1) encrypted = true;
    const nameLength = bytes.readUInt16LE(index + 26);
    const name = bytes
      .subarray(index + 30, index + 30 + nameLength)
      .toString("utf8");
    if (name) names.push(name);
    offset = index + 30 + nameLength;
  }
  return { names, encrypted };
}

function detectType(bytes: Buffer) {
  if (startsWith(bytes, [0x4d, 0x5a])) return "pe-executable";
  if (startsWith(bytes, [0x7f, 0x45, 0x4c, 0x46])) return "elf-executable";
  if (
    startsWith(bytes, [0xcf, 0xfa, 0xed, 0xfe]) ||
    startsWith(bytes, [0xfe, 0xed, 0xfa, 0xcf])
  )
    return "macho-executable";
  if (startsWith(bytes, [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]))
    return "windows-shortcut";
  if (startsWith(bytes, [0x25, 0x50, 0x44, 0x46])) return "pdf";
  if (startsWith(bytes, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]))
    return "ole-office";
  if (startsWith(bytes, [0x7b, 0x5c, 0x72, 0x74, 0x66])) return "rtf";
  if (startsWith(bytes, [0x50, 0x4b, 0x03, 0x04])) {
    const { names } = zipEntryNames(bytes, 200);
    if (names.some((name) => name.startsWith("word/"))) return "ooxml-word";
    if (names.some((name) => name.startsWith("xl/"))) return "ooxml-excel";
    if (names.some((name) => name.startsWith("ppt/")))
      return "ooxml-powerpoint";
    return "zip-archive";
  }
  if (startsWith(bytes, [0x52, 0x61, 0x72, 0x21])) return "rar-archive";
  if (startsWith(bytes, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]))
    return "7z-archive";
  if (startsWith(bytes, [0x1f, 0x8b])) return "gzip-archive";
  if (
    bytes.length > 0x8006 &&
    bytes.subarray(0x8001, 0x8006).toString("latin1") === "CD001"
  )
    return "iso-image";
  if (
    startsWith(bytes, [0x89, 0x50, 0x4e, 0x47]) ||
    startsWith(bytes, [0xff, 0xd8, 0xff]) ||
    startsWith(bytes, [0x47, 0x49, 0x46, 0x38])
  )
    return "image";
  const head = bytes.subarray(0, 4096).toString("latin1").toLowerCase();
  if (/<html|<!doctype html|<script|<form/.test(head)) return "html";
  if (/^#!|powershell|wscript|cscript|createobject\(/.test(head))
    return "script";
  return /[\x00-\x08\x0e-\x1f]/.test(head) ? "binary-unknown" : "text";
}

const EXPECTED_TYPES: Record<string, string[]> = {
  pdf: ["pdf"],
  doc: ["ole-office"],
  xls: ["ole-office"],
  ppt: ["ole-office"],
  docx: ["ooxml-word"],
  docm: ["ooxml-word"],
  xlsx: ["ooxml-excel"],
  xlsm: ["ooxml-excel"],
  pptx: ["ooxml-powerpoint"],
  zip: ["zip-archive", "ooxml-word", "ooxml-excel", "ooxml-powerpoint"],
  rtf: ["rtf"],
  png: ["image"],
  jpg: ["image"],
  jpeg: ["image"],
  gif: ["image"],
  html: ["html"],
  htm: ["html"],
  txt: ["text"],
  csv: ["text"],
};

export function staticScan(
  bytes: Buffer,
  fileName: string,
  declaredMime: string,
): StaticScanResult {
  const findings: StaticFinding[] = [];
  const add = (
    id: string,
    severity: StaticFinding["severity"],
    detail: string,
  ) => {
    if (!findings.some((item) => item.id === id))
      findings.push({ id, severity, detail });
  };
  const extension = fileName.toLowerCase().split(".").pop() ?? "";
  const trueType = detectType(bytes);
  const expected = EXPECTED_TYPES[extension];
  const typeMismatch = Boolean(expected && !expected.includes(trueType));
  if (typeMismatch)
    add(
      "type_mismatch",
      "HIGH",
      `Named .${extension} but the content is ${trueType}.`,
    );
  if (/executable|windows-shortcut/.test(trueType))
    add("executable_content", "HIGH", `The file content is a ${trueType}.`);
  if (trueType === "iso-image")
    add(
      "disk_image",
      "MEDIUM",
      "Disk images are a common way to bypass attachment controls.",
    );
  if (trueType === "script")
    add("script_content", "HIGH", "The file contains script code.");

  const text = bytes.subarray(0, 5 * 1024 * 1024).toString("latin1");
  if (trueType === "pdf") {
    if (/\/JavaScript|\/JS\b/.test(text))
      add("pdf_javascript", "HIGH", "The PDF contains JavaScript.");
    if (/\/OpenAction|\/AA\b/.test(text))
      add("pdf_auto_action", "MEDIUM", "The PDF runs an action when opened.");
    if (/\/Launch/.test(text))
      add("pdf_launch", "HIGH", "The PDF can launch external programs.");
    if (/\/EmbeddedFile/.test(text))
      add("pdf_embedded_file", "MEDIUM", "The PDF carries an embedded file.");
    const links = (text.match(/\/URI\s*\(/g) ?? []).length;
    if (links) add("pdf_links", "LOW", `The PDF contains ${links} link(s).`);
  }
  if (trueType === "ole-office" && /_VBA_PROJECT|VBA\b|Macros/.test(text))
    add(
      "office_macros",
      "HIGH",
      "The legacy Office document contains VBA macros.",
    );
  if (trueType === "rtf" && /\\objdata|\\object/.test(text))
    add("rtf_embedded_object", "HIGH", "The RTF document embeds an object.");
  if (trueType.startsWith("ooxml") || trueType === "zip-archive") {
    const { names, encrypted } = zipEntryNames(bytes);
    if (names.some((name) => /vbaProject\.bin$/i.test(name)))
      add(
        "office_macros",
        "HIGH",
        "The Office document contains a VBA project (macros).",
      );
    if (
      names.some(
        (name) => /\/embeddings\//i.test(name) || /oleObject/i.test(name),
      )
    )
      add("embedded_objects", "MEDIUM", "The document embeds OLE objects.");
    if (
      names.some((name) => /externalLink|attachedTemplate/i.test(name)) ||
      /attachedTemplate/.test(text)
    )
      add(
        "remote_template",
        "MEDIUM",
        "The document references an external template or link.",
      );
    const executables = names.filter((name) =>
      EXECUTABLE_EXTENSIONS.test(name),
    );
    if (executables.length)
      add(
        "archive_executable",
        "HIGH",
        `The archive contains executable files: ${executables.slice(0, 5).join(", ")}.`,
      );
    if (encrypted)
      add(
        "encrypted_archive",
        "MEDIUM",
        "The archive is password-protected, which hides its contents from scanners.",
      );
  }
  if (trueType === "html") {
    if (/<form[^>]*>[\s\S]*?type\s*=\s*["']?password/i.test(text))
      add(
        "html_credential_form",
        "HIGH",
        "The HTML attachment contains a password form.",
      );
    if (/<script/i.test(text))
      add("html_script", "MEDIUM", "The HTML attachment contains script.");
    if (/(atob|unescape|fromCharCode)\s*\(/i.test(text))
      add(
        "html_obfuscation",
        "MEDIUM",
        "The HTML attachment uses common obfuscation functions.",
      );
  }
  return {
    trueType,
    declaredExtension: extension,
    declaredMime,
    typeMismatch,
    findings,
  };
}
