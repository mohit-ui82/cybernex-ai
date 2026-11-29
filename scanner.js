
/* ==================================
   CYBERNEX AI
   Advanced File Scanner v1.1
   ================================== */

window.CyberNexScanner = {

  version: "1.1",

  riskyExtensions: [
    ".exe",
    ".bat",
    ".cmd",
    ".scr",
    ".vbs",
    ".ps1",
    ".msi",
    ".com",
    ".js",
    ".jar"
  ],

  async analyzeFile(file) {

    if (!file) {
      throw new Error("No file selected");
    }

    // Basic file information
    const name = file.name;
    const size = file.size;
    const extension = name.includes(".")
      ? "." + name.split(".").pop().toLowerCase()
      : "";

    // SHA-256 calculation
    const buffer = await file.arrayBuffer();

    const hashBuffer = await crypto.subtle.digest(
      "SHA-256",
      buffer
    );

    const hash = Array.from(
      new Uint8Array(hashBuffer)
    ).map(byte =>
      byte.toString(16).padStart(2, "0")
    ).join("");

    // File risk indicators
    const warnings = [];

    if (this.riskyExtensions.includes(extension)) {
      warnings.push("Potentially executable file extension");
    }

    if (size === 0) {
      warnings.push("Empty file");
    }

    if (size > 100 * 1024 * 1024) {
      warnings.push("Large file - review carefully");
    }

    // Double extension check
    const doubleExtension =
      /\.(pdf|jpg|jpeg|png|doc|docx)\.(exe|scr|bat|cmd|js|vbs)$/i;

    if (doubleExtension.test(name)) {
      warnings.push("Suspicious double file extension");
    }

    // Risk classification
    let risk = "LOW";

    if (warnings.length >= 2) {
      risk = "HIGH";
    } else if (warnings.length === 1) {
      risk = "REVIEW";
    }

    return {
      scanner: "CYBERNEX AI",
      version: this.version,
      fileName: name,
      fileSize: size,
      fileType: file.type || "Unknown",
      extension: extension || "None",
      sha256: hash,
      risk: risk,
      warnings: warnings,
      analyzedAt: new Date().toISOString(),
      verdict:
        "Heuristic analysis only. Malware status is unverified."
    };
  }
};

// Safe report formatter
window.CyberNexScanner.formatReport = function(data) {

  return [
    "CYBERNEX AI SECURITY REPORT",
    "---------------------------",
    "File: " + data.fileName,
    "Size: " + data.fileSize + " bytes",
    "Type: " + data.fileType,
    "Extension: " + data.extension,
    "SHA-256: " + data.sha256,
    "Risk Indicator: " + data.risk,
    "Warnings: " +
      (data.warnings.join(", ") || "None"),
    "Time: " + data.analyzedAt,
    "",
    data.verdict
  ].join("\n");
};

console.log("CYBERNEX AI Scanner v1.1 Loaded");
