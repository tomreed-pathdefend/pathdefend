import React from "react";

const CVE_RE = /(CVE-\d{4}-\d+)/g;

/**
 * Replaces CVE identifiers in a plain-text string with NVD hyperlinks.
 * Returns an array of strings/elements safe to render as React children.
 */
export function linkifyCVEs(
  text: string,
  className = "font-mono font-semibold text-blue-400 hover:text-blue-300 transition-colors underline-offset-2 hover:underline"
): React.ReactNode {
  const parts = text.split(CVE_RE);
  return parts.map((part, i) =>
    /^CVE-\d{4}-\d+$/.test(part) ? (
      <a
        key={i}
        href={`https://nvd.nist.gov/vuln/detail/${part}`}
        target="_blank"
        rel="noopener noreferrer"
        className={className}
      >
        {part}
      </a>
    ) : (
      part
    )
  );
}

/** NVD href for a single CVE ID */
export function nvdUrl(cve: string): string {
  return `https://nvd.nist.gov/vuln/detail/${cve}`;
}
