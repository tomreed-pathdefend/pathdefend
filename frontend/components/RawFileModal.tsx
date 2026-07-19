"use client";
import { Download, FileText, X } from "lucide-react";

// RFC-4180 CSV parser (handles quoted fields with embedded commas)
function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  const lines = text.split("\n");
  for (const line of lines) {
    const trimmed = line.trimEnd();
    if (!trimmed) continue;
    const cells: string[] = [];
    let i = 0;
    while (i <= trimmed.length) {
      if (trimmed[i] === '"') {
        i++;
        let cell = "";
        while (i < trimmed.length) {
          if (trimmed[i] === '"' && trimmed[i + 1] === '"') {
            cell += '"';
            i += 2;
          } else if (trimmed[i] === '"') {
            i++;
            break;
          } else {
            cell += trimmed[i++];
          }
        }
        cells.push(cell);
        if (trimmed[i] === ",") i++;
      } else {
        const end = trimmed.indexOf(",", i);
        if (end === -1) {
          cells.push(trimmed.slice(i));
          break;
        }
        cells.push(trimmed.slice(i, end));
        i = end + 1;
      }
    }
    rows.push(cells);
  }
  return rows;
}

function isCsv(filename: string): boolean {
  return filename.toLowerCase().endsWith(".csv");
}

interface Props {
  content: string;
  filename: string;
  parser?: string;
  onClose: () => void;
}

export default function RawFileModal({ content, filename, parser, onClose }: Props) {
  const isTable = isCsv(filename);
  const rows = isTable ? parseCsv(content) : [];
  const headers = rows[0] ?? [];
  const dataRows = rows.slice(1);

  return (
    <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div
        className="border border-gray-200 dark:border-gray-800 rounded-xl flex flex-col w-full max-w-6xl max-h-[90vh]"
        style={{ background: "var(--surface)" }}
      >
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-gray-200 dark:border-gray-800 flex-shrink-0">
          <div className="flex items-center gap-2">
            <FileText size={15} className="text-gray-500" />
            <span className="font-semibold text-gray-900 dark:text-white text-sm">{filename}</span>
            {parser && (
              <span className="text-xs text-gray-500 dark:text-gray-600">· {parser}</span>
            )}
            {isTable && rows.length > 0 && (
              <span className="text-xs text-gray-500 dark:text-gray-600">
                · {dataRows.length} row{dataRows.length !== 1 ? "s" : ""}, {headers.length} columns
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            <a
              href={`data:text/plain;charset=utf-8,${encodeURIComponent(content)}`}
              download={filename}
              className="flex items-center gap-1.5 text-xs text-blue-400 hover:text-blue-300 transition-colors px-2 py-1 rounded border border-blue-600/30 bg-blue-600/10"
            >
              <Download size={12} /> Download
            </a>
            <button
              onClick={onClose}
              className="text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white transition-colors p-1"
            >
              <X size={16} />
            </button>
          </div>
        </div>

        {/* Content */}
        {isTable && rows.length > 0 ? (
          <div className="flex-1 overflow-auto">
            <table className="w-full text-xs border-collapse">
              <thead className="sticky top-0 z-10">
                <tr>
                  {headers.map((h, i) => (
                    <th
                      key={i}
                      className="px-3 py-2 text-left font-semibold text-gray-500 dark:text-gray-400 border-b border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-900 whitespace-nowrap"
                    >
                      {h || `Col ${i + 1}`}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
                {dataRows.map((row, ri) => (
                  <tr key={ri} className="hover:bg-gray-100/40 dark:hover:bg-gray-800/40 transition-colors">
                    {headers.map((_, ci) => (
                      <td
                        key={ci}
                        className="px-3 py-2 text-gray-700 dark:text-gray-300 max-w-xs truncate"
                        title={row[ci] ?? ""}
                      >
                        {row[ci] ?? ""}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <pre className="flex-1 overflow-auto p-5 text-xs text-gray-300 font-mono leading-relaxed whitespace-pre">
            {content}
          </pre>
        )}
      </div>
    </div>
  );
}
