import { strFromU8, unzipSync } from 'fflate';
import { FileSearch, Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import type { ScanFinding } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';
import { buildSampleDocxFile, buildSamplePdfFile } from '../../utils/binarySamples';
import { formatBytes } from '../../utils/crypto';

interface MetadataProperty {
  key: string;
  value: string;
  sensitive: boolean;
}

interface ParsedFileMetadata {
  fileName: string;
  fileType: string;
  fileSize: number;
  properties: MetadataProperty[];
  archiveEntries?: Array<{ name: string; bytes: number }>;
}

function extractXmlTag(xml: string, tagName: string): string | null {
  const re = new RegExp(`<(?:[a-zA-Z0-9_-]+:)?${tagName}[^>]*>([\\s\\S]*?)<\\/(?:[a-zA-Z0-9_-]+:)?${tagName}>`, 'i');
  const m = xml.match(re);
  return m ? m[1].trim() : null;
}

function parsePdfMetadata(bytes: Uint8Array): MetadataProperty[] {
  const text = new TextDecoder('latin1').decode(bytes);
  const props: MetadataProperty[] = [];
  const pdfKeys = ['Title', 'Author', 'Subject', 'Creator', 'Producer', 'CreationDate', 'ModDate', 'Keywords'];
  for (const key of pdfKeys) {
    const parenRe = new RegExp(`/${key}\\s*\\(([^)]*)\\)`);
    const match = text.match(parenRe);
    if (match?.[1]) {
      props.push({
        key,
        value: match[1].trim(),
        sensitive: key === 'Author' || key === 'Creator' || key === 'Producer',
      });
    }
  }
  const xmpTags = ['CreatorTool', 'creator', 'Producer', 'CreateDate', 'ModifyDate'];
  for (const tag of xmpTags) {
    const val = extractXmlTag(text, tag);
    if (val && !props.some((p) => p.value === val)) {
      props.push({ key: `XMP:${tag}`, value: val, sensitive: /creator/i.test(tag) });
    }
  }
  return props;
}

export function FileMetadataViewer() {
  const mod = MODULE_MAP['05'];
  const [parsed, setParsed] = useState<ParsedFileMetadata | null>(null);
  const [error, setError] = useState<string | null>(null);

  const inspectFile = async (file: File) => {
    setError(null);
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const lowerName = file.name.toLowerCase();
      let properties: MetadataProperty[] = [];
      let archiveEntries: Array<{ name: string; bytes: number }> | undefined;
      let fileType = file.type || 'Binary Document';

      if (lowerName.endsWith('.pdf') || (bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44)) {
        fileType = 'PDF Document';
        properties = parsePdfMetadata(bytes);
      } else if (
        lowerName.endsWith('.docx') ||
        lowerName.endsWith('.xlsx') ||
        lowerName.endsWith('.zip') ||
        (bytes[0] === 0x50 && bytes[1] === 0x4b)
      ) {
        fileType = lowerName.endsWith('.docx')
          ? 'Word OOXML (.docx)'
          : lowerName.endsWith('.xlsx')
            ? 'Excel OOXML (.xlsx)'
            : 'ZIP Archive';
        const entries = unzipSync(bytes);
        const names = Object.keys(entries);
        archiveEntries = names.map((name) => ({ name, bytes: entries[name].length }));

        if (entries['docProps/core.xml']) {
          const core = strFromU8(entries['docProps/core.xml']);
          const coreTags: Array<[string, string, boolean]> = [
            ['Title', 'title', false],
            ['Subject', 'subject', false],
            ['Author (dc:creator)', 'creator', true],
            ['Last Modified By', 'lastModifiedBy', true],
            ['Revision', 'revision', false],
            ['Keywords', 'keywords', false],
            ['Created', 'created', false],
            ['Modified', 'modified', false],
          ];
          for (const [label, tag, sensitive] of coreTags) {
            const v = extractXmlTag(core, tag);
            if (v) properties.push({ key: label, value: v, sensitive });
          }
        }
        if (entries['docProps/app.xml']) {
          const app = strFromU8(entries['docProps/app.xml']);
          const appTags: Array<[string, string, boolean]> = [
            ['Application', 'Application', true],
            ['Company', 'Company', true],
            ['Pages', 'Pages', false],
            ['Words', 'Words', false],
            ['Total Editing Time (min)', 'TotalTime', false],
          ];
          for (const [label, tag, sensitive] of appTags) {
            const v = extractXmlTag(app, tag);
            if (v) properties.push({ key: label, value: v, sensitive });
          }
        }
        properties.push({ key: 'Archive Member Count', value: String(names.length), sensitive: false });
      } else {
        throw new Error('Unsupported format. Please upload PDF, DOCX, XLSX, or ZIP.');
      }

      const sensitiveCount = properties.filter((p) => p.sensitive).length;
      const findings: ScanFinding[] =
        sensitiveCount > 0
          ? [
              {
                id: `meta-leak-${file.name}`,
                title: `Identity / Tooling Metadata Exposed in ${file.name}`,
                severity: 'medium',
                detail: `Found ${sensitiveCount} sensitive metadata tag(s) (${properties
                  .filter((p) => p.sensitive)
                  .map((p) => `${p.key}=${p.value}`)
                  .join(', ')}).`,
                remediation: 'Sanitize document properties before external distribution.',
              },
            ]
          : [];

      await recordToolExecution({
        toolId: mod.id,
        toolName: mod.title,
        category: mod.pillarLabel,
        severity: sensitiveCount > 0 ? 'medium' : 'info',
        summary: `Inspected ${file.name} (${fileType}): extracted ${properties.length} metadata fields (${sensitiveCount} identity/software leaks).`,
        metrics: {
          fileName: file.name,
          fileSize: file.size,
          propertiesExtracted: properties.length,
          sensitiveFields: sensitiveCount,
        },
        findings,
      });

      setParsed({
        fileName: file.name,
        fileType,
        fileSize: file.size,
        properties,
        archiveEntries,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to parse document metadata.');
    }
  };

  const handleUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void inspectFile(file);
    e.target.value = '';
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => void inspectFile(buildSampleDocxFile())}
      extraActions={
        <button
          type="button"
          onClick={() => void inspectFile(buildSamplePdfFile())}
          className="px-3 py-2 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer"
        >
          Load Sample PDF
        </button>
      }
      inputPanel={
        <div className="space-y-3">
          <label className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-borderc bg-canvas/50 hover:border-sky-500/50 p-6 cursor-pointer transition-colors">
            <Upload className="w-7 h-7 text-sky-600 dark:text-sky-400 mb-2" />
            <span className="text-sm font-medium text-txtprimary">
              Upload PDF, DOCX, XLSX, or ZIP to inspect hidden metadata
            </span>
            <span className="text-xs text-txtsecondary mt-1">
              Client-side extraction of PDF Info/XMP &amp; OOXML docProps/core.xml + app.xml
            </span>
            <input
              type="file"
              accept=".pdf,.docx,.xlsx,.zip"
              className="hidden"
              onChange={handleUpload}
            />
          </label>
          {error && <p className="text-xs text-red-500 font-mono">{error}</p>}
        </div>
      }
      resultsPanel={
        parsed ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 p-3.5 rounded-xl bg-canvas/60 border border-borderc">
              <div className="flex items-center gap-2.5">
                <FileSearch className="w-4 h-4 text-sky-500" />
                <span className="font-mono text-sm font-semibold text-txtprimary">{parsed.fileName}</span>
                <span className="text-xs text-txtsecondary">
                  {parsed.fileType} · {formatBytes(parsed.fileSize)}
                </span>
              </div>
              <SeverityBadge
                severity={parsed.properties.some((p) => p.sensitive) ? 'medium' : 'info'}
                label={
                  parsed.properties.some((p) => p.sensitive)
                    ? 'Identity Metadata Present'
                    : 'Minimal Metadata'
                }
              />
            </div>

            {parsed.properties.length > 0 ? (
              <div className="overflow-x-auto rounded-xl border border-borderc">
                <table className="w-full text-left text-xs">
                  <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                    <tr>
                      <th className="px-3 py-2">Property</th>
                      <th className="px-3 py-2">Extracted Value</th>
                      <th className="px-3 py-2">Exposure</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-borderc">
                    {parsed.properties.map((p) => (
                      <tr key={`${p.key}-${p.value}`}>
                        <td className="px-3 py-2 font-mono font-medium text-txtprimary whitespace-nowrap">
                          {p.key}
                        </td>
                        <td className="px-3 py-2 font-mono text-txtsecondary break-all">{p.value}</td>
                        <td className="px-3 py-2">
                          <SeverityBadge
                            severity={p.sensitive ? 'medium' : 'info'}
                            label={p.sensitive ? 'PII / Tool Leak' : 'Standard'}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-xs text-txtsecondary">No embedded Info/docProps properties found.</p>
            )}

            {parsed.archiveEntries && (
              <div className="space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                  Archive Contents ({parsed.archiveEntries.length} entries)
                </h4>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                  {parsed.archiveEntries.map((ent) => (
                    <div
                      key={ent.name}
                      className="px-3 py-2 rounded-lg border border-borderc bg-canvas/50 flex items-center justify-between text-xs font-mono"
                    >
                      <span className="truncate text-txtprimary">{ent.name}</span>
                      <span className="text-txtsecondary ml-2 shrink-0">{formatBytes(ent.bytes)}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Upload a document or click <strong>Load Sample Data</strong> to inspect embedded author, software, and timestamp metadata.
          </p>
        )
      }
    />
  );
}
