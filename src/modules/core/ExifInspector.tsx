import { Camera, MapPin, Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';
import { buildSampleExifJpeg } from '../../utils/binarySamples';
import { formatBytes } from '../../utils/crypto';

export interface ExifReport {
  fileName: string;
  fileSize: number;
  tags: Array<{ name: string; value: string; group: 'Camera' | 'Image' | 'GPS'; sensitive: boolean }>;
  gpsCoords: { lat: number; lon: number } | null;
  hasExif: boolean;
}

const IFD_TAG_NAMES: Record<number, string> = {
  0x010f: 'Make',
  0x0110: 'Model',
  0x0112: 'Orientation',
  0x0131: 'Software',
  0x0132: 'DateTime',
  0x829a: 'ExposureTime',
  0x829d: 'FNumber',
  0x8827: 'ISOSpeedRatings',
  0x9003: 'DateTimeOriginal',
  0x9004: 'DateTimeDigitized',
  0xa434: 'LensModel',
};

function readAscii(dv: DataView, offset: number, count: number): string {
  let out = '';
  for (let i = 0; i < count && offset + i < dv.byteLength; i++) {
    const ch = dv.getUint8(offset + i);
    if (ch === 0) break;
    out += String.fromCharCode(ch);
  }
  return out.trim();
}

export function parseBinaryExif(bytes: Uint8Array, fileName: string): ExifReport {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let tiffStart = -1;

  // Check JPEG SOI 0xFFD8
  if (bytes.length > 12 && dv.getUint16(0, false) === 0xffd8) {
    let pos = 2;
    while (pos + 4 < bytes.length) {
      if (bytes[pos] !== 0xff) break;
      const marker = dv.getUint16(pos, false);
      if (marker === 0xffda || marker === 0xffd9) break;
      const segLen = dv.getUint16(pos + 2, false);
      if (marker === 0xffe1 && pos + 10 < bytes.length) {
        const header = readAscii(dv, pos + 4, 6);
        if (header === 'Exif') {
          tiffStart = pos + 10;
          break;
        }
      }
      pos += 2 + segLen;
    }
  } else if (
    bytes.length > 8 &&
    ((bytes[0] === 0x49 && bytes[1] === 0x49) || (bytes[0] === 0x4d && bytes[1] === 0x4d))
  ) {
    tiffStart = 0;
  }

  if (tiffStart === -1 || tiffStart + 8 > bytes.length) {
    return { fileName, fileSize: bytes.length, tags: [], gpsCoords: null, hasExif: false };
  }

  const little = bytes[tiffStart] === 0x49 && bytes[tiffStart + 1] === 0x49;
  const ifd0Rel = dv.getUint32(tiffStart + 4, little);

  const tags: ExifReport['tags'] = [];
  let exifIfdRel = 0;
  let gpsIfdRel = 0;
  let latRef = 'N';
  let lonRef = 'E';
  let latDms: number[] | null = null;
  let lonDms: number[] | null = null;

  const readRational = (relOffset: number): [number, number] => {
    const abs = tiffStart + relOffset;
    if (abs + 8 > bytes.length) return [0, 1];
    return [dv.getUint32(abs, little), dv.getUint32(abs + 4, little) || 1];
  };

  const readIfd = (relOffset: number, group: 'Camera' | 'Image' | 'GPS') => {
    const abs = tiffStart + relOffset;
    if (abs + 2 > bytes.length) return;
    const count = dv.getUint16(abs, little);
    for (let i = 0; i < count; i++) {
      const entry = abs + 2 + i * 12;
      if (entry + 12 > bytes.length) break;
      const tagId = dv.getUint16(entry, little);
      const type = dv.getUint16(entry + 2, little);
      const valCount = dv.getUint32(entry + 4, little);
      const valFieldOffset = entry + 8;
      const typeSize = type === 1 || type === 2 ? 1 : type === 3 ? 2 : type === 4 ? 4 : type === 5 ? 8 : 1;
      const totalBytes = valCount * typeSize;
      const dataAbs =
        totalBytes <= 4 ? valFieldOffset : tiffStart + dv.getUint32(valFieldOffset, little);

      if (tagId === 0x8769 && group === 'Image') {
        exifIfdRel = dv.getUint32(valFieldOffset, little);
        continue;
      }
      if (tagId === 0x8825 && group === 'Image') {
        gpsIfdRel = dv.getUint32(valFieldOffset, little);
        continue;
      }

      if (group === 'GPS') {
        if (tagId === 0x0001) latRef = readAscii(dv, dataAbs, valCount) || 'N';
        if (tagId === 0x0003) lonRef = readAscii(dv, dataAbs, valCount) || 'E';
        if (tagId === 0x0002 && valCount === 3) {
          const valRel = dv.getUint32(valFieldOffset, little);
          const d = readRational(valRel);
          const m = readRational(valRel + 8);
          const s = readRational(valRel + 16);
          latDms = [d[0] / d[1], m[0] / m[1], s[0] / s[1]];
          tags.push({
            name: 'GPSLatitude',
            value: `${latDms[0].toFixed(0)}° ${latDms[1].toFixed(0)}' ${latDms[2].toFixed(2)}" ${latRef}`,
            group: 'GPS',
            sensitive: true,
          });
        }
        if (tagId === 0x0004 && valCount === 3) {
          const valRel = dv.getUint32(valFieldOffset, little);
          const d = readRational(valRel);
          const m = readRational(valRel + 8);
          const s = readRational(valRel + 16);
          lonDms = [d[0] / d[1], m[0] / m[1], s[0] / s[1]];
          tags.push({
            name: 'GPSLongitude',
            value: `${lonDms[0].toFixed(0)}° ${lonDms[1].toFixed(0)}' ${lonDms[2].toFixed(2)}" ${lonRef}`,
            group: 'GPS',
            sensitive: true,
          });
        }
        continue;
      }

      const tagName = IFD_TAG_NAMES[tagId];
      if (!tagName) continue;

      let display = '';
      if (type === 2) {
        display = readAscii(dv, dataAbs, valCount);
      } else if (type === 3) {
        display = String(dv.getUint16(dataAbs, little));
      } else if (type === 4) {
        display = String(dv.getUint32(dataAbs, little));
      } else if (type === 5) {
        const [num, den] = readRational(dv.getUint32(valFieldOffset, little));
        display = tagId === 0x829a ? `${num}/${den}s` : (num / den).toFixed(1);
      }

      if (display) {
        tags.push({
          name: tagName,
          value: display,
          group: tagId === 0x010f || tagId === 0x0110 || tagId === 0xa434 ? 'Camera' : 'Image',
          sensitive: tagId === 0x0131 || tagId === 0x9003 || tagId === 0x0110,
        });
      }
    }
  };

  readIfd(ifd0Rel, 'Image');
  if (exifIfdRel) readIfd(exifIfdRel, 'Camera');
  if (gpsIfdRel) readIfd(gpsIfdRel, 'GPS');

  let gpsCoords: { lat: number; lon: number } | null = null;
  if (latDms && lonDms) {
    const lat = (latDms[0] + latDms[1] / 60 + latDms[2] / 3600) * (latRef === 'S' ? -1 : 1);
    const lon = (lonDms[0] + lonDms[1] / 60 + lonDms[2] / 3600) * (lonRef === 'W' ? -1 : 1);
    gpsCoords = { lat, lon };
  }

  return {
    fileName,
    fileSize: bytes.length,
    tags,
    gpsCoords,
    hasExif: tags.length > 0,
  };
}

export function ExifInspector() {
  const mod = MODULE_MAP['06'];
  const [report, setReport] = useState<ExifReport | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);

  const inspectImage = async (file: File) => {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const parsed = parseBinaryExif(bytes, file.name);
    setReport(parsed);

    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setPreviewUrl(URL.createObjectURL(file));

    const severity: Severity = parsed.gpsCoords
      ? 'high'
      : parsed.hasExif
        ? 'medium'
        : 'info';

    const findings: ScanFinding[] = [];
    if (parsed.gpsCoords) {
      findings.push({
        id: `exif-gps-${file.name}`,
        title: `Embedded GPS Geolocation Exposed in ${file.name}`,
        severity: 'high',
        detail: `Exact coordinates (${parsed.gpsCoords.lat.toFixed(5)}, ${parsed.gpsCoords.lon.toFixed(5)}) found in EXIF GPS IFD.`,
        remediation: 'Sanitize image using Module #07 EXIF Cleaner prior to sharing.',
      });
    }

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity,
      summary: parsed.hasExif
        ? `Extracted ${parsed.tags.length} EXIF tag(s) from ${file.name}${parsed.gpsCoords ? ' including GPS coordinates' : ''}.`
        : `Zero EXIF metadata detected in ${file.name}.`,
      metrics: {
        fileName: file.name,
        tagCount: parsed.tags.length,
        gpsExposed: Boolean(parsed.gpsCoords),
      },
      findings,
    });
  };

  const handleFile = (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (f) void inspectImage(f);
    e.target.value = '';
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => void buildSampleExifJpeg().then((file) => inspectImage(file))}
      inputPanel={
        <label className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-borderc bg-canvas/50 hover:border-sky-500/50 p-6 cursor-pointer transition-colors">
          <Upload className="w-7 h-7 text-sky-600 dark:text-sky-400 mb-2" />
          <span className="text-sm font-medium text-txtprimary">
            Upload JPEG or TIFF image to inspect binary EXIF &amp; GPS tags
          </span>
          <span className="text-xs text-txtsecondary mt-1">
            Client-side binary parser for IFD0, ExifIFD, and GPSInfoIFD
          </span>
          <input type="file" accept="image/jpeg,image/tiff,.jpg,.jpeg,.tif,.tiff" className="hidden" onChange={handleFile} />
        </label>
      }
      resultsPanel={
        report ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 p-3.5 rounded-xl bg-canvas/60 border border-borderc">
              <div className="flex items-center gap-2.5">
                <Camera className="w-4 h-4 text-sky-500" />
                <span className="font-mono text-sm font-semibold text-txtprimary">{report.fileName}</span>
                <span className="text-xs text-txtsecondary">{formatBytes(report.fileSize)}</span>
              </div>
              <SeverityBadge
                severity={report.gpsCoords ? 'high' : report.hasExif ? 'medium' : 'info'}
                label={
                  report.gpsCoords
                    ? 'GPS Privacy Risk'
                    : report.hasExif
                      ? 'Device EXIF Found'
                      : 'Clean (No EXIF)'
                }
              />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              {previewUrl && (
                <div className="rounded-xl border border-borderc bg-canvas/60 p-3 flex flex-col gap-2">
                  <img
                    src={previewUrl}
                    alt="Inspected sample"
                    className="w-full h-44 object-cover rounded-lg border border-borderc"
                  />
                  {report.gpsCoords && (
                    <div className="p-2.5 rounded-lg bg-red-500/10 border border-red-500/30 text-xs flex items-start gap-2">
                      <MapPin className="w-4 h-4 text-red-500 shrink-0 mt-0.5" />
                      <div className="font-mono text-red-700 dark:text-red-300">
                        <div>Lat: {report.gpsCoords.lat.toFixed(6)}°</div>
                        <div>Lon: {report.gpsCoords.lon.toFixed(6)}°</div>
                      </div>
                    </div>
                  )}
                </div>
              )}

              <div className="lg:col-span-2 overflow-x-auto rounded-xl border border-borderc">
                {report.tags.length > 0 ? (
                  <table className="w-full text-left text-xs">
                    <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                      <tr>
                        <th className="px-3 py-2">IFD Group</th>
                        <th className="px-3 py-2">EXIF Tag</th>
                        <th className="px-3 py-2">Decoded Value</th>
                        <th className="px-3 py-2">Privacy</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-borderc">
                      {report.tags.map((t) => (
                        <tr key={`${t.group}-${t.name}`}>
                          <td className="px-3 py-2 font-mono text-txtsecondary">{t.group}</td>
                          <td className="px-3 py-2 font-mono font-medium text-txtprimary">{t.name}</td>
                          <td className="px-3 py-2 font-mono text-txtsecondary">{t.value}</td>
                          <td className="px-3 py-2">
                            <SeverityBadge
                              severity={t.group === 'GPS' ? 'high' : t.sensitive ? 'medium' : 'info'}
                              label={t.group === 'GPS' ? 'Location Leak' : t.sensitive ? 'Device PII' : 'Technical'}
                            />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : (
                  <div className="p-6 text-center text-xs text-txtsecondary">
                    No binary EXIF APP1 or TIFF metadata tags found in this image.
                  </div>
                )}
              </div>
            </div>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Upload a JPEG/TIFF or click <strong>Load Sample Data</strong> to decode camera hardware and GPS EXIF tags.
          </p>
        )
      }
    />
  );
}
