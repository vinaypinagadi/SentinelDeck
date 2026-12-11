import { zipSync, strToU8 } from 'fflate';

function writeAscii(view: DataView, offset: number, str: string): void {
  for (let i = 0; i < str.length; i++) {
    view.setUint8(offset + i, str.charCodeAt(i));
  }
}

/**
 * Generates a realistic binary .pcap file (little-endian magic 0xd4c3b2a1)
 * with Ethernet/IPv4/TCP/UDP/ICMP packets, including traffic to IOC 185.220.101.47.
 */
export function buildSamplePcapBytes(): Uint8Array {
  interface PktSpec {
    tsSec: number;
    tsUsec: number;
    srcIp: [number, number, number, number];
    dstIp: [number, number, number, number];
    proto: 6 | 17 | 1; // TCP, UDP, ICMP
    srcPort?: number;
    dstPort?: number;
    payloadLen: number;
  }

  const specs: PktSpec[] = [
    { tsSec: 1765450001, tsUsec: 12000, srcIp: [10, 0, 14, 22], dstIp: [1, 1, 1, 1], proto: 17, srcPort: 54120, dstPort: 53, payloadLen: 44 },
    { tsSec: 1765450001, tsUsec: 44000, srcIp: [1, 1, 1, 1], dstIp: [10, 0, 14, 22], proto: 17, srcPort: 53, dstPort: 54120, payloadLen: 96 },
    { tsSec: 1765450002, tsUsec: 105000, srcIp: [10, 0, 14, 22], dstIp: [104, 18, 24, 12], proto: 6, srcPort: 49210, dstPort: 443, payloadLen: 220 },
    { tsSec: 1765450002, tsUsec: 185000, srcIp: [104, 18, 24, 12], dstIp: [10, 0, 14, 22], proto: 6, srcPort: 443, dstPort: 49210, payloadLen: 840 },
    { tsSec: 1765450003, tsUsec: 310000, srcIp: [10, 0, 14, 35], dstIp: [185, 220, 101, 47], proto: 6, srcPort: 55102, dstPort: 4444, payloadLen: 140 },
    { tsSec: 1765450003, tsUsec: 410000, srcIp: [185, 220, 101, 47], dstIp: [10, 0, 14, 35], proto: 6, srcPort: 4444, dstPort: 55102, payloadLen: 512 },
    { tsSec: 1765450004, tsUsec: 120000, srcIp: [10, 0, 14, 35], dstIp: [185, 220, 101, 47], proto: 6, srcPort: 55102, dstPort: 4444, payloadLen: 360 },
    { tsSec: 1765450005, tsUsec: 15000, srcIp: [192, 168, 1, 88], dstIp: [10, 0, 14, 10], proto: 6, srcPort: 44122, dstPort: 22, payloadLen: 72 },
    { tsSec: 1765450005, tsUsec: 95000, srcIp: [192, 168, 1, 88], dstIp: [10, 0, 14, 10], proto: 6, srcPort: 44123, dstPort: 23, payloadLen: 64 },
    { tsSec: 1765450006, tsUsec: 220000, srcIp: [10, 0, 14, 51], dstIp: [10, 0, 14, 99], proto: 6, srcPort: 51001, dstPort: 445, payloadLen: 180 },
    { tsSec: 1765450006, tsUsec: 550000, srcIp: [10, 0, 14, 51], dstIp: [10, 0, 14, 99], proto: 6, srcPort: 51002, dstPort: 3389, payloadLen: 128 },
    { tsSec: 1765450007, tsUsec: 11000, srcIp: [10, 0, 14, 22], dstIp: [8, 8, 8, 8], proto: 1, payloadLen: 32 },
    { tsSec: 1765450007, tsUsec: 28000, srcIp: [8, 8, 8, 8], dstIp: [10, 0, 14, 22], proto: 1, payloadLen: 32 },
    { tsSec: 1765450008, tsUsec: 410000, srcIp: [10, 0, 14, 22], dstIp: [104, 18, 24, 12], proto: 6, srcPort: 49211, dstPort: 443, payloadLen: 610 },
    { tsSec: 1765450009, tsUsec: 500000, srcIp: [10, 0, 14, 15], dstIp: [10, 0, 14, 2], proto: 17, srcPort: 58012, dstPort: 53, payloadLen: 48 },
    { tsSec: 1765450010, tsUsec: 610000, srcIp: [10, 0, 14, 15], dstIp: [198, 51, 100, 77], proto: 6, srcPort: 58901, dstPort: 8080, payloadLen: 310 },
  ];

  const packetBuffers: Uint8Array[] = [];
  let totalSize = 24; // Global pcap header

  for (const spec of specs) {
    const l4HeaderLen = spec.proto === 6 ? 20 : spec.proto === 17 ? 8 : 8;
    const ipTotalLen = 20 + l4HeaderLen + spec.payloadLen;
    const frameLen = 14 + ipTotalLen;
    const pkt = new Uint8Array(16 + frameLen);
    const dv = new DataView(pkt.buffer);

    // PCAP packet header (little-endian)
    dv.setUint32(0, spec.tsSec, true);
    dv.setUint32(4, spec.tsUsec, true);
    dv.setUint32(8, frameLen, true);
    dv.setUint32(12, frameLen, true);

    // Ethernet header (14 bytes) -> EtherType 0x0800 IPv4
    pkt.set([0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e], 16);
    pkt.set([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], 22);
    dv.setUint16(28, 0x0800, false);

    // IPv4 header (20 bytes starting at offset 30)
    const ipOff = 30;
    dv.setUint8(ipOff, 0x45);
    dv.setUint16(ipOff + 2, ipTotalLen, false);
    dv.setUint8(ipOff + 8, 64); // TTL
    dv.setUint8(ipOff + 9, spec.proto);
    pkt.set(spec.srcIp, ipOff + 12);
    pkt.set(spec.dstIp, ipOff + 16);

    // L4 header
    const l4Off = ipOff + 20;
    if (spec.proto === 6 || spec.proto === 17) {
      dv.setUint16(l4Off, spec.srcPort ?? 50000, false);
      dv.setUint16(l4Off + 2, spec.dstPort ?? 80, false);
      if (spec.proto === 6) {
        dv.setUint8(l4Off + 12, 0x50); // data offset 5 * 4 = 20
        dv.setUint8(l4Off + 13, 0x18); // PSH + ACK
      } else {
        dv.setUint16(l4Off + 4, 8 + spec.payloadLen, false);
      }
    } else {
      dv.setUint8(l4Off, 8); // ICMP echo request
    }

    packetBuffers.push(pkt);
    totalSize += pkt.length;
  }

  const out = new Uint8Array(totalSize);
  const gdv = new DataView(out.buffer);
  gdv.setUint32(0, 0xa1b2c3d4, true); // little-endian pcap magic (bytes: d4 c3 b2 a1)
  gdv.setUint16(4, 2, true); // major
  gdv.setUint16(6, 4, true); // minor
  gdv.setInt32(8, 0, true);
  gdv.setUint32(12, 0, true);
  gdv.setUint32(16, 65535, true); // snaplen
  gdv.setUint32(20, 1, true); // LINKTYPE_ETHERNET

  let offset = 24;
  for (const buf of packetBuffers) {
    out.set(buf, offset);
    offset += buf.length;
  }
  return out;
}

/**
 * Generates a realistic Office Open XML .docx file in memory with docProps/core.xml and app.xml
 */
export function buildSampleDocxFile(): File {
  const contentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>`;

  const coreXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">
  <dc:title>Q4 Zero-Trust Network Architecture Draft</dc:title>
  <dc:subject>Internal Security Review</dc:subject>
  <dc:creator>alex.mercer@corp.internal</dc:creator>
  <cp:keywords>confidential, zero-trust, subnet-map</cp:keywords>
  <cp:lastModifiedBy>contractor-laptop-win11\\j.doe</cp:lastModifiedBy>
  <cp:revision>14</cp:revision>
  <dcterms:created>2026-10-14T09:15:00Z</dcterms:created>
  <dcterms:modified>2026-12-08T18:42:11Z</dcterms:modified>
</cp:coreProperties>`;

  const appXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
  <Application>Microsoft Office Word 16.0</Application>
  <Company>Northstar Financial Holdings</Company>
  <Pages>18</Pages>
  <Words>4920</Words>
  <TotalTime>145</TotalTime>
</Properties>`;

  const zipped = zipSync({
    '[Content_Types].xml': strToU8(contentTypes),
    'docProps/core.xml': strToU8(coreXml),
    'docProps/app.xml': strToU8(appXml),
    'word/document.xml': strToU8('<w:document><w:body><w:p><w:r><w:t>Sample confidential document</w:t></w:r></w:p></w:body></w:document>'),
  });

  return new File([new Uint8Array(zipped)], 'Q4-ZeroTrust-Draft.docx', {
    type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  });
}

/**
 * Generates a realistic PDF file containing Info dictionary & XMP metadata.
 */
export function buildSamplePdfFile(): File {
  const pdf = `%PDF-1.5
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>
endobj
4 0 obj
<< /Title (Incident Postmortem - PROD-DB-02)
   /Author (sre-oncall-admin)
   /Subject (Database Failover Audit)
   /Creator (wkhtmltopdf 0.12.6)
   /Producer (Skia/PDF m128)
   /CreationDate (D:20261122143015Z)
   /ModDate (D:20261201081500Z)
   /Keywords (internal-only, postgres, credentials-rotated)
>>
endobj
trailer
<< /Root 1 0 R /Info 4 0 R >>
%%EOF`;
  return new File([pdf], 'Incident-Postmortem-PROD-DB-02.pdf', { type: 'application/pdf' });
}

/**
 * Generates a real JPEG image via Canvas and injects a valid binary TIFF/EXIF APP1
 * segment containing camera model, software, timestamps, and GPS coordinates.
 */
export async function buildSampleExifJpeg(): Promise<File> {
  const canvas = document.createElement('canvas');
  canvas.width = 480;
  canvas.height = 300;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    const grad = ctx.createLinearGradient(0, 0, 480, 300);
    grad.addColorStop(0, '#0f172a');
    grad.addColorStop(0.6, '#0369a1');
    grad.addColorStop(1, '#10b981');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, 480, 300);
    ctx.fillStyle = 'rgba(255,255,255,0.9)';
    ctx.font = 'bold 20px sans-serif';
    ctx.fillText('SentinelDeck Field Photo Sample', 32, 60);
    ctx.font = '14px monospace';
    ctx.fillStyle = '#bae6fd';
    ctx.fillText('Contains Embedded EXIF + GPS Telemetry', 32, 92);
  }

  const blob = await new Promise<Blob>((resolve, reject) => {
    canvas.toBlob(
      (b) => (b ? resolve(b) : reject(new Error('Canvas JPEG export failed'))),
      'image/jpeg',
      0.92
    );
  });

  const jpegBytes = new Uint8Array(await blob.arrayBuffer());

  // Build little-endian TIFF structure inside APP1
  // Header (8) + IFD0 (2 + 5*12 + 4 = 66) + ExifIFD + GPSIFD + data strings/rationals
  const tiff = new Uint8Array(512);
  const dv = new DataView(tiff.buffer);

  // TIFF header: "II", 42, offset to IFD0 = 8
  writeAscii(dv, 0, 'II');
  dv.setUint16(2, 42, true);
  dv.setUint32(4, 8, true);

  let dataCursor = 240; // string & rational data area
  const allocAscii = (str: string): { count: number; offset: number } => {
    const full = str + '\0';
    const off = dataCursor;
    writeAscii(dv, off, full);
    dataCursor += full.length;
    return { count: full.length, offset: off };
  };
  const allocRationals = (pairs: Array<[number, number]>): number => {
    const off = dataCursor;
    for (const [num, den] of pairs) {
      dv.setUint32(dataCursor, num, true);
      dv.setUint32(dataCursor + 4, den, true);
      dataCursor += 8;
    }
    return off;
  };

  const makeStr = allocAscii('Canon');
  const modelStr = allocAscii('Canon EOS R5');
  const softStr = allocAscii('Adobe Lightroom Classic 13.2');
  const dtStr = allocAscii('2026:11:18 14:22:09');
  const lensStr = allocAscii('RF 24-70mm F2.8L IS USM');

  const expOff = allocRationals([[1, 250]]);
  const fnumOff = allocRationals([[28, 10]]);
  const latOff = allocRationals([
    [37, 1],
    [46, 1],
    [2964, 100],
  ]);
  const lonOff = allocRationals([
    [122, 1],
    [25, 1],
    [984, 100],
  ]);

  const exifIfdOffset = 80;
  const gpsIfdOffset = 150;

  // IFD0 at offset 8 (5 entries)
  const writeEntry = (
    base: number,
    index: number,
    tag: number,
    type: number,
    count: number,
    valueOrOffset: number
  ) => {
    const pos = base + 2 + index * 12;
    dv.setUint16(pos, tag, true);
    dv.setUint16(pos + 2, type, true);
    dv.setUint32(pos + 4, count, true);
    dv.setUint32(pos + 8, valueOrOffset, true);
  };

  dv.setUint16(8, 5, true);
  writeEntry(8, 0, 0x010f, 2, makeStr.count, makeStr.offset); // Make
  writeEntry(8, 1, 0x0110, 2, modelStr.count, modelStr.offset); // Model
  writeEntry(8, 2, 0x0131, 2, softStr.count, softStr.offset); // Software
  writeEntry(8, 3, 0x8769, 4, 1, exifIfdOffset); // ExifIFDPointer
  writeEntry(8, 4, 0x8825, 4, 1, gpsIfdOffset); // GPSInfoIFDPointer
  dv.setUint32(8 + 2 + 5 * 12, 0, true); // next IFD = 0

  // ExifIFD at offset 80 (5 entries)
  dv.setUint16(exifIfdOffset, 5, true);
  writeEntry(exifIfdOffset, 0, 0x829a, 5, 1, expOff); // ExposureTime
  writeEntry(exifIfdOffset, 1, 0x829d, 5, 1, fnumOff); // FNumber
  writeEntry(exifIfdOffset, 2, 0x8827, 3, 1, 400); // ISO (SHORT inline)
  writeEntry(exifIfdOffset, 3, 0x9003, 2, dtStr.count, dtStr.offset); // DateTimeOriginal
  writeEntry(exifIfdOffset, 4, 0xa434, 2, lensStr.count, lensStr.offset); // LensModel
  dv.setUint32(exifIfdOffset + 2 + 5 * 12, 0, true);

  // GPSIFD at offset 150 (4 entries)
  dv.setUint16(gpsIfdOffset, 4, true);
  writeEntry(gpsIfdOffset, 0, 0x0001, 2, 2, 0x004e); // 'N\0' inline ASCII
  writeEntry(gpsIfdOffset, 1, 0x0002, 5, 3, latOff); // GPSLatitude
  writeEntry(gpsIfdOffset, 2, 0x0003, 2, 2, 0x0057); // 'W\0' inline ASCII
  writeEntry(gpsIfdOffset, 3, 0x0004, 5, 3, lonOff); // GPSLongitude
  dv.setUint32(gpsIfdOffset + 2 + 4 * 12, 0, true);

  const tiffTrimmed = tiff.slice(0, dataCursor);
  // APP1 header: FF E1 [length_be] "Exif\0\0" + tiffTrimmed
  const app1PayloadLen = 6 + tiffTrimmed.length;
  const app1LengthField = 2 + app1PayloadLen;
  const app1 = new Uint8Array(2 + 2 + app1PayloadLen);
  const app1Dv = new DataView(app1.buffer);
  app1[0] = 0xff;
  app1[1] = 0xe1;
  app1Dv.setUint16(2, app1LengthField, false);
  writeAscii(app1Dv, 4, 'Exif');
  app1[8] = 0;
  app1[9] = 0;
  app1.set(tiffTrimmed, 10);

  // Splice APP1 right after SOI (FF D8)
  const out = new Uint8Array(jpegBytes.length + app1.length);
  out.set(jpegBytes.slice(0, 2), 0);
  out.set(app1, 2);
  out.set(jpegBytes.slice(2), 2 + app1.length);

  return new File([out], 'facility-badge-photo.jpg', { type: 'image/jpeg' });
}
