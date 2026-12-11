export async function sha256Hex(data: ArrayBuffer | Uint8Array): Promise<string> {
  const buffer =
    data instanceof ArrayBuffer
      ? data
      : new Uint8Array(data).buffer;
  const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(hashBuffer);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function sha256Text(text: string): Promise<string> {
  const enc = new TextEncoder().encode(text);
  return sha256Hex(enc);
}

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1);
  return `${(bytes / Math.pow(k, i)).toFixed(i === 0 ? 0 : 2)} ${sizes[i]}`;
}

export function shannonEntropyPerChar(str: string): number {
  if (!str) return 0;
  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const SDECK_MAGIC = new Uint8Array([0x53, 0x44, 0x45, 0x43, 0x4b, 0x01]); // "SDECK\x01"
const PBKDF2_ITERATIONS = 120000;

async function deriveAesKey(password: string, salt: Uint8Array<ArrayBuffer>, usage: KeyUsage[]): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    usage
  );
}

export async function encryptBytesAesGcm(
  plainBytes: Uint8Array,
  password: string
): Promise<{ blobBytes: Uint8Array; saltHex: string; ivHex: string; iterations: number }> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(password, salt, ['encrypt']);
  const plainCopy = new Uint8Array(plainBytes);
  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plainCopy);
  const cipherBytes = new Uint8Array(encrypted);

  const output = new Uint8Array(SDECK_MAGIC.length + 16 + 12 + cipherBytes.length);
  output.set(SDECK_MAGIC, 0);
  output.set(salt, SDECK_MAGIC.length);
  output.set(iv, SDECK_MAGIC.length + 16);
  output.set(cipherBytes, SDECK_MAGIC.length + 28);

  const toHex = (arr: Uint8Array) =>
    Array.from(arr)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');

  return {
    blobBytes: output,
    saltHex: toHex(salt),
    ivHex: toHex(iv),
    iterations: PBKDF2_ITERATIONS,
  };
}

export async function decryptBytesAesGcm(
  encryptedBytes: Uint8Array,
  password: string
): Promise<Uint8Array<ArrayBuffer>> {
  if (encryptedBytes.length < SDECK_MAGIC.length + 28 + 16) {
    throw new Error('Encrypted payload is too small or corrupted.');
  }
  for (let i = 0; i < SDECK_MAGIC.length; i++) {
    if (encryptedBytes[i] !== SDECK_MAGIC[i]) {
      throw new Error('Invalid .sdeck header magic bytes.');
    }
  }
  const salt = new Uint8Array(encryptedBytes.slice(SDECK_MAGIC.length, SDECK_MAGIC.length + 16));
  const iv = new Uint8Array(encryptedBytes.slice(SDECK_MAGIC.length + 16, SDECK_MAGIC.length + 28));
  const cipher = new Uint8Array(encryptedBytes.slice(SDECK_MAGIC.length + 28));

  const key = await deriveAesKey(password, salt, ['decrypt']);
  try {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
    return new Uint8Array(plain);
  } catch {
    throw new Error('Decryption failed: wrong passphrase or tampered ciphertext (GCM tag mismatch).');
  }
}
