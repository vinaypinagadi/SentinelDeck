import { Check, Copy, RefreshCw, Shield } from 'lucide-react';
import { useState } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { recordToolExecution } from '../../db/vaultService';

const DICEWARE_WORDS = [
  'anchor', 'arctic', 'armor', 'atlas', 'aurora', 'badge', 'beacon', 'bison', 'blizzard', 'boulder',
  'bravo', 'bunker', 'canyon', 'carbon', 'cascade', 'cipher', 'citadel', 'cobalt', 'compass', 'condor',
  'copper', 'coral', 'cosmos', 'crater', 'crimson', 'crystal', 'cyclone', 'dagger', 'delta', 'desert',
  'diamond', 'dolphin', 'dynamo', 'eclipse', 'emerald', 'enigma', 'equinox', 'falcon', 'fathom', 'ferrite',
  'fjord', 'flint', 'forest', 'fortress', 'fossil', 'frontier', 'galaxy', 'garnet', 'gazelle', 'glacier',
  'granite', 'griffin', 'harbor', 'harvest', 'hazard', 'helium', 'horizon', 'hunter', 'hybrid', 'iceberg',
  'ignite', 'impact', 'impulse', 'indigo', 'infantry', 'ion', 'iron', 'island', 'ivory', 'jackal',
  'jade', 'jaguar', 'jasper', 'javelin', 'juniper', 'kestrel', 'keystone', 'kinetic', 'krypton', 'lagoon',
  'lantern', 'laser', 'lattice', 'legend', 'leopard', 'liberty', 'lightning', 'lithium', 'lotus', 'lunar',
  'lynx', 'magnet', 'mammoth', 'mantis', 'marble', 'matrix', 'meadow', 'mercury', 'meteor', 'mirage',
  'monarch', 'monolith', 'monsoon', 'mosaic', 'mustang', 'nebula', 'nectar', 'neon', 'neutron', 'nimbus',
  'nitrogen', 'nomad', 'nordic', 'nova', 'obsidian', 'ocean', 'octave', 'odyssey', 'omega', 'onyx',
  'opal', 'orbit', 'orchid', 'orion', 'osprey', 'outpost', 'oxygen', 'paladin', 'panther', 'paradox',
  'patrol', 'pegasus', 'pelican', 'pendulum', 'phantom', 'phoenix', 'photon', 'pioneer', 'planet', 'plasma',
  'platinum', 'polar', 'polygon', 'portal', 'prism', 'proton', 'pulsar', 'pyramid', 'python', 'quantum',
  'quartz', 'quasar', 'quest', 'quiver', 'radar', 'radium', 'ranger', 'raptor', 'raven', 'reactor',
  'redwood', 'relic', 'resolve', 'ridge', 'ripple', 'rocket', 'ruby', 'runway', 'saber', 'safari',
  'saffron', 'sapphire', 'saturn', 'scarlet', 'scepter', 'scorpion', 'scout', 'sector', 'seismic', 'sentinel',
  'sequoia', 'shadow', 'shield', 'shimmer', 'sierra', 'signal', 'silver', 'sirius', 'skyline', 'slate',
  'solar', 'solstice', 'sonar', 'sonic', 'spartan', 'spectra', 'sphere', 'sphinx', 'spider', 'spire',
  'sprint', 'spruce', 'squadron', 'starlight', 'stealth', 'stellar', 'sterling', 'storm', 'strata', 'summit',
  'sundial', 'sunrise', 'surge', 'swift', 'symbol', 'synergy', 'tactical', 'talon', 'tangent', 'target',
  'tempest', 'temple', 'terrain', 'thermal', 'thistle', 'thunder', 'tiger', 'timber', 'titan', 'topaz',
  'tornado', 'torrent', 'tracker', 'transit', 'trident', 'trinity', 'triumph', 'tundra', 'turbine', 'twilight',
  'typhoon', 'ultra', 'umbra', 'unicorn', 'uplink', 'uranium', 'utopia', 'valkyrie', 'valley', 'vanguard',
  'vector', 'velocity', 'velvet', 'venture', 'vertex', 'vessel', 'vibrant', 'victor', 'viking', 'violet',
  'viper', 'virgo', 'virtue', 'vision', 'vortex', 'voyager', 'vulcan', 'warden', 'watchman', 'whisper',
  'wildcat', 'willow', 'windward', 'winter', 'wizard', 'wolverine', 'zenith', 'zephyr', 'zinc', 'zodiac',
];

function randomInt(max: number): number {
  const arr = new Uint32Array(1);
  const limit = Math.floor(0x100000000 / max) * max;
  let val = 0;
  do {
    crypto.getRandomValues(arr);
    val = arr[0];
  } while (val >= limit);
  return val % max;
}

export function SecurePasswordGenerator() {
  const mod = MODULE_MAP['08'];
  const [mode, setMode] = useState<'chars' | 'diceware'>('chars');
  const [length, setLength] = useState(20);
  const [wordCount, setWordCount] = useState(5);
  const [separator, setSeparator] = useState('-');
  const [batchSize, setBatchSize] = useState(5);
  const [includeUpper, setIncludeUpper] = useState(true);
  const [includeLower, setIncludeLower] = useState(true);
  const [includeDigits, setIncludeDigits] = useState(true);
  const [includeSymbols, setIncludeSymbols] = useState(true);
  const [excludeAmbiguous, setExcludeAmbiguous] = useState(true);
  const [generated, setGenerated] = useState<Array<{ value: string; entropy: number }>>([]);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);

  const generateBatch = async (overrideMode?: 'chars' | 'diceware') => {
    const activeMode = overrideMode ?? mode;
    const results: Array<{ value: string; entropy: number }> = [];
    let entropyBits = 0;

    if (activeMode === 'chars') {
      let lower = 'abcdefghijklmnopqrstuvwxyz';
      let upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
      let digits = '0123456789';
      const symbols = '!@#$%^&*()-_=+[]{}|;:,.<>?';
      if (excludeAmbiguous) {
        lower = lower.replace(/[lo]/g, '');
        upper = upper.replace(/[IO]/g, '');
        digits = digits.replace(/[01]/g, '');
      }
      const pools: string[] = [];
      if (includeLower) pools.push(lower);
      if (includeUpper) pools.push(upper);
      if (includeDigits) pools.push(digits);
      if (includeSymbols) pools.push(symbols);
      if (pools.length === 0) pools.push(lower + digits);

      const fullPool = pools.join('');
      entropyBits = length * Math.log2(fullPool.length);

      for (let b = 0; b < batchSize; b++) {
        const chars: string[] = [];
        for (const p of pools) {
          if (chars.length < length) {
            chars.push(p[randomInt(p.length)]);
          }
        }
        while (chars.length < length) {
          chars.push(fullPool[randomInt(fullPool.length)]);
        }
        // Fisher-Yates CSPRNG shuffle
        for (let i = chars.length - 1; i > 0; i--) {
          const j = randomInt(i + 1);
          [chars[i], chars[j]] = [chars[j], chars[i]];
        }
        results.push({ value: chars.join(''), entropy: entropyBits });
      }
    } else {
      entropyBits = wordCount * Math.log2(DICEWARE_WORDS.length) + Math.log2(100);
      for (let b = 0; b < batchSize; b++) {
        const words: string[] = [];
        for (let w = 0; w < wordCount; w++) {
          const raw = DICEWARE_WORDS[randomInt(DICEWARE_WORDS.length)];
          words.push(raw.charAt(0).toUpperCase() + raw.slice(1));
        }
        const suffix = String(randomInt(100)).padStart(2, '0');
        results.push({
          value: `${words.join(separator)}${separator}${suffix}`,
          entropy: entropyBits,
        });
      }
    }

    setGenerated(results);
    setCopiedIdx(null);

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: 'info',
      summary: `Generated ${results.length} CSPRNG ${activeMode === 'chars' ? `${length}-char` : `${wordCount}-word Diceware`} secrets (~${entropyBits.toFixed(1)} bits). Raw values not persisted.`,
      metrics: {
        mode: activeMode,
        batchSize: results.length,
        entropyBits: Number(entropyBits.toFixed(1)),
        rawSecretStored: false,
      },
      findings: [],
      skipAutoAlert: true,
    });
  };

  const copyValue = async (val: string, idx: number) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedIdx(idx);
      window.setTimeout(() => setCopiedIdx(null), 1500);
    } catch {
      // Fallback ignored
    }
  };

  return (
    <ToolShell
      module={mod}
      sampleLabel="Generate Sample Batch"
      onLoadSample={() => {
        setMode('diceware');
        setWordCount(5);
        void generateBatch('diceware');
      }}
      inputPanel={
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setMode('chars')}
              className={`px-3.5 py-2 rounded-lg text-xs font-medium border cursor-pointer ${
                mode === 'chars'
                  ? 'bg-sky-600 text-white border-sky-600'
                  : 'bg-surface border-borderc text-txtsecondary hover:text-txtprimary'
              }`}
            >
              High-Entropy Character Mode
            </button>
            <button
              type="button"
              onClick={() => setMode('diceware')}
              className={`px-3.5 py-2 rounded-lg text-xs font-medium border cursor-pointer ${
                mode === 'diceware'
                  ? 'bg-sky-600 text-white border-sky-600'
                  : 'bg-surface border-borderc text-txtsecondary hover:text-txtprimary'
              }`}
            >
              Diceware Passphrase Mode
            </button>
          </div>

          {mode === 'chars' ? (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <div className="flex justify-between text-xs">
                  <span className="text-txtsecondary">Password Length</span>
                  <span className="font-mono font-semibold text-txtprimary">{length} chars</span>
                </div>
                <input
                  type="range"
                  min={10}
                  max={64}
                  value={length}
                  onChange={(e) => setLength(Number(e.target.value))}
                  className="w-full accent-sky-500"
                />
              </div>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={includeUpper} onChange={(e) => setIncludeUpper(e.target.checked)} />
                  Uppercase (A-Z)
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={includeLower} onChange={(e) => setIncludeLower(e.target.checked)} />
                  Lowercase (a-z)
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={includeDigits} onChange={(e) => setIncludeDigits(e.target.checked)} />
                  Digits (0-9)
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={includeSymbols} onChange={(e) => setIncludeSymbols(e.target.checked)} />
                  Symbols (!@#$)
                </label>
                <label className="flex items-center gap-2 col-span-2 cursor-pointer text-txtsecondary">
                  <input
                    type="checkbox"
                    checked={excludeAmbiguous}
                    onChange={(e) => setExcludeAmbiguous(e.target.checked)}
                  />
                  Exclude ambiguous lookalikes (0, O, 1, l, I)
                </label>
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label className="block text-xs text-txtsecondary mb-1">Word Count</label>
                <input
                  type="number"
                  min={4}
                  max={10}
                  value={wordCount}
                  onChange={(e) => setWordCount(Math.max(4, Math.min(10, Number(e.target.value) || 5)))}
                  className="sd-input w-full rounded-lg px-3 py-2 font-mono text-xs"
                />
              </div>
              <div>
                <label className="block text-xs text-txtsecondary mb-1">Separator</label>
                <select
                  value={separator}
                  onChange={(e) => setSeparator(e.target.value)}
                  className="sd-input w-full rounded-lg px-3 py-2 font-mono text-xs"
                >
                  <option value="-">Hyphen (-)</option>
                  <option value="_">Underscore (_)</option>
                  <option value=".">Period (.)</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-txtsecondary mb-1">Batch Count</label>
                <input
                  type="number"
                  min={1}
                  max={15}
                  value={batchSize}
                  onChange={(e) => setBatchSize(Math.max(1, Math.min(15, Number(e.target.value) || 5)))}
                  className="sd-input w-full rounded-lg px-3 py-2 font-mono text-xs"
                />
              </div>
            </div>
          )}

          <div className="flex items-center justify-between pt-2">
            {mode === 'chars' && (
              <div className="flex items-center gap-2 text-xs">
                <span className="text-txtsecondary">Batch size:</span>
                <input
                  type="number"
                  min={1}
                  max={15}
                  value={batchSize}
                  onChange={(e) => setBatchSize(Math.max(1, Math.min(15, Number(e.target.value) || 5)))}
                  className="sd-input w-16 rounded-lg px-2 py-1 font-mono text-xs"
                />
              </div>
            )}
            <button
              type="button"
              onClick={() => void generateBatch()}
              className="ml-auto inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Generate CSPRNG Batch
            </button>
          </div>
        </div>
      }
      resultsPanel={
        generated.length > 0 ? (
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs">
              <span className="text-txtsecondary flex items-center gap-1.5">
                <Shield className="w-3.5 h-3.5 text-emerald-500" />
                Generated via <span className="font-mono">crypto.getRandomValues()</span> (Rejection-sampled modulo bias-free)
              </span>
              <SeverityBadge
                severity={generated[0].entropy >= 75 ? 'info' : 'low'}
                label={`~${generated[0].entropy.toFixed(1)} bits`}
              />
            </div>
            <div className="space-y-2">
              {generated.map((item, idx) => (
                <div
                  key={`${idx}-${item.value}`}
                  className="flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl border border-borderc bg-canvas/60"
                >
                  <code className="font-mono text-sm text-txtprimary break-all">{item.value}</code>
                  <button
                    type="button"
                    onClick={() => void copyValue(item.value, idx)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary shrink-0 cursor-pointer"
                  >
                    {copiedIdx === idx ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-500" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        Copy
                      </>
                    )}
                  </button>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Click <strong>Generate CSPRNG Batch</strong> or <strong>Generate Sample Batch</strong> to create high-entropy credentials.
          </p>
        )
      }
    />
  );
}
