import React, { useState, useEffect, useMemo } from 'react';
import {
  Shield,
  Key,
  Copy,
  Check,
  RefreshCw,
  Plus,
  Trash2,
  Eye,
  EyeOff,
  Search,
  ArrowUpDown,
  Download,
  Upload,
  Lock,
  Unlock,
  AlertTriangle,
  Sparkles,
  FileJson,
  FileSpreadsheet,
  X,
  Edit3,
  FolderOpen,
} from 'lucide-react';

// --- Types & Interfaces ---

type Category = 'Work' | 'Personal' | 'Finance' | 'Social' | 'Other';
type GeneratorMode = 'password' | 'passphrase';
type SortOption =
  | 'newest'
  | 'oldest'
  | 'title-asc'
  | 'title-desc'
  | 'strength-desc'
  | 'strength-asc'
  | 'category';

interface VaultEntry {
  id: string;
  title: string;
  username: string;
  password: string;
  category: Category;
  notes: string;
  createdAt: number;
  updatedAt: number;
}

interface GeneratorConfig {
  mode: GeneratorMode;
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
  wordCount: number;
  separator: string;
  capitalizeWords: boolean;
  includeNumberInPhrase: boolean;
}

interface EncryptedVaultPayload {
  encrypted: true;
  algorithm: 'AES-GCM';
  kdf: 'PBKDF2';
  iterations: number;
  salt: string;
  iv: string;
  ciphertext: string;
  exportedAt: string;
}

// --- Constants & Wordlist ---

const STORAGE_KEY = 'keyforge_vault_entries_v1';

const CATEGORIES: Category[] = ['Work', 'Personal', 'Finance', 'Social', 'Other'];

const CATEGORY_COLORS: Record<Category, string> = {
  Work: 'bg-blue-500/15 text-blue-300 border-blue-500/30',
  Personal: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  Finance: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  Social: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  Other: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
};

const WORDLIST: string[] = [
  'anchor', 'anvil', 'apricot', 'arctic', 'arrow', 'atlas', 'autumn', 'bamboo',
  'beacon', 'bison', 'blizzard', 'boulder', 'breeze', 'bronze', 'canyon', 'cedar',
  'cipher', 'citadel', 'cobalt', 'comet', 'compass', 'copper', 'coral', 'crimson',
  'crystal', 'cypress', 'dagger', 'delta', 'diamond', 'dolphin', 'dragon', 'drift',
  'eclipse', 'ember', 'emerald', 'falcon', 'fjord', 'flint', 'forest', 'fortress',
  'fossil', 'frost', 'galaxy', 'garnet', 'glacier', 'granite', 'griffin', 'harbor',
  'harvest', 'hawk', 'horizon', 'hunter', 'icicle', 'indigo', 'iron', 'island',
  'ivory', 'jade', 'jaguar', 'jasper', 'juniper', 'kestrel', 'keystone', 'lantern',
  'laurel', 'legend', 'leopard', 'lighthouse', 'lotus', 'lunar', 'lynx', 'magnet',
  'mammoth', 'maple', 'marble', 'meadow', 'mercury', 'meteor', 'mirage', 'monarch',
  'monolith', 'nebula', 'nectar', 'nomad', 'nova', 'obsidian', 'ocean', 'onyx',
  'opal', 'oracle', 'orbit', 'orchid', 'osprey', 'outpost', 'panther', 'pebble',
  'pendulum', 'peregrine', 'phantom', 'phoenix', 'pioneer', 'planet', 'plasma', 'platinum',
  'prism', 'pulsar', 'pyramid', 'quartz', 'quasar', 'raven', 'redwood', 'relic',
  'ridge', 'ripple', 'river', 'ruby', 'saber', 'saffron', 'sapphire', 'saturn',
  'scarlet', 'scepter', 'scorpion', 'sentinel', 'sequoia', 'shadow', 'shield', 'sierra',
  'silver', 'solstice', 'sonar', 'sparrow', 'specter', 'sphinx', 'spiral', 'spruce',
  'stallion', 'starlight', 'storm', 'summit', 'sunstone', 'tempest', 'thistle', 'thunder',
  'timber', 'titan', 'topaz', 'torrent', 'trident', 'tundra', 'twilight', 'typhoon',
  'umbra', 'valkyrie', 'valley', 'vanguard', 'velvet', 'vertex', 'vortex', 'voyager',
  'walnut', 'warden', 'whisper', 'wildfire', 'willow', 'winter', 'wolf', 'zenith',
];

// --- Cryptographic & Entropy Helpers ---

function getRandomInt(max: number): number {
  const array = new Uint32Array(1);
  window.crypto.getRandomValues(array);
  return array[0] % max;
}

function calculateEntropy(password: string): {
  bits: number;
  label: 'Weak' | 'Fair' | 'Strong' | 'Fortress';
  color: string;
  barColor: string;
  percent: number;
} {
  if (!password) {
    return {
      bits: 0,
      label: 'Weak',
      color: 'text-rose-400',
      barColor: 'bg-rose-500',
      percent: 0,
    };
  }

  let poolSize = 0;
  if (/[a-z]/.test(password)) poolSize += 26;
  if (/[A-Z]/.test(password)) poolSize += 26;
  if (/[0-9]/.test(password)) poolSize += 10;
  if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;

  const bits = Math.round(password.length * Math.log2(Math.max(poolSize, 1)));

  if (bits < 45) {
    return {
      bits,
      label: 'Weak',
      color: 'text-rose-400',
      barColor: 'bg-rose-500',
      percent: Math.min(25, Math.max(10, (bits / 128) * 100)),
    };
  }
  if (bits < 65) {
    return {
      bits,
      label: 'Fair',
      color: 'text-amber-400',
      barColor: 'bg-amber-500',
      percent: Math.min(55, (bits / 128) * 100),
    };
  }
  if (bits < 90) {
    return {
      bits,
      label: 'Strong',
      color: 'text-emerald-400',
      barColor: 'bg-emerald-500',
      percent: Math.min(82, (bits / 128) * 100),
    };
  }
  return {
    bits,
    label: 'Fortress',
    color: 'text-cyan-400',
    barColor: 'bg-cyan-400',
    percent: 100,
  };
}

function generateSecret(config: GeneratorConfig): string {
  if (config.mode === 'passphrase') {
    const words: string[] = [];
    for (let i = 0; i < config.wordCount; i++) {
      let word = WORDLIST[getRandomInt(WORDLIST.length)];
      if (config.capitalizeWords) {
        word = word.charAt(0).toUpperCase() + word.slice(1);
      }
      words.push(word);
    }
    let phrase = words.join(config.separator);
    if (config.includeNumberInPhrase) {
      phrase += `${config.separator}${getRandomInt(900) + 100}`;
    }
    return phrase;
  }

  let upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  let lower = 'abcdefghijklmnopqrstuvwxyz';
  let nums = '0123456789';
  const syms = '!@#$%^&*()_+-=[]{}|;:,.<>?';

  if (config.excludeAmbiguous) {
    upper = upper.replace(/[IO]/g, '');
    lower = lower.replace(/[lo]/g, '');
    nums = nums.replace(/[01]/g, '');
  }

  let charset = '';
  const guaranteed: string[] = [];

  if (config.uppercase) {
    charset += upper;
    guaranteed.push(upper[getRandomInt(upper.length)]);
  }
  if (config.lowercase) {
    charset += lower;
    guaranteed.push(lower[getRandomInt(lower.length)]);
  }
  if (config.numbers) {
    charset += nums;
    guaranteed.push(nums[getRandomInt(nums.length)]);
  }
  if (config.symbols) {
    charset += syms;
    guaranteed.push(syms[getRandomInt(syms.length)]);
  }

  if (!charset) {
    charset = lower;
    guaranteed.push(lower[getRandomInt(lower.length)]);
  }

  const chars: string[] = [...guaranteed];
  while (chars.length < config.length) {
    chars.push(charset[getRandomInt(charset.length)]);
  }

  // Fisher-Yates shuffle using crypto RNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = getRandomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  return chars.slice(0, config.length).join('');
}

// --- Web Crypto AES-GCM Encryption Helpers ---

function arrayBufferToBase64(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return window.btoa(binary);
}

function base64ToUint8Array(base64: string): Uint8Array {
  const binary = window.atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function deriveAesKey(password: string, salt: Uint8Array, iterations = 150000): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const keyMaterial = await window.crypto.subtle.importKey(
    'raw',
    enc.encode(password) as unknown as BufferSource,
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return window.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as unknown as BufferSource,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptVaultData(entries: VaultEntry[], masterPassword: string): Promise<EncryptedVaultPayload> {
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const iterations = 150000;
  const key = await deriveAesKey(masterPassword, salt, iterations);

  const enc = new TextEncoder();
  const encoded = enc.encode(JSON.stringify(entries));
  const ciphertext = await window.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as unknown as BufferSource },
    key,
    encoded as unknown as BufferSource
  );

  return {
    encrypted: true,
    algorithm: 'AES-GCM',
    kdf: 'PBKDF2',
    iterations,
    salt: arrayBufferToBase64(salt),
    iv: arrayBufferToBase64(iv),
    ciphertext: arrayBufferToBase64(ciphertext),
    exportedAt: new Date().toISOString(),
  };
}

async function decryptVaultData(payload: EncryptedVaultPayload, masterPassword: string): Promise<VaultEntry[]> {
  const salt = base64ToUint8Array(payload.salt);
  const iv = base64ToUint8Array(payload.iv);
  const ciphertext = base64ToUint8Array(payload.ciphertext);
  const key = await deriveAesKey(masterPassword, salt, payload.iterations || 150000);

  const decryptedBuffer = await window.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv as unknown as BufferSource },
    key,
    ciphertext as unknown as BufferSource
  );
  const dec = new TextDecoder();
  const parsed = JSON.parse(dec.decode(decryptedBuffer));
  if (!Array.isArray(parsed)) {
    throw new Error('Decrypted payload is not a valid vault list.');
  }
  return parsed;
}

// --- CSV Helpers ---

function entriesToCsv(entries: VaultEntry[]): string {
  const headers = ['title', 'username', 'password', 'category', 'notes', 'createdAt'];
  const escapeCell = (val: string | number) => `"${String(val ?? '').replace(/"/g, '""')}"`;
  const rows = entries.map((e) =>
    [e.title, e.username, e.password, e.category, e.notes, e.createdAt].map(escapeCell).join(',')
  );
  return [headers.join(','), ...rows].join('\n');
}

function parseCsvToEntries(csvText: string): VaultEntry[] {
  const lines = csvText.split(/\r?\n/).filter((line) => line.trim().length > 0);
  if (lines.length < 2) return [];

  const parseLine = (line: string): string[] => {
    const result: string[] = [];
    let current = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const char = line[i];
      if (char === '"') {
        if (inQuotes && line[i + 1] === '"') {
          current += '"';
          i++;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (char === ',' && !inQuotes) {
        result.push(current);
        current = '';
      } else {
        current += char;
      }
    }
    result.push(current);
    return result;
  };

  const headers = parseLine(lines[0]).map((h) => h.trim().toLowerCase());
  const titleIdx = headers.indexOf('title');
  const userIdx = headers.indexOf('username');
  const passIdx = headers.indexOf('password');
  const catIdx = headers.indexOf('category');
  const notesIdx = headers.indexOf('notes');

  return lines.slice(1).map((line, idx) => {
    const cols = parseLine(line);
    const rawCat = (cols[catIdx] || 'Other') as Category;
    const validCat: Category = CATEGORIES.includes(rawCat) ? rawCat : 'Other';
    const now = Date.now() + idx;
    return {
      id: crypto.randomUUID(),
      title: cols[titleIdx] || `Imported Entry ${idx + 1}`,
      username: cols[userIdx] || '',
      password: cols[passIdx] || '',
      category: validCat,
      notes: cols[notesIdx] || '',
      createdAt: now,
      updatedAt: now,
    };
  });
}

// --- Main Application Component ---

export default function App() {
  // Vault State
  const [entries, setEntries] = useState<VaultEntry[]>(() => {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {
      // Fallback to starter entries
    }
    return [
      {
        id: 'demo-1',
        title: 'GitHub Enterprise',
        username: 'dev@keyforge.local',
        password: 'Tr9#vK2!mPx8@qL5$zW4',
        category: 'Work',
        notes: 'Primary SSH & repository signing account',
        createdAt: Date.now() - 86400000 * 3,
        updatedAt: Date.now() - 86400000 * 3,
      },
      {
        id: 'demo-2',
        title: 'Vanguard Index Portal',
        username: 'investor_88',
        password: 'Falcon-Glacier-Summit-742',
        category: 'Finance',
        notes: 'Hardware 2FA key enabled',
        createdAt: Date.now() - 86400000,
        updatedAt: Date.now() - 86400000,
      },
      {
        id: 'demo-3',
        title: 'Legacy Forum Login',
        username: 'retro_user',
        password: 'summer2022',
        category: 'Personal',
        notes: 'Needs password rotation',
        createdAt: Date.now() - 3600000,
        updatedAt: Date.now() - 3600000,
      },
    ];
  });

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(entries));
    } catch (err) {
      console.error('Failed to persist vault to localStorage:', err);
    }
  }, [entries]);

  // Generator State
  const [genConfig, setGenConfig] = useState<GeneratorConfig>({
    mode: 'password',
    length: 18,
    uppercase: true,
    lowercase: true,
    numbers: true,
    symbols: true,
    excludeAmbiguous: false,
    wordCount: 4,
    separator: '-',
    capitalizeWords: true,
    includeNumberInPhrase: true,
  });

  const [generatedPassword, setGeneratedPassword] = useState<string>(() =>
    generateSecret({
      mode: 'password',
      length: 18,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      excludeAmbiguous: false,
      wordCount: 4,
      separator: '-',
      capitalizeWords: true,
      includeNumberInPhrase: true,
    })
  );

  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Add / Edit Entry Form State
  const [editingId, setEditingId] = useState<string | null>(null);
  const [formTitle, setFormTitle] = useState('');
  const [formUsername, setFormUsername] = useState('');
  const [formPassword, setFormPassword] = useState('');
  const [formCategory, setFormCategory] = useState<Category>('Personal');
  const [formNotes, setFormNotes] = useState('');

  // Search, Filter & Sort State
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState<Category | 'All'>('All');
  const [onlyWeakFilter, setOnlyWeakFilter] = useState(false);
  const [sortBy, setSortBy] = useState<SortOption>('newest');
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});

  // Portability (Import / Export) Modal State
  const [showPortabilityModal, setShowPortabilityModal] = useState(false);
  const [exportFormat, setExportFormat] = useState<'encrypted-json' | 'plain-json' | 'csv'>('encrypted-json');
  const [exportMasterPassword, setExportMasterPassword] = useState('');
  const [importMode, setImportMode] = useState<'merge' | 'replace'>('merge');
  const [pendingEncryptedPayload, setPendingEncryptedPayload] = useState<EncryptedVaultPayload | null>(null);
  const [importDecryptPassword, setImportDecryptPassword] = useState('');
  const [portabilityStatus, setPortabilityStatus] = useState<{ type: 'success' | 'error'; text: string } | null>(
    null
  );

  // Handlers
  const handleRegenerate = (nextConfig: GeneratorConfig = genConfig) => {
    const secret = generateSecret(nextConfig);
    setGeneratedPassword(secret);
  };

  const updateGenConfig = <K extends keyof GeneratorConfig>(key: K, value: GeneratorConfig[K]) => {
    const updated = { ...genConfig, [key]: value };
    setGenConfig(updated);
    handleRegenerate(updated);
  };

  const copyToClipboard = async (text: string, id: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      // Fallback copy
      const el = document.createElement('textarea');
      el.value = text;
      document.body.appendChild(el);
      el.select();
      document.execCommand('copy');
      document.body.removeChild(el);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
    }
  };

  const useGeneratedInForm = () => {
    setFormPassword(generatedPassword);
  };

  const resetForm = () => {
    setEditingId(null);
    setFormTitle('');
    setFormUsername('');
    setFormPassword('');
    setFormCategory('Personal');
    setFormNotes('');
  };

  const handleSaveEntry = (e: React.FormEvent) => {
    e.preventDefault();
    if (!formTitle.trim() || !formPassword.trim()) return;

    const now = Date.now();
    if (editingId) {
      setEntries((prev) =>
        prev.map((item) =>
          item.id === editingId
            ? {
                ...item,
                title: formTitle.trim(),
                username: formUsername.trim(),
                password: formPassword,
                category: formCategory,
                notes: formNotes.trim(),
                updatedAt: now,
              }
            : item
        )
      );
    } else {
      const newEntry: VaultEntry = {
        id: crypto.randomUUID(),
        title: formTitle.trim(),
        username: formUsername.trim(),
        password: formPassword,
        category: formCategory,
        notes: formNotes.trim(),
        createdAt: now,
        updatedAt: now,
      };
      setEntries((prev) => [newEntry, ...prev]);
    }
    resetForm();
  };

  const startEditingEntry = (entry: VaultEntry) => {
    setEditingId(entry.id);
    setFormTitle(entry.title);
    setFormUsername(entry.username);
    setFormPassword(entry.password);
    setFormCategory(entry.category);
    setFormNotes(entry.notes);
  };

  const deleteEntry = (id: string) => {
    setEntries((prev) => prev.filter((e) => e.id !== id));
    if (editingId === id) resetForm();
  };

  const toggleReveal = (id: string) => {
    setRevealedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  // Filtered & Sorted Entries
  const weakCount = useMemo(
    () => entries.filter((e) => calculateEntropy(e.password).bits < 55).length,
    [entries]
  );

  const filteredAndSortedEntries = useMemo(() => {
    const query = searchQuery.toLowerCase().trim();

    const filtered = entries.filter((entry) => {
      if (selectedCategory !== 'All' && entry.category !== selectedCategory) return false;
      if (onlyWeakFilter && calculateEntropy(entry.password).bits >= 55) return false;
      if (!query) return true;
      return (
        entry.title.toLowerCase().includes(query) ||
        entry.username.toLowerCase().includes(query) ||
        entry.category.toLowerCase().includes(query) ||
        entry.notes.toLowerCase().includes(query)
      );
    });

    return [...filtered].sort((a, b) => {
      switch (sortBy) {
        case 'newest':
          return b.createdAt - a.createdAt;
        case 'oldest':
          return a.createdAt - b.createdAt;
        case 'title-asc':
          return a.title.localeCompare(b.title);
        case 'title-desc':
          return b.title.localeCompare(a.title);
        case 'strength-desc':
          return calculateEntropy(b.password).bits - calculateEntropy(a.password).bits;
        case 'strength-asc':
          return calculateEntropy(a.password).bits - calculateEntropy(b.password).bits;
        case 'category':
          return a.category.localeCompare(b.category) || a.title.localeCompare(b.title);
        default:
          return 0;
      }
    });
  }, [entries, searchQuery, selectedCategory, onlyWeakFilter, sortBy]);

  // Export Handler
  const handleExportDownload = async () => {
    setPortabilityStatus(null);
    try {
      let content = '';
      let filename = '';
      let mimeType = 'application/json';
      const dateStamp = new Date().toISOString().slice(0, 10);

      if (exportFormat === 'encrypted-json') {
        if (!exportMasterPassword || exportMasterPassword.length < 4) {
          setPortabilityStatus({
            type: 'error',
            text: 'Enter a Master Password (at least 4 characters) to encrypt your backup.',
          });
          return;
        }
        const payload = await encryptVaultData(entries, exportMasterPassword);
        content = JSON.stringify(payload, null, 2);
        filename = `keyforge-vault-encrypted-${dateStamp}.json`;
      } else if (exportFormat === 'plain-json') {
        content = JSON.stringify(entries, null, 2);
        filename = `keyforge-vault-plain-${dateStamp}.json`;
      } else {
        content = entriesToCsv(entries);
        filename = `keyforge-vault-${dateStamp}.csv`;
        mimeType = 'text/csv';
      }

      const blob = new Blob([content], { type: mimeType });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);

      setPortabilityStatus({
        type: 'success',
        text: `Exported ${entries.length} entries to ${filename}`,
      });
    } catch (err) {
      setPortabilityStatus({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to export vault.',
      });
    }
  };

  // Import File Handler
  const applyImportedEntries = (imported: VaultEntry[]) => {
    const normalized: VaultEntry[] = imported.map((item, idx) => ({
      id: item.id || crypto.randomUUID(),
      title: item.title || `Entry ${idx + 1}`,
      username: item.username || '',
      password: item.password || '',
      category: CATEGORIES.includes(item.category) ? item.category : 'Other',
      notes: item.notes || '',
      createdAt: item.createdAt || Date.now() + idx,
      updatedAt: item.updatedAt || Date.now() + idx,
    }));

    if (importMode === 'replace') {
      setEntries(normalized);
    } else {
      setEntries((prev) => {
        const existingIds = new Set(prev.map((p) => p.id));
        const deduped = normalized.map((n) =>
          existingIds.has(n.id) ? { ...n, id: crypto.randomUUID() } : n
        );
        return [...deduped, ...prev];
      });
    }

    setPendingEncryptedPayload(null);
    setImportDecryptPassword('');
    setPortabilityStatus({
      type: 'success',
      text: `Successfully imported ${normalized.length} entries (${importMode}).`,
    });
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    setPortabilityStatus(null);
    setPendingEncryptedPayload(null);
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result || '');
      try {
        if (file.name.toLowerCase().endsWith('.csv')) {
          const parsedCsv = parseCsvToEntries(text);
          if (parsedCsv.length === 0) {
            throw new Error('No valid entries found in CSV file.');
          }
          applyImportedEntries(parsedCsv);
          return;
        }

        const parsedJson = JSON.parse(text);
        if (parsedJson && parsedJson.encrypted === true && parsedJson.ciphertext) {
          setPendingEncryptedPayload(parsedJson as EncryptedVaultPayload);
          setPortabilityStatus({
            type: 'success',
            text: 'Encrypted vault detected. Enter your Master Password below to unlock.',
          });
        } else if (Array.isArray(parsedJson)) {
          applyImportedEntries(parsedJson);
        } else {
          throw new Error('Unrecognized vault file format.');
        }
      } catch (err) {
        setPortabilityStatus({
          type: 'error',
          text: err instanceof Error ? err.message : 'Invalid backup file.',
        });
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleDecryptAndImport = async () => {
    if (!pendingEncryptedPayload) return;
    try {
      const decrypted = await decryptVaultData(pendingEncryptedPayload, importDecryptPassword);
      applyImportedEntries(decrypted);
    } catch {
      setPortabilityStatus({
        type: 'error',
        text: 'Decryption failed. Check that your Master Password is exact.',
      });
    }
  };

  const genStrength = calculateEntropy(generatedPassword);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 font-sans selection:bg-cyan-500/30">
      {/* Top Navbar */}
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
              <Shield className="w-5 h-5 text-white" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight text-white">KeyForge Vault</h1>
                <span className="text-[11px] font-medium px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                  Portable Offline
                </span>
              </div>
              <p className="text-xs text-slate-400 hidden sm:block">
                Client-Side CSPRNG Generator & AES-256 Encrypted Password Sorter
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            {weakCount > 0 && (
              <button
                onClick={() => setOnlyWeakFilter((prev) => !prev)}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition ${
                  onlyWeakFilter
                    ? 'bg-rose-500/20 text-rose-200 border-rose-500/50'
                    : 'bg-rose-500/10 text-rose-300 border-rose-500/25 hover:bg-rose-500/20'
                }`}
                title="Filter weak passwords"
              >
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>{weakCount} Weak</span>
              </button>
            )}

            <button
              onClick={() => {
                setPortabilityStatus(null);
                setShowPortabilityModal(true);
              }}
              className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-100 text-sm font-medium border border-slate-700 transition cursor-pointer"
            >
              <FolderOpen className="w-4 h-4 text-cyan-400" />
              <span>Export / Import</span>
            </button>
          </div>
        </div>
      </header>

      {/* Main Content Grid */}
      <main className="max-w-7xl mx-auto px-4 sm:px-6 py-6 grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left Column: Generator + Add/Edit Entry */}
        <div className="lg:col-span-5 space-y-6">
          {/* Password Generator Card */}
          <section className="bg-slate-900/90 border border-slate-800 rounded-2xl p-5 shadow-xl">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-cyan-400" />
                <h2 className="font-semibold text-white">Secret Generator</h2>
              </div>

              <div className="flex bg-slate-950 p-1 rounded-lg border border-slate-800 text-xs">
                <button
                  type="button"
                  onClick={() => updateGenConfig('mode', 'password')}
                  className={`px-2.5 py-1 rounded-md font-medium transition ${
                    genConfig.mode === 'password'
                      ? 'bg-cyan-500 text-slate-950'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Characters
                </button>
                <button
                  type="button"
                  onClick={() => updateGenConfig('mode', 'passphrase')}
                  className={`px-2.5 py-1 rounded-md font-medium transition ${
                    genConfig.mode === 'passphrase'
                      ? 'bg-cyan-500 text-slate-950'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Passphrase
                </button>
              </div>
            </div>

            {/* Generated Output Box */}
            <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 mb-3">
              <div className="flex items-center justify-between gap-2">
                <code className="font-mono text-base sm:text-lg text-cyan-300 break-all select-all">
                  {generatedPassword}
                </code>
                <div className="flex items-center gap-1 shrink-0">
                  <button
                    type="button"
                    onClick={() => handleRegenerate()}
                    className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
                    title="Regenerate"
                  >
                    <RefreshCw className="w-4 h-4" />
                  </button>
                  <button
                    type="button"
                    onClick={() => copyToClipboard(generatedPassword, 'gen')}
                    className="p-2 rounded-lg text-slate-400 hover:text-cyan-300 hover:bg-slate-800 transition"
                    title="Copy password"
                  >
                    {copiedId === 'gen' ? (
                      <Check className="w-4 h-4 text-emerald-400" />
                    ) : (
                      <Copy className="w-4 h-4" />
                    )}
                  </button>
                </div>
              </div>

              {/* Strength Meter */}
              <div className="mt-3">
                <div className="flex items-center justify-between text-xs mb-1">
                  <span className={`font-medium ${genStrength.color}`}>{genStrength.label}</span>
                  <span className="text-slate-400 font-mono">{genStrength.bits} bits entropy</span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className={`h-full transition-all duration-300 ${genStrength.barColor}`}
                    style={{ width: `${genStrength.percent}%` }}
                  />
                </div>
              </div>
            </div>

            {/* Generator Controls */}
            {genConfig.mode === 'password' ? (
              <div className="space-y-3.5 text-sm">
                <div>
                  <div className="flex justify-between text-xs text-slate-300 mb-1">
                    <span>Length</span>
                    <span className="font-mono text-cyan-400 font-semibold">{genConfig.length} chars</span>
                  </div>
                  <input
                    type="range"
                    min={8}
                    max={64}
                    value={genConfig.length}
                    onChange={(e) => updateGenConfig('length', Number(e.target.value))}
                    className="w-full accent-cyan-400 cursor-pointer"
                  />
                </div>

                <div className="grid grid-cols-2 gap-2 text-xs">
                  {(
                    [
                      ['uppercase', 'Uppercase (A-Z)'],
                      ['lowercase', 'Lowercase (a-z)'],
                      ['numbers', 'Numbers (0-9)'],
                      ['symbols', 'Symbols (!@#$%)'],
                      ['excludeAmbiguous', 'No Ambiguous (0O1lI)'],
                    ] as const
                  ).map(([key, label]) => (
                    <label
                      key={key}
                      className="flex items-center gap-2 p-2 rounded-lg bg-slate-950/70 border border-slate-800/80 cursor-pointer hover:border-slate-700"
                    >
                      <input
                        type="checkbox"
                        checked={genConfig[key]}
                        onChange={(e) => updateGenConfig(key, e.target.checked)}
                        className="rounded accent-cyan-500"
                      />
                      <span className="text-slate-300">{label}</span>
                    </label>
                  ))}
                </div>
              </div>
            ) : (
              <div className="space-y-3.5 text-sm">
                <div>
                  <div className="flex justify-between text-xs text-slate-300 mb-1">
                    <span>Word Count</span>
                    <span className="font-mono text-cyan-400 font-semibold">{genConfig.wordCount} words</span>
                  </div>
                  <input
                    type="range"
                    min={3}
                    max={8}
                    value={genConfig.wordCount}
                    onChange={(e) => updateGenConfig('wordCount', Number(e.target.value))}
                    className="w-full accent-cyan-400 cursor-pointer"
                  />
                </div>

                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div className="flex items-center justify-between p-2 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <span className="text-slate-300">Separator</span>
                    <select
                      value={genConfig.separator}
                      onChange={(e) => updateGenConfig('separator', e.target.value)}
                      className="bg-slate-900 border border-slate-700 rounded px-2 py-0.5 text-cyan-300 font-mono"
                    >
                      <option value="-">-</option>
                      <option value="_">_</option>
                      <option value=".">.</option>
                      <option value=" ">Space</option>
                    </select>
                  </div>

                  <label className="flex items-center gap-2 p-2 rounded-lg bg-slate-950/70 border border-slate-800/80 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={genConfig.capitalizeWords}
                      onChange={(e) => updateGenConfig('capitalizeWords', e.target.checked)}
                      className="rounded accent-cyan-500"
                    />
                    <span className="text-slate-300">Capitalize</span>
                  </label>

                  <label className="col-span-2 flex items-center gap-2 p-2 rounded-lg bg-slate-950/70 border border-slate-800/80 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={genConfig.includeNumberInPhrase}
                      onChange={(e) => updateGenConfig('includeNumberInPhrase', e.target.checked)}
                      className="rounded accent-cyan-500"
                    />
                    <span className="text-slate-300">Append random 3-digit number</span>
                  </label>
                </div>
              </div>
            )}

            <button
              type="button"
              onClick={useGeneratedInForm}
              className="mt-4 w-full py-2 px-3 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 text-xs font-semibold transition flex items-center justify-center gap-1.5 cursor-pointer"
            >
              <Key className="w-3.5 h-3.5" />
              <span>Use Generated Password in Vault Form</span>
            </button>
          </section>

          {/* Add / Edit Vault Entry Card */}
          <section className="bg-slate-900/90 border border-slate-800 rounded-2xl p-5 shadow-xl">
            <div className="flex items-center justify-between mb-4">
              <h2 className="font-semibold text-white flex items-center gap-2">
                {editingId ? (
                  <>
                    <Edit3 className="w-4 h-4 text-amber-400" />
                    <span>Edit Credential</span>
                  </>
                ) : (
                  <>
                    <Plus className="w-4 h-4 text-emerald-400" />
                    <span>Save New Credential</span>
                  </>
                )}
              </h2>
              {editingId && (
                <button
                  type="button"
                  onClick={resetForm}
                  className="text-xs text-slate-400 hover:text-white underline"
                >
                  Cancel Edit
                </button>
              )}
            </div>

            <form onSubmit={handleSaveEntry} className="space-y-3 text-sm">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Service / Website *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g., AWS Console, ProtonMail"
                  value={formTitle}
                  onChange={(e) => setFormTitle(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none text-white"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Username / Email</label>
                  <input
                    type="text"
                    placeholder="user@domain.com"
                    value={formUsername}
                    onChange={(e) => setFormUsername(e.target.value)}
                    className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none text-white"
                  />
                </div>

                <div>
                  <label className="block text-xs text-slate-400 mb-1">Category</label>
                  <select
                    value={formCategory}
                    onChange={(e) => setFormCategory(e.target.value as Category)}
                    className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none text-white"
                  >
                    {CATEGORIES.map((cat) => (
                      <option key={cat} value={cat}>
                        {cat}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Password *</label>
                <div className="relative">
                  <input
                    type="text"
                    required
                    placeholder="Enter or generate password"
                    value={formPassword}
                    onChange={(e) => setFormPassword(e.target.value)}
                    className="w-full px-3 py-2 pr-20 rounded-xl bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none font-mono text-cyan-200"
                  />
                  <button
                    type="button"
                    onClick={() => setFormPassword(generateSecret(genConfig))}
                    className="absolute right-2 top-1/2 -translate-y-1/2 px-2 py-1 text-[11px] rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300"
                  >
                    Fill New
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Notes (Optional)</label>
                <input
                  type="text"
                  placeholder="2FA backup hint, recovery email, etc."
                  value={formNotes}
                  onChange={(e) => setFormNotes(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none text-white"
                />
              </div>

              <button
                type="submit"
                className="w-full py-2.5 px-4 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white font-semibold shadow-lg shadow-cyan-500/20 transition cursor-pointer"
              >
                {editingId ? 'Update Credential' : 'Save to Vault'}
              </button>
            </form>
          </section>
        </div>

        {/* Right Column: Search, Sorting & Vault List */}
        <div className="lg:col-span-7 space-y-4">
          {/* Toolbar */}
          <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-4 space-y-3">
            <div className="flex flex-col sm:flex-row gap-3">
              {/* Search Box */}
              <div className="relative flex-1">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  placeholder="Search title, username, category, or notes..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="w-full pl-9 pr-3 py-2 rounded-xl bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none text-sm text-white"
                />
              </div>

              {/* Sort Dropdown */}
              <div className="flex items-center gap-2 shrink-0">
                <ArrowUpDown className="w-4 h-4 text-slate-400" />
                <select
                  value={sortBy}
                  onChange={(e) => setSortBy(e.target.value as SortOption)}
                  className="px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none text-sm text-slate-200"
                >
                  <option value="newest">Newest Added</option>
                  <option value="oldest">Oldest Added</option>
                  <option value="title-asc">Title (A → Z)</option>
                  <option value="title-desc">Title (Z → A)</option>
                  <option value="strength-desc">Strength (Strongest First)</option>
                  <option value="strength-asc">Strength (Weakest First)</option>
                  <option value="category">Group by Category</option>
                </select>
              </div>
            </div>

            {/* Category Filter Pills */}
            <div className="flex flex-wrap items-center gap-1.5">
              {(['All', ...CATEGORIES] as const).map((cat) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setSelectedCategory(cat)}
                  className={`px-3 py-1 rounded-lg text-xs font-medium transition cursor-pointer ${
                    selectedCategory === cat
                      ? 'bg-cyan-500 text-slate-950 font-semibold'
                      : 'bg-slate-950 text-slate-400 hover:text-white border border-slate-800'
                  }`}
                >
                  {cat}
                </button>
              ))}

              {onlyWeakFilter && (
                <button
                  type="button"
                  onClick={() => setOnlyWeakFilter(false)}
                  className="ml-auto text-xs text-rose-300 hover:text-rose-200 underline"
                >
                  Clear weak filter
                </button>
              )}
            </div>
          </div>

          {/* Vault Count Bar */}
          <div className="flex items-center justify-between px-1 text-xs text-slate-400">
            <span>
              Showing <strong className="text-slate-200">{filteredAndSortedEntries.length}</strong> of{' '}
              <strong className="text-slate-200">{entries.length}</strong> stored credentials
            </span>
            <span>Local Storage Auto-Saved</span>
          </div>

          {/* Entries List */}
          {filteredAndSortedEntries.length === 0 ? (
            <div className="bg-slate-900/50 border border-dashed border-slate-800 rounded-2xl p-12 text-center">
              <Key className="w-10 h-10 text-slate-600 mx-auto mb-3" />
              <h3 className="text-slate-300 font-medium">No credentials match your filters</h3>
              <p className="text-xs text-slate-500 mt-1">
                Generate a password on the left and save it, or import an existing vault backup.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {filteredAndSortedEntries.map((entry) => {
                const isRevealed = !!revealedIds[entry.id];
                const strength = calculateEntropy(entry.password);

                return (
                  <div
                    key={entry.id}
                    className="bg-slate-900/90 border border-slate-800 hover:border-slate-700 rounded-2xl p-4 transition shadow-md"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-2">
                          <h3 className="font-semibold text-white text-base">{entry.title}</h3>
                          <span
                            className={`text-[11px] px-2 py-0.5 rounded-full border font-medium ${
                              CATEGORY_COLORS[entry.category]
                            }`}
                          >
                            {entry.category}
                          </span>
                          <span className={`text-[11px] font-medium ${strength.color}`}>
                            • {strength.label} ({strength.bits}b)
                          </span>
                        </div>
                        {entry.username && (
                          <div className="flex items-center gap-1.5 mt-1 text-xs text-slate-400">
                            <span>{entry.username}</span>
                            <button
                              type="button"
                              onClick={() => copyToClipboard(entry.username, `${entry.id}-user`)}
                              className="text-slate-500 hover:text-cyan-300 transition"
                              title="Copy username"
                            >
                              {copiedId === `${entry.id}-user` ? (
                                <Check className="w-3.5 h-3.5 text-emerald-400" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </div>
                        )}
                      </div>

                      {/* Action Buttons */}
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => startEditingEntry(entry)}
                          className="p-2 rounded-lg text-slate-400 hover:text-amber-300 hover:bg-slate-800 transition"
                          title="Edit entry"
                        >
                          <Edit3 className="w-4 h-4" />
                        </button>
                        <button
                          type="button"
                          onClick={() => deleteEntry(entry.id)}
                          className="p-2 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-slate-800 transition"
                          title="Delete entry"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </div>

                    {/* Password Display Row */}
                    <div className="mt-3 flex items-center justify-between gap-2 bg-slate-950 border border-slate-800/90 rounded-xl px-3 py-2">
                      <code className="font-mono text-sm text-cyan-200 break-all">
                        {isRevealed ? entry.password : '•'.repeat(Math.min(20, Math.max(10, entry.password.length)))}
                      </code>
                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          onClick={() => toggleReveal(entry.id)}
                          className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
                          title={isRevealed ? 'Hide password' : 'Show password'}
                        >
                          {isRevealed ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                        </button>
                        <button
                          type="button"
                          onClick={() => copyToClipboard(entry.password, `${entry.id}-pass`)}
                          className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 transition"
                        >
                          {copiedId === `${entry.id}-pass` ? (
                            <>
                              <Check className="w-3.5 h-3.5 text-emerald-400" />
                              <span className="text-emerald-300">Copied</span>
                            </>
                          ) : (
                            <>
                              <Copy className="w-3.5 h-3.5" />
                              <span>Copy</span>
                            </>
                          )}
                        </button>
                      </div>
                    </div>

                    {/* Footer Notes & Timestamp */}
                    {(entry.notes || entry.createdAt) && (
                      <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
                        <span>{entry.notes}</span>
                        <span>Added {new Date(entry.createdAt).toLocaleDateString()}</span>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </main>

      {/* Export / Import Modal */}
      {showPortabilityModal && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-lg w-full p-6 shadow-2xl space-y-5">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Shield className="w-5 h-5 text-cyan-400" />
                <h3 className="font-bold text-white text-lg">Portable Vault Backup & Restore</h3>
              </div>
              <button
                type="button"
                onClick={() => setShowPortabilityModal(false)}
                className="p-1 rounded-lg text-slate-400 hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {portabilityStatus && (
              <div
                className={`p-3 rounded-xl text-xs font-medium border ${
                  portabilityStatus.type === 'success'
                    ? 'bg-emerald-500/15 text-emerald-200 border-emerald-500/30'
                    : 'bg-rose-500/15 text-rose-200 border-rose-500/30'
                }`}
              >
                {portabilityStatus.text}
              </div>
            )}

            {/* Export Section */}
            <div className="space-y-3">
              <h4 className="text-sm font-semibold text-slate-200 flex items-center gap-1.5">
                <Download className="w-4 h-4 text-cyan-400" />
                <span>1. Export Vault File</span>
              </h4>

              <div className="grid grid-cols-3 gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => setExportFormat('encrypted-json')}
                  className={`p-2.5 rounded-xl border text-left transition ${
                    exportFormat === 'encrypted-json'
                      ? 'bg-cyan-500/15 border-cyan-500 text-cyan-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400'
                  }`}
                >
                  <Lock className="w-4 h-4 mb-1 text-cyan-400" />
                  <div className="font-semibold">AES-256 JSON</div>
                  <div className="text-[10px] opacity-75">Encrypted backup</div>
                </button>

                <button
                  type="button"
                  onClick={() => setExportFormat('plain-json')}
                  className={`p-2.5 rounded-xl border text-left transition ${
                    exportFormat === 'plain-json'
                      ? 'bg-cyan-500/15 border-cyan-500 text-cyan-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400'
                  }`}
                >
                  <FileJson className="w-4 h-4 mb-1 text-amber-400" />
                  <div className="font-semibold">Plain JSON</div>
                  <div className="text-[10px] opacity-75">Unencrypted</div>
                </button>

                <button
                  type="button"
                  onClick={() => setExportFormat('csv')}
                  className={`p-2.5 rounded-xl border text-left transition ${
                    exportFormat === 'csv'
                      ? 'bg-cyan-500/15 border-cyan-500 text-cyan-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400'
                  }`}
                >
                  <FileSpreadsheet className="w-4 h-4 mb-1 text-emerald-400" />
                  <div className="font-semibold">Plain CSV</div>
                  <div className="text-[10px] opacity-75">Spreadsheet ready</div>
                </button>
              </div>

              {exportFormat === 'encrypted-json' && (
                <div>
                  <label className="block text-xs text-slate-400 mb-1">
                    Encryption Master Password
                  </label>
                  <input
                    type="password"
                    placeholder="Enter strong password to lock file..."
                    value={exportMasterPassword}
                    onChange={(e) => setExportMasterPassword(e.target.value)}
                    className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none text-sm text-white"
                  />
                </div>
              )}

              <button
                type="button"
                onClick={handleExportDownload}
                className="w-full py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition cursor-pointer"
              >
                Download Backup ({entries.length} items)
              </button>
            </div>

            <hr className="border-slate-800" />

            {/* Import Section */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h4 className="text-sm font-semibold text-slate-200 flex items-center gap-1.5">
                  <Upload className="w-4 h-4 text-emerald-400" />
                  <span>2. Import Vault File (.json or .csv)</span>
                </h4>

                <div className="flex bg-slate-950 p-0.5 rounded-lg border border-slate-800 text-xs">
                  <button
                    type="button"
                    onClick={() => setImportMode('merge')}
                    className={`px-2 py-0.5 rounded ${
                      importMode === 'merge' ? 'bg-slate-800 text-white' : 'text-slate-400'
                    }`}
                  >
                    Merge
                  </button>
                  <button
                    type="button"
                    onClick={() => setImportMode('replace')}
                    className={`px-2 py-0.5 rounded ${
                      importMode === 'replace' ? 'bg-rose-500/20 text-rose-300' : 'text-slate-400'
                    }`}
                  >
                    Replace
                  </button>
                </div>
              </div>

              <label className="flex flex-col items-center justify-center p-4 border-2 border-dashed border-slate-700 hover:border-cyan-500 rounded-xl bg-slate-950/60 cursor-pointer transition">
                <Upload className="w-5 h-5 text-slate-400 mb-1" />
                <span className="text-xs text-slate-300 font-medium">
                  Click to select encrypted JSON, plain JSON, or CSV
                </span>
                <input
                  type="file"
                  accept=".json,.csv"
                  onChange={handleFileUpload}
                  className="hidden"
                />
              </label>

              {pendingEncryptedPayload && (
                <div className="p-3 rounded-xl bg-slate-950 border border-cyan-500/40 space-y-2.5">
                  <div className="flex items-center gap-1.5 text-xs text-cyan-300 font-medium">
                    <Unlock className="w-3.5 h-3.5" />
                    <span>Enter Master Password to Decrypt Imported Vault</span>
                  </div>
                  <div className="flex gap-2">
                    <input
                      type="password"
                      placeholder="Master Password..."
                      value={importDecryptPassword}
                      onChange={(e) => setImportDecryptPassword(e.target.value)}
                      className="flex-1 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-500"
                    />
                    <button
                      type="button"
                      onClick={handleDecryptAndImport}
                      className="px-4 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs"
                    >
                      Unlock
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}