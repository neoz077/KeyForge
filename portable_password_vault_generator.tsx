import React, { useState, useEffect, useMemo, useRef } from 'react';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  Key,
  Copy,
  Check,
  RefreshCw,
  Plus,
  Search,
  Filter,
  ArrowUpDown,
  Download,
  Upload,
  Eye,
  EyeOff,
  Trash2,
  Edit3,
  Lock,
  Unlock,
  Sun,
  Moon,
  AlertTriangle,
  Info,
  FileJson,
  FileSpreadsheet,
  Sparkles,
  X,
  Save,
  Tag,
  Clock,
  Sliders,
  CheckCircle2
} from 'lucide-react';

// --- Built-in Wordlist for Passphrase Generation ---
const WORDLIST = [
  'alpha', 'anchor', 'apricot', 'arctic', 'astronaut', 'autumn', 'avocado', 'azure',
  'bamboo', 'beacon', 'breeze', 'bridge', 'bronze', 'canyon', 'cascade', 'cedar',
  'cipher', 'cobalt', 'comet', 'compass', 'coral', 'cosmos', 'crimson', 'crystal',
  'cypress', 'dawn', 'delta', 'diamond', 'dolphin', 'dragon', 'dynamo', 'eclipse',
  'emerald', 'equinox', 'falcon', 'fjord', 'flamingo', 'forest', 'fortress', 'fossil',
  'galaxy', 'garnet', 'glacier', 'granite', 'gravity', 'griffin', 'harbor', 'harmony',
  'harvest', 'hazel', 'horizon', 'hurricane', 'indigo', 'infinity', 'island', 'ivory',
  'jade', 'jaguar', 'jasmine', 'journey', 'juniper', 'kestrel', 'kinetic', 'kingdom',
  'lagoon', 'lantern', 'lavender', 'legacy', 'lightning', 'lotus', 'lunar', 'magnet',
  'mammoth', 'maple', 'marble', 'meadow', 'mercury', 'meteor', 'mirage', 'monarch',
  'monsoon', 'mosaic', 'mountain', 'nebula', 'nectar', 'neptune', 'nomad', 'nova',
  'obsidian', 'ocean', 'odyssey', 'olive', 'onyx', 'opal', 'oracle', 'orbit',
  'orchid', 'orion', 'osprey', 'outpost', 'pacific', 'paladin', 'panther', 'paradox',
  'pebble', 'pegasus', 'pendulum', 'penguin', 'phantom', 'phoenix', 'pioneer', 'planet',
  'platinum', 'polaris', 'prism', 'pulsar', 'pyramid', 'python', 'quantum', 'quartz',
  'quasar', 'quest', 'radiant', 'rainbow', 'raptor', 'raven', 'redwood', 'reef',
  'relic', 'river', 'ruby', 'saffron', 'sapphire', 'saturn', 'scarlet', 'scepter',
  'scorpion', 'sentinel', 'sequoia', 'serenity', 'shadow', 'sierra', 'silver', 'solstice',
  'sonata', 'spectrum', 'sphinx', 'spiral', 'spruce', 'starlight', 'storm', 'summit',
  'sunflower', 'supernova', 'sycamore', 'tempest', 'terra', 'thistle', 'thunder', 'tiger',
  'titan', 'topaz', 'tornado', 'trident', 'trinity', 'tundra', 'turbulence', 'turquoise',
  'twilight', 'typhoon', 'unicorn', 'utopia', 'valkyrie', 'valley', 'vanguard', 'velocity',
  'velvet', 'vermilion', 'vertex', 'vesper', 'viking', 'violet', 'volcano', 'vortex',
  'voyager', 'walnut', 'waterfall', 'whisper', 'wildfire', 'willow', 'winter', 'wisteria',
  'wolf', 'wonder', 'zenith', 'zephyr', 'zircon', 'zodiac'
];

const CATEGORIES = ['Work', 'Personal', 'Finance', 'Social', 'Other'];

const CATEGORY_COLORS = {
  Work: 'bg-blue-500/15 text-blue-600 dark:text-blue-400 border-blue-500/30',
  Personal: 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30',
  Finance: 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30',
  Social: 'bg-purple-500/15 text-purple-600 dark:text-purple-400 border-purple-500/30',
  Other: 'bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30'
};

// --- Cryptographically Secure Random Helper ---
function secureRandomInt(max) {
  if (max <= 0) return 0;
  const array = new Uint32Array(1);
  const limit = Math.floor(0xffffffff / max) * max;
  let randomValue;
  do {
    window.crypto.getRandomValues(array);
    randomValue = array[0];
  } while (randomValue >= limit);
  return randomValue % max;
}

// --- Password Strength & Entropy Calculator ---
function calculatePasswordStrength(password) {
  if (!password) {
    return { entropy: 0, score: 0, label: 'Empty', color: 'bg-slate-300 dark:bg-slate-700', textColor: 'text-slate-500', isWeak: true };
  }

  let poolSize = 0;
  if (/[a-z]/.test(password)) poolSize += 26;
  if (/[A-Z]/.test(password)) poolSize += 26;
  if (/[0-9]/.test(password)) poolSize += 10;
  if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;

  // Estimate entropy (bits)
  let entropy = Math.round(password.length * Math.log2(Math.max(poolSize, 1)));

  // Penalize repeated characters or simple sequences slightly
  const uniqueChars = new Set(password).size;
  if (uniqueChars < password.length * 0.5) {
    entropy = Math.round(entropy * 0.75);
  }

  if (entropy < 36) {
    return { entropy, score: 1, label: 'Very Weak', color: 'bg-rose-500', textColor: 'text-rose-500', isWeak: true };
  } else if (entropy < 55) {
    return { entropy, score: 2, label: 'Weak', color: 'bg-orange-500', textColor: 'text-orange-500', isWeak: true };
  } else if (entropy < 75) {
    return { entropy, score: 3, label: 'Good', color: 'bg-amber-400', textColor: 'text-amber-500', isWeak: false };
  } else if (entropy < 100) {
    return { entropy, score: 4, label: 'Strong', color: 'bg-emerald-500', textColor: 'text-emerald-500', isWeak: false };
  } else {
    return { entropy, score: 5, label: 'Very Strong', color: 'bg-teal-500', textColor: 'text-teal-500', isWeak: false };
  }
}

// --- Web Crypto API AES-GCM Encryption / Decryption Helpers ---
async function deriveKey(passphrase, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await window.crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveBits', 'deriveKey']
  );
  return window.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: 150000,
      hash: 'SHA-256'
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

function bufferToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return window.btoa(binary);
}

function base64ToBuffer(base64) {
  const binary = window.atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function encryptVaultData(plainText, passphrase) {
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt);
  const enc = new TextEncoder();
  const ciphertext = await window.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv },
    key,
    enc.encode(plainText)
  );
  return JSON.stringify({
    encrypted: true,
    algorithm: 'AES-GCM-256',
    kdf: 'PBKDF2-SHA256-150k',
    salt: bufferToBase64(salt),
    iv: bufferToBase64(iv),
    ciphertext: bufferToBase64(ciphertext),
    exportedAt: new Date().toISOString()
  }, null, 2);
}

async function decryptVaultData(encryptedJsonObj, passphrase) {
  const salt = base64ToBuffer(encryptedJsonObj.salt);
  const iv = base64ToBuffer(encryptedJsonObj.iv);
  const ciphertext = base64ToBuffer(encryptedJsonObj.ciphertext);
  const key = await deriveKey(passphrase, salt);
  const decryptedBuffer = await window.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv },
    key,
    ciphertext
  );
  const dec = new TextDecoder();
  return dec.decode(decryptedBuffer);
}

// --- CSV Parsing & Formatting Helpers ---
function escapeCsvCell(val) {
  const str = String(val ?? '');
  if (str.includes('"') || str.includes(',') || str.includes('\n') || str.includes('\r')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function entriesToCsv(entries) {
  const headers = ['id', 'title', 'username', 'category', 'password', 'notes', 'createdAt', 'updatedAt'];
  const rows = entries.map((e) =>
    headers.map((h) => escapeCsvCell(e[h])).join(',')
  );
  return [headers.join(','), ...rows].join('\n');
}

function parseCsvToEntries(csvText) {
  const rows = [];
  let currentRow = [];
  let currentCell = '';
  let insideQuotes = false;

  for (let i = 0; i < csvText.length; i++) {
    const char = csvText[i];
    const nextChar = csvText[i + 1];

    if (insideQuotes) {
      if (char === '"' && nextChar === '"') {
        currentCell += '"';
        i++;
      } else if (char === '"') {
        insideQuotes = false;
      } else {
        currentCell += char;
      }
    } else {
      if (char === '"') {
        insideQuotes = true;
      } else if (char === ',') {
        currentRow.push(currentCell);
        currentCell = '';
      } else if (char === '\r' && nextChar === '\n') {
        currentRow.push(currentCell);
        rows.push(currentRow);
        currentRow = [];
        currentCell = '';
        i++;
      } else if (char === '\n' || char === '\r') {
        currentRow.push(currentCell);
        rows.push(currentRow);
        currentRow = [];
        currentCell = '';
      } else {
        currentCell += char;
      }
    }
  }
  if (currentCell.length > 0 || currentRow.length > 0) {
    currentRow.push(currentCell);
    rows.push(currentRow);
  }

  if (rows.length < 2) return [];

  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const entries = [];

  for (let i = 1; i < rows.length; i++) {
    const row = rows[i];
    if (row.every((c) => !c.trim())) continue;
    const obj = {};
    headers.forEach((h, idx) => {
      obj[h] = row[idx] ?? '';
    });

    const now = new Date().toISOString();
    entries.push({
      id: obj.id || crypto.randomUUID(),
      title: obj.title || obj.service || obj.name || 'Imported Entry',
      username: obj.username || obj.email || '',
      category: CATEGORIES.includes(obj.category) ? obj.category : 'Other',
      password: obj.password || '',
      notes: obj.notes || '',
      createdAt: obj.createdat || obj.created_at || now,
      updatedAt: obj.updatedat || obj.updated_at || now
    });
  }
  return entries;
}

// --- Sample Initial Demo Data (only if storage is empty on first run) ---
const INITIAL_SAMPLE_ENTRIES = [
  {
    id: 'sample-1',
    title: 'GitHub Developer Account',
    username: 'alex.dev@example.com',
    category: 'Work',
    password: 'Tr9#vK2$mP8@qL5!wX9&zR4',
    notes: '2FA enabled via hardware security key. Recovery codes stored offline.',
    createdAt: new Date(Date.now() - 86400000 * 5).toISOString(),
    updatedAt: new Date(Date.now() - 86400000 * 2).toISOString()
  },
  {
    id: 'sample-2',
    title: 'Vanguard Index Portal',
    username: 'alex_investor',
    category: 'Finance',
    password: 'harbor-crimson-falcon-94-prism',
    notes: 'Primary retirement & brokerage account.',
    createdAt: new Date(Date.now() - 86400000 * 12).toISOString(),
    updatedAt: new Date(Date.now() - 86400000 * 12).toISOString()
  },
  {
    id: 'sample-3',
    title: 'Legacy Forum Login',
    username: 'alex99',
    category: 'Social',
    password: 'Password123!',
    notes: 'Old account - needs password rotation.',
    createdAt: new Date(Date.now() - 86400000 * 30).toISOString(),
    updatedAt: new Date(Date.now() - 86400000 * 30).toISOString()
  }
];

export default function App() {
  // --- Theme State ---
  const [darkMode, setDarkMode] = useState(() => {
    try {
      const saved = localStorage.getItem('pv_theme');
      if (saved) return saved === 'dark';
      return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    } catch {
      return true;
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem('pv_theme', darkMode ? 'dark' : 'light');
    } catch {
      // Ignore storage errors in sandboxed/private modes
    }
  }, [darkMode]);

  // --- Vault Entries State (In-memory + localStorage persistence) ---
  const [entries, setEntries] = useState(() => {
    try {
      const saved = localStorage.getItem('pv_vault_entries');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {
      // Fallback to initial entries
    }
    return INITIAL_SAMPLE_ENTRIES;
  });

  useEffect(() => {
    try {
      localStorage.setItem('pv_vault_entries', JSON.stringify(entries));
    } catch {
      // In-memory state continues seamlessly even if localStorage is blocked
    }
  }, [entries]);

  // --- Toast / Notification Banner State ---
  const [toast, setToast] = useState(null);
  const showToast = (message, type = 'success') => {
    setToast({ message, type, id: Date.now() });
  };

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 3800);
    return () => clearTimeout(timer);
  }, [toast]);

  // --- Password Generator State ---
  const [genMode, setGenMode] = useState('random'); // 'random' | 'passphrase'
  const [length, setLength] = useState(18);
  const [useUpper, setUseUpper] = useState(true);
  const [useLower, setUseLower] = useState(true);
  const [useNumbers, setUseNumbers] = useState(true);
  const [useSymbols, setUseSymbols] = useState(true);
  const [excludeAmbiguous, setExcludeAmbiguous] = useState(false);

  // Passphrase options
  const [wordCount, setWordCount] = useState(4);
  const [separator, setSeparator] = useState('-');
  const [capitalizeWords, setCapitalizeWords] = useState(true);
  const [includeWordNumber, setIncludeWordNumber] = useState(true);

  const [generatedPassword, setGeneratedPassword] = useState('');
  const [copiedId, setCopiedId] = useState(null);

  // --- Generate Password Logic ---
  const generatePassword = () => {
    if (genMode === 'passphrase') {
      const chosen = [];
      for (let i = 0; i < wordCount; i++) {
        let word = WORDLIST[secureRandomInt(WORDLIST.length)];
        if (capitalizeWords) {
          word = word.charAt(0).toUpperCase() + word.slice(1);
        }
        chosen.push(word);
      }
      if (includeWordNumber) {
        const numIdx = secureRandomInt(chosen.length);
        chosen[numIdx] = `${chosen[numIdx]}${secureRandomInt(90) + 10}`;
      }
      setGeneratedPassword(chosen.join(separator));
      return;
    }

    // Random character mode
    let upperChars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    let lowerChars = 'abcdefghijklmnopqrstuvwxyz';
    let numberChars = '0123456789';
    let symbolChars = '!@#$%^&*()_+-=[]{}|;:,.<>?';

    if (excludeAmbiguous) {
      upperChars = upperChars.replace(/[IO]/g, '');
      lowerChars = lowerChars.replace(/[lo]/g, '');
      numberChars = numberChars.replace(/[01]/g, '');
      symbolChars = symbolChars.replace(/[|{}[\]()/\\'"`~,;:.<>]/g, '');
    }

    const activePools = [];
    if (useUpper) activePools.push(upperChars);
    if (useLower) activePools.push(lowerChars);
    if (useNumbers) activePools.push(numberChars);
    if (useSymbols) activePools.push(symbolChars);

    if (activePools.length === 0) {
      // Ensure at least lowercase is active
      setUseLower(true);
      activePools.push(lowerChars);
    }

    const combinedPool = activePools.join('');
    const resultChars = [];

    // Guarantee at least one char from each selected character set
    activePools.forEach((pool) => {
      if (resultChars.length < length) {
        resultChars.push(pool[secureRandomInt(pool.length)]);
      }
    });

    while (resultChars.length < length) {
      resultChars.push(combinedPool[secureRandomInt(combinedPool.length)]);
    }

    // Fisher-Yates cryptographically secure shuffle
    for (let i = resultChars.length - 1; i > 0; i--) {
      const j = secureRandomInt(i + 1);
      [resultChars[i], resultChars[j]] = [resultChars[j], resultChars[i]];
    }

    setGeneratedPassword(resultChars.join(''));
  };

  useEffect(() => {
    generatePassword();
  }, [
    genMode,
    length,
    useUpper,
    useLower,
    useNumbers,
    useSymbols,
    excludeAmbiguous,
    wordCount,
    separator,
    capitalizeWords,
    includeWordNumber
  ]);

  const genStrength = useMemo(() => calculatePasswordStrength(generatedPassword), [generatedPassword]);

  // --- Copy Helper ---
  const handleCopy = async (text, id = 'gen') => {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      showToast('Copied to clipboard!', 'success');
      setTimeout(() => {
        setCopiedId((prev) => (prev === id ? null : prev));
      }, 2000);
    } catch {
      showToast('Clipboard access blocked by browser.', 'error');
    }
  };

  // --- Vault Search, Filter & Sort State ---
  const [searchQuery, setSearchQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('All');
  const [onlyWeakFilter, setOnlyWeakFilter] = useState(false);
  const [sortBy, setSortBy] = useState('newest'); // 'name-asc' | 'name-desc' | 'strength-desc' | 'strength-asc' | 'newest' | 'oldest' | 'category'
  const [visiblePasswords, setVisiblePasswords] = useState({});

  const togglePasswordVisibility = (id) => {
    setVisiblePasswords((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  // --- Computed Filtered & Sorted Entries ---
  const processedEntries = useMemo(() => {
    return entries
      .map((entry) => ({
        ...entry,
        strengthInfo: calculatePasswordStrength(entry.password)
      }))
      .filter((entry) => {
        const matchesSearch =
          !searchQuery.trim() ||
          entry.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
          entry.username.toLowerCase().includes(searchQuery.toLowerCase()) ||
          (entry.notes && entry.notes.toLowerCase().includes(searchQuery.toLowerCase()));

        const matchesCategory = categoryFilter === 'All' || entry.category === categoryFilter;
        const matchesWeak = !onlyWeakFilter || entry.strengthInfo.isWeak;

        return matchesSearch && matchesCategory && matchesWeak;
      })
      .sort((a, b) => {
        switch (sortBy) {
          case 'name-asc':
            return a.title.localeCompare(b.title);
          case 'name-desc':
            return b.title.localeCompare(a.title);
          case 'strength-desc':
            return b.strengthInfo.entropy - a.strengthInfo.entropy;
          case 'strength-asc':
            return a.strengthInfo.entropy - b.strengthInfo.entropy;
          case 'oldest':
            return new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
          case 'category':
            return a.category.localeCompare(b.category) || a.title.localeCompare(b.title);
          case 'newest':
          default:
            return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
        }
      });
  }, [entries, searchQuery, categoryFilter, onlyWeakFilter, sortBy]);

  const weakCount = useMemo(
    () => entries.filter((e) => calculatePasswordStrength(e.password).isWeak).length,
    [entries]
  );

  // --- Add / Edit Entry Modal State ---
  const [isEntryModalOpen, setIsEntryModalOpen] = useState(false);
  const [editingEntryId, setEditingEntryId] = useState(null);
  const [formTitle, setFormTitle] = useState('');
  const [formUsername, setFormUsername] = useState('');
  const [formCategory, setFormCategory] = useState('Personal');
  const [formPassword, setFormPassword] = useState('');
  const [formNotes, setFormNotes] = useState('');
  const [showFormPassword, setShowFormPassword] = useState(false);

  const openAddModal = (prefillPassword = '') => {
    setEditingEntryId(null);
    setFormTitle('');
    setFormUsername('');
    setFormCategory('Personal');
    setFormPassword(prefillPassword);
    setFormNotes('');
    setShowFormPassword(Boolean(prefillPassword));
    setIsEntryModalOpen(true);
  };

  const openEditModal = (entry) => {
    setEditingEntryId(entry.id);
    setFormTitle(entry.title);
    setFormUsername(entry.username);
    setFormCategory(entry.category);
    setFormPassword(entry.password);
    setFormNotes(entry.notes || '');
    setShowFormPassword(false);
    setIsEntryModalOpen(true);
  };

  const handleSaveEntry = (e) => {
    e.preventDefault();
    if (!formTitle.trim() || !formPassword) {
      showToast('Title and Password are required.', 'error');
      return;
    }

    const now = new Date().toISOString();
    if (editingEntryId) {
      setEntries((prev) =>
        prev.map((item) =>
          item.id === editingEntryId
            ? {
                ...item,
                title: formTitle.trim(),
                username: formUsername.trim(),
                category: formCategory,
                password: formPassword,
                notes: formNotes.trim(),
                updatedAt: now
              }
            : item
        )
      );
      showToast('Vault entry updated.', 'success');
    } else {
      const newEntry = {
        id: crypto.randomUUID(),
        title: formTitle.trim(),
        username: formUsername.trim(),
        category: formCategory,
        password: formPassword,
        notes: formNotes.trim(),
        createdAt: now,
        updatedAt: now
      };
      setEntries((prev) => [newEntry, ...prev]);
      showToast('Saved to vault!', 'success');
    }

    setIsEntryModalOpen(false);
  };

  // --- Delete Confirmation Inline State ---
  const [confirmDeleteId, setConfirmDeleteId] = useState(null);
  const [confirmClearAll, setConfirmClearAll] = useState(false);

  const handleDeleteEntry = (id) => {
    setEntries((prev) => prev.filter((item) => item.id !== id));
    setConfirmDeleteId(null);
    showToast('Entry removed from vault.', 'info');
  };

  // --- Portability: Export & Import Modal State ---
  const [isPortabilityOpen, setIsPortabilityOpen] = useState(false);
  const [portabilityTab, setPortabilityTab] = useState('export'); // 'export' | 'import'
  const [exportFormat, setExportFormat] = useState('json'); // 'json' | 'csv'
  const [useExportEncryption, setUseExportEncryption] = useState(true);
  const [exportPassphrase, setExportPassphrase] = useState('');
  const [isExporting, setIsExporting] = useState(false);

  // Import state
  const fileInputRef = useRef(null);
  const [importMode, setImportMode] = useState('merge'); // 'merge' | 'replace'
  const [pendingEncryptedPayload, setPendingEncryptedPayload] = useState(null);
  const [importPassphrase, setImportPassphrase] = useState('');
  const [importError, setImportError] = useState('');
  const [isImporting, setIsImporting] = useState(false);

  const triggerDownload = (content, filename, mimeType) => {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleExportVault = async (e) => {
    e.preventDefault();
    if (entries.length === 0) {
      showToast('Your vault is empty. Nothing to export.', 'error');
      return;
    }

    if (exportFormat === 'json' && useExportEncryption && exportPassphrase.length < 4) {
      showToast('Please enter a passphrase of at least 4 characters for AES-GCM encryption.', 'error');
      return;
    }

    setIsExporting(true);
    try {
      const dateStamp = new Date().toISOString().slice(0, 10);
      if (exportFormat === 'csv') {
        const csvData = entriesToCsv(entries);
        triggerDownload(csvData, `vault-export-${dateStamp}.csv`, 'text/csv;charset=utf-8;');
        showToast(`Exported ${entries.length} entries as CSV.`, 'success');
      } else {
        const rawPayload = JSON.stringify(
          {
            version: 1,
            exportedAt: new Date().toISOString(),
            count: entries.length,
            entries
          },
          null,
          2
        );

        if (useExportEncryption) {
          const encryptedContent = await encryptVaultData(rawPayload, exportPassphrase);
          triggerDownload(
            encryptedContent,
            `vault-encrypted-${dateStamp}.json`,
            'application/json'
          );
          showToast('Exported AES-GCM encrypted JSON vault.', 'success');
        } else {
          triggerDownload(
            rawPayload,
            `vault-plain-${dateStamp}.json`,
            'application/json'
          );
          showToast('Exported JSON vault.', 'success');
        }
      }
      setExportPassphrase('');
      setIsPortabilityOpen(false);
    } catch (err) {
      showToast(`Export failed: ${err.message}`, 'error');
    } finally {
      setIsExporting(false);
    }
  };

  const applyImportedEntries = (importedList) => {
    if (!Array.isArray(importedList) || importedList.length === 0) {
      setImportError('No valid password entries found in the file.');
      return;
    }

    const sanitized = importedList.map((item) => ({
      id: item.id || crypto.randomUUID(),
      title: String(item.title || 'Untitled').trim(),
      username: String(item.username || '').trim(),
      category: CATEGORIES.includes(item.category) ? item.category : 'Other',
      password: String(item.password || ''),
      notes: String(item.notes || '').trim(),
      createdAt: item.createdAt || new Date().toISOString(),
      updatedAt: item.updatedAt || new Date().toISOString()
    }));

    if (importMode === 'replace') {
      setEntries(sanitized);
      showToast(`Replaced vault with ${sanitized.length} imported entries.`, 'success');
    } else {
      setEntries((prev) => {
        const existingIds = new Set(prev.map((e) => e.id));
        const merged = [...prev];
        sanitized.forEach((item) => {
          if (existingIds.has(item.id)) {
            merged.push({ ...item, id: crypto.randomUUID() });
          } else {
            merged.push(item);
          }
        });
        return merged;
      });
      showToast(`Merged ${sanitized.length} entries into vault.`, 'success');
    }

    setPendingEncryptedPayload(null);
    setImportPassphrase('');
    setImportError('');
    setIsPortabilityOpen(false);
  };

  const handleFileUpload = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setImportError('');
    setPendingEncryptedPayload(null);

    const reader = new FileReader();
    reader.onload = (event) => {
      const content = String(event.target?.result || '');
      const isCsv = file.name.toLowerCase().endsWith('.csv') || !content.trim().startsWith('{') && !content.trim().startsWith('[');

      if (!isCsv) {
        try {
          const parsed = JSON.parse(content);
          if (parsed && parsed.encrypted && parsed.ciphertext && parsed.salt && parsed.iv) {
            setPendingEncryptedPayload(parsed);
            return;
          }
          const list = Array.isArray(parsed) ? parsed : parsed.entries;
          applyImportedEntries(list);
        } catch {
          setImportError('Invalid JSON format. Please select a valid vault JSON or CSV file.');
        }
      } else {
        try {
          const parsedCsv = parseCsvToEntries(content);
          applyImportedEntries(parsedCsv);
        } catch {
          setImportError('Failed to parse CSV file. Verify column formatting.');
        }
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleDecryptAndImport = async (e) => {
    e.preventDefault();
    if (!pendingEncryptedPayload || !importPassphrase) return;
    setIsImporting(true);
    setImportError('');
    try {
      const decryptedStr = await decryptVaultData(pendingEncryptedPayload, importPassphrase);
      const parsed = JSON.parse(decryptedStr);
      const list = Array.isArray(parsed) ? parsed : parsed.entries;
      applyImportedEntries(list);
    } catch {
      setImportError('Decryption failed. Incorrect passphrase or corrupted file.');
    } finally {
      setIsImporting(false);
    }
  };

  const formStrength = useMemo(() => calculatePasswordStrength(formPassword), [formPassword]);

  return (
    <div className={darkMode ? 'dark' : ''}>
      <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 transition-colors duration-200 flex flex-col">
        {/* --- Top Navigation Bar --- */}
        <header className="sticky top-0 z-30 border-b border-slate-200/80 dark:border-slate-800/80 bg-white/85 dark:bg-slate-900/85 backdrop-blur-md">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-indigo-600 to-violet-600 flex items-center justify-center text-white shadow-md shadow-indigo-500/20">
                <Shield className="w-5 h-5" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <h1 className="font-bold text-lg tracking-tight">KeyForge Vault</h1>
                  <span className="hidden sm:inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-500/20">
                    Portable & Offline-First
                  </span>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 hidden md:block">
                  Zero-server password generator & AES-GCM portable vault
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2 sm:gap-3">
              <button
                onClick={() => {
                  setPortabilityTab('import');
                  setIsPortabilityOpen(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-sm font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700/80 transition"
                title="Import JSON or CSV"
              >
                <Upload className="w-4 h-4 text-indigo-500" />
                <span className="hidden sm:inline">Import</span>
              </button>

              <button
                onClick={() => {
                  setPortabilityTab('export');
                  setIsPortabilityOpen(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-sm font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700/80 transition"
                title="Export Encrypted or Plain Vault"
              >
                <Download className="w-4 h-4 text-emerald-500" />
                <span className="hidden sm:inline">Export</span>
              </button>

              <button
                onClick={() => setDarkMode(!darkMode)}
                className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 transition"
                aria-label="Toggle color theme"
                title={darkMode ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
              >
                {darkMode ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4 text-slate-700" />}
              </button>
            </div>
          </div>
        </header>

        {/* --- Local Storage & Portability Notice Banner --- */}
        <div className="bg-indigo-600/10 dark:bg-indigo-500/10 border-b border-indigo-500/20">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-2.5 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 text-xs text-slate-700 dark:text-slate-300">
            <div className="flex items-center gap-2">
              <Info className="w-4 h-4 text-indigo-600 dark:text-indigo-400 shrink-0" />
              <span>
                <strong>Local & Portable Storage:</strong> Your vault lives strictly in browser memory &amp; localStorage—nothing is ever sent to a server. Use{' '}
                <button
                  onClick={() => {
                    setPortabilityTab('export');
                    setIsPortabilityOpen(true);
                  }}
                  className="underline font-semibold text-indigo-600 dark:text-indigo-400 hover:text-indigo-500"
                >
                  Export
                </button>{' '}
                to download an AES-GCM encrypted backup file to carry across devices.
              </span>
            </div>
            <div className="flex items-center gap-3 shrink-0 text-slate-500 dark:text-slate-400">
              <span>{entries.length} stored</span>
              {weakCount > 0 && (
                <button
                  onClick={() => setOnlyWeakFilter(!onlyWeakFilter)}
                  className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400 font-medium hover:underline"
                >
                  <AlertTriangle className="w-3.5 h-3.5" />
                  {weakCount} weak
                </button>
              )}
            </div>
          </div>
        </div>

        {/* --- Main Content Workspace --- */}
        <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6 lg:py-8">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-8 items-start">
            {/* LEFT COLUMN: Customizable Password Generator */}
            <section className="lg:col-span-5 bg-white dark:bg-slate-900 rounded-2xl border border-slate-200 dark:border-slate-800 shadow-sm p-5 sm:p-6 lg:sticky lg:top-24">
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-2">
                  <Key className="w-5 h-5 text-indigo-600 dark:text-indigo-400" />
                  <h2 className="font-semibold text-base">Password Generator</h2>
                </div>

                {/* Mode Switcher */}
                <div className="inline-flex rounded-lg p-1 bg-slate-100 dark:bg-slate-800 border border-slate-200/60 dark:border-slate-700/60">
                  <button
                    type="button"
                    onClick={() => setGenMode('random')}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium transition ${
                      genMode === 'random'
                        ? 'bg-white dark:bg-slate-700 text-indigo-600 dark:text-indigo-300 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    Characters
                  </button>
                  <button
                    type="button"
                    onClick={() => setGenMode('passphrase')}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium transition ${
                      genMode === 'passphrase'
                        ? 'bg-white dark:bg-slate-700 text-indigo-600 dark:text-indigo-300 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    Passphrase
                  </button>
                </div>
              </div>

              {/* Generated Output Display */}
              <div className="relative rounded-xl bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 p-4 mb-4">
                <div className="font-mono text-base sm:text-lg break-all pr-20 min-h-[3.25rem] flex items-center select-all text-slate-900 dark:text-slate-100">
                  {generatedPassword}
                </div>
                <div className="absolute right-2.5 top-1/2 -translate-y-1/2 flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={generatePassword}
                    className="p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-800 transition"
                    title="Regenerate"
                    aria-label="Regenerate password"
                  >
                    <RefreshCw className="w-4 h-4" />
                  </button>
                  <button
                    type="button"
                    onClick={() => handleCopy(generatedPassword, 'gen')}
                    className="p-2 rounded-lg bg-indigo-600 text-white hover:bg-indigo-500 transition shadow-xs"
                    title="Copy password"
                    aria-label="Copy generated password"
                  >
                    {copiedId === 'gen' ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {/* Strength & Entropy Meter */}
              <div className="mb-5">
                <div className="flex items-center justify-between text-xs mb-1.5">
                  <span className="text-slate-500 dark:text-slate-400 font-medium">
                    Strength:{' '}
                    <strong className={genStrength.textColor}>{genStrength.label}</strong>
                  </span>
                  <span className="font-mono text-slate-500 dark:text-slate-400">
                    ~{genStrength.entropy} bits entropy
                  </span>
                </div>
                <div className="grid grid-cols-5 gap-1.5 h-1.5">
                  {[1, 2, 3, 4, 5].map((step) => (
                    <div
                      key={step}
                      className={`rounded-full transition-all duration-300 ${
                        step <= genStrength.score
                          ? genStrength.color
                          : 'bg-slate-200 dark:bg-slate-800'
                      }`}
                    />
                  ))}
                </div>
              </div>

              {/* Generator Controls */}
              {genMode === 'random' ? (
                <div className="space-y-4">
                  <div>
                    <div className="flex items-center justify-between text-sm mb-1.5">
                      <label htmlFor="length-slider" className="font-medium text-slate-700 dark:text-slate-300">
                        Password Length
                      </label>
                      <span className="font-mono font-semibold text-indigo-600 dark:text-indigo-400 bg-indigo-500/10 px-2 py-0.5 rounded-md">
                        {length}
                      </span>
                    </div>
                    <input
                      id="length-slider"
                      type="range"
                      min="6"
                      max="64"
                      value={length}
                      onChange={(e) => setLength(Number(e.target.value))}
                      className="w-full accent-indigo-600 cursor-pointer"
                    />
                    <div className="flex justify-between text-[11px] text-slate-400 mt-0.5">
                      <span>6</span>
                      <span>16</span>
                      <span>32</span>
                      <span>64</span>
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-2.5 pt-1">
                    <label className="flex items-center justify-between p-2.5 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer transition">
                      <span className="text-sm font-medium">Uppercase (A-Z)</span>
                      <input
                        type="checkbox"
                        checked={useUpper}
                        onChange={(e) => setUseUpper(e.target.checked)}
                        className="w-4 h-4 rounded accent-indigo-600"
                      />
                    </label>

                    <label className="flex items-center justify-between p-2.5 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer transition">
                      <span className="text-sm font-medium">Lowercase (a-z)</span>
                      <input
                        type="checkbox"
                        checked={useLower}
                        onChange={(e) => setUseLower(e.target.checked)}
                        className="w-4 h-4 rounded accent-indigo-600"
                      />
                    </label>

                    <label className="flex items-center justify-between p-2.5 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer transition">
                      <span className="text-sm font-medium">Numbers (0-9)</span>
                      <input
                        type="checkbox"
                        checked={useNumbers}
                        onChange={(e) => setUseNumbers(e.target.checked)}
                        className="w-4 h-4 rounded accent-indigo-600"
                      />
                    </label>

                    <label className="flex items-center justify-between p-2.5 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer transition">
                      <span className="text-sm font-medium">Symbols (!@#$)</span>
                      <input
                        type="checkbox"
                        checked={useSymbols}
                        onChange={(e) => setUseSymbols(e.target.checked)}
                        className="w-4 h-4 rounded accent-indigo-600"
                      />
                    </label>
                  </div>

                  <label className="flex items-center justify-between p-2.5 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer transition">
                    <div>
                      <span className="text-sm font-medium block">Exclude Ambiguous Characters</span>
                      <span className="text-xs text-slate-500 dark:text-slate-400">
                        Avoids similar glyphs like I, l, 1, O, 0
                      </span>
                    </div>
                    <input
                      type="checkbox"
                      checked={excludeAmbiguous}
                      onChange={(e) => setExcludeAmbiguous(e.target.checked)}
                      className="w-4 h-4 rounded accent-indigo-600"
                    />
                  </label>
                </div>
              ) : (
                <div className="space-y-4">
                  <div>
                    <div className="flex items-center justify-between text-sm mb-1.5">
                      <label htmlFor="word-slider" className="font-medium text-slate-700 dark:text-slate-300">
                        Word Count
                      </label>
                      <span className="font-mono font-semibold text-indigo-600 dark:text-indigo-400 bg-indigo-500/10 px-2 py-0.5 rounded-md">
                        {wordCount} words
                      </span>
                    </div>
                    <input
                      id="word-slider"
                      type="range"
                      min="3"
                      max="10"
                      value={wordCount}
                      onChange={(e) => setWordCount(Number(e.target.value))}
                      className="w-full accent-indigo-600 cursor-pointer"
                    />
                  </div>

                  <div className="grid grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
                        Word Separator
                      </label>
                      <select
                        value={separator}
                        onChange={(e) => setSeparator(e.target.value)}
                        className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                      >
                        <option value="-">Hyphen (-)</option>
                        <option value=".">Period (.)</option>
                        <option value="_">Underscore (_)</option>
                        <option value=" ">Space ( )</option>
                        <option value="">None</option>
                      </select>
                    </div>

                    <div className="flex flex-col justify-end gap-2">
                      <label className="flex items-center justify-between p-2 rounded-xl border border-slate-200 dark:border-slate-800 cursor-pointer">
                        <span className="text-xs font-medium">Capitalize</span>
                        <input
                          type="checkbox"
                          checked={capitalizeWords}
                          onChange={(e) => setCapitalizeWords(e.target.checked)}
                          className="w-4 h-4 rounded accent-indigo-600"
                        />
                      </label>
                    </div>
                  </div>

                  <label className="flex items-center justify-between p-2.5 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer transition">
                    <span className="text-sm font-medium">Include Random Number</span>
                    <input
                      type="checkbox"
                      checked={includeWordNumber}
                      onChange={(e) => setIncludeWordNumber(e.target.checked)}
                      className="w-4 h-4 rounded accent-indigo-600"
                    />
                  </label>
                </div>
              )}

              {/* Save Generated Password to Vault CTA */}
              <div className="mt-6 pt-4 border-t border-slate-200 dark:border-slate-800 flex gap-2.5">
                <button
                  type="button"
                  onClick={() => openAddModal(generatedPassword)}
                  className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-medium text-sm shadow-sm shadow-indigo-500/20 transition"
                >
                  <Plus className="w-4 h-4" />
                  Save to Vault
                </button>
              </div>
            </section>

            {/* RIGHT COLUMN: Vault List, Sorting & Filtering */}
            <section className="lg:col-span-7 space-y-5">
              {/* Vault Header & Add New Button */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2 className="text-xl font-bold tracking-tight flex items-center gap-2">
                    Password Vault
                    <span className="text-xs font-semibold px-2.5 py-0.5 rounded-full bg-slate-200/80 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                      {processedEntries.length} of {entries.length}
                    </span>
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Search, sort by entropy or name, and manage stored credentials
                  </p>
                </div>

                <div className="flex items-center gap-2">
                  {entries.length > 0 && (
                    confirmClearAll ? (
                      <div className="flex items-center gap-1.5 bg-rose-500/10 border border-rose-500/30 rounded-xl px-2.5 py-1.5">
                        <span className="text-xs text-rose-600 dark:text-rose-400 font-medium">Clear all?</span>
                        <button
                          onClick={() => {
                            setEntries([]);
                            setConfirmClearAll(false);
                            showToast('Vault cleared.', 'info');
                          }}
                          className="text-xs font-semibold px-2 py-0.5 rounded bg-rose-600 text-white hover:bg-rose-500"
                        >
                          Yes
                        </button>
                        <button
                          onClick={() => setConfirmClearAll(false)}
                          className="text-xs font-medium px-1.5 py-0.5 text-slate-600 dark:text-slate-300"
                        >
                          No
                        </button>
                      </div>
                    ) : (
                      <button
                        onClick={() => setConfirmClearAll(true)}
                        className="px-3 py-2 rounded-xl text-xs font-medium text-slate-500 hover:text-rose-600 dark:text-slate-400 dark:hover:text-rose-400 hover:bg-rose-500/10 transition"
                        title="Clear all entries"
                      >
                        Clear Vault
                      </button>
                    )
                  )}

                  <button
                    onClick={() => openAddModal('')}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-slate-900 dark:bg-white text-white dark:text-slate-900 hover:bg-slate-800 dark:hover:bg-slate-200 text-sm font-semibold shadow-xs transition"
                  >
                    <Plus className="w-4 h-4" />
                    Add Entry
                  </button>
                </div>
              </div>

              {/* Search, Category Filter & Sort Toolbar */}
              <div className="bg-white dark:bg-slate-900 rounded-2xl border border-slate-200 dark:border-slate-800 p-4 shadow-xs space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
                  {/* Search Input */}
                  <div className="sm:col-span-7 relative">
                    <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Search service, username, or notes..."
                      className="w-full pl-10 pr-8 py-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    />
                    {searchQuery && (
                      <button
                        onClick={() => setSearchQuery('')}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                      >
                        <X className="w-4 h-4" />
                      </button>
                    )}
                  </div>

                  {/* Sort Selector */}
                  <div className="sm:col-span-5 relative">
                    <ArrowUpDown className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <select
                      value={sortBy}
                      onChange={(e) => setSortBy(e.target.value)}
                      aria-label="Sort passwords"
                      className="w-full pl-9 pr-3 py-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-sm font-medium focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    >
                      <option value="newest">Date Added (Newest)</option>
                      <option value="oldest">Date Added (Oldest)</option>
                      <option value="name-asc">Name (A → Z)</option>
                      <option value="name-desc">Name (Z → A)</option>
                      <option value="strength-desc">Strength (Strongest)</option>
                      <option value="strength-asc">Strength (Weakest)</option>
                      <option value="category">Category</option>
                    </select>
                  </div>
                </div>

                {/* Category Pills & Weak Password Toggle */}
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {['All', ...CATEGORIES].map((cat) => (
                      <button
                        key={cat}
                        onClick={() => setCategoryFilter(cat)}
                        className={`px-2.5 py-1 rounded-lg text-xs font-medium transition ${
                          categoryFilter === cat
                            ? 'bg-indigo-600 text-white shadow-xs'
                            : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
                        }`}
                      >
                        {cat}
                      </button>
                    ))}
                  </div>

                  <button
                    onClick={() => setOnlyWeakFilter(!onlyWeakFilter)}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-medium border transition ${
                      onlyWeakFilter
                        ? 'bg-amber-500/15 border-amber-500/40 text-amber-700 dark:text-amber-300'
                        : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    <ShieldAlert className="w-3.5 h-3.5 text-amber-500" />
                    Weak Only ({weakCount})
                  </button>
                </div>
              </div>

              {/* Vault Entries List */}
              {processedEntries.length === 0 ? (
                <div className="bg-white dark:bg-slate-900 rounded-2xl border border-dashed border-slate-300 dark:border-slate-700 p-10 text-center">
                  <div className="w-12 h-12 rounded-2xl bg-slate-100 dark:bg-slate-800 flex items-center justify-center mx-auto mb-3 text-slate-400">
                    <Lock className="w-6 h-6" />
                  </div>
                  <h3 className="font-semibold text-base mb-1">
                    {entries.length === 0 ? 'Your vault is empty' : 'No matching entries found'}
                  </h3>
                  <p className="text-sm text-slate-500 dark:text-slate-400 max-w-md mx-auto mb-5">
                    {entries.length === 0
                      ? 'Generate a strong password on the left and save it, add an entry manually, or import an existing JSON/CSV vault file.'
                      : 'Try adjusting your search query, category filter, or weak password filter.'}
                  </p>
                  {entries.length > 0 ? (
                    <button
                      onClick={() => {
                        setSearchQuery('');
                        setCategoryFilter('All');
                        setOnlyWeakFilter(false);
                      }}
                      className="px-4 py-2 rounded-xl text-sm font-medium bg-indigo-600 text-white hover:bg-indigo-500 transition"
                    >
                      Reset Filters
                    </button>
                  ) : (
                    <button
                      onClick={() => openAddModal(generatedPassword)}
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-medium bg-indigo-600 text-white hover:bg-indigo-500 transition"
                    >
                      <Plus className="w-4 h-4" />
                      Add First Password
                    </button>
                  )}
                </div>
              ) : (
                <div className="space-y-3">
                  {processedEntries.map((entry) => {
                    const isRevealed = Boolean(visiblePasswords[entry.id]);
                    const badgeStyle = CATEGORY_COLORS[entry.category] || CATEGORY_COLORS.Other;
                    const formattedDate = new Date(entry.updatedAt || entry.createdAt).toLocaleDateString(undefined, {
                      month: 'short',
                      day: 'numeric',
                      year: 'numeric'
                    });

                    return (
                      <article
                        key={entry.id}
                        className="group bg-white dark:bg-slate-900 rounded-2xl border border-slate-200 dark:border-slate-800 hover:border-indigo-500/40 dark:hover:border-indigo-500/40 p-4 sm:p-5 shadow-xs transition-all"
                      >
                        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                          <div className="space-y-1 min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <h3 className="font-semibold text-base truncate">{entry.title}</h3>
                              <span
                                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium border ${badgeStyle}`}
                              >
                                <Tag className="w-3 h-3" />
                                {entry.category}
                              </span>

                              {/* Strength Pill */}
                              <span
                                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium bg-slate-100 dark:bg-slate-800 ${entry.strengthInfo.textColor}`}
                                title={`Estimated entropy: ${entry.strengthInfo.entropy} bits`}
                              >
                                {entry.strengthInfo.isWeak ? (
                                  <ShieldAlert className="w-3 h-3" />
                                ) : (
                                  <ShieldCheck className="w-3 h-3" />
                                )}
                                {entry.strengthInfo.label} ({entry.strengthInfo.entropy}b)
                              </span>
                            </div>

                            {entry.username && (
                              <div className="flex items-center gap-2 text-sm text-slate-600 dark:text-slate-400">
                                <span className="truncate">{entry.username}</span>
                                <button
                                  onClick={() => handleCopy(entry.username, `${entry.id}-user`)}
                                  className="p-1 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition"
                                  title="Copy username"
                                >
                                  {copiedId === `${entry.id}-user` ? (
                                    <Check className="w-3.5 h-3.5 text-emerald-500" />
                                  ) : (
                                    <Copy className="w-3.5 h-3.5" />
                                  )}
                                </button>
                              </div>
                            )}
                          </div>

                          {/* Action Buttons */}
                          <div className="flex items-center gap-1.5 self-end sm:self-start shrink-0">
                            <button
                              onClick={() => openEditModal(entry)}
                              className="p-2 rounded-lg text-slate-500 hover:text-indigo-600 dark:text-slate-400 dark:hover:text-indigo-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition"
                              title="Edit entry"
                              aria-label="Edit entry"
                            >
                              <Edit3 className="w-4 h-4" />
                            </button>

                            {confirmDeleteId === entry.id ? (
                              <div className="flex items-center gap-1 bg-rose-500/10 border border-rose-500/30 rounded-lg px-2 py-1">
                                <button
                                  onClick={() => handleDeleteEntry(entry.id)}
                                  className="text-xs font-semibold text-rose-600 dark:text-rose-400 hover:underline"
                                >
                                  Delete
                                </button>
                                <span className="text-slate-400">|</span>
                                <button
                                  onClick={() => setConfirmDeleteId(null)}
                                  className="text-xs text-slate-500 hover:text-slate-700 dark:hover:text-slate-200"
                                >
                                  Cancel
                                </button>
                              </div>
                            ) : (
                              <button
                                onClick={() => setConfirmDeleteId(entry.id)}
                                className="p-2 rounded-lg text-slate-500 hover:text-rose-600 dark:text-slate-400 dark:hover:text-rose-400 hover:bg-rose-500/10 transition"
                                title="Delete entry"
                                aria-label="Delete entry"
                              >
                                <Trash2 className="w-4 h-4" />
                              </button>
                            )}
                          </div>
                        </div>

                        {/* Password Field Row */}
                        <div className="mt-3 flex items-center justify-between gap-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200/80 dark:border-slate-800 px-3.5 py-2">
                          <div className="font-mono text-sm truncate select-all text-slate-800 dark:text-slate-200">
                            {isRevealed ? entry.password : '••••••••••••••••••••'}
                          </div>
                          <div className="flex items-center gap-1 shrink-0">
                            <button
                              onClick={() => togglePasswordVisibility(entry.id)}
                              className="p-1.5 rounded-lg text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 hover:bg-slate-200/70 dark:hover:bg-slate-800 transition"
                              title={isRevealed ? 'Hide password' : 'Show password'}
                              aria-label={isRevealed ? 'Hide password' : 'Show password'}
                            >
                              {isRevealed ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                            </button>
                            <button
                              onClick={() => handleCopy(entry.password, `${entry.id}-pw`)}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-indigo-600/10 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-600 hover:text-white transition"
                              title="Copy password"
                            >
                              {copiedId === `${entry.id}-pw` ? (
                                <>
                                  <Check className="w-3.5 h-3.5" />
                                  <span>Copied</span>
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

                        {/* Notes & Timestamp Footer */}
                        <div className="mt-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                          <p className="truncate max-w-md">
                            {entry.notes ? entry.notes : <span className="italic opacity-60">No notes</span>}
                          </p>
                          <div className="flex items-center gap-1 shrink-0 text-[11px]">
                            <Clock className="w-3 h-3" />
                            <span>Updated {formattedDate}</span>
                          </div>
                        </div>
                      </article>
                    );
                  })}
                </div>
              )}
            </section>
          </div>
        </main>

        {/* --- Add / Edit Entry Modal --- */}
        {isEntryModalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/60 backdrop-blur-xs">
            <div className="w-full max-w-lg rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-2xl overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                <h3 className="font-bold text-lg">
                  {editingEntryId ? 'Edit Vault Entry' : 'Save New Credential'}
                </h3>
                <button
                  onClick={() => setIsEntryModalOpen(false)}
                  className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              <form onSubmit={handleSaveEntry} className="p-6 space-y-4">
                <div>
                  <label className="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
                    Title / Service *
                  </label>
                  <input
                    type="text"
                    required
                    value={formTitle}
                    onChange={(e) => setFormTitle(e.target.value)}
                    placeholder="e.g., ProtonMail, AWS Console, Chase Bank"
                    className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label className="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
                      Username / Email
                    </label>
                    <input
                      type="text"
                      value={formUsername}
                      onChange={(e) => setFormUsername(e.target.value)}
                      placeholder="user@example.com"
                      className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    />
                  </div>

                  <div>
                    <label className="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
                      Category / Tag
                    </label>
                    <select
                      value={formCategory}
                      onChange={(e) => setFormCategory(e.target.value)}
                      className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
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
                  <div className="flex items-center justify-between mb-1.5">
                    <label className="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                      Password *
                    </label>
                    <button
                      type="button"
                      onClick={() => {
                        generatePassword();
                        setFormPassword(generatedPassword);
                        setShowFormPassword(true);
                      }}
                      className="text-xs font-medium text-indigo-600 dark:text-indigo-400 hover:underline inline-flex items-center gap-1"
                    >
                      <Sparkles className="w-3 h-3" />
                      Fill with newly generated
                    </button>
                  </div>
                  <div className="relative">
                    <input
                      type={showFormPassword ? 'text' : 'password'}
                      required
                      value={formPassword}
                      onChange={(e) => setFormPassword(e.target.value)}
                      placeholder="Enter or paste password"
                      className="w-full font-mono rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 pl-3.5 pr-10 py-2.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    />
                    <button
                      type="button"
                      onClick={() => setShowFormPassword(!showFormPassword)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                    >
                      {showFormPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                  {formPassword && (
                    <div className="mt-1.5 flex items-center justify-between text-xs">
                      <span className={formStrength.textColor}>
                        Strength: <strong>{formStrength.label}</strong>
                      </span>
                      <span className="text-slate-400 font-mono">~{formStrength.entropy} bits</span>
                    </div>
                  )}
                </div>

                <div>
                  <label className="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
                    Notes
                  </label>
                  <textarea
                    rows={3}
                    value={formNotes}
                    onChange={(e) => setFormNotes(e.target.value)}
                    placeholder="Security questions, 2FA backup hints, PIN..."
                    className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3.5 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>

                <div className="pt-2 flex items-center justify-end gap-3">
                  <button
                    type="button"
                    onClick={() => setIsEntryModalOpen(false)}
                    className="px-4 py-2 rounded-xl text-sm font-medium border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 transition"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="inline-flex items-center gap-2 px-5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-semibold shadow-sm transition"
                  >
                    <Save className="w-4 h-4" />
                    {editingEntryId ? 'Update Entry' : 'Save Credential'}
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}

        {/* --- Portability: Export & Import Modal --- */}
        {isPortabilityOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/60 backdrop-blur-xs">
            <div className="w-full max-w-lg rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-2xl overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Shield className="w-5 h-5 text-indigo-600 dark:text-indigo-400" />
                  <h3 className="font-bold text-lg">Portable Vault Backup &amp; Transfer</h3>
                </div>
                <button
                  onClick={() => {
                    setIsPortabilityOpen(false);
                    setPendingEncryptedPayload(null);
                    setImportError('');
                  }}
                  className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              {/* Tabs */}
              <div className="grid grid-cols-2 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
                <button
                  onClick={() => {
                    setPortabilityTab('export');
                    setImportError('');
                  }}
                  className={`py-3 text-sm font-semibold flex items-center justify-center gap-2 border-b-2 transition ${
                    portabilityTab === 'export'
                      ? 'border-indigo-600 text-indigo-600 dark:text-indigo-400 bg-white dark:bg-slate-900'
                      : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                  }`}
                >
                  <Download className="w-4 h-4" />
                  Export Vault
                </button>
                <button
                  onClick={() => {
                    setPortabilityTab('import');
                    setImportError('');
                  }}
                  className={`py-3 text-sm font-semibold flex items-center justify-center gap-2 border-b-2 transition ${
                    portabilityTab === 'import'
                      ? 'border-indigo-600 text-indigo-600 dark:text-indigo-400 bg-white dark:bg-slate-900'
                      : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                  }`}
                >
                  <Upload className="w-4 h-4" />
                  Import Vault
                </button>
              </div>

              {portabilityTab === 'export' ? (
                <form onSubmit={handleExportVault} className="p-6 space-y-5">
                  <div>
                    <label className="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2">
                      Select Export Format
                    </label>
                    <div className="grid grid-cols-2 gap-3">
                      <button
                        type="button"
                        onClick={() => setExportFormat('json')}
                        className={`p-3.5 rounded-xl border text-left transition flex items-start gap-3 ${
                          exportFormat === 'json'
                            ? 'border-indigo-600 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300'
                            : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                        }`}
                      >
                        <FileJson className="w-5 h-5 shrink-0 mt-0.5 text-indigo-500" />
                        <div>
                          <div className="font-semibold text-sm">JSON File</div>
                          <div className="text-xs opacity-75">Supports AES-256 encryption</div>
                        </div>
                      </button>

                      <button
                        type="button"
                        onClick={() => setExportFormat('csv')}
                        className={`p-3.5 rounded-xl border text-left transition flex items-start gap-3 ${
                          exportFormat === 'csv'
                            ? 'border-indigo-600 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300'
                            : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                        }`}
                      >
                        <FileSpreadsheet className="w-5 h-5 shrink-0 mt-0.5 text-emerald-500" />
                        <div>
                          <div className="font-semibold text-sm">CSV Spreadsheet</div>
                          <div className="text-xs opacity-75">Plaintext universal format</div>
                        </div>
                      </button>
                    </div>
                  </div>

                  {exportFormat === 'json' ? (
                    <div className="space-y-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 p-4">
                      <label className="flex items-center justify-between cursor-pointer">
                        <div className="flex items-center gap-2.5">
                          {useExportEncryption ? (
                            <Lock className="w-4 h-4 text-emerald-500" />
                          ) : (
                            <Unlock className="w-4 h-4 text-amber-500" />
                          )}
                          <div>
                            <span className="text-sm font-semibold block">
                              Encrypt with Passphrase (AES-GCM 256-bit)
                            </span>
                            <span className="text-xs text-slate-500 dark:text-slate-400">
                              Recommended when storing on USB drives or cloud folders
                            </span>
                          </div>
                        </div>
                        <input
                          type="checkbox"
                          checked={useExportEncryption}
                          onChange={(e) => setUseExportEncryption(e.target.checked)}
                          className="w-4 h-4 rounded accent-indigo-600"
                        />
                      </label>

                      {useExportEncryption && (
                        <div className="pt-2">
                          <label className="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">
                            Encryption Master Passphrase
                          </label>
                          <input
                            type="password"
                            required={useExportEncryption}
                            value={exportPassphrase}
                            onChange={(e) => setExportPassphrase(e.target.value)}
                            placeholder="Enter a strong passphrase to lock this file..."
                            className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                          />
                          <p className="text-[11px] text-slate-500 mt-1">
                            Derived via PBKDF2-SHA256 (150,000 iterations) in your browser. Remember this passphrase—it cannot be recovered.
                          </p>
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="rounded-xl bg-amber-500/10 border border-amber-500/30 p-3.5 flex items-start gap-2.5 text-xs text-amber-800 dark:text-amber-300">
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                      <span>
                        CSV files export passwords in <strong>unencrypted plaintext</strong> so they can be opened in spreadsheet apps or other password managers. Store carefully.
                      </span>
                    </div>
                  )}

                  <div className="flex items-center justify-end gap-3 pt-2">
                    <button
                      type="button"
                      onClick={() => setIsPortabilityOpen(false)}
                      className="px-4 py-2 rounded-xl text-sm font-medium border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={isExporting}
                      className="inline-flex items-center gap-2 px-5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-sm font-semibold shadow-sm transition"
                    >
                      <Download className="w-4 h-4" />
                      {isExporting ? 'Encrypting...' : `Download ${exportFormat.toUpperCase()} (${entries.length})`}
                    </button>
                  </div>
                </form>
              ) : (
                <div className="p-6 space-y-5">
                  <div>
                    <label className="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2">
                      Import Behavior
                    </label>
                    <div className="grid grid-cols-2 gap-2.5">
                      <button
                        type="button"
                        onClick={() => setImportMode('merge')}
                        className={`py-2 px-3 rounded-xl border text-xs font-semibold transition ${
                          importMode === 'merge'
                            ? 'border-indigo-600 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300'
                            : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        Merge with Existing Vault
                      </button>
                      <button
                        type="button"
                        onClick={() => setImportMode('replace')}
                        className={`py-2 px-3 rounded-xl border text-xs font-semibold transition ${
                          importMode === 'replace'
                            ? 'border-indigo-600 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300'
                            : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        Replace Entire Vault
                      </button>
                    </div>
                  </div>

                  {!pendingEncryptedPayload ? (
                    <div
                      onClick={() => fileInputRef.current?.click()}
                      className="border-2 border-dashed border-slate-300 dark:border-slate-700 hover:border-indigo-500 dark:hover:border-indigo-500 rounded-2xl p-8 text-center cursor-pointer transition bg-slate-50/50 dark:bg-slate-950/50"
                    >
                      <input
                        ref={fileInputRef}
                        type="file"
                        accept=".json,.csv,application/json,text/csv"
                        onChange={handleFileUpload}
                        className="hidden"
                      />
                      <Upload className="w-8 h-8 text-indigo-500 mx-auto mb-2" />
                      <p className="text-sm font-semibold">Click to select a JSON or CSV vault file</p>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                        Automatically detects AES-GCM encrypted JSON files or standard CSV exports
                      </p>
                    </div>
                  ) : (
                    <form
                      onSubmit={handleDecryptAndImport}
                      className="rounded-xl bg-indigo-500/10 border border-indigo-500/30 p-4 space-y-3"
                    >
                      <div className="flex items-center gap-2 text-sm font-semibold text-indigo-700 dark:text-indigo-300">
                        <Lock className="w-4 h-4" />
                        Encrypted Vault Detected
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-300">
                        Enter the master passphrase used to encrypt this file to unlock and import your credentials.
                      </p>
                      <input
                        type="password"
                        required
                        autoFocus
                        value={importPassphrase}
                        onChange={(e) => setImportPassphrase(e.target.value)}
                        placeholder="Enter decryption passphrase..."
                        className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                      />
                      <div className="flex justify-end gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() => {
                            setPendingEncryptedPayload(null);
                            setImportPassphrase('');
                            setImportError('');
                          }}
                          className="px-3 py-1.5 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-200/50 dark:hover:bg-slate-800"
                        >
                          Choose Different File
                        </button>
                        <button
                          type="submit"
                          disabled={isImporting}
                          className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold"
                        >
                          {isImporting ? 'Decrypting...' : 'Unlock & Import'}
                        </button>
                      </div>
                    </form>
                  )}

                  {importError && (
                    <div className="rounded-xl bg-rose-500/10 border border-rose-500/30 p-3 text-xs text-rose-600 dark:text-rose-400 flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4 shrink-0" />
                      <span>{importError}</span>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {/* --- Floating Toast Feedback --- */}
        {toast && (
          <div className="fixed bottom-5 right-5 z-50 animate-bounce-short">
            <div
              className={`flex items-center gap-2.5 px-4 py-3 rounded-xl shadow-lg border text-sm font-medium ${
                toast.type === 'error'
                  ? 'bg-rose-600 text-white border-rose-500'
                  : toast.type === 'info'
                  ? 'bg-slate-800 text-white border-slate-700'
                  : 'bg-emerald-600 text-white border-emerald-500'
              }`}
            >
              {toast.type === 'error' ? (
                <AlertTriangle className="w-4 h-4 shrink-0" />
              ) : (
                <CheckCircle2 className="w-4 h-4 shrink-0" />
              )}
              <span>{toast.message}</span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}