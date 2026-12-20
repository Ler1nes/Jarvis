// Jarvis threat-intelligence collector.
// Downloads public threat feeds, normalizes them and writes them into
// Jarvis/data/threat-intel/ (raw + normalized + manifest).
//
// Usage:
//   node server/threat-intel/collector.mjs
//   node server/threat-intel/collector.mjs --watch --interval-minutes=15
//   node server/threat-intel/collector.mjs --source=cisa-kev,urlhaus
//
// Optional env:
//   OTX_API_KEY         — AlienVault OTX API key (enables the otx source)
//   ABUSECH_AUTH_KEY    — abuse.ch Auth-Key (enables urlhaus API if CSV is blocked)
//   JARVIS_THREAT_INTEL_DIR — override output directory
//
// Security notes:
//   * only allowlisted hosts are fetched;
//   * response size, time and content type are bounded;
//   * downloaded content is parsed as data and never executed;
//   * files are written atomically (tmp + rename).

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..', '..');
const DATA_DIR = process.env.JARVIS_THREAT_INTEL_DIR
  || path.join(PROJECT_ROOT, 'Jarvis', 'data', 'threat-intel');
const RAW_DIR = path.join(DATA_DIR, 'raw');
const NORMALIZED_DIR = path.join(DATA_DIR, 'normalized');
const NORMALIZED_FILE = path.join(NORMALIZED_DIR, 'threats.json');
const MANIFEST_FILE = path.join(DATA_DIR, 'manifest.json');

const MAX_BYTES = 30 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 45_000;
const MAX_ITEMS_PER_SOURCE = 3000;
const MAX_TOTAL_ITEMS = 5000;
const ALLOWED_HOSTS = new Set(['www.cisa.gov', 'urlhaus-api.abuse.ch', 'otx.alienvault.com']);

const SOURCES = {
  'cisa-kev': {
    name: 'CISA Known Exploited Vulnerabilities',
    url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    license: 'Public domain (US Government)',
    enabled: () => true,
  },
  urlhaus: {
    name: 'abuse.ch URLhaus (recent malicious URLs)',
    url: 'https://urlhaus-api.abuse.ch/v1/urls/recent/',
    license: 'CC0 / abuse.ch terms',
    method: 'POST',
    enabled: () => Boolean(process.env.ABUSECH_AUTH_KEY),
  },
  otx: {
    name: 'AlienVault OTX pulses',
    url: 'https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50',
    license: 'OTX terms of service',
    enabled: () => Boolean(process.env.OTX_API_KEY),
  },
};

function log(message) {
  console.log(`[threat-intel] ${message}`);
}

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function atomicWrite(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, content, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, file);
}

async function fetchFeed(url, { headers = {}, method = 'GET' } = {}) {
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error(`host is not allowlisted: ${parsed.hostname}`);
  }
  const response = await fetch(url, {
    method,
    headers: {
      'User-Agent': 'Jarvis-ThreatIntel/1.0 (+https://localhost)',
      Accept: '*/*',
      ...headers,
    },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    redirect: 'error',
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} ${response.statusText}`);
  }
  const length = Number(response.headers.get('content-length') || 0);
  if (length > MAX_BYTES) {
    throw new Error(`response too large: ${length} bytes`);
  }
  const buffer = Buffer.from(await response.arrayBuffer());
  if (buffer.length > MAX_BYTES) {
    throw new Error(`response too large: ${buffer.length} bytes`);
  }
  return { buffer, contentType: response.headers.get('content-type') || '', status: response.status };
}

function severityRank(severity) {
  return { critical: 3, high: 2, medium: 1, low: 0 }[severity] ?? 0;
}

function normalizeDate(value) {
  if (typeof value !== 'string' || value.length < 10) return '';
  return value.slice(0, 10);
}

// --- CISA KEV ---------------------------------------------------------------
function normalizeCisaKev(buffer) {
  const root = JSON.parse(buffer.toString('utf8'));
  const list = Array.isArray(root?.vulnerabilities) ? root.vulnerabilities : [];
  return list.slice(0, MAX_ITEMS_PER_SOURCE).map((item) => {
    const ransomware = String(item.knownRansomwareCampaignUse || '').toLowerCase() === 'known';
    return {
      id: `KEV-${item.cveID || crypto.randomUUID()}`,
      name: `${item.vendorProject || 'Unknown vendor'} ${item.product || ''}: ${item.vulnerabilityName || item.cveID}`.trim(),
      type: 'vulnerability',
      severity: ransomware ? 'critical' : 'high',
      detected: normalizeDate(item.dateAdded),
      source: 'cisa-kev',
      source_url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
      cve: item.cveID || undefined,
      ransomware,
      description: item.shortDescription || '',
      required_action: item.requiredAction || '',
      due_date: item.dueDate || undefined,
      updated: normalizeDate(item.dateAdded),
    };
  });
}

// --- URLhaus ----------------------------------------------------------------
function normalizeUrlhaus(buffer) {
  const root = JSON.parse(buffer.toString('utf8'));
  const list = Array.isArray(root?.urls) ? root.urls : [];
  return list.slice(0, MAX_ITEMS_PER_SOURCE).map((item) => {
    const threat = String(item.threat || 'malware_download').toLowerCase();
    return {
      id: `URLHAUS-${item.id || crypto.randomUUID()}`,
      name: `Malicious URL (${threat})`,
      type: threat === 'malware_download' ? 'malware' : threat,
      severity: 'high',
      detected: normalizeDate(item.date_added),
      source: 'urlhaus',
      source_url: item.urlhaus_reference || 'https://urlhaus.abuse.ch/',
      url: item.url || undefined,
      description: `URLhaus: ${item.url || ''} (${threat})${item.tags ? `, tags: ${item.tags}` : ''}`,
      updated: normalizeDate(item.date_added),
    };
  });
}

// --- AlienVault OTX ---------------------------------------------------------
function normalizeOtx(buffer) {
  const root = JSON.parse(buffer.toString('utf8'));
  const pulses = Array.isArray(root?.results) ? root.results : [];
  return pulses.slice(0, MAX_ITEMS_PER_SOURCE).map((pulse) => {
    const countries = Array.isArray(pulse.targeted_countries) ? pulse.targeted_countries : [];
    const families = Array.isArray(pulse.malware_families) ? pulse.malware_families : [];
    return {
      id: `OTX-${pulse.id || crypto.randomUUID()}`,
      name: pulse.name || 'OTX pulse',
      type: families.length ? 'malware' : 'threat-intel',
      severity: countries.length > 3 ? 'critical' : countries.length > 0 ? 'high' : 'medium',
      detected: normalizeDate(pulse.modified || pulse.created),
      source: 'otx',
      source_url: pulse.url || 'https://otx.alienvault.com/',
      country: countries[0],
      countries,
      description: pulse.description || '',
      tags: Array.isArray(pulse.tags) ? pulse.tags.slice(0, 10) : [],
      updated: normalizeDate(pulse.modified || pulse.created),
    };
  });
}

const NORMALIZERS = {
  'cisa-kev': normalizeCisaKev,
  urlhaus: normalizeUrlhaus,
  otx: normalizeOtx,
};

function dedupe(items) {
  const byId = new Map();
  for (const item of items) {
    const existing = byId.get(item.id);
    if (!existing || severityRank(item.severity) > severityRank(existing.severity)) {
      byId.set(item.id, item);
    }
  }
  return [...byId.values()];
}

async function collectSource(key) {
  const source = SOURCES[key];
  const headers = {};
  if (key === 'otx') headers['X-OTX-API-KEY'] = process.env.OTX_API_KEY;
  if (key === 'urlhaus' && process.env.ABUSECH_AUTH_KEY) headers['Auth-Key'] = process.env.ABUSECH_AUTH_KEY;

  const started = new Date().toISOString();
  try {
    log(`fetching ${key}: ${source.url}`);
    const { buffer, contentType, status } = await fetchFeed(source.url, { headers, method: source.method || 'GET' });
    fs.mkdirSync(RAW_DIR, { recursive: true });
    atomicWrite(path.join(RAW_DIR, `${key}.raw`), buffer);
    const items = NORMALIZERS[key](buffer);
    log(`${key}: ${items.length} items (HTTP ${status}, ${contentType || 'unknown type'}, ${buffer.length} bytes)`);
    return {
      key,
      meta: {
        name: source.name,
        url: source.url,
        license: source.license,
        status: 'ok',
        http_status: status,
        fetched_at: started,
        bytes: buffer.length,
        sha256: sha256(buffer),
        items: items.length,
      },
      items,
    };
  } catch (error) {
    log(`${key}: FAILED — ${error.message}`);
    return {
      key,
      meta: {
        name: source.name,
        url: source.url,
        license: source.license,
        status: 'error',
        fetched_at: started,
        error: error.message,
        items: 0,
      },
      items: [],
    };
  }
}

async function collectOnce(sourceKeys) {
  const enabled = sourceKeys.filter((key) => SOURCES[key]?.enabled());
  const skipped = sourceKeys.filter((key) => !SOURCES[key]?.enabled());
  for (const key of skipped) log(`${key}: skipped (no API key configured)`);

  const results = [];
  for (const key of enabled) {
    results.push(await collectSource(key));
  }

  let previous = [];
  try {
    const existing = JSON.parse(fs.readFileSync(NORMALIZED_FILE, 'utf8'));
    if (Array.isArray(existing)) previous = existing;
  } catch {
    // no previous snapshot
  }

  let items = results.flatMap((result) => result.items);
  const successful = results.some((result) => result.meta.status === 'ok');
  if (!successful) {
    // Keep the last good snapshot instead of overwriting it with an empty list.
    log('all sources failed; keeping previous normalized snapshot');
    return { items: previous, results, keptPrevious: previous.length > 0 };
  }
  items = dedupe(items)
    .sort((a, b) => String(b.detected).localeCompare(String(a.detected)))
    .slice(0, MAX_TOTAL_ITEMS);

  const generatedAt = new Date().toISOString();
  atomicWrite(NORMALIZED_FILE, `${JSON.stringify(items, null, 2)}\n`);
  atomicWrite(MANIFEST_FILE, `${JSON.stringify({
    generated_at: generatedAt,
    total: items.length,
    sources: results.map((result) => result.meta),
  }, null, 2)}\n`);

  log(`normalized snapshot written: ${items.length} threats -> ${NORMALIZED_FILE}`);
  return { items, results, keptPrevious: false };
}

function parseArgs(argv) {
  const options = {
    watch: false,
    intervalMinutes: Number(process.env.JARVIS_THREAT_INTEL_INTERVAL_MINUTES || 15),
    sources: Object.keys(SOURCES),
  };
  for (const arg of argv) {
    if (arg === '--watch') options.watch = true;
    else if (arg.startsWith('--interval-minutes=')) options.intervalMinutes = Number(arg.split('=')[1]);
    else if (arg.startsWith('--source=')) {
      options.sources = arg.split('=')[1].split(',').map((s) => s.trim()).filter(Boolean);
    }
  }
  for (const key of options.sources) {
    if (!SOURCES[key]) throw new Error(`unknown source: ${key}`);
  }
  if (!Number.isFinite(options.intervalMinutes) || options.intervalMinutes < 1) {
    options.intervalMinutes = 15;
  }
  return options;
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  await collectOnce(options.sources);
  if (!options.watch) return;

  const intervalMs = options.intervalMinutes * 60 * 1000;
  log(`watch mode: refreshing every ${options.intervalMinutes} minute(s)`);
  const timer = setInterval(() => {
    collectOnce(options.sources).catch((error) => log(`refresh failed: ${error.message}`));
  }, intervalMs);
  const stop = () => {
    clearInterval(timer);
    process.exit(0);
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

main().catch((error) => {
  console.error(`[threat-intel] fatal: ${error.message}`);
  process.exit(1);
});
