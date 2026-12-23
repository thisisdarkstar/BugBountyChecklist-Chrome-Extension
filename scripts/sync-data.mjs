import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);

function argValue(name) {
  const idx = args.indexOf(name);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : null;
}

const checkOnly = args.includes('--check');
const payloadRepoArg = argValue('--payload-repo') || process.env.PAYLOAD_REPO;
const payloadRepo = path.resolve(payloadRepoArg || path.join(root, '..', 'BountyChecklist-Payloads'));

if (!fs.existsSync(path.join(payloadRepo, 'manifest.json'))) {
  console.error(`Payload repo not found at: ${payloadRepo}`);
  console.error('Pass --payload-repo <path> or set PAYLOAD_REPO.');
  process.exit(1);
}

const dataDir = path.join(root, 'assets', 'data');
fs.mkdirSync(dataDir, { recursive: true });

const results = [];
let failed = false;

function syncFile(label, targetPath, content) {
  const current = fs.existsSync(targetPath) ? fs.readFileSync(targetPath, 'utf8') : null;
  const normalizedCurrent = current === null ? null : current.replace(/\r\n/g, '\n');
  const normalizedNext = content.replace(/\r\n/g, '\n');
  const inSync = normalizedCurrent !== null && normalizedCurrent === normalizedNext;
  results.push({ label, targetPath, inSync });
  if (!inSync) {
    failed = true;
    if (checkOnly) {
      console.error(`Out of sync: ${label} (${path.relative(root, targetPath)})`);
    } else {
      fs.writeFileSync(targetPath, content, 'utf8');
      console.log(`Synced ${label} -> ${path.relative(root, targetPath)}`);
    }
  }
}

// 1. Fallback manifest snapshot (exact copy)
const manifestSourcePath = path.join(payloadRepo, 'manifest.json');
const manifestText = fs.readFileSync(manifestSourcePath, 'utf8').replace(/\r\n/g, '\n');
const manifest = JSON.parse(manifestText);
syncFile('payloads manifest', path.join(dataDir, 'payloads-manifest.json'), manifestText);

// 2. Fallback external sources snapshot (exact copy)
const sourcesSourcePath = path.join(payloadRepo, 'external-sources.json');
if (fs.existsSync(sourcesSourcePath)) {
  const sourcesText = fs.readFileSync(sourcesSourcePath, 'utf8').replace(/\r\n/g, '\n');
  syncFile('external sources', path.join(dataDir, 'external-sources.json'), sourcesText);
} else {
  console.warn('external-sources.json not found in payload repo; skipping');
}

// 3. Offline payload bundle rebuilt from manifest order + payload files
if (!Array.isArray(manifest.files)) {
  throw new Error('Payload manifest is missing a files array');
}
const bundlePayloads = {};
let totalPayloads = 0;
for (const fileEntry of manifest.files) {
  if (!fileEntry || !fileEntry.file || !fileEntry.category) {
    throw new Error(`Invalid manifest file entry: ${JSON.stringify(fileEntry)}`);
  }
  const payloadPath = path.join(payloadRepo, 'payloads', fileEntry.file);
  if (!fs.existsSync(payloadPath)) {
    throw new Error(`Missing payload file: ${payloadPath}`);
  }
  const payloadFile = JSON.parse(fs.readFileSync(payloadPath, 'utf8'));
  if (!Array.isArray(payloadFile.payloads)) {
    throw new Error(`Payload file has no payloads array: ${payloadPath}`);
  }
  if (payloadFile.category && payloadFile.category !== fileEntry.category) {
    throw new Error(`Category mismatch for ${fileEntry.file}: ${payloadFile.category} vs ${fileEntry.category}`);
  }
  if (typeof fileEntry.count === 'number' && payloadFile.payloads.length !== fileEntry.count) {
    throw new Error(`Count mismatch for ${fileEntry.file}: manifest ${fileEntry.count} vs payloads ${payloadFile.payloads.length}`);
  }
  bundlePayloads[fileEntry.category] = payloadFile.payloads;
  totalPayloads += payloadFile.payloads.length;
}

if (typeof manifest.totalPayloads === 'number' && manifest.totalPayloads !== totalPayloads) {
  throw new Error(`Manifest totalPayloads ${manifest.totalPayloads} does not match summed payloads ${totalPayloads}`);
}

const bundle = {
  version: manifest.version,
  updated: manifest.updated,
  totalPayloads,
  payloads: bundlePayloads
};
syncFile('payload bundle', path.join(dataDir, 'payloads-bundle.json'), JSON.stringify(bundle) + '\n');

if (checkOnly) {
  if (failed) {
    console.error('Sync check failed. Run: npm run sync -- --payload-repo <path>');
    process.exit(1);
  }
  console.log(`Data is in sync with ${payloadRepo} (${manifest.files.length} categories, ${totalPayloads} payloads, manifest ${manifest.version})`);
} else {
  console.log(`Done: ${results.filter(r => !r.inSync).length} file(s) updated, ${results.filter(r => r.inSync).length} already in sync (${totalPayloads} payloads, manifest ${manifest.version})`);
}
