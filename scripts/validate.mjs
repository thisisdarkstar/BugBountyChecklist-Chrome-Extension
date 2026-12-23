import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);

function argValue(name) {
  const idx = args.indexOf(name);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : null;
}

const errors = [];
const notes = [];
function fail(message) { errors.push(message); }
function ok(message) { notes.push(message); }
function readJson(rel) {
  const full = path.join(root, rel);
  try {
    return JSON.parse(fs.readFileSync(full, 'utf8'));
  } catch (err) {
    fail(`${rel}: invalid JSON (${err.message})`);
    return null;
  }
}
function exists(rel) { return fs.existsSync(path.join(root, rel)); }

const pkg = readJson('package.json');
const manifest = readJson('manifest.json');
const vulnerabilities = readJson('assets/data/vulnerabilities.json');
const methodology = readJson('assets/data/methodology.json');
const payloadManifest = readJson('assets/data/payloads-manifest.json');
const bundle = readJson('assets/data/payloads-bundle.json');
const externalSources = readJson('assets/data/external-sources.json');

// ---------- Versions & manifest ----------
if (pkg && manifest && pkg.version !== manifest.version) {
  fail(`Version mismatch: package.json ${pkg.version} vs manifest.json ${manifest.version}`);
}
if (manifest && vulnerabilities && manifest.version !== vulnerabilities.version) {
  fail(`Version mismatch: manifest.json ${manifest.version} vs vulnerabilities.json ${vulnerabilities.version}`);
}
if (manifest && manifest.description && manifest.description.length > 132) {
  fail(`manifest.json description is ${manifest.description.length} chars (Chrome max 132)`);
}
if (manifest && pkg && manifest.version === pkg.version && vulnerabilities && vulnerabilities.version === pkg.version) {
  ok(`Versions aligned at ${pkg.version}`);
}

if (manifest) {
  if (!manifest.sidebar_action || !manifest.sidebar_action.default_panel) {
    fail('Root manifest must define sidebar_action for Firefox');
  }
  if (!manifest.background || !Array.isArray(manifest.background.scripts) || manifest.background.scripts.length === 0) {
    fail('Root manifest must use background.scripts for Firefox');
  }
  if (manifest.side_panel) fail('Root manifest must not contain Chrome-only side_panel');
  if (manifest.background && manifest.background.service_worker) fail('Root manifest must not contain Chrome-only background.service_worker');
  if (Array.isArray(manifest.permissions) && manifest.permissions.includes('sidePanel')) {
    fail('Root manifest must not contain Chrome-only sidePanel permission');
  }
  if (!manifest.browser_specific_settings || !manifest.browser_specific_settings.gecko || !manifest.browser_specific_settings.gecko.id) {
    fail('Root manifest must define browser_specific_settings.gecko.id');
  }
  ok('Root manifest is Firefox-clean');
}

// Built Chrome manifest (optional; validated when present)
if (exists('dist/chrome/manifest.json')) {
  const chromeManifest = readJson('dist/chrome/manifest.json');
  if (chromeManifest) {
    if (!chromeManifest.side_panel || chromeManifest.side_panel.default_path !== 'sidebar/sidebar.html') {
      fail('Chrome manifest missing side_panel.default_path');
    }
    if (!Array.isArray(chromeManifest.permissions) || !chromeManifest.permissions.includes('sidePanel')) {
      fail('Chrome manifest missing sidePanel permission');
    }
    if (!chromeManifest.background || chromeManifest.background.service_worker !== 'background/background.js') {
      fail('Chrome manifest missing background.service_worker');
    }
    if (chromeManifest.sidebar_action || chromeManifest.browser_specific_settings) {
      fail('Chrome manifest should not contain Firefox-only keys');
    }
    if (manifest && chromeManifest.version !== manifest.version) {
      fail(`Chrome manifest version ${chromeManifest.version} differs from root ${manifest.version}`);
    }
    ok('Chrome build manifest is valid');
  }
} else {
  notes.push('dist/chrome not built; skipped Chrome manifest checks');
}

// ---------- Built-in categories & methodology ----------
const builtinCatIds = new Set();
const payloadCatIds = new Set((payloadManifest && Array.isArray(payloadManifest.files) ? payloadManifest.files : []).map(f => f.category));
if (vulnerabilities) {
  if (!Array.isArray(vulnerabilities.categories) || vulnerabilities.categories.length === 0) {
    fail('vulnerabilities.json has no categories');
  } else {
    const seen = new Set();
    for (const cat of vulnerabilities.categories) {
      if (!cat.id) { fail('Category missing id'); continue; }
      if (seen.has(cat.id)) fail(`Duplicate category id: ${cat.id}`);
      seen.add(cat.id);
      builtinCatIds.add(cat.id);
      if (!cat.name || !cat.icon) fail(`Category ${cat.id} missing name or icon`);
      if (cat.payloadCategory && !payloadCatIds.has(cat.payloadCategory)) {
        fail(`Category ${cat.id} references missing payload category: ${cat.payloadCategory}`);
      }
      if (!cat.special && !cat.payloadCategory && (!Array.isArray(cat.items) || cat.items.length === 0)) {
        fail(`Category ${cat.id} has no content items`);
      }
    }
    ok(`${vulnerabilities.categories.length} built-in categories validated`);
  }
}

if (methodology) {
  if (!Array.isArray(methodology.phases) || methodology.phases.length === 0) {
    fail('methodology.json has no phases');
  } else {
    const allCatIds = new Set([...builtinCatIds, ...payloadCatIds]);
    const phaseIds = new Set();
    let totalSteps = 0;
    for (const phase of methodology.phases) {
      if (!phase.id || !phase.name) fail(`Methodology phase missing id/name: ${JSON.stringify(phase && phase.id)}`);
      if (phaseIds.has(phase.id)) fail(`Duplicate methodology phase id: ${phase.id}`);
      phaseIds.add(phase.id);
      if (!Array.isArray(phase.steps) || phase.steps.length === 0) fail(`Methodology phase ${phase.id} has no steps`);
      else totalSteps += phase.steps.length;
      if (!Array.isArray(phase.categories)) {
        fail(`Methodology phase ${phase.id} has no categories array`);
      } else {
        for (const catId of phase.categories) {
          if (!allCatIds.has(catId)) fail(`Methodology phase ${phase.id} references unknown category: ${catId}`);
        }
      }
    }
    ok(`${methodology.phases.length} methodology phases, ${totalSteps} steps, category links validated`);
  }
}

// ---------- Payload manifest & bundle ----------
if (payloadManifest) {
  const payloadErrorsBefore = errors.length;
  if (!bundle) fail('assets/data/payloads-bundle.json is missing or invalid');
  if (!Array.isArray(payloadManifest.files) || payloadManifest.files.length === 0) {
    fail('payloads-manifest.json has no files');
  } else {
    const kinds = payloadManifest.kinds && typeof payloadManifest.kinds === 'object' ? payloadManifest.kinds : {};
    const kindKeys = new Set(Object.keys(kinds));
    const phaseKeys = new Set();
    if (Array.isArray(payloadManifest.phases)) {
      for (const p of payloadManifest.phases) {
        if (typeof p === 'string') phaseKeys.add(p);
        else if (p && p.id) phaseKeys.add(p.id);
      }
    } else if (payloadManifest.phases && typeof payloadManifest.phases === 'object') {
      for (const k of Object.keys(payloadManifest.phases)) phaseKeys.add(k);
    }
    let total = 0;
    const cats = new Set();
    for (const f of payloadManifest.files) {
      if (!f.category || !f.file) { fail(`Payload manifest entry missing category/file`); continue; }
      if (cats.has(f.category)) fail(`Duplicate payload category in manifest: ${f.category}`);
      cats.add(f.category);
      if (typeof f.count !== 'number' || f.count <= 0) fail(`Payload ${f.category} has invalid count`);
      total += f.count || 0;
      if (f.kind && !kindKeys.has(f.kind)) fail(`Payload ${f.category} has unknown kind: ${f.kind}`);
      if (f.phase && !phaseKeys.has(f.phase)) fail(`Payload ${f.category} has unknown phase: ${f.phase}`);
      if (f.cwe !== undefined && !Array.isArray(f.cwe)) fail(`Payload ${f.category} cwe must be an array`);
      if (f.contexts !== undefined && !Array.isArray(f.contexts)) fail(`Payload ${f.category} contexts must be an array`);
      if (f.top !== undefined) {
        if (!Array.isArray(f.top)) fail(`Payload ${f.category} top must be an array`);
        else for (const idx of f.top) {
          if (!Number.isInteger(idx) || idx < 0 || idx >= (f.count || 0)) fail(`Payload ${f.category} top index out of range: ${idx}`);
        }
      }
    }
    if (typeof payloadManifest.totalPayloads === 'number' && payloadManifest.totalPayloads !== total) {
      fail(`Payload manifest totalPayloads ${payloadManifest.totalPayloads} != summed ${total}`);
    }
    if (bundle) {
      if (bundle.version !== payloadManifest.version) fail(`Bundle version ${bundle.version} != manifest ${payloadManifest.version}`);
      if (bundle.updated !== payloadManifest.updated) fail(`Bundle updated ${bundle.updated} != manifest ${payloadManifest.updated}`);
      if (bundle.totalPayloads !== total) fail(`Bundle totalPayloads ${bundle.totalPayloads} != manifest summed ${total}`);
      if (!bundle.payloads || typeof bundle.payloads !== 'object') {
        fail('Bundle missing payloads map');
      } else {
        let bundleTotal = 0;
        for (const f of payloadManifest.files) {
          const arr = bundle.payloads[f.category];
          if (!Array.isArray(arr)) { fail(`Bundle missing payload array for ${f.category}`); continue; }
          if (arr.length !== f.count) fail(`Bundle count for ${f.category}: ${arr.length} != manifest ${f.count}`);
          if (f.top && f.top.length) {
            const usable = arr.filter(p => typeof p === 'string' && p.trim() && !p.includes('\uFFFD')).length;
            if (f.top.length > usable) fail(`Payload ${f.category} top has ${f.top.length} entries but only ${usable} usable payloads`);
          }
          bundleTotal += arr.length;
        }
        if (bundleTotal !== total) fail(`Bundle summed payloads ${bundleTotal} != manifest ${total}`);
      }
    }
    if (errors.length === payloadErrorsBefore) {
      ok(`Payload manifest & bundle validated: ${payloadManifest.files.length} categories, ${total} payloads, v${payloadManifest.version}`);
    }
  }
}

// ---------- External sources ----------
if (externalSources) {
  if (!Array.isArray(externalSources.sources) || externalSources.sources.length === 0) {
    fail('external-sources.json has no sources');
  } else {
    const ids = new Set();
    for (const src of externalSources.sources) {
      if (!src.id || !src.name || !src.url) fail(`External source missing id/name/url: ${JSON.stringify(src && src.id)}`);
      if (ids.has(src.id)) fail(`Duplicate external source id: ${src.id}`);
      ids.add(src.id);
      if (src.url && !/^https:\/\//.test(src.url)) fail(`External source ${src.id} URL is not https`);
    }
    ok(`${externalSources.sources.length} external sources validated`);
  }
}

// ---------- DOM ids referenced in JS exist in HTML or JS templates ----------
function checkDomIds(jsRel, htmlRels) {
  const jsPath = path.join(root, jsRel);
  if (!fs.existsSync(jsPath)) return;
  const js = fs.readFileSync(jsPath, 'utf8');
  const ids = new Set();
  for (const htmlRel of htmlRels) {
    const htmlPath = path.join(root, htmlRel);
    if (!fs.existsSync(htmlPath)) continue;
    const html = fs.readFileSync(htmlPath, 'utf8');
    for (const m of html.matchAll(/\bid="([A-Za-z0-9_-]+)"/g)) ids.add(m[1]);
  }
  // Literal id attributes emitted from JS template strings
  for (const m of js.matchAll(/\bid=\\"([A-Za-z0-9_-]+)\\"/g)) ids.add(m[1]);
  for (const m of js.matchAll(/\bid="([A-Za-z0-9_-]+)"/g)) ids.add(m[1]);
  let missing = 0;
  for (const m of js.matchAll(/getElementById\(['"]([A-Za-z0-9_-]+)['"]\)/g)) {
    if (!ids.has(m[1])) {
      fail(`${jsRel}: getElementById('${m[1]}') not found in HTML or JS-rendered ids`);
      missing++;
    }
  }
  if (!missing) ok(`DOM ids validated for ${jsRel}`);
}
checkDomIds('sidebar/sidebar.js', ['sidebar/sidebar.html']);
checkDomIds('popup/popup.js', ['popup/popup.html']);

// ---------- .gitignore protections ----------
if (exists('.gitignore')) {
  const gi = fs.readFileSync(path.join(root, '.gitignore'), 'utf8');
  for (const entry of ['dist/', 'node_modules/', 'web-ext-artifacts/', 'bug-bounty-payloads.json']) {
    if (!gi.includes(entry)) fail(`.gitignore should include ${entry}`);
  }
}

// ---------- Cross-repo sync check (optional) ----------
const payloadRepoArg = argValue('--payload-repo') || process.env.PAYLOAD_REPO;
const payloadRepo = payloadRepoArg ? path.resolve(payloadRepoArg) : path.resolve(root, '..', 'BountyChecklist-Payloads');
if (fs.existsSync(path.join(payloadRepo, 'manifest.json'))) {
  const repoManifestPath = path.join(payloadRepo, 'manifest.json');
  const repoManifestText = fs.readFileSync(repoManifestPath, 'utf8').replace(/\r\n/g, '\n');
  const fallbackManifestText = exists('assets/data/payloads-manifest.json')
    ? fs.readFileSync(path.join(root, 'assets/data/payloads-manifest.json'), 'utf8').replace(/\r\n/g, '\n') : '';
  if (repoManifestText !== fallbackManifestText) {
    fail('assets/data/payloads-manifest.json is out of sync with payload repo manifest.json (run npm run sync)');
  }
  const repoManifest = JSON.parse(repoManifestText);
  if (!Array.isArray(repoManifest.files)) {
    fail('Payload repo manifest has no files array');
  } else {
    let repoTotal = 0;
    for (const f of repoManifest.files) {
      const p = path.join(payloadRepo, 'payloads', f.file);
      if (!fs.existsSync(p)) { fail(`Payload repo missing payload file: ${f.file}`); continue; }
      const pf = JSON.parse(fs.readFileSync(p, 'utf8'));
      if (!Array.isArray(pf.payloads) || pf.payloads.length !== f.count) {
        fail(`Payload repo count mismatch for ${f.file}`);
      }
      repoTotal += Array.isArray(pf.payloads) ? pf.payloads.length : 0;
      if (f.top && f.top.length) {
        const arr = pf.payloads || [];
        for (const idx of f.top) {
          if (!Number.isInteger(idx) || idx < 0 || idx >= arr.length) fail(`Payload repo ${f.category} top index invalid: ${idx}`);
          else if (typeof arr[idx] !== 'string' || !arr[idx].trim() || arr[idx].includes('\uFFFD')) {
            fail(`Payload repo ${f.category} top index ${idx} points to unusable payload`);
          }
        }
      }
    }
    if (repoManifest.totalPayloads !== repoTotal) fail(`Payload repo totalPayloads ${repoManifest.totalPayloads} != ${repoTotal}`);
    if (bundle) {
      if (bundle.version !== repoManifest.version) fail(`Bundle version ${bundle.version} != payload repo ${repoManifest.version}`);
      if (bundle.totalPayloads !== repoTotal) fail(`Bundle totalPayloads ${bundle.totalPayloads} != payload repo ${repoTotal}`);
      for (const f of repoManifest.files) {
        const pf = JSON.parse(fs.readFileSync(path.join(payloadRepo, 'payloads', f.file), 'utf8'));
        const bundled = bundle.payloads && bundle.payloads[f.category];
        if (!Array.isArray(bundled) || bundled.length !== pf.payloads.length) {
          fail(`Bundle payload list for ${f.category} differs from payload repo`);
        }
      }
    }
    if (exists('assets/data/external-sources.json') && fs.existsSync(path.join(payloadRepo, 'external-sources.json'))) {
      const repoSources = fs.readFileSync(path.join(payloadRepo, 'external-sources.json'), 'utf8').replace(/\r\n/g, '\n');
      const fallbackSources = fs.readFileSync(path.join(root, 'assets/data/external-sources.json'), 'utf8').replace(/\r\n/g, '\n');
      if (repoSources !== fallbackSources) fail('assets/data/external-sources.json is out of sync with payload repo (run npm run sync)');
    }
    ok(`Cross-repo data sync validated against ${payloadRepo} (${repoManifest.files.length} categories, ${repoTotal} payloads)`);
  }
} else {
  notes.push(`Payload repo not found at ${payloadRepo}; skipped cross-repo sync checks`);
}

// ---------- Report ----------
for (const n of notes) console.log(`ok - ${n}`);
if (errors.length) {
  console.error(`\nValidation failed with ${errors.length} error(s):`);
  for (const e of errors) console.error(` - ${e}`);
  process.exit(1);
}
console.log('\nValidation passed.');
