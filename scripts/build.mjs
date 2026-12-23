import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.join(root, 'dist', 'chrome');

fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });

const shared = ['background', 'popup', 'sidebar', 'assets'];
for (const dir of shared) {
  fs.cpSync(path.join(root, dir), path.join(out, dir), { recursive: true });
}

const base = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json'), 'utf8'));
const chromeManifest = JSON.parse(JSON.stringify(base));

chromeManifest.permissions = [...new Set([...(base.permissions || []), 'sidePanel'])];
chromeManifest.background = { service_worker: 'background/background.js' };
chromeManifest.side_panel = { default_path: 'sidebar/sidebar.html' };
delete chromeManifest.sidebar_action;
delete chromeManifest.browser_specific_settings;

fs.writeFileSync(path.join(out, 'manifest.json'), JSON.stringify(chromeManifest, null, 2) + '\n', 'utf8');
console.log('Built Chrome extension at dist/chrome');
