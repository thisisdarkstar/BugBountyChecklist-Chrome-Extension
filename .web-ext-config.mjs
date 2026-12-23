/** @type {import('web-ext').WebExtConfig} */
export default {
  sourceDir: '.',
  artifactsDir: 'web-ext-artifacts',
  ignoreFiles: [
    '.git/**',
    '.github/**',
    '.gitignore',
    '.web-ext-config.mjs',
    'bug-bounty-payloads.json',
    'dist/**',
    'node_modules/**',
    'package.json',
    'package-lock.json',
    'README.md',
    'screenshots/**',
    'scripts/**',
    'web-ext-artifacts/**',
    '*.zip'
  ],
  build: {
    overwriteDest: true
  }
};
