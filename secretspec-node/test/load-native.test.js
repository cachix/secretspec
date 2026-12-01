'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

test('reports both addon load failures and still accepts a working platform package', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretspec-loader-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.copyFileSync(path.join(__dirname, '..', 'index.js'), path.join(dir, 'index.js'));
  const addon = path.join(dir, 'secretspec.node');
  fs.writeFileSync(addon, 'invalid test binary');

  const probe = (script) => spawnSync(process.execPath, [
    '--no-global-search-paths', '-e', script,
  ], { cwd: dir, encoding: 'utf8' });
  const loadProbe = (preamble = '') => {
    // Resolve both loads from the same file. Windows can spell a temp path
    // differently in the parent, and native error messages may span lines.
    const result = probe(`
      ${preamble}
      const load = require('node:module').createRequire(require.resolve('./index.js'));
      function loadError(modulePath) {
        try { load(modulePath); } catch (error) { return error.message; }
        throw new Error('Expected load to fail: ' + modulePath);
      }
      console.log(JSON.stringify([loadError('./secretspec.node'), loadError('./index.js')]));
    `);
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };

  // On hosts absent from PLATFORM_PACKAGES (for example darwin-x64), the real
  // host still reports the local addon error; force a known platform key below
  // so the platform-package fallback path is exercised on every host.
  const [hostNativeError, hostSdkError] = loadProbe();
  assert.ok(hostNativeError && hostSdkError.includes(hostNativeError), hostSdkError);

  let pkgName = /Cannot find module '(secretspec-[\w-]+)'/.exec(hostSdkError)?.[1];
  let fallbackPreamble = '';
  if (!pkgName) {
    fallbackPreamble = `
      Object.defineProperty(process, 'platform', { value: 'darwin' });
      Object.defineProperty(process, 'arch', { value: 'arm64' });
    `;
    const [pinnedNativeError, pinnedSdkError] = loadProbe(fallbackPreamble);
    assert.ok(pinnedNativeError && pinnedSdkError.includes(pinnedNativeError), pinnedSdkError);
    pkgName = /Cannot find module '(secretspec-[\w-]+)'/.exec(pinnedSdkError)?.[1];
    assert.ok(pkgName, pinnedSdkError);
  }

  // Unsupported platforms must also retain the local addon load error.
  const [unsupportedNativeError, unsupportedSdkError] = loadProbe(
    "Object.defineProperty(process, 'arch', { value: 'unsupported' });",
  );
  assert.match(unsupportedSdkError, /unsupported platform/);
  assert.ok(
    unsupportedNativeError && unsupportedSdkError.includes(unsupportedNativeError),
    unsupportedSdkError,
  );

  const fallback = path.join(dir, 'node_modules', pkgName);
  fs.mkdirSync(fallback, { recursive: true });
  fs.writeFileSync(path.join(fallback, 'index.js'), 'exports.abiVersion = () => "fixture";');
  const loaded = probe(`${fallbackPreamble}\nconsole.log(require("./index.js").abiVersion())`);
  assert.equal(loaded.status, 0, loaded.stderr);
  assert.equal(loaded.stdout.trim(), 'fixture');
});
