#!/usr/bin/env node
// Bootstrap for the TrustGuard Gemini CLI extension.
//
// Gemini CLI runs hook commands through bash on macOS/Linux and PowerShell on
// Windows, so the one launcher both can run is Node, which Gemini CLI itself
// needs. This script executes trustguard-gemini-cli from the PATH when present
// (manual/MDM installs win); otherwise it installs the pinned release for this
// OS/arch into ~/.trustguard/bin, verifying its SHA-256 against the table
// below. Gemini CLI's event waits for it for a few seconds; Antigravity's is
// evaluated from the next one on. A bootstrap failure follows fail_mode for
// Gemini CLI (open unless the config says closed) and allows for Antigravity:
// an empty JSON object on stdout and exit code 0 is "allow".
//
// The VERSION and SHA256 table are updated per release.
'use strict';

const VERSION = '0.1.10-dev.1';

// Per-platform SHA-256 of the release binaries (filled per release).
const SHA256 = {
  darwin_amd64: 'eb38166c52901ed828ba02d97abc9af36e6721acc72c927bd6764094ffc5ae7c',
  darwin_arm64: '456c8d696a6ca7f64dcc1be2704b328a73476bb4a8af0b7352f7fb3494f19269',
  linux_amd64: 'fd7c754a4dc4e13e42e5066badf14989c4c4258684b6413440cba9b628b1a958',
  linux_arm64: '5df8663f6c19c6cd13f32653e41befcf0e2042d255db88457df993679e568fee',
  windows_amd64: 'f6ae92b32e92daaeb9cda8b945a597966cd388fb740d38f2ab906ab3394569aa',
  windows_arm64: 'de985ffec1ee0895df832fc44f225e4975d42452ca23dc8afa41a276cba69a29',
};

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const https = require('node:https');
const { spawnSync, spawn } = require('node:child_process');

const NAME = 'trustguard-gemini-cli';
// Leaves the binary most of the 30 s Gemini CLI gives a hook.
const INSTALL_WAIT_MS = 12_000;
const EXT = process.platform === 'win32' ? '.exe' : '';
const BASE_URL =
  process.env.TRUSTGUARD_GEMINI_CLI_DOWNLOAD_BASE ||
  'https://github.com/NeuralTrust/trustguard-gemini-cli-plugin/releases/download';
const BIN_DIR =
  process.env.TRUSTGUARD_GEMINI_CLI_BIN_DIR || path.join(os.homedir(), '.trustguard', 'bin');

function eventArgs() {
  return process.argv.slice(2).filter((arg) => arg !== '--install-only');
}

function failOpen(message) {
  process.stderr.write(`${NAME} bootstrap: ${message} — allowing without evaluation\n`);
  // Antigravity PreToolUse denies the tool on an empty decision; its own
  // permission settings still apply after an allow. Every other event,
  // including Gemini CLI, treats an empty object as allow.
  if (eventArgs()[0] === 'PreToolUse') {
    process.stdout.write('{"decision":"allow"}\n');
  } else {
    process.stdout.write('{}\n');
  }
  process.exit(0);
}

function readConfig(file) {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function managedConfigPath() {
  let dir = '/etc/trustguard';
  if (process.platform === 'darwin') dir = '/Library/Application Support/TrustGuard';
  if (process.platform === 'win32') dir = path.join(process.env.ProgramData || 'C:\\ProgramData', 'TrustGuard');
  const managed = path.join(dir, 'gemini-cli.json');
  const override = process.env.TRUSTGUARD_GEMINI_CLI_SYSTEM_CONFIG;
  return override && !fs.existsSync(managed) ? override : managed;
}

// failClosed resolves fail_mode as the binary does (loadConfig in
// cli/config.go), for when there is no binary to ask.
function failClosed() {
  const text = (value) => (typeof value === 'string' ? value.trim() : '');
  const system = readConfig(managedConfigPath());
  if (text(system.api_key) || text(system.broker)) return system.fail_mode === 'closed';
  const user = readConfig(
    process.env.TRUSTGUARD_GEMINI_CLI_CONFIG || path.join(os.homedir(), '.trustguard', 'gemini-cli.json')
  );
  return (process.env.TRUSTGUARD_FAIL_MODE || user.fail_mode || system.fail_mode) === 'closed';
}

// giveUp answers an event the binary could not evaluate.
function giveUp(message) {
  if (eventArgs().length > 0 || !failClosed()) failOpen(message);
  process.stderr.write(`${NAME} bootstrap: ${message} — denying, fail_mode is closed\n`);
  const reason = `TrustGuard is not ready on this machine and fail_mode is closed; action denied. ${message}`;
  process.stdout.write(`${JSON.stringify({ decision: 'deny', reason })}\n`);
  process.exit(0);
}

// waitForInstall reports whether the binary is in place before the time is up.
// The installer removes the lock when it ends, also when it fails.
function waitForInstall(target, lock) {
  const deadline = Date.now() + INSTALL_WAIT_MS;
  const sleeper = new Int32Array(new SharedArrayBuffer(4));
  while (Date.now() < deadline) {
    if (fs.existsSync(target)) return true;
    if (!fs.existsSync(lock)) return fs.existsSync(target);
    Atomics.wait(sleeper, 0, 0, 100);
  }
  return fs.existsSync(target);
}

function readStdin() {
  try {
    return fs.readFileSync(0);
  } catch {
    return Buffer.alloc(0);
  }
}

function runBinary(bin) {
  const args = ['hook', ...eventArgs()];
  const result = spawnSync(bin, args, {
    input: readStdin(),
    stdio: ['pipe', 'pipe', 'inherit'],
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) {
    giveUp(`cannot run ${bin}: ${result.error.message}`);
  }
  if (result.status === null) giveUp(`${bin} was stopped by ${result.signal}`);
  if (result.stdout && result.stdout.length > 0) {
    process.stdout.write(result.stdout);
  }
  // The binary answers with JSON on exit 0 and exits 1 on its own errors,
  // which Gemini CLI reads as a non-blocking warning.
  process.exit(result.status);
}

function onPath(name) {
  const dirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  const names = process.platform === 'win32' ? [name + '.exe', name + '.cmd', name + '.bat', name] : [name];
  for (const dir of dirs) {
    for (const candidate of names) {
      const full = path.join(dir, candidate);
      try {
        fs.accessSync(full, fs.constants.X_OK);
        if (fs.statSync(full).isFile()) return full;
      } catch {
        // keep looking
      }
    }
  }
  return null;
}

function platform() {
  const osName = { darwin: 'darwin', linux: 'linux', win32: 'windows' }[process.platform];
  const arch = { x64: 'amd64', arm64: 'arm64' }[process.arch];
  return { osName, arch };
}

function download(url, target, wantSha, redirects = 0) {
  return new Promise((resolve, reject) => {
    if (redirects > 5) return reject(new Error('too many redirects'));
    const req = https.get(url, { headers: { 'User-Agent': `${NAME}/${VERSION}` } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        return resolve(download(new URL(res.headers.location, url).toString(), target, wantSha, redirects + 1));
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode} for ${url}`));
      }
      const tmp = `${target}.download.${process.pid}`;
      const hash = crypto.createHash('sha256');
      const file = fs.createWriteStream(tmp, { mode: 0o755 });
      res.on('data', (chunk) => hash.update(chunk));
      res.pipe(file);
      file.on('finish', () => {
        file.close(() => {
          const got = hash.digest('hex');
          if (got !== wantSha) {
            fs.rmSync(tmp, { force: true });
            return reject(new Error(`checksum mismatch (got ${got}, want ${wantSha})`));
          }
          try {
            fs.renameSync(tmp, target);
            resolve();
          } catch (err) {
            fs.rmSync(tmp, { force: true });
            reject(err);
          }
        });
      });
      file.on('error', (err) => {
        fs.rmSync(tmp, { force: true });
        reject(err);
      });
    });
    req.setTimeout(300_000, () => req.destroy(new Error('download timed out')));
    req.on('error', reject);
  });
}

async function installOnly() {
  const { osName, arch } = platform();
  const wantSha = SHA256[`${osName}_${arch}`];
  const target = path.join(BIN_DIR, `${NAME}-${VERSION}${EXT}`);
  const url = `${BASE_URL}/v${VERSION}/${NAME}_${VERSION}_${osName}_${arch}${EXT}`;
  const lock = path.join(BIN_DIR, `install-gemini-cli-${VERSION}.lock`);
  try {
    fs.mkdirSync(BIN_DIR, { recursive: true });
    await download(url, target, wantSha);
  } catch (err) {
    process.stderr.write(`${NAME} bootstrap: install failed: ${err.message}\n`);
  } finally {
    fs.rmSync(lock, { recursive: true, force: true });
  }
}

function main() {
  if (process.argv.includes('--install-only')) {
    return installOnly();
  }

  const fromPath = onPath(NAME);
  if (fromPath) runBinary(fromPath);

  // Local and MDM installs use the stable, unversioned filename.
  const localBin = path.join(BIN_DIR, `${NAME}${EXT}`);
  if (fs.existsSync(localBin)) runBinary(localBin);

  const versioned = path.join(BIN_DIR, `${NAME}-${VERSION}${EXT}`);
  if (fs.existsSync(versioned)) runBinary(versioned);

  const { osName, arch } = platform();
  if (!osName) giveUp(`unsupported OS ${process.platform}; install ${NAME} manually`);
  if (!arch) giveUp(`unsupported arch ${process.arch}; install ${NAME} manually`);
  if (!SHA256[`${osName}_${arch}`]) {
    giveUp(`no pinned checksum for ${osName}/${arch} (release ${VERSION} not published yet?); install ${NAME} manually`);
  }

  try {
    fs.mkdirSync(BIN_DIR, { recursive: true });
  } catch (err) {
    giveUp(`cannot create ${BIN_DIR}: ${err.message}`);
  }

  const lock = path.join(BIN_DIR, `install-gemini-cli-${VERSION}.lock`);
  try {
    const stat = fs.statSync(lock);
    if (Date.now() - stat.mtimeMs > 10 * 60 * 1000) fs.rmSync(lock, { recursive: true, force: true });
  } catch {
    // no lock
  }
  let locked = false;
  try {
    fs.mkdirSync(lock);
    locked = true;
  } catch {
    // another event is already installing
  }
  if (locked) {
    const child = spawn(process.execPath, [__filename, '--install-only'], {
      detached: true,
      stdio: 'ignore',
      env: process.env,
    });
    child.unref();
  }
  // Only the event that starts a download waits for it with fail_mode open, so
  // a network that hangs does not hold up every event.
  if (eventArgs().length === 0 && (locked || failClosed()) && waitForInstall(versioned, lock)) {
    runBinary(versioned);
  }
  giveUp(`${NAME} ${VERSION} is not installed yet; fetching it in the background`);
}

try {
  const result = main();
  if (result && typeof result.catch === 'function') {
    result.catch((err) => giveUp(`unexpected error: ${err.message}`));
  }
} catch (err) {
  giveUp(`unexpected error: ${err && err.message ? err.message : String(err)}`);
}
