import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

let cachedExecutablePath: string | null | undefined;

function findBinaryInDir(baseDir: string): string | null {
  if (!fs.existsSync(baseDir)) return null; // shipcheck-ignore: one-time binary resolution, not request path
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(baseDir, { withFileTypes: true }); // shipcheck-ignore: one-time binary resolution
  } catch {
    return null;
  }

  // Prefer full chromium over headless shell if both exist, newest revision first
  const sorted = [...entries].sort((a, b) => b.name.localeCompare(a.name, undefined, { numeric: true }));

  for (const entry of sorted) {
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith('chromium-')) {
      // Linux: chrome-linux64/chrome
      const linuxCandidate = path.join(baseDir, entry.name, 'chrome-linux64', 'chrome');
      if (fs.existsSync(linuxCandidate)) return linuxCandidate; // shipcheck-ignore: one-time binary resolution
      // macOS ARM64/Intel: chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing
      const macCandidate = path.join(
        baseDir,
        entry.name,
        'chrome-mac-arm64',
        'Google Chrome for Testing.app',
        'Contents',
        'MacOS',
        'Google Chrome for Testing',
      );
      if (fs.existsSync(macCandidate)) return macCandidate; // shipcheck-ignore: one-time binary resolution
      const macIntelCandidate = path.join(
        baseDir,
        entry.name,
        'chrome-mac',
        'Google Chrome for Testing.app',
        'Contents',
        'MacOS',
        'Google Chrome for Testing',
      );
      if (fs.existsSync(macIntelCandidate)) return macIntelCandidate; // shipcheck-ignore: one-time binary resolution
    }
  }

  for (const entry of sorted) {
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith('headless_shell-')) {
      // Linux: headless_shell
      const linuxCandidate = path.join(baseDir, entry.name, 'headless_shell');
      if (fs.existsSync(linuxCandidate)) return linuxCandidate; // shipcheck-ignore: one-time binary resolution
      // macOS ARM64: chrome-headless-shell-mac-arm64/chrome-headless-shell
      const macCandidate = path.join(
        baseDir,
        entry.name,
        'chrome-headless-shell-mac-arm64',
        'chrome-headless-shell',
      );
      if (fs.existsSync(macCandidate)) return macCandidate; // shipcheck-ignore: one-time binary resolution
      const macIntelCandidate = path.join(
        baseDir,
        entry.name,
        'chrome-headless-shell-mac',
        'chrome-headless-shell',
      );
      if (fs.existsSync(macIntelCandidate)) return macIntelCandidate; // shipcheck-ignore: one-time binary resolution
    }
  }

  return null;
}

/**
 * Resolves a usable Chromium / headless-shell binary even when the container's
 * PLAYWRIGHT_BROWSERS_PATH revision differs slightly from the installed playwright package.
 */
export function resolveChromiumExecutablePath(): string | undefined {
  if (cachedExecutablePath !== undefined) {
    return cachedExecutablePath ?? undefined;
  }

  const envPath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH?.trim();
  if (envPath && fs.existsSync(envPath)) { // shipcheck-ignore: one-time binary path check
    cachedExecutablePath = envPath;
    return envPath;
  }

  try {
    const playwrightPkg = require.resolve('playwright/package.json', {
      paths: [process.cwd()],
    });
    const browsersRoot = path.join(
      path.dirname(playwrightPkg),
      '.cache',
      'ms-playwright'
    );
    const found = findBinaryInDir(browsersRoot);
    if (found) {
      cachedExecutablePath = found;
      return found;
    }
  } catch {
    // Fall through to browser directory discovery
  }

  const searchDirs = [
    path.join(os.homedir(), 'Library', 'Caches', 'ms-playwright'),
    path.join(os.homedir(), '.cache', 'ms-playwright'),
    '/ms-playwright',
    path.join(process.cwd(), 'node_modules', '.cache', 'ms-playwright'),
  ].filter((d): d is string => Boolean(d));

  for (const dir of searchDirs) {
    const found = findBinaryInDir(dir);
    if (found) {
      cachedExecutablePath = found;
      return found;
    }
  }

  const systemCandidates = [
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
  ];
  for (const candidate of systemCandidates) {
    if (fs.existsSync(candidate)) { // shipcheck-ignore: one-time binary path check
      cachedExecutablePath = candidate;
      return candidate;
    }
  }

  cachedExecutablePath = null;
  return undefined;
}
