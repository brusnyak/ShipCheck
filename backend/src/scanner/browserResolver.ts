import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright';

let cachedExecutablePath: string | null | undefined;

function findBinaryInDir(baseDir: string): string | null {
  if (!fs.existsSync(baseDir)) return null;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(baseDir, { withFileTypes: true });
  } catch {
    return null;
  }

  // Prefer full chromium over headless shell if both exist, newest revision first
  const sorted = [...entries].sort((a, b) => b.name.localeCompare(a.name, undefined, { numeric: true }));

  for (const entry of sorted) {
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith('chromium-')) {
      const candidate = path.join(baseDir, entry.name, 'chrome-linux64', 'chrome');
      if (fs.existsSync(candidate)) return candidate;
      const macCandidate = path.join(
        baseDir,
        entry.name,
        'chrome-mac-arm64',
        'Google Chrome for Testing.app',
        'Contents',
        'MacOS',
        'Google Chrome for Testing'
      );
      if (fs.existsSync(macCandidate)) return macCandidate;
    }
  }

  for (const entry of sorted) {
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith('chromium_headless_shell-')) {
      const candidate = path.join(
        baseDir,
        entry.name,
        'chrome-headless-shell-linux64',
        'chrome-headless-shell'
      );
      if (fs.existsSync(candidate)) return candidate;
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
  if (envPath && fs.existsSync(envPath)) {
    cachedExecutablePath = envPath;
    return envPath;
  }

  try {
    const defaultPath = chromium.executablePath();
    if (defaultPath && fs.existsSync(defaultPath)) {
      cachedExecutablePath = defaultPath;
      return defaultPath;
    }
  } catch {
    // Fall through to browser directory discovery
  }

  const searchDirs = [
    process.env.PLAYWRIGHT_BROWSERS_PATH?.trim(),
    '/ms-playwright',
    path.join(os.homedir(), '.cache', 'ms-playwright'),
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
  ];
  for (const candidate of systemCandidates) {
    if (fs.existsSync(candidate)) {
      cachedExecutablePath = candidate;
      return candidate;
    }
  }

  cachedExecutablePath = null;
  return undefined;
}
