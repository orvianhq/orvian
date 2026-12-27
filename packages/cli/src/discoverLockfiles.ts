import fs from 'node:fs/promises';
import path from 'node:path';
import {
  filterAndSortLockfilePaths,
  isSupportedLockfileName,
  shouldSkipDiscoveryDir,
} from '@orvianlabs/core/lockfileParser';

export interface DiscoverLockfilesOptions {
  /** Maximum subdirectory depth below rootDir (default 6). */
  maxDepth?: number;
  /** Maximum number of lockfiles to discover (default 50). */
  maxFiles?: number;
}

/**
 * Recursively discovers supported lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`)
 * under `rootDir`, skipping ignored directories (`node_modules`, `.git`, `dist`, `vendor`)
 * and never following symbolic links.
 *
 * Returns sorted relative POSIX paths (root lockfiles first, then shallowest to deepest).
 */
export async function discoverLockfiles(
  rootDir: string,
  options: DiscoverLockfilesOptions = {},
): Promise<string[]> {
  const maxDepth = options.maxDepth ?? 6;
  const maxFiles = options.maxFiles ?? 50;
  const found: string[] = [];

  async function walk(absDir: string, relDir: string, depth: number): Promise<void> {
    let entries;
    try {
      entries = await fs.readdir(absDir, { withFileTypes: true });
    } catch {
      throw new Error('Cannot read workspace directory. Check access or select an explicit lockfile.');
    }

    // Sort directory entries so traversal is deterministic regardless of filesystem order.
    entries.sort((a, b) => a.name.localeCompare(b.name));

    const subdirs: Array<{ abs: string; rel: string }> = [];
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;

      const relPath = relDir ? `${relDir}/${entry.name}` : entry.name;
      if (entry.isFile()) {
        if (isSupportedLockfileName(entry.name)) {
          if (found.length >= maxFiles) {
            throw new Error(`More than ${maxFiles} lockfiles. Select individual files or split the review.`);
          }
          found.push(relPath);
        }
      } else if (entry.isDirectory() && depth < maxDepth) {
        if (!shouldSkipDiscoveryDir(entry.name)) {
          subdirs.push({ abs: path.join(absDir, entry.name), rel: relPath });
        }
      }
    }

    for (const sub of subdirs) {
      await walk(sub.abs, sub.rel, depth + 1);
    }
  }

  await walk(path.resolve(rootDir), '', 0);
  return filterAndSortLockfilePaths(found);
}
