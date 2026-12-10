// Runtime pin UI (v0.4.0, Q23-Q27): the pure client-side joins
// between `projects.list` and `runtimes.list`. No Tauri, no Svelte
// here, so this module is testable with plain node.

export interface PinRuntime {
  runtime: string;
  version: string | null;
}

export interface PinProject {
  runtime: PinRuntime | null;
}

export interface PinDetectedRuntime {
  name: string;
  version: string;
}

// One-line label for a project's pin. A pin without a version
// means "use the global default for this runtime", never the
// literal string "null": the old interpolation printed `php null`.
export function pinLabel(runtime: PinRuntime | null): string {
  if (!runtime) return 'Not pinned';
  return runtime.version ? `${runtime.runtime} ${runtime.version}` : `${runtime.runtime} · default`;
}

// Compare two version strings numerically per segment, so
// "8.10.0" sorts after "8.9.0". A plain `.sort()` is
// lexicographic (UTF-16 code units) and puts "8.10.0" first.
// Non-digit parts fall back to `localeCompare`.
export function compareVersions(a: string, b: string): number {
  const partsA = a.split(/(\d+)/).filter((p) => p !== '');
  const partsB = b.split(/(\d+)/).filter((p) => p !== '');
  const len = Math.max(partsA.length, partsB.length);
  for (let i = 0; i < len; i += 1) {
    const x = partsA[i];
    const y = partsB[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === y) continue;
    const nx = Number(x);
    const ny = Number(y);
    if (!Number.isNaN(nx) && !Number.isNaN(ny)) return nx - ny;
    return x.localeCompare(y);
  }
  return 0;
}

// Installed runtimes grouped by name, each with its installed
// versions, sorted. A runtime can have several versions installed
// (two PHP builds, say), and the pin dropdown offers all of them.
export function installedRuntimeOptions(
  runtimes: PinDetectedRuntime[],
): { name: string; versions: string[] }[] {
  const byName = new Map<string, string[]>();
  for (const r of runtimes) {
    const versions = byName.get(r.name) ?? [];
    if (!versions.includes(r.version)) versions.push(r.version);
    byName.set(r.name, versions);
  }
  return [...byName.entries()]
    .map(([name, versions]) => ({ name, versions: [...versions].sort(compareVersions) }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

// True when this version is the global default for its runtime
// (`defaults` maps runtime name to version, from `runtimes.list`).
export function isDefault(
  defaults: Record<string, string>,
  name: string,
  version: string,
): boolean {
  return defaults[name] === version;
}

// How many projects pin this exact runtime version. A pin without
// a version counts toward the global default version when one is
// set; without a default it resolves to the system version, which
// no table row names, so it counts nowhere.
export function pinnedByCount(
  projects: PinProject[],
  defaults: Record<string, string>,
  name: string,
  version: string,
): number {
  let count = 0;
  for (const p of projects) {
    if (!p.runtime || p.runtime.runtime !== name) continue;
    const effective = p.runtime.version ?? defaults[name];
    if (effective === version) count += 1;
  }
  return count;
}
