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
    .map(([name, versions]) => ({ name, versions: [...versions].sort() }))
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
