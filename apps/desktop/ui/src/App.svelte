<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';
  import { setTheme } from '@tauri-apps/api/app';
  import { openUrl } from '@tauri-apps/plugin-opener';
  import { onMount, tick } from 'svelte';
  import { LOGOS } from './logos';
  import { installedRuntimeOptions, isDefault, pinLabel, pinnedByCount } from './pin';

  interface Project {
    name: string;
    path: string;
    kind: string;
    manifest: string;
    domain: string | null;
    source: string;
    // The daemon sends `version: null` for a pin without a
    // version (use the global default); the old `string` type
    // printed it as `php null`. Fixed by the pin UI (v0.4.0).
    runtime: { runtime: string; version: string | null } | null;
    // `serving` is derived from running services (`projects.list`,
    // design section 5.2): null when the project is not served.
    // Optional: an older daemon sends no field at all.
    serving?: { port: number } | null;
    // Generic serve (protocol 1.17): the exact command a
    // Node.js project runs on serve, shown before first serve.
    // Null for other kinds and when no script exists.
    serve_command?: string | null;
    // Reverb (protocol 1.21): per Laravel project status.
    // Null for other kinds and from an older daemon.
    reverb?: {
      laravel: boolean;
      detected: boolean;
      running: boolean;
      port: number | null;
      install_hint: string | null;
    } | null;
  }
  interface Runtime {
    name: string;
    display: string;
    binary: string;
    // Absolute path of the resolved binary, from the daemon
    // (M-46). Optional: an older daemon sends only `binary`.
    path?: string | null;
    version: string;
  }
  interface Service {
    name: string;
    command: string;
    port: number | null;
    status: string;
    pid: number | null;
    healthy: boolean | null;
  }
  interface Domain {
    domain: string;
    project: string;
    secured: boolean;
    // Unix seconds from the daemon, not a date string (M-52).
    expires_at: number | null;
  }
  // `dns.status` (daemon-dns-pr2.md): `domains` counts the linked
  // `.test` domains currently answered, whether the server runs or not.
  interface DnsStatus {
    running: boolean;
    port: number | null;
    started_at: number | null;
    upstream: string | null;
    upstream_port: number | null;
    domains: number;
  }
  interface ProxyStatus {
    running: boolean;
    port: number | null;
    tls_port: number | null;
    started_at: number | null;
  }
  // One computed route (`proxy.routes`, daemon-proxy-pr1.md). The
  // `target` tag is flattened: proxy carries service + port, static
  // carries docroot, placeholder carries neither.
  interface Route {
    domain: string;
    project: string;
    target: 'proxy' | 'static' | 'placeholder';
    service?: string;
    port?: number;
    docroot?: string;
  }
  // `system.doctor`: three layers, each with its own detail string
  // straight from the daemon. Check values are "yes" | "no" | "unknown".
  interface Doctor {
    dns: {
      daemon_running: boolean;
      port: number | null;
      domains_answered: number;
      direct_answer: string;
      direct_detail: string;
      resolver_registered: string;
      registration_detail: string;
      system_resolves: string;
      system_detail: string;
    };
    proxy: { running: boolean; port: number | null; tls_port: number | null };
    ca: { exists: boolean; trusted: string; detail: string };
  }
  // `mail.status` (protocol 1.13): `messages` is null while Mailpit
  // is stopped.
  interface MailStatus {
    installed: boolean;
    running: boolean;
    smtp_port: number;
    ui_port: number;
    messages: number | null;
  }
  // `mail.config`: `env` holds the literal `.env` lines, including
  // the `<app-name>` placeholder for MAIL_USERNAME.
  interface MailConfig {
    host: string;
    smtp_port: number;
    ui_port: number;
    env: string[];
  }
  // `search.status` / `storage.status` (protocol 1.19).
  interface SearchStatus {
    installed: boolean;
    running: boolean;
    port: number;
    host: string;
    version: string;
  }
  interface StorageStatus {
    installed: boolean;
    running: boolean;
    api_port: number;
    console_port: number;
    endpoint: string;
    console: string;
    version: string;
    engine: string;
  }
  // `search.config` / `storage.config`: env lines carry the
  // secret. The UI masks them until the operator reveals.
  interface ManagedConfig {
    env: string[];
  }
  // `mongo.status` (protocol 1.22). No secret: loopback,
  // no auth, so the URI shows without a reveal step.
  interface MongoStatus {
    installed: boolean;
    running: boolean;
    port: number;
    uri: string;
    version: string;
    install_hint: string;
  }
  // `db.admin_status` / `db.admin_config` (protocol 1.20).
  interface DbAdminDatabase {
    name: string;
    type: string;
    port: number;
    running: boolean;
    user_ready: boolean;
    login_url: string | null;
  }
  interface DbAdminStatus {
    installed: boolean;
    running: boolean;
    port: number;
    url: string;
    version: string;
    user: string;
    databases: DbAdminDatabase[];
  }
  interface DbAdminConfig {
    url: string;
    port: number;
    user: string;
    password: string;
    databases: DbAdminDatabase[];
  }
  // One Mailpit message, as the daemon proxies it: the summary
  // fields from `GET /api/v1/messages` plus the detail fields from
  // `GET /api/v1/message/{id}`. The body arrives as `Text`/`HTML`
  // from Mailpit; the daemon contract names them `TextBody` /
  // `HtmlBody`, so both spellings are read. `Attachments` is a
  // count in the summary and a list of files in the detail.
  interface MailAddress {
    Name?: string;
    Address?: string;
  }
  interface MailAttachment {
    FileName?: string;
    ContentType?: string;
    Size?: number;
  }
  interface MailMessage {
    ID: string;
    From?: MailAddress;
    To?: MailAddress[];
    Subject?: string;
    Created?: string;
    Size?: number;
    Attachments?: number | MailAttachment[];
    Read?: boolean;
    Tags?: string[];
    Username?: string;
    TextBody?: string;
    Text?: string;
    HtmlBody?: string;
    HTML?: string;
  }

  // `share.status` (protocol 1.16): one entry per provider.
  // `version` is null while that provider is not installed. The
  // Expose token itself is never returned, only whether one is
  // stored.
  interface ShareStatus {
    cloudflared: { installed: boolean; version: string | null };
    expose: { installed: boolean; version: string | null; token_set: boolean };
  }
  // One live share (`share.list`): the public URL of a running
  // tunnel, with the Unix seconds it started at.
  interface ShareRecord {
    site: string;
    provider: string;
    url: string;
    started_at: number;
  }

  // `dumps.status` (protocol 1.15): `server_error` is null while
  // the server runs.
  interface DumpsStatus {
    server_running: boolean;
    port: number;
    sites_capturing: string[];
    keep_entries: boolean;
    entries: number;
    server_error: string | null;
  }
  // One captured dump (`dumps.list`): `timestamp` is Unix seconds
  // (float), `text` is the rendered dump (untrusted text: always
  // interpolated, never {@html}).
  interface DumpEntry {
    id: number;
    site: string;
    kind: string;
    file: string;
    line: number;
    text: string;
    timestamp: number;
  }

  function mailAddress(a?: MailAddress): string {
    if (!a) return '-';
    if (a.Name) return `${a.Name} <${a.Address ?? ''}>`;
    return a.Address ?? '-';
  }

  function mailAddresses(list?: MailAddress[]): string {
    if (!list || list.length === 0) return '-';
    return list.map(mailAddress).join(', ');
  }

  function mailAttachmentCount(m: MailMessage): number {
    return Array.isArray(m.Attachments) ? m.Attachments.length : (m.Attachments ?? 0);
  }

  function mailAttachmentNames(m: MailMessage): string[] {
    if (!Array.isArray(m.Attachments)) return [];
    return m.Attachments.map((a) => a.FileName ?? '(unnamed attachment)');
  }

  // Plain text first; the HTML body is shown as text, never rendered
  // as HTML: mail content is untrusted (same rule as the Services
  // log panel, which renders lines as plain text).
  function mailBody(m: MailMessage): string {
    return m.TextBody ?? m.Text ?? m.HtmlBody ?? m.HTML ?? '';
  }

  function formatMailTime(created?: string): string {
    if (!created) return '-';
    const d = new Date(created);
    return Number.isNaN(d.getTime()) ? created : d.toLocaleString();
  }

  // Unix seconds to a short date; '-' when there is no expiry.
  function formatExpiry(expires_at: number | null): string {
    if (expires_at == null) return '-';
    return new Date(expires_at * 1000).toLocaleDateString();
  }

  // Only `.test` names are answered locally: the daemon forwards any
  // other linked name upstream instead (`answered_domains` in dns.rs).
  function isTestDomain(domain: string): boolean {
    return domain.toLowerCase().endsWith('.test');
  }

  // DNS status for one domain, as text, never color-only. Derived
  // from `dns.status`, not probed per domain: the daemon answers
  // every linked `.test` domain while the server runs.
  function dnsTextFor(d: Domain): string {
    if (!dnsStatus) return 'Unknown';
    if (!dnsStatus.running) return 'DNS not running';
    return isTestDomain(d.domain) ? 'Answered (127.0.0.1)' : 'Forwarded upstream';
  }

  function routeFor(domain: string): Route | undefined {
    return routes.find((r) => r.domain === domain);
  }

  // What serves one domain, as text. The route comes from
  // `proxy.routes`; when the proxy itself is down, nothing is served.
  function proxyTextFor(d: Domain): string {
    if (!proxyStatus) return 'Unknown';
    if (!proxyStatus.running) return 'Proxy not running';
    const r = routeFor(d.domain);
    if (!r) return 'No route';
    if (r.target === 'proxy') return `Proxy to ${r.service} :${r.port}`;
    if (r.target === 'static') return `Static from ${r.docroot}`;
    return 'Placeholder (nothing serves it yet)';
  }

  // Routes whose target is this service: only a running service that
  // declares a port becomes a proxy target, so a stopped service
  // serves nothing here.
  function serviceRoutes(s: Service): Route[] {
    return routes.filter((r) => r.target === 'proxy' && r.service === s.name);
  }

  function dnsDot(d: Domain): string {
    const t = dnsTextFor(d);
    if (t.startsWith('Answered')) return 'green';
    if (t === 'Forwarded upstream') return 'amber';
    return 'gray';
  }

  function proxyDot(d: Domain): string {
    const t = proxyTextFor(d);
    if (t.startsWith('Proxy to') || t.startsWith('Static from')) return 'green';
    if (t.startsWith('Placeholder')) return 'amber';
    return 'gray';
  }

  function securedCount(): number {
    return domains.filter((d) => d.secured).length;
  }

  let active = $state('Overview');
  let settingsSection = $state('Daemon');
  // Theme choice (Q18-Q22): 'system' is the default, decided by
  // Arya 10 Des 2026. Stored in localStorage only, never in the
  // daemon: it is a desktop preference. The inline init script in
  // index.html reads the same key before first paint; this state
  // keeps it in sync from then on.
  type ThemeChoice = 'light' | 'dark' | 'system';
  const THEME_KEY = 'herd-theme';
  function readTheme(): ThemeChoice {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved === 'light' || saved === 'dark' || saved === 'system') return saved;
    } catch { /* storage unavailable: fall through to the default */ }
    return 'system';
  }
  let theme = $state<ThemeChoice>(readTheme());
  // Apply one choice to the document, the theme-color meta, and the
  // native title bar. In System mode no data-theme attribute is
  // set, so the prefers-color-scheme block in style.css decides.
  function applyTheme(choice: ThemeChoice) {
    const root = document.documentElement;
    const dark =
      choice === 'dark' ||
      (choice === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
    if (choice === 'dark' || choice === 'light') root.setAttribute('data-theme', choice);
    else root.removeAttribute('data-theme');
    document
      .querySelector('meta[name="theme-color"]')
      ?.setAttribute('content', dark ? '#1b1917' : '#f3f0e8');
    // No Tauri runtime in plain browser dev (vite dev): the call
    // rejects there, and there is no title bar to match. In the app
    // the permission lives in capabilities/app-theme.json.
    setTheme(choice === 'system' ? null : choice).catch(() => {});
  }
  function setThemeChoice(choice: ThemeChoice) {
    theme = choice;
    try {
      localStorage.setItem(THEME_KEY, choice);
    } catch { /* storage unavailable: the choice lasts this launch */ }
    applyTheme(choice);
  }
  let connected = $state(false);
  let daemonProtocol = $state('');
  let starting = $state(false);
  let loading = $state(true);
  let error = $state('');
  let notice = $state('');
  let busy = $state('');
  let projects = $state<Project[]>([]);
  let runtimes = $state<Runtime[]>([]);
  // Runtime pin UI (v0.4.0, Q23-Q27): the global default per
  // runtime, straight from `runtimes.list` (`defaults` maps runtime
  // name to version). A runtime with no entry has no global default.
  let runtimeDefaults = $state<Record<string, string>>({});
  // Path of the project whose pin editor is open in the Projects
  // table; null means no editor is open. One editor at a time, so
  // the draft runtime/version below is shared state.
  let pinEditPath = $state<string | null>(null);
  let pinEditRuntime = $state('');
  let pinEditVersion = $state('');
  // Resolved binary for the pin being edited, from `runtimes.which`
  // (read-only): shown under the editor when the daemon answers.
  // Null while loading or when the resolve failed.
  let pinEditResolved = $state<{ binary: string; version: string; via: string } | null>(null);
  // Projects whose pin changed while they were serving: the new pin
  // applies on the next serve, not the running one (Q25). Cleared
  // for a project once it stops serving.
  let pinAppliesNextServe = $state<Record<string, boolean>>({});
  let services = $state<Service[]>([]);
  // Selected service for the log panel below the Services table:
  // null means no panel is shown.
  let logService = $state<string | null>(null);
  let logLines = $state<string[]>([]);
  let logLoading = $state(false);
  // Live tail state. Follow polls the daemon byte offset every
  // 2 s and appends; Pause holds the poll without losing the
  // offset. Filter is client-side substring, case-insensitive.
  let logFollow = $state(false);
  let logPaused = $state(false);
  let logFilter = $state('');
  let logInitialLines = $state(100);
  let logOffset = 0;
  let logResetNote = $state('');
  let logTimer: ReturnType<typeof setInterval> | null = null;
  const filteredLogLines = $derived(
    logFilter
      ? logLines.filter((line) => line.toLowerCase().includes(logFilter.toLowerCase()))
      : logLines,
  );
  // Generation counter for log loads, same pattern as refreshGen:
  // a load superseded by a newer selection, Hide, or a daemon
  // disconnect must not apply its results when it finishes.
  let logGen = 0;
  let domains = $state<Domain[]>([]);
  // DNS / proxy / routes, loaded with the lists above (cheap, one
  // RPC each). Doctor is NOT here: it runs live probes, so it loads
  // on demand in Settings only.
  let dnsStatus = $state<DnsStatus | null>(null);
  let proxyStatus = $state<ProxyStatus | null>(null);
  let routes = $state<Route[]>([]);
  let doctor = $state<Doctor | null>(null);
  let doctorLoading = $state(false);
  let doctorError = $state('');
  // Generation counter for doctor results: a trust change or a
  // disconnect invalidates the shown doctor report, so a response
  // that returns after an invalidation is dropped, not applied.
  let doctorGen = 0;
  // Pending in-app confirmation, if any. `window.confirm` returns
  // false without showing a dialog in this app's webview on macOS
  // (wry implements no confirm panel) and on Linux (no
  // script-dialog handler), so destructive actions ask here instead:
  // same question text, a banner with Confirm / Cancel buttons.
  let confirmRequest = $state<{ message: string; resolve: (ok: boolean) => void } | null>(null);
  // Per-list load failures, keyed by list name ('projects', 'runtimes',
  // 'services', 'domains', 'dns', 'proxy', 'routes'). A list failing is NOT a disconnect: the
  // daemon already answered daemon_status, so only that list is stale
  // and the others keep their data. Shown with a retry, separately
  // from `error`, which is reserved for a failed daemon_status.
  let listErrors = $state<Record<string, string>>({});
  let scanPath = $state('');
  let parkPath = $state('');
  let linkPath = $state('');
  let linkDomain = $state('');
  // Results of the last scan, kept in local state only: the daemon
  // does not store scan results (M-48).
  let scanResults = $state<Project[]>([]);
  // Configured parked roots, straight from `projects.list` when
  // the daemon sends them (M-49). `hasParkedPaths` distinguishes
  // "the daemon sent an empty list" from "an older daemon sent
  // no field at all", which keeps the legacy derivation below.
  let parkedRoots = $state<string[]>([]);
  let hasParkedPaths = $state(false);
  let showProjectForms = $state(false);
  let showServiceForm = $state(false);
  let serviceName = $state('');
  let serviceCommand = $state('');
  let serviceArgs = $state('');
  let servicePort = $state('');
  let serviceWorkdir = $state('');
  let projectFilter = $state('All');
  let projectSearch = $state('');
  let linkDomainInput: HTMLInputElement | undefined = $state();
  // Mail tab (protocol 1.13): loaded when the tab opens, never as
  // part of the list refresh. `mailDetailGen` is separate from
  // `mailGen` so opening a message cannot invalidate a list load.
  let mailStatus = $state<MailStatus | null>(null);
  let mailMessages = $state<MailMessage[]>([]);
  let mailTotal = $state(0);
  let mailQuery = $state('');
  let mailLoading = $state(false);
  let mailGen = 0;
  let mailSelected = $state<MailMessage | null>(null);
  let mailDetailLoading = $state(false);
  let mailDetailGen = 0;
  let mailConfig = $state<MailConfig | null>(null);
  let mailDeleteData = $state(false);
  // Search + Storage tabs (protocol 1.19). Config env lines
  // carry secrets, so they load only on explicit reveal and
  // are cleared on disconnect and on tab switch away.
  let searchStatus = $state<SearchStatus | null>(null);
  let searchConfig = $state<ManagedConfig | null>(null);
  let searchDeleteData = $state(false);
  let searchGen = 0;
  let storageStatus = $state<StorageStatus | null>(null);
  let storageConfig = $state<ManagedConfig | null>(null);
  let storageDeleteData = $state(false);
  let storageGen = 0;
  // DB Admin card in Services (protocol 1.20). The password
  // loads only on explicit reveal, cleared on disconnect
  // and on tab switch away from Services.
  // MongoDB card in Services (protocol 1.22).
  let mongoStatus = $state<MongoStatus | null>(null);
  let mongoDeleteData = $state(false);
  let mongoGen = 0;
  let dbAdminStatus = $state<DbAdminStatus | null>(null);
  let dbAdminConfig = $state<DbAdminConfig | null>(null);
  let dbAdminDeleteData = $state(false);
  let dbAdminGen = 0;
  let wirePath = $state('');
  let wireUsername = $state('');
  let wireResult = $state<{ path: string; keys: string[]; backup: string | null } | null>(null);

  // Share tab (protocol 1.16): loaded when the tab opens, never as
  // part of the list refresh. The site list comes from `domains`,
  // which refresh() already loads; this tab only fetches the share
  // status + live shares. `shareProvider` picks the tunnel for the
  // next start. `shareAllowedMail` is one comma-separated input
  // applied to whichever site is started through Cloudflare. The
  // Expose fields apply to Expose starts only. `shareTokenInput`
  // holds a token only while it is being typed: it is cleared
  // after saving and never stored in this app.
  let shareStatus = $state<ShareStatus | null>(null);
  let shareShares = $state<ShareRecord[]>([]);
  let shareProvider = $state<'cloudflared' | 'expose'>('cloudflared');
  let shareAllowedMail = $state('');
  let shareSubdomain = $state('');
  let shareServer = $state('');
  let shareBasicAuth = $state('');
  let shareTokenInput = $state('');
  let shareTokenEditing = $state(false);
  let shareLoading = $state(false);
  let shareGen = 0;

  // Dumps tab (protocol 1.15): loaded when the tab opens, then
  // polled every 2s while the tab stays open (dumps arrive at
  // any time, there is no push channel). The site list comes
  // from `domains`, which refresh() already loads. `dumpsKeep`
  // mirrors the daemon flag; it only changes from a server
  // response, never from the checkbox alone.
  let dumpsStatus = $state<DumpsStatus | null>(null);
  let dumpsEntries = $state<DumpEntry[]>([]);
  let dumpsTotal = $state(0);
  let dumpsKeep = $state(false);
  let dumpsSite = $state('');
  let dumpsSearch = $state('');
  let dumpsSelected = $state<DumpEntry | null>(null);
  let dumpsLoading = $state(false);
  let dumpsGen = 0;
  let dumpsPoll: ReturnType<typeof setInterval> | null = null;

  // Lucide-style line icons (24x24, stroke) matching the FigCraft frames.
  // Overview = layout-grid, Projects = folder, Runtimes = package,
  // Services = play, Domains = globe, Containers = layers,
  // Plugins = 2x2 tiles (mirrors the FigCraft empty-state illustration),
  // Settings = gear (circle + 8 spokes).
  const NAV_ICONS: Record<string, string> = {
    Overview:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>',
    Projects:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.2 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg>',
    Runtimes:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 21.73a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73z"/><path d="M12 22V12"/><path d="m3.3 7 7.703 4.734a2 2 0 0 0 1.994 0L20.7 7"/><path d="m7.5 4.27 9 5.15"/></svg>',
    Services:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="6 3 20 12 6 21 6 3"/></svg>',
    Domains:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/></svg>',
    Mail:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/></svg>',
    Search:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>',
    Storage:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/></svg>',
    Share:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>',
    Dumps:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
    Containers:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83Z"/><path d="m22 17.65-9.17 4.16a2 2 0 0 1-1.66 0L2 17.65"/><path d="m22 12.65-9.17 4.16a2 2 0 0 1-1.66 0L2 12.65"/></svg>',
    Plugins:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="8" height="8" rx="1" fill="currentColor" stroke="none"/><rect x="13" y="3" width="8" height="8" rx="1" fill="currentColor" stroke="none"/><rect x="3" y="13" width="8" height="8" rx="1" fill="currentColor" stroke="none"/><rect x="13" y="13" width="8" height="8" rx="1" stroke-dasharray="2.5 2"/></svg>',
    Settings:
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3.2"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5 5l2.1 2.1M16.9 16.9 19 19M19 5l-2.1 2.1M7.1 16.9 5 19"/></svg>',
  };
  const ACTIVITY_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>';

  const navigation = [
    'Overview',
    'Projects',
    'Runtimes',
    'Services',
    'Mail',
    'Search',
    'Storage',
    'Share',
    'Dumps',
    'Domains',
    'Containers',
    'Plugins',
    'Settings',
  ];

  const settingsNav = ['General', 'Daemon', 'DNS & Proxy', 'Runtimes', 'Domains', 'Parked Paths'];

  const pageMeta: Record<string, { sub: string }> = {
    Overview: { sub: 'One environment. Infinite extensions.' },
    Projects: { sub: 'All projects on this machine.' },
    Runtimes: { sub: 'Languages and tools available on this machine.' },
    Services: { sub: 'Databases, caches, and background services.' },
    Mail: { sub: 'Captured mail from local apps (Mailpit).' },
    Search: { sub: 'Full-text search for local apps (Meilisearch).' },
    Storage: { sub: 'S3-compatible object storage (MinIO).' },
    Share: { sub: 'Share local sites on the public internet (Cloudflare or Expose).' },
    Dumps: { sub: 'Captured dump() output from local apps.' },
    Domains: { sub: 'Local domains and reverse proxy.' },
    Containers: { sub: 'Docker and Podman containers on this machine.' },
    Plugins: { sub: 'Third-party extensions for Herd.' },
    Settings: { sub: 'App and daemon configuration.' },
  };

  function fail(e: unknown): string {
    return e instanceof Error ? e.message : String(e);
  }

  function runningServices(): number {
    return services.filter((s) => s.status === 'running').length;
  }

  function doneSteps(): number {
    let n = 0;
    if (runtimes.length > 0) n += 1;
    if (projects.length > 0) n += 1;
    if (runningServices() > 0) n += 1;
    return n;
  }

  function projectKinds(): string[] {
    return [...new Set(projects.map((p) => p.kind))];
  }

  // "6 Rust + 1 Node.js", the kind breakdown FigCraft shows in the Projects
  // count label and the Projects stat card subtitle.
  function projectKindSummary(): string {
    const counts = new Map<string, number>();
    for (const p of projects) counts.set(p.kind, (counts.get(p.kind) ?? 0) + 1);
    const s = [...counts.entries()].map(([k, n]) => `${n} ${k}`).join(' + ');
    return s.length > 26 ? `${projects.length} projects` : s;
  }

  // First three runtime names plus a "+N" overflow, kept short enough to fit
  // one line on a stat card ("Node.js, npm, Python +2").
  function runtimeNameSummary(): string {
    const names = runtimes.map((r) => r.display);
    let s = names.slice(0, 3).join(', ');
    if (names.length > 3) s += ` +${names.length - 3}`;
    if (s.length > 26) s = `${names.slice(0, 2).join(', ')} +${names.length - 2}`;
    return s;
  }

  function filteredProjects(): Project[] {
    const q = projectSearch.trim().toLowerCase();
    return projects.filter((p) => {
      if (projectFilter !== 'All' && p.kind !== projectFilter) return false;
      if (q && !p.name.toLowerCase().includes(q) && !p.path.toLowerCase().includes(q)) return false;
      return true;
    });
  }

  function runtimeSourceCounts(): { path: number; cargo: number } {
    let cargo = 0;
    let path = 0;
    for (const r of runtimes) {
      // The source is in the resolved path, never in the binary
      // name: `r.binary` is just "rustc", while `r.path` is the
      // absolute path the daemon resolved (M-46).
      const location = r.path ?? r.binary;
      if (location.includes('.cargo/bin') || location.includes('.cargo\\bin')) cargo += 1;
      else path += 1;
    }
    return { path, cargo };
  }

  function runtimeLogo(r: Runtime): { hex: string; path: string } | null {
    const key = r.display.toLowerCase();
    if (key.includes('node')) return LOGOS.nodedotjs;
    if (key === 'npm') return LOGOS.npm;
    if (key.includes('python')) return LOGOS.python;
    if (key.includes('rust') || key.includes('cargo')) return LOGOS.rust;
    return null;
  }

  function initials(display: string): string {
    return display.replace(/[^A-Za-z]/g, '').slice(0, 2).toUpperCase() || '??';
  }

  function parkedPaths(): { dir: string; count: number }[] {
    if (hasParkedPaths) {
      // Render the configured roots as the daemon reports them:
      // the old derivation (strip the last segment of each parked
      // project) misread a parked project as its parent and hid
      // empty roots entirely (M-49).
      return parkedRoots
        .map((dir) => ({
          dir,
          count: projects.filter(
            (p) =>
              p.source === 'Parked' &&
              (p.path === dir || p.path.startsWith(`${dir}/`) || p.path.startsWith(`${dir}\\`)),
          ).length,
        }))
        .sort((a, b) => a.dir.localeCompare(b.dir));
    }
    // Fallback for a daemon that does not send `parked_paths` yet.
    const counts = new Map<string, number>();
    for (const p of projects) {
      if (p.source !== 'Parked') continue;
      const dir = p.path.replace(/\/[^/]+\/?$/, '') || p.path;
      counts.set(dir, (counts.get(dir) ?? 0) + 1);
    }
    return [...counts.entries()]
      .map(([dir, count]) => ({ dir, count }))
      .sort((a, b) => a.dir.localeCompare(b.dir));
  }

  function goto(page: string) {
    active = page;
    notice = '';
    if (page === 'Mail') void loadMail();
    if (page === 'Search') void loadSearch();
    if (page === 'Storage') void loadStorage();
    if (page === 'Services') { void loadDbAdmin(); void loadMongo(); }
    if (page !== 'Search') searchConfig = null;
    if (page !== 'Storage') storageConfig = null;
    if (page !== 'Services') dbAdminConfig = null;
    if (page === 'Share') void loadShare();
    if (page === 'Dumps') {
      void loadDumps();
      startDumpsPoll();
    } else {
      stopDumpsPoll();
    }
  }

  function addProject() {
    active = 'Projects';
    showProjectForms = true;
    notice = '';
  }

  function addService() {
    active = 'Services';
    showServiceForm = true;
    notice = '';
  }

  function prefillLink(path: string) {
    linkPath = path;
    showProjectForms = true;
    requestAnimationFrame(() => linkDomainInput?.focus());
  }

  function showNotice(text: string) {
    notice = text;
  }

  // Generation counter for list refreshes: refresh() and refreshLists()
  // can overlap (the Refresh button stays enabled while a toggle's
  // refreshLists() runs, and a toggle can start while refresh() runs).
  // Every fetch bumps the counter and only the newest generation may
  // apply its results, so a slow older fetch can never overwrite state
  // fetched after it. Whoever holds the newest generation when it
  // finishes also clears `loading`, which refresh() sets, so `loading`
  // can never stick true when a refreshLists() supersedes a refresh().
  let refreshGen = 0;

  // Only a failed daemon_status means the daemon is gone. Clear the
  // lists then: showing stale data for a dead daemon would be worse
  // than showing none. A list failure never calls this.
  function markDisconnected(e: unknown) {
    connected = false;
    daemonProtocol = '';
    error = fail(e);
    listErrors = {};
    projects = [];
    runtimes = [];
    runtimeDefaults = {};
    services = [];
    domains = [];
    dnsStatus = null;
    proxyStatus = null;
    routes = [];
    doctor = null;
    doctorError = '';
    doctorGen++;
    logGen++;
    logService = null;
    logLines = [];
    logLoading = false;
    mailStatus = null;
    mailMessages = [];
    mailTotal = 0;
    mailSelected = null;
    mailConfig = null;
    mailGen++;
    mailDetailGen++;
    searchStatus = null;
    searchConfig = null;
    searchGen++;
    storageStatus = null;
    storageConfig = null;
    storageGen++;
    dbAdminStatus = null;
    dbAdminConfig = null;
    dbAdminGen++;
    mongoStatus = null;
    mongoGen++;
    shareStatus = null;
    shareShares = [];
    shareTokenInput = '';
    shareTokenEditing = false;
    shareLoading = false;
    shareGen++;
    stopDumpsPoll();
    dumpsStatus = null;
    dumpsEntries = [];
    dumpsTotal = 0;
    dumpsSelected = null;
    dumpsLoading = false;
    dumpsGen++;
  }

  // Fetch one list without throwing: a failure becomes a per-list
  // error instead of wiping every list.
  async function loadList<T>(
    cmd: string,
  ): Promise<{ ok: true; value: T } | { ok: false; error: string }> {
    try {
      return { ok: true, value: await invoke<T>(cmd) };
    } catch (e) {
      return { ok: false, error: fail(e) };
    }
  }

  // Fetch all seven lists independently. A list that loads replaces
  // its data and clears its error; a list that fails keeps its old
  // data and records its error for the retry banner.
  async function loadLists(gen: number) {
    const [p, r, s, d, dns, px, rt] = await Promise.all([
      loadList<{ projects: Project[]; parked_paths?: string[] }>('list_projects'),
      loadList<{ runtimes: Runtime[]; defaults?: Record<string, string> }>('list_runtimes'),
      loadList<{ services: Service[] }>('list_services'),
      loadList<{ domains: Domain[] }>('list_domains'),
      loadList<DnsStatus>('dns_status'),
      loadList<ProxyStatus>('proxy_status'),
      loadList<{ routes: Route[] }>('proxy_routes'),
    ]);
    if (gen !== refreshGen) return;
    const next: Record<string, string> = {};
    if (p.ok) {
      projects = p.value.projects;
      if (Array.isArray(p.value.parked_paths)) {
        parkedRoots = p.value.parked_paths;
        hasParkedPaths = true;
      }
      // A project that stopped serving no longer needs the
      // "applies on next serve" note (pin UI, Q25).
      const stillServing = new Set(projects.filter((p) => p.serving).map((p) => p.path));
      pinAppliesNextServe = Object.fromEntries(
        Object.entries(pinAppliesNextServe).filter(([path]) => stillServing.has(path)),
      );
    } else next.projects = p.error;
    if (r.ok) {
      runtimes = r.value.runtimes;
      runtimeDefaults = r.value.defaults ?? {};
    } else next.runtimes = r.error;
    if (s.ok) services = s.value.services;
    else next.services = s.error;
    if (d.ok) domains = d.value.domains;
    else next.domains = d.error;
    if (dns.ok) dnsStatus = dns.value;
    else next.dns = dns.error;
    if (px.ok) proxyStatus = px.value;
    else next.proxy = px.error;
    if (rt.ok) routes = rt.value.routes;
    else next.routes = rt.error;
    listErrors = next;
  }

  async function refresh() {
    const gen = ++refreshGen;
    loading = true;
    error = '';
    try {
      const status = await invoke<{ protocol: string; version: string }>('daemon_status');
      if (gen !== refreshGen) return;
      connected = true;
      daemonProtocol = status.protocol;
      await loadLists(gen);
    } catch (e) {
      if (gen !== refreshGen) return;
      markDisconnected(e);
    } finally {
      if (gen === refreshGen) loading = false;
    }
  }

  async function startDaemon() {
    starting = true;
    error = '';
    notice = '';
    try {
      const res = await invoke<{ started: boolean }>('start_daemon');
      notice = res.started ? 'Daemon started.' : 'Daemon was already running.';
      await refresh();
    } catch (e) {
      error = fail(e);
    } finally {
      starting = false;
    }
  }

  async function doScan() {
    // Same guard as doToggleService/doSecure: disabling a focused
    // button moves focus to <body> and it never comes back.
    if (busy) return;
    busy = 'scan';
    error = '';
    notice = '';
    try {
      const res = await invoke<{ projects: Project[] }>('scan_projects', { path: scanPath });
      // Keep the results in local state and show them below: a
      // bare notice count leaves unscanned projects nowhere to be
      // seen until they are parked (M-48).
      scanResults = res.projects;
      notice = `Scan found ${res.projects.length} project${res.projects.length === 1 ? '' : 's'}.`;
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function refreshLists() {
    const gen = ++refreshGen;
    try {
      // Connectivity is decided by daemon_status alone. A list
      // failing after a successful status keeps the old lists and
      // records a per-list error; only a failed status disconnects.
      const status = await invoke<{ protocol: string; version: string }>('daemon_status');
      if (gen !== refreshGen) return;
      connected = true;
      daemonProtocol = status.protocol;
      await loadLists(gen);
    } catch (e) {
      if (gen !== refreshGen) return;
      markDisconnected(e);
    } finally {
      if (gen === refreshGen) loading = false;
    }
  }

  async function doPark() {
    // Same guard as doScan: one action at a time.
    if (busy) return;
    busy = 'park';
    error = '';
    notice = '';
    // Snapshot what this request submits: the draft is shared
    // state, and clearing it blindly on success would also clear
    // a newer draft typed or prefilled while this request was in
    // flight (M-54).
    const submittedPath = parkPath;
    try {
      await invoke('park_project', { path: submittedPath });
      notice = 'Project parked.';
      if (parkPath === submittedPath) parkPath = '';
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  // Park one row of the scan results without touching the shared
  // park draft (M-48).
  async function doParkPath(path: string) {
    if (busy) return;
    busy = 'park-scan';
    error = '';
    notice = '';
    try {
      await invoke('park_project', { path });
      notice = 'Project parked.';
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doLink() {
    // Same guard as doScan: one action at a time.
    if (busy) return;
    busy = 'link';
    error = '';
    notice = '';
    // Snapshot what this request submits (M-54, see doPark).
    const submittedPath = linkPath;
    const submittedDomain = linkDomain;
    try {
      await invoke('link_project', { path: submittedPath, domain: submittedDomain });
      notice = 'Project linked.';
      if (linkPath === submittedPath) linkPath = '';
      if (linkDomain === submittedDomain) linkDomain = '';
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  // Runtime pin UI (v0.4.0, Q23-Q27). One editor at a time, in the
  // Projects row itself; the pin lives in the daemon (`state.db`),
  // so the CLI and the desktop read and write the same pin.
  function openPinEditor(p: Project) {
    pinEditPath = p.path;
    pinEditResolved = null;
    const options = installedRuntimeOptions(runtimes);
    pinEditRuntime = p.runtime?.runtime ?? options[0]?.name ?? '';
    pinEditVersion = p.runtime?.version ?? '';
    void loadPinResolve(p);
  }

  function closePinEditor() {
    pinEditPath = null;
    pinEditResolved = null;
  }

  // Show what the project's current pin resolves to. A failed
  // resolve is not an error here: the editor still works, it just
  // shows no resolved binary.
  async function loadPinResolve(p: Project) {
    // Captured before the await: the selected runtime can change
    // while the resolve is in flight.
    const runtime = pinEditRuntime || p.runtime?.runtime;
    if (!runtime) return;
    try {
      const res = await invoke<{ binary: string; version: string; via: string }>('runtimes_which', {
        path: p.path,
        runtime,
      });
      // Only apply a result for the runtime that is still selected:
      // two resolves can overlap when the runtime changes twice
      // quickly, and the one that finishes last is not necessarily
      // the newest. `runtimes_which` is a pure function of (path,
      // runtime), so a result that matches again after flipping
      // back to the same runtime is still correct.
      if (pinEditPath === p.path && (pinEditRuntime || p.runtime?.runtime) === runtime) pinEditResolved = res;
    } catch {
      if (pinEditPath === p.path && (pinEditRuntime || p.runtime?.runtime) === runtime) pinEditResolved = null;
    }
  }

  async function doSetRuntime(p: Project) {
    if (busy) return;
    busy = `pin-${p.path}`;
    error = '';
    notice = '';
    const wasServing = !!p.serving;
    const runtime = pinEditRuntime;
    // An empty version means "pin without a version": the daemon
    // treats a null version as the global default for this runtime.
    const version = pinEditVersion === '' ? null : pinEditVersion;
    try {
      await invoke('set_runtime', { path: p.path, runtime, version });
      let msg = `Runtime pinned to ${version ? `${runtime} ${version}` : `${runtime} · default`}.`;
      if (wasServing) {
        pinAppliesNextServe = { ...pinAppliesNextServe, [p.path]: true };
        msg += ' Applies on next serve.';
      }
      closePinEditor();
      await refreshLists();
      // Show the binary the new pin resolves to (read-only, best
      // effort: a failed resolve must not turn a successful pin
      // into an error).
      try {
        const res = await invoke<{ binary: string; version: string; via: string }>('runtimes_which', {
          path: p.path,
          runtime,
        });
        notice = `${msg} Resolves to ${res.binary}.`;
      } catch {
        notice = msg;
      }
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doClearRuntime(p: Project) {
    if (busy) return;
    busy = `unpin-${p.path}`;
    error = '';
    notice = '';
    const wasServing = !!p.serving;
    try {
      await invoke('clear_runtime', { path: p.path });
      let msg = 'Runtime pin removed.';
      if (wasServing) {
        pinAppliesNextServe = { ...pinAppliesNextServe, [p.path]: true };
        msg += ' Applies on next serve.';
      }
      notice = msg;
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  // Generic serve: the button is the explicit action that runs
  // project code. The command is shown in the row before the
  // click, and the notice repeats what started.
  async function doServe(p: Project) {
    if (busy) return;
    busy = `serve-${p.path}`;
    error = '';
    notice = '';
    try {
      const res = await invoke<{ url: string; command?: string; warning?: string }>(
        'serve_project',
        { path: p.path },
      );
      notice = res.command
        ? `Serving ${res.url} with ${res.command}.`
        : `Serving ${res.url}.`;
      if (res.warning) notice += ` ${res.warning}`;
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  // Reverb (protocol 1.21): Start/Stop/Wire per Laravel
  // project row. The daemon forces loopback and shifts the
  // port when 8080 is busy; the notice names the real port.
  async function doReverb(p: Project, action: 'start' | 'stop' | 'wire') {
    if (busy) return;
    busy = `reverb-${action}-${p.path}`;
    error = '';
    notice = '';
    try {
      const command =
        action === 'start' ? 'reverb_start' : action === 'stop' ? 'reverb_stop' : 'reverb_wire_env';
      const res = await invoke<{ running?: boolean; port?: number | null }>(command, {
        path: p.path,
      });
      notice =
        action === 'start'
          ? `Reverb running for ${p.name} on 127.0.0.1:${res.port ?? 8080}.`
          : action === 'stop'
            ? `Reverb stopped for ${p.name}.`
            : `Reverb settings wired into ${p.name} .env. Run php artisan config:clear in the project.`;
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doUnserve(p: Project) {
    if (busy) return;
    busy = `unserve-${p.path}`;
    error = '';
    notice = '';
    try {
      await invoke('unserve_project', { path: p.path });
      notice = `Stopped serving ${p.domain ?? p.name}.`;
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  // Reload just the services list and the computed routes after a
  // Start/Stop, so the new status shows without waiting on the
  // runtime probe that the full refresh waits for (M-43), and the
  // Serves column follows the toggle instead of keeping the old
  // route until the next full refresh.
  async function refreshServicesOnly() {
    const gen = ++refreshGen;
    const [s, rt] = await Promise.all([
      loadList<{ services: Service[] }>('list_services'),
      loadList<{ routes: Route[] }>('proxy_routes'),
    ]);
    if (gen !== refreshGen) return;
    if (s.ok) {
      services = s.value.services;
      if ('services' in listErrors) {
        const next = { ...listErrors };
        delete next.services;
        listErrors = next;
      }
    } else {
      listErrors = { ...listErrors, services: s.error };
    }
    if (rt.ok) {
      routes = rt.value.routes;
      if ('routes' in listErrors) {
        const next = { ...listErrors };
        delete next.routes;
        listErrors = next;
      }
    } else {
      listErrors = { ...listErrors, routes: rt.error };
    }
  }

  async function doToggleService(s: Service) {
    // Guard against double activation instead of disabling the button:
    // disabling a focused button moves focus to <body>, and the E2E run
    // showed focus never comes back after Start turns into Stop.
    if (busy) return;
    const action = s.status === 'running' ? 'stop_service' : 'start_service';
    busy = `${action === 'start_service' ? 'start' : 'stop'}-${s.name}`;
    error = '';
    notice = '';
    try {
      await invoke(action, { name: s.name });
      notice = `Service ${s.name} ${action === 'start_service' ? 'started' : 'stopped'}.`;
      await refreshServicesOnly();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  // Load the tail of one service's log into the panel below the
  // Services table (100 lines, the daemon default). Log lines are
  // rendered as plain text, never as HTML: a service can print
  // anything, including markup.
  async function loadLogs(name: string) {
    // Same generation pattern as refreshGen: every load bumps the
    // counter and only the newest generation may apply its results,
    // so a slow older fetch can never overwrite lines fetched after
    // it, and a superseded failure can never clear them.
    const gen = ++logGen;
    stopLogFollow();
    if (name !== logService) logLines = [];
    logService = name;
    logLoading = true;
    logResetNote = '';
    error = '';
    try {
      const value = await invoke<{ name: string; lines: string[]; next_offset: number }>(
        'service_logs',
        { name, lines: logInitialLines },
      );
      if (gen !== logGen) return;
      logLines = value.lines;
      logOffset = value.next_offset;
    } catch (e) {
      if (gen !== logGen) return;
      error = fail(e);
      logLines = [];
    } finally {
      if (gen === logGen) logLoading = false;
    }
  }

  function stopLogFollow() {
    if (logTimer !== null) {
      clearInterval(logTimer);
      logTimer = null;
    }
    logFollow = false;
    logPaused = false;
  }

  // Follow: poll the byte offset every 2 s, append new lines,
  // cap the view at 1000 lines. A truncated log restarts from
  // the beginning and says so in the panel.
  function toggleLogFollow() {
    if (logFollow) {
      stopLogFollow();
      return;
    }
    if (!logService) return;
    logFollow = true;
    logPaused = false;
    const gen = logGen;
    logTimer = setInterval(async () => {
      if (logPaused || !logService || gen !== logGen) return;
      try {
        const value = await invoke<{
          lines: string[];
          next_offset: number;
          truncated: boolean;
        }>('service_logs', { name: logService, offset: logOffset });
        if (gen !== logGen) return;
        if (value.truncated) {
          logOffset = 0;
          logLines = [];
          logResetNote = 'Log was truncated or the service restarted. Tail restarted.';
          return;
        }
        if (value.lines.length > 0) {
          logLines = [...logLines, ...value.lines].slice(-1000);
        }
        logOffset = value.next_offset;
      } catch {
        // A failed poll keeps following; the next tick retries.
      }
    }, 2000);
  }

  // Client-side mirror of the daemon's `validate_service_name`
  // (state.rs), for instant feedback. The daemon stays the source
  // of truth: its -32602 error shows in the banner.
  function validServiceName(name: string): string {
    if (name.length === 0 || name.length > 128) return 'Service name must be 1-128 characters.';
    if (!/^[a-z0-9-]+$/.test(name)) return "Service name may only use a-z, 0-9 and '-'.";
    if (name.startsWith('-') || name.endsWith('-'))
      return "Service name must not start or end with '-'.";
    return '';
  }

  async function doCreateService() {
    // Same guard as doToggleService/doScan: one action at a time.
    if (busy) return;
    const nameError = validServiceName(serviceName.trim());
    if (nameError) {
      error = nameError;
      return;
    }
    let port: number | null = null;
    if (servicePort.trim() !== '') {
      const parsed = Number(servicePort.trim());
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
        error = 'Port must be a number from 1 to 65535.';
        return;
      }
      port = parsed;
    }
    busy = 'create-service';
    error = '';
    notice = '';
    // Snapshot what this request submits (M-54, see doPark).
    // The name is trimmed for the request but compared raw when
    // clearing: a trailing space ("redis ") would otherwise leave
    // the name behind while the other fields clear (CodeRabbit PR #22).
    const submittedRawName = serviceName;
    const submittedName = serviceName.trim();
    const submittedCommand = serviceCommand;
    const submittedArgs = serviceArgs;
    const submittedPort = servicePort;
    const submittedWorkdir = serviceWorkdir;
    try {
      await invoke('create_service', {
        name: submittedName,
        command: submittedCommand.trim() === '' ? null : submittedCommand,
        args: submittedArgs.trim() === '' ? [] : submittedArgs.trim().split(/\s+/),
        port,
        workdir: submittedWorkdir.trim() === '' ? null : submittedWorkdir,
      });
      notice = `Service ${submittedName} created.`;
      if (serviceName === submittedRawName) serviceName = '';
      if (serviceCommand === submittedCommand) serviceCommand = '';
      if (serviceArgs === submittedArgs) serviceArgs = '';
      if (servicePort === submittedPort) servicePort = '';
      if (serviceWorkdir === submittedWorkdir) serviceWorkdir = '';
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doSecure(d: Domain) {
    // Same guard as doToggleService: disabling a focused button
    // moves focus to <body> and it never comes back.
    if (busy) return;
    busy = `secure-${d.domain}`;
    error = '';
    notice = '';
    try {
      await invoke('secure_domain', { domain: d.domain });
      notice = `Domain ${d.domain} secured.`;
      await refreshLists();
      await tick();
      // The Secure button is gone once the row shows Secured, so
      // move focus to the domain cell in the same row instead of
      // dropping it to <body> (M-45). On failure the button stays,
      // so focus is left on it for a retry.
      document
        .querySelector<HTMLElement>(`[data-domain-cell="${CSS.escape(d.domain)}"]`)
        ?.focus();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  // One action at a time, same guard as doToggleService. Every
  // action below refreshes the lists, so the new status shows.
  async function doDnsStart() {
    if (busy) return;
    busy = 'dns-start';
    error = '';
    notice = '';
    try {
      // All nulls: daemon defaults (port 53, system upstream).
      await invoke('dns_start', { port: null, upstream: null, upstreamPort: null });
      notice = 'DNS server started.';
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doDnsStop() {
    if (busy) return;
    busy = 'dns-stop';
    error = '';
    notice = '';
    try {
      await invoke('dns_stop');
      notice = 'DNS server stopped.';
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doDnsInstall() {
    if (busy) return;
    busy = 'dns-install';
    error = '';
    notice = '';
    try {
      const res = await invoke<{ method: string; detail: string }>('dns_install');
      notice = `Resolver installed (${res.method}). ${res.detail}`;
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doDnsUninstall() {
    if (busy) return;
    busy = 'dns-uninstall';
    error = '';
    notice = '';
    try {
      const res = await invoke<{ method: string; detail: string }>('dns_uninstall');
      notice = `Resolver uninstalled (${res.method}). ${res.detail}`;
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doProxyStart() {
    if (busy) return;
    busy = 'proxy-start';
    error = '';
    notice = '';
    try {
      // All nulls: daemon defaults (port 80, TLS 443).
      await invoke('proxy_start', { port: null, tlsPort: null });
      notice = 'Proxy started.';
      await refreshLists();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doProxyStop() {
    if (busy) return;
    busy = 'proxy-stop';
    error = '';
    notice = '';
    try {
      await invoke('proxy_stop');
      notice = 'Proxy stopped.';
      await refreshLists();
    } catch (e) {
      error = fail(e);
      // A stop that times out may still have stopped the proxy
      // (the daemon takes the handle out before it waits out the
      // drain grace), so reconcile the shown status instead of
      // leaving the old "Running" state in place.
      await refreshLists();
    } finally {
      busy = '';
    }
  }

  // Doctor runs live probes, so it loads on demand only, never as
  // part of the list refresh.
  async function doDoctor() {
    if (doctorLoading) return;
    doctorLoading = true;
    doctorError = '';
    const gen = ++doctorGen;
    try {
      const res = await invoke<Doctor>('doctor');
      // A trust change or a disconnect while this request was in
      // flight invalidates the report: drop it instead of showing
      // a stale one. `doctorLoading` still clears in `finally`;
      // no second request can be in flight (see the guard above).
      if (gen !== doctorGen) return;
      doctor = res;
    } catch (e) {
      if (gen !== doctorGen) return;
      doctorError = fail(e);
    } finally {
      doctorLoading = false;
    }
  }

  // Ask a yes/no question with the in-app confirm banner instead of
  // `window.confirm` (dead in this webview on macOS and Linux, see
  // the confirmRequest state). Resolves true on Confirm, false on
  // Cancel.
  function askConfirm(message: string): Promise<boolean> {
    return new Promise((resolve) => {
      // Only one banner exists, so a second question cancels the
      // first: resolve the pending one as "no" instead of leaving
      // its caller hanging forever.
      if (confirmRequest) confirmRequest.resolve(false);
      confirmRequest = { message, resolve };
    });
  }

  function confirmAnswer(ok: boolean) {
    const req = confirmRequest;
    confirmRequest = null;
    req?.resolve(ok);
  }

  // When the confirm banner appears, move keyboard focus to its
  // Confirm button (a dialog that opens without focus is
  // unreachable by keyboard). The `autofocus` attribute would do
  // the same, but svelte-check flags it (a11y_autofocus).
  let confirmButton = $state<HTMLButtonElement | null>(null);
  $effect(() => {
    if (confirmRequest) confirmButton?.focus();
  });

  // Installing or removing the CA changes the system trust store,
  // so both ask first, like the CLI's explicit confirmation.
  async function doTrustInstall() {
    if (busy) return;
    if (
      !(await askConfirm(
        'Install the Herd local CA into the system trust store? Browsers using the system store will then trust https://*.test without a warning.',
      )) || busy
    )
      return;
    busy = 'trust-install';
    error = '';
    notice = '';
    try {
      const res = await invoke<{ method: string; detail: string }>('trust_install');
      notice = `CA trusted (${res.method}). ${res.detail}`;
      doctor = null;
      doctorGen++;
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doTrustUninstall() {
    if (busy) return;
    if (
      !(await askConfirm(
        'Remove the Herd local CA from the system trust store? https://*.test sites will warn again until it is reinstalled.',
      )) || busy
    )
      return;
    busy = 'trust-uninstall';
    error = '';
    notice = '';
    try {
      const res = await invoke<{ method: string; detail: string }>('trust_uninstall');
      notice = `CA trust removed (${res.method}). ${res.detail}`;
      doctor = null;
      doctorGen++;
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doOpen(d: Domain) {
    // https when the domain is secured, plain http otherwise, on
    // the port the running proxy actually listens on (the Settings
    // Start buttons use unprivileged ports in tests, so the scheme
    // default is wrong there). The port is omitted when unknown or
    // when it is the scheme default, so the browser picks it.
    const secured = d.secured;
    const port = secured ? proxyStatus?.tls_port : proxyStatus?.port;
    const isDefault = secured ? port === 443 : port === 80;
    const url = `http${secured ? 's' : ''}://${d.domain}${port != null && !isDefault ? `:${port}` : ''}/`;
    try {
      await openUrl(url);
    } catch (e) {
      error = fail(e);
    }
  }

  // Mail tab: fetch status + list + config when the tab opens, and
  // on manual Refresh. Same generation pattern as refreshGen: a
  // load superseded by a newer one must not apply its results.
  async function loadMail() {
    const gen = ++mailGen;
    mailLoading = true;
    error = '';
    try {
      // Status + config first: both always answer while
      // connected. The list needs a running Mailpit, and
      // fetching it in the same Promise.all would fail the
      // whole load (throwing the status away with it) for the
      // two normal states: not installed, not running. The
      // status panel + empty state above already say so.
      const [status, config] = await Promise.all([
        invoke<MailStatus>('mail_status'),
        invoke<MailConfig>('mail_config'),
      ]);
      if (gen !== mailGen) return;
      mailStatus = status;
      mailConfig = config;
      if (!status.running) {
        mailTotal = 0;
        mailMessages = [];
        // The detail must not outlive the list it came from:
        // reset, delete, and delete-all all clear the selection
        // when they empty the list.
        mailSelected = null;
        return;
      }
      const list = await invoke<{ total: number; messages: MailMessage[] }>('mail_list', {
        limit: 50,
        start: null,
        query: mailQuery.trim() === '' ? null : mailQuery.trim(),
      });
      if (gen !== mailGen) return;
      mailTotal = list.total;
      mailMessages = list.messages;
      // Drop a selection the new list no longer contains: a message
      // deleted in the Mailpit web UI, evicted by retention, or pushed
      // out of the top 50 must not keep its detail panel open.
      const selectedId = mailSelected?.ID;
      if (selectedId && !mailMessages.some((m) => m.ID === selectedId)) mailSelected = null;
    } catch (e) {
      if (gen !== mailGen) return;
      error = fail(e);
    } finally {
      if (gen === mailGen) mailLoading = false;
    }
  }

  async function openMailDetail(id: string) {
    const gen = ++mailDetailGen;
    mailDetailLoading = true;
    error = '';
    try {
      const value = await invoke<MailMessage>('mail_get', { id });
      if (gen !== mailDetailGen) return;
      // A load that ran while this fetch was in flight may have
      // dropped this message from the list (or emptied it): do not
      // resurrect a detail the current list no longer contains.
      if (!mailMessages.some((m) => m.ID === value.ID)) return;
      mailSelected = value;
    } catch (e) {
      if (gen !== mailDetailGen) return;
      error = fail(e);
    } finally {
      if (gen === mailDetailGen) mailDetailLoading = false;
    }
  }

  // One action at a time, same guard as doToggleService. Every
  // action below reloads the Mail tab, so the new status shows.
  async function doMailInstall() {
    if (busy) return;
    busy = 'mail-install';
    error = '';
    notice = '';
    try {
      await invoke('mail_install');
      notice = 'Mailpit installed.';
      await loadMail();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doMailStart() {
    if (busy) return;
    busy = 'mail-start';
    error = '';
    notice = '';
    try {
      await invoke('mail_start');
      notice = 'Mailpit started.';
      await loadMail();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doMailStop() {
    if (busy) return;
    busy = 'mail-stop';
    error = '';
    notice = '';
    try {
      await invoke('mail_stop');
      notice = 'Mailpit stopped.';
      await loadMail();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doMailUninstall() {
    if (busy) return;
    if (
      !(await askConfirm(
        mailDeleteData
          ? 'Uninstall Mailpit and delete all stored mail? This cannot be undone.'
          : 'Uninstall Mailpit? Stored mail is kept.',
      )) || busy
    )
      return;
    busy = 'mail-uninstall';
    error = '';
    notice = '';
    try {
      await invoke('mail_uninstall', { delete_data: mailDeleteData });
      notice = 'Mailpit uninstalled.';
      mailSelected = null;
      await loadMail();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doMailDelete(id: string) {
    if (busy) return;
    if (!(await askConfirm('Delete this message? This cannot be undone.')) || busy) return;
    busy = 'mail-delete';
    error = '';
    notice = '';
    try {
      await invoke('mail_delete', { id });
      if (mailSelected?.ID === id) mailSelected = null;
      notice = 'Message deleted.';
      await loadMail();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doMailDeleteAll() {
    if (busy) return;
    if (!(await askConfirm('Delete ALL captured messages? This cannot be undone.')) || busy)
      return;
    busy = 'mail-delete-all';
    error = '';
    notice = '';
    try {
      const res = await invoke<{ deleted: number }>('mail_delete_all');
      mailSelected = null;
      notice = `Deleted ${res.deleted} message${res.deleted === 1 ? '' : 's'}.`;
      await loadMail();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doMailWireEnv() {
    if (busy) return;
    busy = 'mail-wire-env';
    error = '';
    notice = '';
    try {
      const res = await invoke<{ path: string; keys: string[]; backup: string | null }>(
        'mail_wire_env',
        {
          path: wirePath,
          username: wireUsername.trim() === '' ? null : wireUsername,
        },
      );
      wireResult = res;
      notice = `Wired ${res.keys.length} mail key(s) into ${res.path}.`;
      await loadMail();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function openMailBrowser() {
    const port = mailStatus?.ui_port ?? 8025;
    try {
      await openUrl(`http://127.0.0.1:${port}`);
    } catch (e) {
      error = fail(e);
    }
  }

  // Search + Storage tabs (protocol 1.19). Status loads on
  // tab open. Config env lines carry secrets, so they load
  // only when the operator clicks Reveal.
  async function loadSearch() {
    const gen = ++searchGen;
    error = '';
    try {
      const status = await invoke<SearchStatus>('search_status');
      if (gen !== searchGen) return;
      searchStatus = status;
    } catch (e) {
      if (gen !== searchGen) return;
      error = fail(e);
    }
  }

  async function loadStorage() {
    const gen = ++storageGen;
    error = '';
    try {
      const status = await invoke<StorageStatus>('storage_status');
      if (gen !== storageGen) return;
      storageStatus = status;
    } catch (e) {
      if (gen !== storageGen) return;
      error = fail(e);
    }
  }

  async function doManaged(
    busyKey: string,
    command: string,
    args: Record<string, unknown> | undefined,
    done: string,
    reload: () => Promise<void>,
  ) {
    if (busy) return;
    busy = busyKey;
    error = '';
    notice = '';
    try {
      await invoke(command, args);
      notice = done;
      await reload();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function loadDbAdmin() {
    const gen = ++dbAdminGen;
    try {
      const status = await invoke<DbAdminStatus>('db_admin_status');
      if (gen !== dbAdminGen) return;
      dbAdminStatus = status;
    } catch (e) {
      if (gen !== dbAdminGen) return;
      error = fail(e);
    }
  }

  async function loadMongo() {
    const gen = ++mongoGen;
    try {
      const status = await invoke<MongoStatus>('mongo_status');
      if (gen !== mongoGen) return;
      mongoStatus = status;
    } catch (e) {
      if (gen !== mongoGen) return;
      error = fail(e);
    }
  }

  async function doMongoUninstall() {
    if (busy) return;
    if (
      !(await askConfirm(
        mongoDeleteData
          ? 'Uninstall MongoDB and delete all stored data? This cannot be undone.'
          : 'Uninstall MongoDB? Stored data is kept.',
      )) || busy
    )
      return;
    await doManaged(
      'mongo-uninstall',
      'mongo_uninstall',
      { delete_data: mongoDeleteData },
      'MongoDB uninstalled.',
      loadMongo,
    );
  }

  async function doMongoWireEnv() {
    if (busy) return;
    busy = 'mongo-wire-env';
    error = '';
    notice = '';
    try {
      const res = await invoke<{ path: string; keys: string[]; backup: string | null; hint?: string }>(
        'mongo_wire_env',
        { path: wirePath },
      );
      wireResult = res;
      notice = `Wired ${res.keys.length} MongoDB key(s) into ${res.path}. DB_CONNECTION was not touched.`;
      await loadMongo();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doDbAdminReveal() {
    if (busy) return;
    busy = 'db-admin-config';
    error = '';
    try {
      dbAdminConfig = await invoke<DbAdminConfig>('db_admin_config');
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doDbAdminUninstall() {
    if (busy) return;
    if (
      !(await askConfirm(
        dbAdminDeleteData
          ? 'Uninstall DB Admin and delete the generated password? The herd_admin database user keeps its old password.'
          : 'Uninstall DB Admin? The generated password is kept.',
      )) || busy
    )
      return;
    dbAdminConfig = null;
    await doManaged(
      'db-admin-uninstall',
      'db_admin_uninstall',
      { delete_data: dbAdminDeleteData },
      'DB Admin uninstalled.',
      loadDbAdmin,
    );
  }

  // Open starts Adminer first: start also ensures the
  // herd_admin user in running databases. The login page
  // opens prefilled with server and user. The password is
  // never in the URL; paste it from Reveal.
  async function openDbAdmin(database: DbAdminDatabase) {
    if (busy) return;
    busy = `db-admin-open-${database.name}`;
    error = '';
    try {
      await invoke('db_admin_start');
      await loadDbAdmin();
      if (database.login_url) await openUrl(database.login_url);
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doSearchReveal() {
    if (busy) return;
    busy = 'search-config';
    error = '';
    try {
      searchConfig = await invoke<ManagedConfig>('search_config');
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doStorageReveal() {
    if (busy) return;
    busy = 'storage-config';
    error = '';
    try {
      storageConfig = await invoke<ManagedConfig>('storage_config');
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doSearchUninstall() {
    if (busy) return;
    if (
      !(await askConfirm(
        searchDeleteData
          ? 'Uninstall Meilisearch and delete all indexes and the master key? This cannot be undone.'
          : 'Uninstall Meilisearch? Indexes and the master key are kept.',
      )) || busy
    )
      return;
    searchConfig = null;
    await doManaged(
      'search-uninstall',
      'search_uninstall',
      { delete_data: searchDeleteData },
      'Meilisearch uninstalled.',
      loadSearch,
    );
  }

  async function doStorageUninstall() {
    if (busy) return;
    if (
      !(await askConfirm(
        storageDeleteData
          ? 'Uninstall MinIO storage and delete all objects and root credentials? This cannot be undone.'
          : 'Uninstall MinIO storage? Objects and root credentials are kept.',
      )) || busy
    )
      return;
    storageConfig = null;
    await doManaged(
      'storage-uninstall',
      'storage_uninstall',
      { delete_data: storageDeleteData },
      'MinIO storage uninstalled.',
      loadStorage,
    );
  }

  async function doSearchWireEnv() {
    if (busy) return;
    busy = 'search-wire-env';
    error = '';
    notice = '';
    try {
      const res = await invoke<{ path: string; keys: string[]; backup: string | null }>(
        'search_wire_env',
        { path: wirePath },
      );
      wireResult = res;
      notice = `Wired ${res.keys.length} search key(s) into ${res.path}.`;
      await loadSearch();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doStorageWireEnv() {
    if (busy) return;
    busy = 'storage-wire-env';
    error = '';
    notice = '';
    try {
      const res = await invoke<{ path: string; keys: string[]; backup: string | null }>(
        'storage_wire_env',
        { path: wirePath },
      );
      wireResult = res;
      notice = `Wired ${res.keys.length} storage key(s) into ${res.path}.`;
      await loadStorage();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function openStorageConsole() {
    const port = storageStatus?.console_port ?? 9001;
    try {
      await openUrl(`http://127.0.0.1:${port}`);
    } catch (e) {
      error = fail(e);
    }
  }

  // Share tab: fetch status + live shares when the tab opens, and
  // on manual Refresh. Same generation pattern as loadMail: a load
  // superseded by a newer one must not apply its results. The site
  // list comes from `domains` (refresh() loads it); this tab only
  // needs the share state. A share.start can take a while on first
  // use (it downloads the pinned tunnel binary), so Start stays
  // busy until the URL comes back.
  async function loadShare() {
    const gen = ++shareGen;
    shareLoading = true;
    error = '';
    try {
      const [status, list] = await Promise.all([
        invoke<ShareStatus>('share_status'),
        invoke<{ shares: ShareRecord[] }>('share_list'),
      ]);
      if (gen !== shareGen) return;
      shareStatus = status;
      shareShares = list.shares;
    } catch (e) {
      if (gen !== shareGen) return;
      error = fail(e);
    } finally {
      if (gen === shareGen) shareLoading = false;
    }
  }

  function shareUrlFor(site: string): string | null {
    return shareShares.find((s) => s.site === site)?.url ?? null;
  }

  function shareRecordFor(site: string): ShareRecord | null {
    return shareShares.find((s) => s.site === site) ?? null;
  }

  // One action at a time, same guard as doMailStart. Every action
  // below reloads the Share tab, so the new status shows.
  async function doShareStart(site: string) {
    if (busy) return;
    // An Expose start without a token cannot work. Say so here,
    // before the round trip, when the status already proves no
    // token is stored. Unknown status goes to the daemon, whose
    // error is shown as-is.
    if (shareProvider === 'expose' && shareStatus && !shareStatus.expose.token_set) {
      error = 'Set your Expose token first. Expose needs an account token from expose.dev.';
      return;
    }
    busy = `share-start-${site}`;
    error = '';
    notice = '';
    try {
      const allowed = shareAllowedMail
        .split(',')
        .map((m) => m.trim())
        .filter((m) => m !== '');
      const expose = shareProvider === 'expose';
      const started = await invoke<{ url: string }>('share_start', {
        site,
        provider: shareProvider,
        server: expose && shareServer.trim() !== '' ? shareServer.trim() : null,
        subdomain: expose && shareSubdomain.trim() !== '' ? shareSubdomain.trim() : null,
        basic_auth: expose && shareBasicAuth !== '' ? shareBasicAuth : null,
        allowed_mail: !expose && allowed.length > 0 ? allowed : null,
      });
      notice = `Sharing ${site} at ${started.url}`;
      await loadShare();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  // Save the Expose token through the daemon. The input is
  // cleared either way, so the token does not linger in state.
  async function doShareSetToken() {
    if (busy) return;
    const token = shareTokenInput.trim();
    if (token === '') return;
    busy = 'share-token-save';
    error = '';
    notice = '';
    try {
      await invoke('share_set_token', { token });
      shareTokenInput = '';
      shareTokenEditing = false;
      notice = 'Expose token saved.';
      await loadShare();
    } catch (e) {
      shareTokenInput = '';
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doShareRemoveToken() {
    if (busy) return;
    busy = 'share-token-remove';
    error = '';
    notice = '';
    try {
      await invoke('share_set_token', { token: '' });
      shareTokenInput = '';
      shareTokenEditing = false;
      notice = 'Expose token removed.';
      await loadShare();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doShareStop(site: string) {
    if (busy) return;
    busy = `share-stop-${site}`;
    error = '';
    notice = '';
    try {
      await invoke('share_stop', { site });
      notice = `Stopped sharing ${site}.`;
      await loadShare();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function copyShareUrl(url: string) {
    try {
      await navigator.clipboard.writeText(url);
      notice = 'Public URL copied.';
    } catch (e) {
      error = fail(e);
    }
  }

  async function openShareUrl(url: string) {
    try {
      await openUrl(url);
    } catch (e) {
      error = fail(e);
    }
  }

  // Dumps tab: fetch status + entries when the tab opens, then
  // poll every 2s while the tab stays open (same generation
  // pattern as loadShare). A plain load never sends `keep`, so
  // it cannot flip the daemon flag by accident; only the Keep
  // toggle (doDumpsKeep) sends it.
  function startDumpsPoll() {
    stopDumpsPoll();
    dumpsPoll = setInterval(() => {
      if (active === 'Dumps' && connected) void loadDumps();
    }, 2000);
  }

  function stopDumpsPoll() {
    if (dumpsPoll !== null) {
      clearInterval(dumpsPoll);
      dumpsPoll = null;
    }
  }

  function formatDumpTime(ts: number): string {
    if (!ts) return '-';
    const d = new Date(ts * 1000);
    return Number.isNaN(d.getTime()) ? '-' : d.toLocaleTimeString();
  }

  async function loadDumps() {
    const gen = ++dumpsGen;
    dumpsLoading = true;
    error = '';
    try {
      const [status, list] = await Promise.all([
        invoke<DumpsStatus>('dumps_status'),
        invoke<{ entries: DumpEntry[]; total: number; keep_entries: boolean }>('dumps_list', {
          site: dumpsSite === '' ? null : dumpsSite,
          kind: null,
          search: dumpsSearch.trim() === '' ? null : dumpsSearch.trim(),
          keep: null,
        }),
      ]);
      if (gen !== dumpsGen) return;
      dumpsStatus = status;
      dumpsEntries = list.entries;
      dumpsTotal = list.total;
      dumpsKeep = list.keep_entries;
      // The detail must not outlive the list it came from.
      if (dumpsSelected && !dumpsEntries.some((e) => e.id === dumpsSelected?.id)) {
        dumpsSelected = null;
      }
    } catch (e) {
      if (gen !== dumpsGen) return;
      error = fail(e);
    } finally {
      if (gen === dumpsGen) dumpsLoading = false;
    }
  }

  // One action at a time, same guard as doShareStart. Every
  // action below reloads the Dumps tab, so the new status shows.
  async function doDumpsCapture(site: string, on: boolean) {
    if (busy) return;
    busy = `dumps-capture-${site}`;
    error = '';
    notice = '';
    try {
      await invoke('dumps_capture', { site, on });
      notice = on ? `Capturing dumps for ${site}.` : `Stopped capturing dumps for ${site}.`;
      await loadDumps();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doDumpsKeep(keep: boolean) {
    if (busy) return;
    busy = 'dumps-keep';
    error = '';
    try {
      const list = await invoke<{ entries: DumpEntry[]; total: number; keep_entries: boolean }>(
        'dumps_list',
        {
          site: dumpsSite === '' ? null : dumpsSite,
          kind: null,
          search: dumpsSearch.trim() === '' ? null : dumpsSearch.trim(),
          keep,
        },
      );
      dumpsEntries = list.entries;
      dumpsTotal = list.total;
      dumpsKeep = list.keep_entries;
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  async function doDumpsClear() {
    if (busy) return;
    busy = 'dumps-clear';
    error = '';
    notice = '';
    try {
      const cleared = await invoke<{ cleared: number }>('dumps_clear', {
        site: dumpsSite === '' ? null : dumpsSite,
      });
      notice = `Cleared ${cleared.cleared} dump(s).`;
      dumpsSelected = null;
      await loadDumps();
    } catch (e) {
      error = fail(e);
    } finally {
      busy = '';
    }
  }

  onMount(() => {
    applyTheme(theme);
    // In System mode the OS theme can change while the app runs:
    // follow it without a restart. Manual Light/Dark ignore it.
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const onOsTheme = () => {
      if (theme === 'system') applyTheme('system');
    };
    media.addEventListener('change', onOsTheme);
    refresh();
    return () => media.removeEventListener('change', onOsTheme);
  });
</script>

<svelte:head>
  <title>Universal Herd</title>
  <meta name="description" content="One environment. Infinite extensions." />
</svelte:head>

<div class="shell">
  <aside class="sidebar">
    <div class="brand">
      <img class="brand-logo" src="/herd-logo.svg" alt="Universal Herd logo" />
      <div><strong>universal herd</strong><span>DEVELOPER ENVIRONMENT</span></div>
    </div>
    <div class="workspace-label">WORKSPACE</div>
    <nav>
      {#each navigation as label}
        <button class:active={active === label} onclick={() => goto(label)}>
          <span class="nav-icon">{@html NAV_ICONS[label]}</span>{label}
        </button>
      {/each}
    </nav>
    <div class="sidebar-bottom">
      <div class="sidebar-foot"><strong>Meow Labs</strong><span>v0.1.0</span></div>
    </div>
  </aside>

  <main>
    <header class="topbar">
      <div class="daemon-status">
        <span class="status-dot" class:on={connected} class:off={!connected}></span>
        <div>
          <strong>{connected ? 'Daemon Connected' : 'Daemon Disconnected'}</strong>
          <span>{connected ? 'Local Machine · 127.0.0.1:47831' : 'Daemon not running · 127.0.0.1:47831'}</span>
        </div>
      </div>
      <div class="top-actions">
        <button class="btn-secondary" onclick={refresh} disabled={!connected || loading}>{loading ? 'Refreshing…' : 'Refresh'}</button>
        <button class="btn-secondary" onclick={() => goto('Settings')}>Manage</button>
        <button class="icon-button" aria-label="Notifications" title="Notifications" onclick={() => showNotice('No notifications yet.')}><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9" /><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0" /></svg></button>
        <button class="avatar-button" aria-label="User menu" title="Meow Labs, local machine" onclick={() => showNotice('Signed in locally as Meow Labs.')}>U</button>
      </div>
    </header>

    <section class="content">
      <div class="page-heading">
        <div>
          <div class="eyebrow">LOCAL DEVELOPMENT PLATFORM</div>
          <h1>{active}</h1>
          <p>{pageMeta[active].sub}</p>
        </div>
        <div class="heading-actions">
          {#if active === 'Containers' || active === 'Plugins'}
            <span class="ds-tag">DESIGNED STATE</span>
          {/if}
          {#if active === 'Overview' || active === 'Projects'}
            <button class="btn-primary" onclick={addProject}>+ Add project</button>
          {:else if active === 'Domains'}
            <button class="btn-primary" onclick={addProject}>Add a local domain</button>
          {:else if active === 'Containers'}
            <button class="btn-primary" disabled title="Container runtimes are not connected yet.">Connect a runtime</button>
          {:else if active === 'Plugins'}
            <button class="btn-primary" disabled title="The plugin registry is not available yet.">Browse plugins</button>
          {/if}
        </div>
      </div>

      {#if !connected && !loading}
        <div class="banner banner-disconnected">
          <div class="banner-body">
            <span class="banner-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22v-5" /><path d="M9 8V2" /><path d="M15 8V2" /><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z" /></svg></span>
            <div>
              <strong>Not connected to daemon</strong>
              <span>The daemon is not running, so this screen shows no live data.</span>
            </div>
          </div>
          <div class="banner-actions">
            <button class="btn-primary" onclick={startDaemon} disabled={starting}>{starting ? 'Starting...' : 'Start daemon'}</button>
            <button class="btn-secondary" onclick={refresh} disabled={loading}>Connect</button>
          </div>
        </div>
      {/if}
      {#if error}
        <div class="banner banner-error">
          <div class="banner-body">
            <div><strong>Something went wrong.</strong><span>{error}</span></div>
          </div>
        </div>
      {/if}
      {#if confirmRequest}
        <div class="banner banner-disconnected" role="alertdialog" aria-label="Confirmation">
          <div class="banner-body">
            <div><strong>Are you sure?</strong><span>{confirmRequest.message}</span></div>
          </div>
          <div class="banner-actions">
            <button class="btn-primary" bind:this={confirmButton} onclick={() => confirmAnswer(true)}>Confirm</button>
            <button class="btn-secondary" onclick={() => confirmAnswer(false)}>Cancel</button>
          </div>
        </div>
      {/if}
      {#if Object.keys(listErrors).length > 0}
        <div class="banner banner-error">
          <div class="banner-body">
            <div><strong>Some lists failed to load.</strong><span>{Object.entries(listErrors).map(([k, v]) => `${k}: ${v}`).join(' · ')}</span></div>
          </div>
          <div class="banner-actions">
            <!-- Retry goes through refresh(), which manages the
                 loading lifecycle; refreshLists() is the silent
                 post-action refresh and never sets loading, so a
                 retry through it would stay clickable mid-flight. -->
            <button class="btn-secondary" onclick={refresh} disabled={loading}>Retry lists</button>
          </div>
        </div>
      {/if}
      {#if notice}
        <div class="banner banner-notice">
          <div class="banner-body"><span>{notice}</span></div>
        </div>
      {/if}

      {#if active === 'Overview'}
        {#if connected}
          <div class="banner banner-connected">
            <div class="banner-body">
              <span class="banner-icon">✓</span>
              <div>
                <strong>Connected · Local machine</strong>
                <span>Daemon running on 127.0.0.1:47831 · protocol {daemonProtocol}</span>
              </div>
            </div>
            <div class="banner-actions">
              <button class="btn-secondary" onclick={() => goto('Settings')}>Daemon settings</button>
            </div>
          </div>
        {/if}
        <div class="hero">
          <div>
            <h2>Universal Herd</h2>
            <p class="tagline">One environment. Infinite extensions.</p>
            <p>Manage your local development environment with power, flexibility, and freedom.</p>
            <div class="hero-actions">
              <button class="btn-primary" onclick={() => goto('Projects')}>Get Started</button>
              <button class="btn-secondary" onclick={() => goto('Domains')}>Learn More</button>
            </div>
          </div>
          <div class="hero-art"><img src="/herd-logo.svg" alt="Universal Herd logo" /></div>
        </div>
        <div class="section-head">
          <h3><span class="sec-num">01</span>Environment Overview</h3>
          <span class="sec-side">{connected ? `${projects.length} project${projects.length === 1 ? '' : 's'} · ${runtimes.length} runtime${runtimes.length === 1 ? '' : 's'}` : 'DAEMON NOT CONNECTED'}</span>
        </div>
        <div class="stat-grid">
          <button class="stat-card" onclick={() => goto('Projects')}>
            <div class="stat-top"><span>PROJECTS</span><span class="chev">›</span></div>
            <strong>{connected ? projects.length : 'n/a'}</strong>
            <small>{connected ? (projects.length === 0 ? 'No projects yet' : projectKindSummary()) : 'Daemon not connected'}</small>
            <span class="stat-icon">{@html NAV_ICONS.Projects}</span>
          </button>
          <button class="stat-card" onclick={() => goto('Runtimes')}>
            <div class="stat-top"><span>RUNTIMES</span><span class="chev">›</span></div>
            <strong>{connected ? runtimes.length : 'n/a'}</strong>
            <small>{connected ? (runtimes.length === 0 ? 'No runtimes configured' : runtimeNameSummary()) : 'Daemon not connected'}</small>
            <span class="stat-icon">{@html NAV_ICONS.Runtimes}</span>
          </button>
          <button class="stat-card" onclick={() => goto('Services')}>
            <div class="stat-top"><span>SERVICES</span><span class="chev">›</span></div>
            <strong>{connected ? runningServices() : 'n/a'}</strong>
            <small>{connected ? (services.length === 0 ? 'No services running' : `${runningServices()} of ${services.length} service${services.length === 1 ? '' : 's'} running`) : 'Daemon not connected'}</small>
            <span class="stat-icon">{@html ACTIVITY_ICON}</span>
          </button>
          <button class="stat-card" onclick={() => goto('Domains')}>
            <div class="stat-top"><span>LOCAL DOMAINS</span><span class="chev">›</span></div>
            <strong>{connected ? domains.length : 'n/a'}</strong>
            <small>{connected ? (domains.length === 0 ? 'No domains configured' : `${securedCount()} of ${domains.length} secured`) : 'Daemon not connected'}</small>
            <span class="stat-icon">{@html NAV_ICONS.Domains}</span>
          </button>
        </div>
        <div class="panel-grid" style="margin-top: 16px;">
          <div class="panel">
            <div class="panel-head"><h3>Get started</h3><span class="panel-side">{doneSteps()} OF 3 DONE</span></div>
            <div class="step-row">
              <span class="step-circle" class:done={runtimes.length > 0}>{runtimes.length > 0 ? '✓' : '1'}</span>
              <div class="step-body"><strong>Configure runtimes</strong><small>{runtimes.length > 0 ? `${runtimes.length} runtimes detected on this machine.` : 'No runtimes detected yet.'}</small></div>
              <button class="btn-small" onclick={() => goto('Runtimes')}>View Runtimes</button>
            </div>
            <div class="step-row">
              <span class="step-circle" class:done={projects.length > 0}>{projects.length > 0 ? '✓' : '2'}</span>
              <div class="step-body"><strong>Create or import a project</strong><small>{projects.length > 0 ? `${projects.length} project${projects.length === 1 ? '' : 's'} already in your workspace.` : 'Add your first project to get started.'}</small></div>
              <button class="btn-small" onclick={() => goto('Projects')}>Open Projects</button>
            </div>
            <div class="step-row">
              <span class="step-circle" class:done={runningServices() > 0}>{runningServices() > 0 ? '✓' : '3'}</span>
              <div class="step-body"><strong>Run the project</strong><small>{runningServices() > 0 ? `${runningServices()} service${runningServices() === 1 ? '' : 's'} running.` : 'Start a service, then open the project.'}</small></div>
              <button class="btn-small" onclick={() => goto('Services')}>View Services</button>
            </div>
          </div>
          {#if connected}
            <div class="panel">
              <div class="panel-head"><h3>Recent Activity</h3></div>
              <p class="panel-sub">Example events, not live data.</p>
              <div class="activity-row"><span class="activity-icon">{@html ACTIVITY_ICON}</span><span>Service postgresql started</span><time>2m ago</time></div>
              <div class="activity-row">
                <span class="activity-icon"><svg viewBox="0 0 24 24"><path d={LOGOS.nodedotjs.path} fill={LOGOS.nodedotjs.hex} /></svg></span>
                <span>Project ui detected</span><time>5m ago</time>
              </div>
              <div class="activity-row"><span class="activity-icon"><img src="/herd-logo.svg" alt="" /></span><span>Daemon connected</span><time>12m ago</time></div>
              <div class="activity-row"><span class="activity-icon">{@html NAV_ICONS.Containers}</span><span>Container herd-dev created</span><time>1h ago</time></div>
            </div>
          {:else}
            <div class="panel">
              <div class="panel-head"><h3>Environment</h3></div>
              <div class="env-row"><span class="env-num">1</span><strong>Machine</strong><small>Local machine</small></div>
              <div class="env-row"><span class="env-num">2</span><strong>Daemon</strong><small>Not running</small></div>
              <div class="env-row"><span class="env-num">3</span><strong>Protocol</strong><small>Not connected</small></div>
              <div class="env-row"><span class="env-num">4</span><strong>Token</strong><small>daemon.token</small></div>
            </div>
          {/if}
        </div>
      {:else if active === 'Projects'}
        <div class="toolbar">
          {#each ['All', ...projectKinds()] as kind}
            <button class="seg" class:active={projectFilter === kind} onclick={() => { projectFilter = kind; }}>{kind}</button>
          {/each}
          <input class="search-input" type="text" placeholder="⌕  Search projects..." bind:value={projectSearch} aria-label="Search projects" />
          <span class="sec-side" style="margin-left: auto;">{connected ? `${projects.length} PROJECT${projects.length === 1 ? '' : 'S'} · ${projectKindSummary().toUpperCase() || 'NONE'}` : ''}</span>
        </div>
        {#if showProjectForms}
          <div class="forms-panel">
            <h4>Add a project</h4>
            <p>Scan a directory, park a project, or link one to a local domain. Scan results are not stored, park a project to see it in the table below.</p>
            <div class="form-row">
              <span class="row-label">SCAN</span>
              <input type="text" placeholder="Directory to scan (empty for home)" bind:value={scanPath} aria-label="Directory to scan" />
              <button class="btn-small" onclick={doScan} disabled={busy === 'scan' || !connected}>{busy === 'scan' ? 'Scanning...' : 'Scan'}</button>
            </div>
            <div class="form-row">
              <span class="row-label">PARK</span>
              <input type="text" placeholder="Project path to park" bind:value={parkPath} aria-label="Project path to park" />
              <button class="btn-small" onclick={doPark} disabled={busy === 'park' || !connected || !parkPath}>Park</button>
            </div>
            <div class="form-row">
              <span class="row-label">LINK</span>
              <input type="text" placeholder="Project path to link" bind:value={linkPath} aria-label="Project path to link" />
              <input type="text" placeholder="Domain, for example myapp" bind:value={linkDomain} bind:this={linkDomainInput} aria-label="Domain to link" />
              <button class="btn-small" onclick={doLink} disabled={busy === 'link' || !connected || !linkPath || !linkDomain}>Link</button>
              <button class="btn-small" onclick={() => { showProjectForms = false; }}>Hide</button>
            </div>
          </div>
        {/if}
        {#if scanResults.length > 0}
          <div class="panel">
            <div class="panel-head"><h3>Scan results</h3><span class="panel-side">{scanResults.length} FOUND · NOT STORED</span></div>
            <p class="panel-sub">Found by the last scan. Park a project to keep it in the table below.</p>
            {#each scanResults as found (found.path)}
              <div class="kv-row">
                <span class="kv-key">{found.name}</span>
                <span class="kv-val mono">{found.path}</span>
                <button class="text-action" onclick={() => doParkPath(found.path)}>Park</button>
                <button class="text-action" onclick={() => prefillLink(found.path)}>Link</button>
              </div>
            {/each}
            <div style="margin-top: 12px;"><button class="btn-small" onclick={() => { scanResults = []; }}>Dismiss</button></div>
          </div>
        {/if}
        {#if loading}
          <div class="skeleton"><i style="width: 40%;"></i><i style="width: 85%;"></i><i style="width: 70%;"></i><i style="width: 90%;"></i></div>
        {:else if connected && filteredProjects().length === 0}
          <div class="empty-state">
            <div class="empty-icon">▦</div>
            {#if projects.length > 0}
              <h2>No matching projects.</h2>
              <p>The search or filter hides every project. Clear it to see the full list.</p>
              <button
                class="btn-secondary"
                onclick={() => {
                  projectSearch = '';
                  projectFilter = 'All';
                }}>Clear search and filter</button
              >
            {:else}
              <h2>No projects yet.</h2>
              <p>Scan a directory above, or park a project to see it here.</p>
              <button class="btn-secondary" onclick={() => { showProjectForms = true; }}>Add a project</button>
            {/if}
          </div>
        {:else if connected}
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Name</th><th>Kind</th><th>Runtime</th><th>Domain</th><th>Source</th><th>Path</th><th>Action</th></tr></thead>
              <tbody>
                {#each filteredProjects() as p (p.path)}
                  <tr>
                    <td><strong>{p.name}</strong></td>
                    <td><span class="kind-tag">{p.kind}</span></td>
                    <td>
                      {#if pinEditPath === p.path}
                        {@const options = installedRuntimeOptions(runtimes)}
                        <div class="pin-editor">
                          <select
                            bind:value={pinEditRuntime}
                            onchange={() => {
                              pinEditVersion = '';
                              void loadPinResolve(p);
                            }}
                            aria-label="Runtime to pin"
                          >
                            {#each options as opt}
                              <option value={opt.name}>{opt.name}</option>
                            {/each}
                          </select>
                          <select bind:value={pinEditVersion} aria-label="Version to pin">
                            <option value="">Default (no version)</option>
                            {#each options.find((o) => o.name === pinEditRuntime)?.versions ?? [] as v}
                              <option value={v}>{v}</option>
                            {/each}
                          </select>
                          <button class="btn-small" onclick={() => doSetRuntime(p)} disabled={!!busy || !pinEditRuntime}
                            >Pin</button
                          >
                          <button class="btn-small" onclick={closePinEditor} disabled={!!busy}>Cancel</button>
                          {#if pinEditResolved}
                            <small class="pin-resolved"
                              >Resolves to {pinEditResolved.binary} ({pinEditResolved.version}, {pinEditResolved.via})</small
                            >
                          {/if}
                        </div>
                      {:else}
                        <div>{pinLabel(p.runtime)}</div>
                        {#if pinAppliesNextServe[p.path]}<small class="pin-note">Applies on next serve.</small>{/if}
                        <div class="pin-actions">
                          <button class="text-action" onclick={() => openPinEditor(p)} disabled={!!busy}
                            >{p.runtime ? 'Change' : 'Pin'}</button
                          >
                          {#if p.runtime}<button class="text-action" onclick={() => doClearRuntime(p)} disabled={!!busy}
                              >Unpin</button
                            >{/if}
                        </div>
                      {/if}
                    </td>
                    <td>{p.domain ?? '-'}</td>
                    <td>{p.source}</td>
                    <td class="mono-cell">{p.path}</td>
                    <td>
                      {#if !p.domain}
                        <button class="text-action" onclick={() => prefillLink(p.path)}>Link</button>
                      {:else if p.serving}
                        <button class="text-action" onclick={() => doUnserve(p)} disabled={!!busy}>Unserve</button>
                        <small class="pin-note">Serving on port {p.serving.port}</small>
                      {:else if p.kind === 'PHP' || p.kind === 'Node.js' || p.kind === 'Python'}
                        <button class="text-action" onclick={() => doServe(p)} disabled={!!busy}>Serve</button>
                        {#if p.serve_command}<small class="pin-note">Runs {p.serve_command}</small>{/if}
                      {:else}
                        -
                      {/if}
                      {#if p.reverb?.laravel}
                        <div class="pin-actions">
                          {#if p.reverb.detected}
                            {#if p.reverb.running}
                              <button class="text-action" onclick={() => doReverb(p, 'stop')} disabled={!!busy}>Stop Reverb</button>
                              <small class="pin-note">Reverb on port {p.reverb.port}</small>
                            {:else}
                              <button class="text-action" onclick={() => doReverb(p, 'start')} disabled={!!busy}>Start Reverb</button>
                            {/if}
                            <button class="text-action" onclick={() => doReverb(p, 'wire')} disabled={!!busy}>Wire .env</button>
                          {:else}
                            <small class="pin-note">Reverb not installed: {p.reverb.install_hint}</small>
                          {/if}
                        </div>
                      {/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
          <div class="pagination">
            <p>Showing 1–{filteredProjects().length} of {filteredProjects().length} projects</p>
            <div class="pager"><button disabled aria-label="Previous page">‹</button><span>1 / 1</span><button disabled aria-label="Next page">›</button></div>
          </div>
        {/if}
      {:else if active === 'Runtimes'}
        <div class="runtime-top">
          <div class="panel">
            <div class="panel-head"><h3>Detection source</h3></div>
            <p class="panel-sub">Where each runtime was found</p>
            {#if runtimes.length === 0}
              <p class="panel-sub">No runtimes detected yet.</p>
            {:else}
              {@const src = runtimeSourceCounts()}
              {@const max = Math.max(src.path, src.cargo, 1)}
              <div class="bar-row"><span class="bar-label">PATH</span><div class="bar-track"><div class="bar-fill dark" style="width: {(src.path / max) * 100}%;"></div></div><span class="bar-count">{src.path}</span></div>
              <div class="bar-row"><span class="bar-label">~/.cargo/bin</span><div class="bar-track"><div class="bar-fill accent" style="width: {(src.cargo / max) * 100}%;"></div></div><span class="bar-count">{src.cargo}</span></div>
              <p class="panel-sub" style="margin-top: 12px; margin-bottom: 0;">{src.path} from PATH · {src.cargo} from ~/.cargo/bin</p>
            {/if}
          </div>
          <div class="panel">
            <div class="panel-head"><h3>Detected providers</h3></div>
            {#if runtimes.length === 0}
              <p class="panel-sub">No runtimes detected yet.</p>
            {:else}
              {#each runtimes as r (r.name)}
                {@const logo = runtimeLogo(r)}
                <div class="provider-row">
                  <span class="provider-logo">
                    {#if logo}<svg viewBox="0 0 24 24"><path d={logo.path} fill={logo.hex} /></svg>
                    {:else}<span class="initials">{initials(r.display)}</span>{/if}
                  </span>
                  <div><strong>{r.display}</strong><small>{r.version}</small></div>
                </div>
              {/each}
            {/if}
          </div>
        </div>
        {#if connected && runtimes.length === 0}
          <div class="empty-state">
            <div class="empty-icon">⌘</div>
            <h2>No runtimes detected.</h2>
            <p>The daemon found no known runtime binary on PATH. Install one and press Refresh.</p>
          </div>
        {:else if connected}
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Runtime</th><th>Version</th><th>Location</th><th>Installed</th><th>Action</th></tr></thead>
              <tbody>
                {#each runtimes as r (r.name)}
                  {@const pinned = pinnedByCount(projects, runtimeDefaults, r.name, r.version)}
                  <tr>
                    <td><strong>{r.display}</strong></td>
                    <td class="runtime-version"
                      >{r.version}
                      {#if isDefault(runtimeDefaults, r.name, r.version)}<span class="kind-tag">Default</span>{/if}</td
                    >
                    <td class="mono-cell">{r.path ?? r.binary}</td>
                    <td>
                      <span class="status-cell"><span class="dot green"></span>Installed</span>
                      {#if pinned > 0}<small class="pin-count"
                          >Pinned by {pinned} project{pinned === 1 ? '' : 's'}</small
                        >{/if}
                    </td>
                    <td>-</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
          <div class="note-panel info">Runtimes are detected by scanning PATH and ~/.cargo/bin.</div>
        {/if}
      {:else if active === 'Services'}
        {#if showServiceForm}
          <div class="forms-panel">
            <h4>Add a service</h4>
            <p>Names are 1-128 characters, a-z, 0-9 and '-'. Leave the command empty and postgres, mysql, redis, or mailpit fill in their command and port. Arguments with spaces need the CLI.</p>
            <div class="form-row">
              <span class="row-label">NAME</span>
              <input type="text" placeholder="Service name, for example redis" bind:value={serviceName} aria-label="Service name" />
            </div>
            <div class="form-row">
              <span class="row-label">COMMAND</span>
              <input type="text" placeholder="Command (empty for the catalog default)" bind:value={serviceCommand} aria-label="Command" />
            </div>
            <div class="form-row">
              <span class="row-label">ARGS</span>
              <input type="text" placeholder="Arguments, separated by spaces" bind:value={serviceArgs} aria-label="Arguments" />
            </div>
            <div class="form-row">
              <span class="row-label">PORT</span>
              <input type="text" inputmode="numeric" placeholder="Port (empty for the catalog default)" bind:value={servicePort} aria-label="Port" />
            </div>
            <div class="form-row">
              <span class="row-label">WORKDIR</span>
              <input type="text" placeholder="Working directory (optional)" bind:value={serviceWorkdir} aria-label="Working directory" />
              <button class="btn-small" onclick={doCreateService} disabled={busy === 'create-service' || !connected || !serviceName}>Create</button>
              <button class="btn-small" onclick={() => { showServiceForm = false; }}>Hide</button>
            </div>
          </div>
        {/if}
        {#if connected}
          <div class="section-head"><h3><span class="sec-num">01</span>Services</h3><span style="display: flex; align-items: center; gap: 12px;"><span class="sec-side">{services.length} SERVICE{services.length === 1 ? '' : 'S'}</span><button class="btn-small" onclick={addService}>+ Add service</button></span></div>
        {/if}
        {#if connected && services.length === 0}
          <div class="empty-state">
            <div class="empty-icon">◉</div>
            <h2>No services configured.</h2>
            <p>No managed services yet. Add one with the Add service button above, then start it here.</p>
          </div>
        {:else if connected}
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Service</th><th>Command</th><th>Status</th><th>Port</th><th>Serves</th><th>Action</th></tr></thead>
              <tbody>
                {#each services as s (s.name)}
                  <tr>
                    <td><strong>{s.name}</strong></td>
                    <td class="mono-cell">{s.command}</td>
                    <td>
                      <span class="status-cell">
                        <span class="dot" class:green={s.status === 'running'} class:gray={s.status !== 'running' && s.status !== 'failed'} class:red={s.status === 'failed'}></span>
                        {s.status === 'running' ? 'Running' : s.status === 'failed' ? 'Failed' : 'Stopped'}
                      </span>
                    </td>
                    <td>{s.port ?? '-'}</td>
                    <td>{serviceRoutes(s).map((r) => `${r.domain} :${r.port}`).join(', ') || '-'}</td>
                    <td>
                      <button
                        class="text-action"
                        onclick={() => doToggleService(s)}
                        aria-disabled={busy === `start-${s.name}` || busy === `stop-${s.name}`}
                      >{busy === `start-${s.name}` ? 'Starting…' : busy === `stop-${s.name}` ? 'Stopping…' : s.status === 'running' ? 'Stop' : 'Start'}</button>
                      <button class="text-action" onclick={() => loadLogs(s.name)}>Logs</button>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
          {#if logService}
            <div class="panel log-panel">
              <div class="panel-head"><h3>Logs: {logService}</h3><span class="panel-side">{logLoading ? 'LOADING…' : `${logLines.length} LINES`}</span></div>
              <div style="display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; align-items: center;">
                <button class="btn-small" onclick={() => logService && loadLogs(logService)}>Refresh</button>
                <button class="btn-small" aria-pressed={logFollow} onclick={toggleLogFollow}>{logFollow ? 'Stop follow' : 'Follow'}</button>
                {#if logFollow}
                  <button class="btn-small" aria-pressed={logPaused} onclick={() => (logPaused = !logPaused)}>{logPaused ? 'Resume' : 'Pause'}</button>
                {/if}
                <input class="input-small" type="search" placeholder="Filter lines" bind:value={logFilter} aria-label="Filter log lines" />
                <select class="input-small" bind:value={logInitialLines} aria-label="Initial log lines" onchange={() => logService && loadLogs(logService)}>
                  <option value={100}>100 lines</option>
                  <option value={500}>500 lines</option>
                  <option value={1000}>1000 lines</option>
                </select>
                <button class="btn-small" onclick={() => { logGen++; stopLogFollow(); logService = null; logLines = []; logLoading = false; }}>Hide</button>
              </div>
              {#if logResetNote}<p class="panel-sub">{logResetNote}</p>{/if}
              {#if logLoading && logLines.length === 0}
                <p class="panel-sub">Loading logs…</p>
              {:else if filteredLogLines.length === 0}
                <p class="panel-sub">{logLines.length === 0 ? 'No log output yet.' : 'No lines match the filter.'}</p>
              {:else}
                <pre class="log-body">{filteredLogLines.join('\n')}</pre>
              {/if}
            </div>
          {/if}
        {/if}
        <div class="section-head"><h3><span class="sec-num">02</span>DB Admin</h3><span style="display: flex; align-items: center; gap: 12px;"><button class="btn-small" onclick={() => void loadDbAdmin()} disabled={!connected}>Refresh</button></span></div>
        <div class="panel">
          <div class="panel-head"><h3>Adminer</h3><span class="panel-side">{dbAdminStatus ? (dbAdminStatus.running ? 'RUNNING' : dbAdminStatus.installed ? 'INSTALLED, STOPPED' : 'NOT INSTALLED') : 'UNKNOWN'}</span></div>
          {#if dbAdminStatus}
            <div class="kv-row"><span class="kv-key">URL</span><span class="kv-val mono">{dbAdminStatus.url}</span></div>
            <div class="kv-row"><span class="kv-key">Version</span><span class="kv-val mono">{dbAdminStatus.version}</span></div>
            <div class="kv-row"><span class="kv-key">Login user</span><span class="kv-val mono">{dbAdminStatus.user}</span></div>
            {#each dbAdminStatus.databases as d (d.name)}
              <div class="kv-row"><span class="kv-key">{d.name}</span><span class="kv-val">{d.running ? (d.user_ready ? 'login user ready' : 'running, login user pending') : 'stopped'} <button class="text-action" onclick={() => void openDbAdmin(d)} aria-disabled={busy === `db-admin-open-${d.name}`}>{busy === `db-admin-open-${d.name}` ? 'Opening…' : 'Open'}</button></span></div>
            {/each}
            {#if dbAdminStatus.databases.length === 0}
              <p class="panel-sub">No MySQL or PostgreSQL service installed yet. Install one first, then open it here.</p>
            {/if}
          {:else}
            <p class="panel-sub">DB Admin status unknown. Open the Services tab to load it.</p>
          {/if}
          <div style="margin-top: 16px; display: flex; gap: 8px; flex-wrap: wrap; align-items: center;">
            {#if dbAdminStatus?.running}
              <button class="btn-small" onclick={() => void doManaged('db-admin-stop', 'db_admin_stop', undefined, 'DB Admin stopped.', loadDbAdmin)} aria-disabled={busy === 'db-admin-stop'}>{busy === 'db-admin-stop' ? 'Stopping…' : 'Stop'}</button>
            {:else}
              <button class="btn-small" onclick={() => void doManaged('db-admin-start', 'db_admin_start', undefined, 'DB Admin started.', loadDbAdmin)} aria-disabled={busy === 'db-admin-start'}>{busy === 'db-admin-start' ? 'Starting…' : 'Start'}</button>
            {/if}
            {#if !dbAdminStatus?.installed}
              <button class="btn-small" onclick={() => void doManaged('db-admin-install', 'db_admin_install', undefined, 'DB Admin installed.', loadDbAdmin)} aria-disabled={busy === 'db-admin-install'}>{busy === 'db-admin-install' ? 'Installing…' : 'Install'}</button>
            {/if}
            <button class="btn-small" onclick={() => void doDbAdminUninstall()} aria-disabled={busy === 'db-admin-uninstall'}>{busy === 'db-admin-uninstall' ? 'Uninstalling…' : 'Uninstall'}</button>
            <label style="display: flex; gap: 6px; align-items: center; font-size: 12px;"><input type="checkbox" bind:checked={dbAdminDeleteData} /> Delete password on uninstall</label>
          </div>
          <p class="panel-sub" style="margin-top: 10px; margin-bottom: 0;">Adminer manages the managed MySQL and PostgreSQL databases in the browser. Open pre-fills the server and the herd_admin user. Paste the password from Reveal below. Root keeps its empty password for wired projects.</p>
          <div style="margin-top: 16px;">
            {#if dbAdminConfig}
              <div class="kv-row"><span class="kv-key">User</span><span class="kv-val mono">{dbAdminConfig.user}</span></div>
              <div class="kv-row"><span class="kv-key">Password</span><span class="kv-val mono">{dbAdminConfig.password}</span></div>
              <button class="btn-small" onclick={() => (dbAdminConfig = null)}>Hide</button>
            {:else}
              <p class="panel-sub">The generated password is hidden. Reveal loads it from the daemon.</p>
              <button class="btn-small" onclick={() => void doDbAdminReveal()} aria-disabled={busy === 'db-admin-config'}>{busy === 'db-admin-config' ? 'Loading…' : 'Reveal'}</button>
            {/if}
          </div>
        </div>
        <div class="section-head"><h3><span class="sec-num">03</span>MongoDB</h3><span style="display: flex; align-items: center; gap: 12px;"><button class="btn-small" onclick={() => void loadMongo()} disabled={!connected}>Refresh</button></span></div>
        <div class="panel">
          <div class="panel-head"><h3>MongoDB</h3><span class="panel-side">{mongoStatus ? (mongoStatus.running ? 'RUNNING' : mongoStatus.installed ? 'INSTALLED, STOPPED' : 'NOT INSTALLED') : 'UNKNOWN'}</span></div>
          {#if mongoStatus}
            <div class="kv-row"><span class="kv-key">URI</span><span class="kv-val mono">{mongoStatus.uri}</span></div>
            <div class="kv-row"><span class="kv-key">Version</span><span class="kv-val mono">{mongoStatus.version}</span></div>
            <div class="kv-row"><span class="kv-key">Auth</span><span class="kv-val">none, loopback only (127.0.0.1:{mongoStatus.port})</span></div>
          {:else}
            <p class="panel-sub">MongoDB status unknown. Open the Services tab to load it.</p>
          {/if}
          <div style="margin-top: 16px; display: flex; gap: 8px; flex-wrap: wrap; align-items: center;">
            {#if mongoStatus?.running}
              <button class="btn-small" onclick={() => void doManaged('mongo-stop', 'mongo_stop', undefined, 'MongoDB stopped.', loadMongo)} aria-disabled={busy === 'mongo-stop'}>{busy === 'mongo-stop' ? 'Stopping…' : 'Stop'}</button>
            {:else}
              <button class="btn-small" onclick={() => void doManaged('mongo-start', 'mongo_start', undefined, 'MongoDB started.', loadMongo)} aria-disabled={busy === 'mongo-start'}>{busy === 'mongo-start' ? 'Starting…' : 'Start'}</button>
            {/if}
            {#if !mongoStatus?.installed}
              <button class="btn-small" onclick={() => void doManaged('mongo-install', 'mongo_install', undefined, 'MongoDB installed.', loadMongo)} aria-disabled={busy === 'mongo-install'}>{busy === 'mongo-install' ? 'Installing…' : 'Install'}</button>
            {/if}
            <button class="btn-small" onclick={() => void doMongoUninstall()} aria-disabled={busy === 'mongo-uninstall'}>{busy === 'mongo-uninstall' ? 'Uninstalling…' : 'Uninstall'}</button>
            <label style="display: flex; gap: 6px; align-items: center; font-size: 12px;"><input type="checkbox" bind:checked={mongoDeleteData} /> Delete data on uninstall</label>
          </div>
          <p class="panel-sub" style="margin-top: 10px; margin-bottom: 0;">MongoDB Community runs locally for development. Install downloads the pinned archive (about 92 MB on Linux and macOS, about 925 MB on Windows). The license is SSPL, not OSI open source. The WiredTiger cache is capped at 0.25 GB.</p>
          <div class="forms-panel" style="margin-top: 16px;">
            <h4>Wire into a project</h4>
            <p>Write MONGODB_URI into a Laravel project's .env. Only that key is touched; DB_CONNECTION stays your choice and a backup is taken before the first change. The project still needs the laravel/mongodb package.</p>
            <div class="form-row">
              <span class="row-label">PATH</span>
              <input type="text" placeholder="Project path" bind:value={wirePath} aria-label="Project path to wire MongoDB settings into" />
              <button class="btn-small" onclick={() => void doMongoWireEnv()} disabled={busy === 'mongo-wire-env' || !connected || !wirePath}>{busy === 'mongo-wire-env' ? 'Wiring…' : 'Wire'}</button>
            </div>
            {#if wireResult}
              <p class="panel-sub">Wired {wireResult.keys.length} key(s) into {wireResult.path}. Backup: {wireResult.backup ?? 'none (no previous backup)'}.</p>
            {/if}
          </div>
        </div>
      {:else if active === 'Mail'}
        <div class="section-head"><h3><span class="sec-num">01</span>Mail</h3><span style="display: flex; align-items: center; gap: 12px;"><span class="sec-side">{connected ? `${mailTotal} MESSAGE${mailTotal === 1 ? '' : 'S'}` : ''}</span><button class="btn-small" onclick={() => void loadMail()} disabled={!connected || mailLoading}>{mailLoading ? 'Loading…' : 'Refresh'}</button></span></div>
        <div class="panel">
          <div class="panel-head"><h3>Mailpit</h3><span class="panel-side">{mailStatus ? (mailStatus.running ? 'RUNNING' : mailStatus.installed ? 'INSTALLED, STOPPED' : 'NOT INSTALLED') : 'UNKNOWN'}</span></div>
          {#if mailStatus}
            <div class="kv-row"><span class="kv-key">SMTP</span><span class="kv-val mono">127.0.0.1:{mailStatus.smtp_port}</span></div>
            <div class="kv-row"><span class="kv-key">Web UI</span><span class="kv-val mono">127.0.0.1:{mailStatus.ui_port}</span></div>
            <div class="kv-row"><span class="kv-key">Messages</span><span class="kv-val">{mailStatus.messages ?? '— (not running)'}</span></div>
          {:else}
            <p class="panel-sub">Mail status unknown. Open the Mail tab to load it.</p>
          {/if}
          <div style="margin-top: 16px; display: flex; gap: 8px; flex-wrap: wrap; align-items: center;">
            {#if mailStatus?.running}
              <button class="btn-small" onclick={() => void doMailStop()} aria-disabled={busy === 'mail-stop'}>{busy === 'mail-stop' ? 'Stopping…' : 'Stop'}</button>
            {:else}
              <button class="btn-small" onclick={() => void doMailStart()} aria-disabled={busy === 'mail-start'}>{busy === 'mail-start' ? 'Starting…' : 'Start'}</button>
            {/if}
            {#if !mailStatus?.installed}
              <button class="btn-small" onclick={() => void doMailInstall()} aria-disabled={busy === 'mail-install'}>{busy === 'mail-install' ? 'Installing…' : 'Install'}</button>
            {/if}
            <button class="btn-small" onclick={() => void doMailUninstall()} aria-disabled={busy === 'mail-uninstall'}>{busy === 'mail-uninstall' ? 'Uninstalling…' : 'Uninstall'}</button>
            <label style="display: flex; gap: 6px; align-items: center; font-size: 12px;"><input type="checkbox" bind:checked={mailDeleteData} /> Delete stored mail on uninstall</label>
            <button class="btn-small" onclick={() => void openMailBrowser()}>Open in browser</button>
          </div>
          <p class="panel-sub" style="margin-top: 10px; margin-bottom: 0;">Mailpit catches outgoing mail from local apps instead of sending it. "Open in browser" opens the Mailpit web UI (attachments download there).</p>
        </div>
        <div class="toolbar">
          <input class="search-input" type="text" placeholder="⌕  Search mail (or tag:app-name)..." bind:value={mailQuery} onkeydown={(e) => { if (e.key === 'Enter') void loadMail(); }} aria-label="Search mail" />
          <button class="btn-small" onclick={() => void loadMail()} disabled={!connected || mailLoading}>Search</button>
          {#if mailQuery}<button class="btn-small" onclick={() => { mailQuery = ''; void loadMail(); }}>Clear</button>{/if}
        </div>
        {#if connected && mailMessages.length === 0}
          <div class="empty-state">
            <div class="empty-icon">✉</div>
            <h2>No captured mail.</h2>
            <p>No messages yet. Start Mailpit, wire a project (below), and send mail from the app to see it here.</p>
          </div>
        {:else if connected}
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>From</th><th>To</th><th>Subject</th><th>Received</th><th>Attachments</th><th>Tag / user</th><th>Action</th></tr></thead>
              <tbody>
                {#each mailMessages as m (m.ID)}
                  <tr>
                    <td>{mailAddress(m.From)}</td>
                    <td>{mailAddresses(m.To)}</td>
                    <td><strong>{m.Subject ?? '(no subject)'}</strong></td>
                    <td>{formatMailTime(m.Created)}</td>
                    <td>{mailAttachmentCount(m)}</td>
                    <td>{(m.Tags ?? []).join(', ') || m.Username || '-'}</td>
                    <td>
                      <button class="text-action" onclick={() => void openMailDetail(m.ID)}>View</button>
                      <button class="text-action" onclick={() => void doMailDelete(m.ID)} aria-disabled={busy === 'mail-delete'}>Delete</button>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
          <div style="margin-top: 12px;">
            <button class="btn-small" onclick={() => void doMailDeleteAll()} aria-disabled={busy === 'mail-delete-all'}>{busy === 'mail-delete-all' ? 'Deleting…' : 'Delete all'}</button>
          </div>
        {/if}
        {#if mailSelected}
          <div class="panel">
            <div class="panel-head"><h3>{mailSelected.Subject ?? '(no subject)'}</h3><button class="btn-small" onclick={() => { mailSelected = null; }}>Close</button></div>
            <div class="kv-row"><span class="kv-key">From</span><span class="kv-val">{mailAddress(mailSelected.From)}</span></div>
            <div class="kv-row"><span class="kv-key">To</span><span class="kv-val">{mailAddresses(mailSelected.To)}</span></div>
            <div class="kv-row"><span class="kv-key">Received</span><span class="kv-val">{formatMailTime(mailSelected.Created)}</span></div>
            {#if mailSelected.Tags?.length}<div class="kv-row"><span class="kv-key">Tags</span><span class="kv-val">{mailSelected.Tags.join(', ')}</span></div>{/if}
            {#if mailSelected.Username}<div class="kv-row"><span class="kv-key">Username</span><span class="kv-val">{mailSelected.Username}</span></div>{/if}
            {#if mailAttachmentNames(mailSelected).length > 0}
              <div class="kv-row"><span class="kv-key">Attachments</span><span class="kv-val">{mailAttachmentNames(mailSelected).join(', ')}</span></div>
              <p class="panel-sub">Attachments download from the Mailpit web UI ("Open in browser" above). This tab lists file names only.</p>
            {/if}
            {#if mailDetailLoading}
              <p class="panel-sub">Loading message…</p>
            {:else if mailBody(mailSelected)}
              <pre class="log-body">{mailBody(mailSelected)}</pre>
            {:else}
              <p class="panel-sub">This message has no text body.</p>
            {/if}
            <div style="display: flex; gap: 8px; margin-top: 12px;">
              <button class="btn-small" onclick={() => void doMailDelete(mailSelected?.ID ?? '')} aria-disabled={busy === 'mail-delete'}>Delete</button>
            </div>
          </div>
        {/if}
        <div class="panel">
          <div class="panel-head"><h3>SMTP settings (.env)</h3></div>
          {#if mailConfig}
            <div class="kv-row"><span class="kv-key">Host</span><span class="kv-val mono">{mailConfig.host}</span></div>
            <div class="kv-row"><span class="kv-key">SMTP port</span><span class="kv-val mono">{mailConfig.smtp_port}</span></div>
            <div class="kv-row"><span class="kv-key">Web UI port</span><span class="kv-val mono">{mailConfig.ui_port}</span></div>
            <pre class="log-body">{mailConfig.env.join('\n')}</pre>
            <p class="panel-sub">Replace {'<app-name>'} with your app's APP_NAME, or use Wire below and it is filled in from the project.</p>
          {:else}
            <p class="panel-sub">SMTP settings unknown. Open the Mail tab to load them.</p>
          {/if}
          <div class="forms-panel" style="margin-top: 16px;">
            <h4>Wire into a project</h4>
            <p>Write the mail keys into a Laravel project's .env. Only the mail keys are touched; a backup is taken before the first change.</p>
            <div class="form-row">
              <span class="row-label">PATH</span>
              <input type="text" placeholder="Project path" bind:value={wirePath} aria-label="Project path to wire mail settings into" />
            </div>
            <div class="form-row">
              <span class="row-label">USERNAME</span>
              <input type="text" placeholder="SMTP username (empty for APP_NAME)" bind:value={wireUsername} aria-label="SMTP username, empty for the project's APP_NAME" />
              <button class="btn-small" onclick={() => void doMailWireEnv()} disabled={busy === 'mail-wire-env' || !connected || !wirePath}>{busy === 'mail-wire-env' ? 'Wiring…' : 'Wire'}</button>
            </div>
            {#if wireResult}
              <p class="panel-sub">Wired {wireResult.keys.length} key(s) into {wireResult.path}. Backup: {wireResult.backup ?? 'none (no previous backup)'}.</p>
            {/if}
          </div>
        </div>
      {:else if active === 'Search'}
        <div class="section-head"><h3><span class="sec-num">01</span>Search</h3><span style="display: flex; align-items: center; gap: 12px;"><button class="btn-small" onclick={() => void loadSearch()} disabled={!connected}>Refresh</button></span></div>
        <div class="panel">
          <div class="panel-head"><h3>Meilisearch</h3><span class="panel-side">{searchStatus ? (searchStatus.running ? 'RUNNING' : searchStatus.installed ? 'INSTALLED, STOPPED' : 'NOT INSTALLED') : 'UNKNOWN'}</span></div>
          {#if searchStatus}
            <div class="kv-row"><span class="kv-key">Host</span><span class="kv-val mono">{searchStatus.host}</span></div>
            <div class="kv-row"><span class="kv-key">Version</span><span class="kv-val mono">{searchStatus.version}</span></div>
          {:else}
            <p class="panel-sub">Search status unknown. Open the Search tab to load it.</p>
          {/if}
          <div style="margin-top: 16px; display: flex; gap: 8px; flex-wrap: wrap; align-items: center;">
            {#if searchStatus?.running}
              <button class="btn-small" onclick={() => void doManaged('search-stop', 'search_stop', undefined, 'Meilisearch stopped.', loadSearch)} aria-disabled={busy === 'search-stop'}>{busy === 'search-stop' ? 'Stopping…' : 'Stop'}</button>
            {:else}
              <button class="btn-small" onclick={() => void doManaged('search-start', 'search_start', undefined, 'Meilisearch started.', loadSearch)} aria-disabled={busy === 'search-start'}>{busy === 'search-start' ? 'Starting…' : 'Start'}</button>
            {/if}
            {#if !searchStatus?.installed}
              <button class="btn-small" onclick={() => void doManaged('search-install', 'search_install', undefined, 'Meilisearch installed.', loadSearch)} aria-disabled={busy === 'search-install'}>{busy === 'search-install' ? 'Installing…' : 'Install'}</button>
            {/if}
            <button class="btn-small" onclick={() => void doSearchUninstall()} aria-disabled={busy === 'search-uninstall'}>{busy === 'search-uninstall' ? 'Uninstalling…' : 'Uninstall'}</button>
            <label style="display: flex; gap: 6px; align-items: center; font-size: 12px;"><input type="checkbox" bind:checked={searchDeleteData} /> Delete indexes on uninstall</label>
          </div>
          <p class="panel-sub" style="margin-top: 10px; margin-bottom: 0;">Meilisearch indexes local app data for fast full-text search. Laravel Scout reads the settings below.</p>
        </div>
        <div class="panel">
          <div class="panel-head"><h3>Scout settings (.env)</h3></div>
          {#if searchConfig}
            <pre class="log-body">{searchConfig.env.join('\n')}</pre>
            <button class="btn-small" onclick={() => (searchConfig = null)}>Hide</button>
          {:else}
            <p class="panel-sub">The master key is hidden. Reveal loads it from the daemon.</p>
            <button class="btn-small" onclick={() => void doSearchReveal()} aria-disabled={busy === 'search-config'}>{busy === 'search-config' ? 'Loading…' : 'Reveal'}</button>
          {/if}
          <div class="forms-panel" style="margin-top: 16px;">
            <h4>Wire into a project</h4>
            <p>Write the Meilisearch keys into a Laravel project's .env. Only those keys are touched; a backup is taken before the first change.</p>
            <div class="form-row">
              <span class="row-label">PATH</span>
              <input type="text" placeholder="Project path" bind:value={wirePath} aria-label="Project path to wire search settings into" />
              <button class="btn-small" onclick={() => void doSearchWireEnv()} disabled={busy === 'search-wire-env' || !connected || !wirePath}>{busy === 'search-wire-env' ? 'Wiring…' : 'Wire'}</button>
            </div>
            {#if wireResult}
              <p class="panel-sub">Wired {wireResult.keys.length} key(s) into {wireResult.path}. Backup: {wireResult.backup ?? 'none (no previous backup)'}.</p>
            {/if}
          </div>
        </div>
      {:else if active === 'Storage'}
        <div class="section-head"><h3><span class="sec-num">01</span>Storage</h3><span style="display: flex; align-items: center; gap: 12px;"><button class="btn-small" onclick={() => void loadStorage()} disabled={!connected}>Refresh</button></span></div>
        <div class="panel">
          <div class="panel-head"><h3>MinIO</h3><span class="panel-side">{storageStatus ? (storageStatus.running ? 'RUNNING' : storageStatus.installed ? 'INSTALLED, STOPPED' : 'NOT INSTALLED') : 'UNKNOWN'}</span></div>
          {#if storageStatus}
            <div class="kv-row"><span class="kv-key">Endpoint</span><span class="kv-val mono">{storageStatus.endpoint}</span></div>
            <div class="kv-row"><span class="kv-key">Console</span><span class="kv-val mono">{storageStatus.console}</span></div>
            <div class="kv-row"><span class="kv-key">Engine</span><span class="kv-val">{storageStatus.engine} {storageStatus.version}</span></div>
          {:else}
            <p class="panel-sub">Storage status unknown. Open the Storage tab to load it.</p>
          {/if}
          <div style="margin-top: 16px; display: flex; gap: 8px; flex-wrap: wrap; align-items: center;">
            {#if storageStatus?.running}
              <button class="btn-small" onclick={() => void doManaged('storage-stop', 'storage_stop', undefined, 'MinIO storage stopped.', loadStorage)} aria-disabled={busy === 'storage-stop'}>{busy === 'storage-stop' ? 'Stopping…' : 'Stop'}</button>
            {:else}
              <button class="btn-small" onclick={() => void doManaged('storage-start', 'storage_start', undefined, 'MinIO storage started.', loadStorage)} aria-disabled={busy === 'storage-start'}>{busy === 'storage-start' ? 'Starting…' : 'Start'}</button>
            {/if}
            {#if !storageStatus?.installed}
              <button class="btn-small" onclick={() => void doManaged('storage-install', 'storage_install', undefined, 'MinIO storage installed.', loadStorage)} aria-disabled={busy === 'storage-install'}>{busy === 'storage-install' ? 'Installing…' : 'Install'}</button>
            {/if}
            <button class="btn-small" onclick={() => void doStorageUninstall()} aria-disabled={busy === 'storage-uninstall'}>{busy === 'storage-uninstall' ? 'Uninstalling…' : 'Uninstall'}</button>
            <label style="display: flex; gap: 6px; align-items: center; font-size: 12px;"><input type="checkbox" bind:checked={storageDeleteData} /> Delete objects on uninstall</label>
            <button class="btn-small" onclick={() => void openStorageConsole()}>Open console</button>
          </div>
          <p class="panel-sub" style="margin-top: 10px; margin-bottom: 0;">S3-compatible object storage for local apps. Upstream MinIO ended community builds, so Herd runs Silo, the maintained community fork with the same API and data format.</p>
        </div>
        <div class="panel">
          <div class="panel-head"><h3>S3 disk settings (.env)</h3></div>
          {#if storageConfig}
            <pre class="log-body">{storageConfig.env.join('\n')}</pre>
            <button class="btn-small" onclick={() => (storageConfig = null)}>Hide</button>
          {:else}
            <p class="panel-sub">Root credentials are hidden. Reveal loads them from the daemon.</p>
            <button class="btn-small" onclick={() => void doStorageReveal()} aria-disabled={busy === 'storage-config'}>{busy === 'storage-config' ? 'Loading…' : 'Reveal'}</button>
          {/if}
          <div class="forms-panel" style="margin-top: 16px;">
            <h4>Wire into a project</h4>
            <p>Write the AWS keys into a Laravel project's .env. Only those keys are touched; a backup is taken before the first change. Create the bucket in the console first.</p>
            <div class="form-row">
              <span class="row-label">PATH</span>
              <input type="text" placeholder="Project path" bind:value={wirePath} aria-label="Project path to wire storage settings into" />
              <button class="btn-small" onclick={() => void doStorageWireEnv()} disabled={busy === 'storage-wire-env' || !connected || !wirePath}>{busy === 'storage-wire-env' ? 'Wiring…' : 'Wire'}</button>
            </div>
            {#if wireResult}
              <p class="panel-sub">Wired {wireResult.keys.length} key(s) into {wireResult.path}. Backup: {wireResult.backup ?? 'none (no previous backup)'}.</p>
            {/if}
          </div>
        </div>
      {:else if active === 'Share'}
        <div class="section-head"><h3><span class="sec-num">01</span>Share</h3><span style="display: flex; align-items: center; gap: 12px;"><span class="sec-side">{connected ? `${shareShares.length} SHARING` : ''}</span><button class="btn-small" onclick={() => void loadShare()} disabled={!connected || shareLoading}>{shareLoading ? 'Loading…' : 'Refresh'}</button></span></div>
        <div class="panel">
          <div class="panel-head"><h3>Tunnel provider</h3><span class="panel-side">{shareStatus ? (shareProvider === 'expose' ? (shareStatus.expose.installed ? `EXPOSE ${shareStatus.expose.version ?? ''}` : 'EXPOSE NOT INSTALLED') : (shareStatus.cloudflared.installed ? `CLOUDFLARED ${shareStatus.cloudflared.version ?? ''}` : 'CLOUDFLARED NOT INSTALLED')) : 'UNKNOWN'}</span></div>
          <div class="kv-row">
            <span class="kv-key">Provider</span>
            <span style="display: flex; gap: 8px;">
              <button class="seg" class:active={shareProvider === 'cloudflared'} aria-pressed={shareProvider === 'cloudflared'} onclick={() => (shareProvider = 'cloudflared')}>Cloudflare</button>
              <button class="seg" class:active={shareProvider === 'expose'} aria-pressed={shareProvider === 'expose'} onclick={() => (shareProvider = 'expose')}>Expose</button>
            </span>
          </div>
          {#if shareStatus}
            <div class="kv-row"><span class="kv-key">Cloudflare</span><span class="kv-val mono">{shareStatus.cloudflared.installed ? `installed${shareStatus.cloudflared.version ? ` ${shareStatus.cloudflared.version}` : ''}` : 'not installed'}</span></div>
            <div class="kv-row"><span class="kv-key">Expose</span><span class="kv-val mono">{shareStatus.expose.installed ? `installed${shareStatus.expose.version ? ` ${shareStatus.expose.version}` : ''}` : 'not installed'} · token {shareStatus.expose.token_set ? 'saved' : 'not set'}</span></div>
          {:else}
            <p class="panel-sub">Share status unknown. Open the Share tab to load it.</p>
          {/if}
          {#if shareProvider === 'cloudflared'}
            <p class="panel-sub" style="margin-top: 10px; margin-bottom: 0;">A shared site gets a public trycloudflare.com URL. Anyone with the URL can access the site, and the URL changes every time the tunnel starts. Shares stop when the daemon quits. The first start downloads the pinned cloudflared binary (about 40 MB).</p>
            <div class="forms-panel" style="margin-top: 16px;">
              <h4>Access control (optional)</h4>
              <p>Comma-separated email addresses or wildcard domains allowed to access a tunnel (Cloudflare sends them a one-time PIN). Empty means anyone with the URL can enter.</p>
              <div class="form-row">
                <span class="row-label">ALLOWED MAIL</span>
                <input type="text" placeholder="arya@example.test, *@example.com" bind:value={shareAllowedMail} aria-label="Email addresses allowed to access a shared site, comma-separated" />
              </div>
            </div>
          {:else}
            <p class="panel-sub" style="margin-top: 10px; margin-bottom: 0;">Expose shares a site on a public HTTPS URL through your expose.dev account. The free Hobby plan gives a random subdomain and time-limited connections. A fixed subdomain and basic auth need a Pro plan. Shares stop when the daemon quits. The first start downloads the pinned Expose client.</p>
            <div class="forms-panel" style="margin-top: 16px;">
              <h4>Expose token</h4>
              {#if shareStatus?.expose.token_set && !shareTokenEditing}
                <p>Token saved. It is stored by the daemon and never shown here.</p>
                <div class="form-row">
                  <button class="btn-small" onclick={() => (shareTokenEditing = true)} disabled={!connected}>Change token</button>
                  <button class="btn-small" onclick={() => void doShareRemoveToken()} disabled={!connected || busy === 'share-token-remove'}>{busy === 'share-token-remove' ? 'Removing…' : 'Remove token'}</button>
                </div>
              {:else}
                <p>Paste the token from your expose.dev account. It is stored by the daemon and never shown here.</p>
                <div class="form-row">
                  <span class="row-label" style="flex-basis: 96px;">TOKEN</span>
                  <input type="password" placeholder="Expose token" bind:value={shareTokenInput} aria-label="Expose account token" autocomplete="off" />
                  <button class="btn-small" onclick={() => void doShareSetToken()} disabled={!connected || busy === 'share-token-save' || shareTokenInput.trim() === ''}>{busy === 'share-token-save' ? 'Saving…' : 'Save token'}</button>
                  {#if shareTokenEditing}
                    <button class="btn-small" onclick={() => { shareTokenEditing = false; shareTokenInput = ''; }}>Cancel</button>
                  {/if}
                </div>
              {/if}
            </div>
            <div class="forms-panel" style="margin-top: 16px;">
              <h4>Expose options (optional)</h4>
              <p>Subdomain and basic auth need a Pro plan. Leave empty on Hobby: the subdomain is random and anyone with the URL can enter. Server picks an Expose region, for example eu-1.</p>
              <div class="form-row">
                <span class="row-label" style="flex-basis: 96px;">SUBDOMAIN</span>
                <input type="text" placeholder="my-site (Pro)" bind:value={shareSubdomain} aria-label="Expose subdomain, Pro plan" />
              </div>
              <div class="form-row">
                <span class="row-label" style="flex-basis: 96px;">SERVER</span>
                <input type="text" placeholder="eu-1" bind:value={shareServer} aria-label="Expose server region" />
              </div>
              <div class="form-row">
                <span class="row-label" style="flex-basis: 96px;">BASIC AUTH</span>
                <input type="password" placeholder="user:pass (Pro)" bind:value={shareBasicAuth} aria-label="Expose basic auth user and password, Pro plan" autocomplete="off" />
              </div>
            </div>
          {/if}
        </div>
        {#if connected && domains.length === 0}
          <div class="empty-state">
            <div class="empty-icon">◎</div>
            <h2>No domains configured.</h2>
            <p>Park a project or link a domain first, then share it from here.</p>
          </div>
        {:else if connected}
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Site</th><th>Project</th><th>Secured</th><th>Public URL</th><th>Action</th></tr></thead>
              <tbody>
                {#each domains as d (`${d.domain} ${d.project}`)}
                  <tr>
                    <td><strong>{d.domain}</strong></td>
                    <td>{d.project}</td>
                    <td>{d.secured ? 'Yes' : 'No'}</td>
                    <td>
                      {#if shareRecordFor(d.domain)}
                        <span class="mono">{shareRecordFor(d.domain)?.url}</span>
                        <span class="mono" style="display: block; font-size: 11px; opacity: 0.7;">via {shareRecordFor(d.domain)?.provider}</span>
                      {:else}
                        —
                      {/if}
                    </td>
                    <td>
                      {#if shareUrlFor(d.domain)}
                        <button class="text-action" onclick={() => { const u = shareUrlFor(d.domain); if (u) void copyShareUrl(u); }}>Copy URL</button>
                        <button class="text-action" onclick={() => { const u = shareUrlFor(d.domain); if (u) void openShareUrl(u); }}>Open</button>
                        <button class="text-action" onclick={() => void doShareStop(d.domain)} aria-disabled={busy === `share-stop-${d.domain}`}>{busy === `share-stop-${d.domain}` ? 'Stopping…' : 'Stop'}</button>
                      {:else}
                        <button class="text-action" onclick={() => void doShareStart(d.domain)} aria-disabled={busy === `share-start-${d.domain}`}>{busy === `share-start-${d.domain}` ? 'Starting…' : 'Start'}</button>
                      {/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      {:else if active === 'Dumps'}
        <div class="section-head"><h3><span class="sec-num">01</span>Dumps</h3><span style="display: flex; align-items: center; gap: 12px;"><span class="sec-side">{connected ? `${dumpsTotal} DUMP${dumpsTotal === 1 ? '' : 'S'}` : ''}</span><button class="btn-small" onclick={() => void loadDumps()} disabled={!connected || dumpsLoading}>{dumpsLoading ? 'Loading…' : 'Refresh'}</button></span></div>
        <div class="panel">
          <div class="panel-head"><h3>Dump server</h3><span class="panel-side">{dumpsStatus ? (dumpsStatus.server_running ? `RUNNING 127.0.0.1:${dumpsStatus.port}` : 'NOT RUNNING') : 'UNKNOWN'}</span></div>
          {#if dumpsStatus}
            <div class="kv-row"><span class="kv-key">Server</span><span class="kv-val mono">127.0.0.1:{dumpsStatus.port}</span></div>
            <div class="kv-row"><span class="kv-key">Capturing</span><span class="kv-val">{dumpsStatus.sites_capturing.length > 0 ? dumpsStatus.sites_capturing.join(', ') : '— (no site)'}</span></div>
            {#if dumpsStatus.server_error}<div class="kv-row"><span class="kv-key">Error</span><span class="kv-val">{dumpsStatus.server_error}</span></div>{/if}
          {:else}
            <p class="panel-sub">Dump status unknown. Open the Dumps tab to load it.</p>
          {/if}
          <p class="panel-sub" style="margin-top: 10px; margin-bottom: 0;">Capture makes a site's dump() calls land here instead of printing to the page. The dump server listens on 127.0.0.1:9912. Entries clear when a new request dumps, unless Keep entries is on. dd() sends the dump, then the request dies, so the page shows nothing.</p>
        </div>
        {#if connected && domains.length === 0}
          <div class="empty-state">
            <div class="empty-icon">◎</div>
            <h2>No domains configured.</h2>
            <p>Park a project or link a domain first, then capture its dumps from here.</p>
          </div>
        {:else if connected}
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Site</th><th>Project</th><th>Capturing</th><th>Action</th></tr></thead>
              <tbody>
                {#each domains as d (`${d.domain} ${d.project}`)}
                  <tr>
                    <td><strong>{d.domain}</strong></td>
                    <td>{d.project}</td>
                    <td>{dumpsStatus?.sites_capturing.includes(d.domain) ? 'Yes' : 'No'}</td>
                    <td>
                      {#if dumpsStatus?.sites_capturing.includes(d.domain)}
                        <button class="text-action" onclick={() => void doDumpsCapture(d.domain, false)} aria-disabled={busy === `dumps-capture-${d.domain}`}>{busy === `dumps-capture-${d.domain}` ? 'Stopping…' : 'Stop'}</button>
                      {:else}
                        <button class="text-action" onclick={() => void doDumpsCapture(d.domain, true)} aria-disabled={busy === `dumps-capture-${d.domain}`}>{busy === `dumps-capture-${d.domain}` ? 'Starting…' : 'Capture'}</button>
                      {/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
        <div class="toolbar">
          <select bind:value={dumpsSite} onchange={() => void loadDumps()} aria-label="Filter dumps by site">
            <option value="">All sites</option>
            {#each domains as d (d.domain)}<option value={d.domain}>{d.domain}</option>{/each}
            <option value="unknown">unknown</option>
          </select>
          <input class="search-input" type="text" placeholder="⌕  Search dumps..." bind:value={dumpsSearch} onkeydown={(e) => { if (e.key === 'Enter') void loadDumps(); }} aria-label="Search dumps" />
          <button class="btn-small" onclick={() => void loadDumps()} disabled={!connected || dumpsLoading}>Search</button>
          <label style="display: flex; gap: 6px; align-items: center; font-size: 12px;"><input type="checkbox" checked={dumpsKeep} onchange={(e) => void doDumpsKeep(e.currentTarget.checked)} /> Keep entries</label>
          <button class="btn-small" onclick={() => void doDumpsClear()} disabled={!connected || dumpsTotal === 0} aria-disabled={busy === 'dumps-clear'}>{busy === 'dumps-clear' ? 'Clearing…' : 'Clear'}</button>
        </div>
        {#if connected && dumpsEntries.length === 0}
          <div class="empty-state">
            <div class="empty-icon">≣</div>
            <h2>No captured dumps.</h2>
            <p>Turn capture on for a site above, then call dump() in the app to see it here.</p>
          </div>
        {:else if connected}
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Site</th><th>File</th><th>Line</th><th>Dump</th><th>Time</th><th>Action</th></tr></thead>
              <tbody>
                {#each dumpsEntries as e (e.id)}
                  <tr>
                    <td><strong>{e.site}</strong></td>
                    <td class="mono">{e.file}</td>
                    <td>{e.line}</td>
                    <td><span class="mono">{e.text.length > 80 ? `${e.text.slice(0, 80)}…` : e.text}</span></td>
                    <td>{formatDumpTime(e.timestamp)}</td>
                    <td><button class="text-action" onclick={() => { dumpsSelected = e; }}>View</button></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
        {#if dumpsSelected}
          <div class="panel">
            <div class="panel-head"><h3>{dumpsSelected.file}:{dumpsSelected.line}</h3><button class="btn-small" onclick={() => { dumpsSelected = null; }}>Close</button></div>
            <div class="kv-row"><span class="kv-key">Site</span><span class="kv-val">{dumpsSelected.site}</span></div>
            <div class="kv-row"><span class="kv-key">Kind</span><span class="kv-val">{dumpsSelected.kind}</span></div>
            <div class="kv-row"><span class="kv-key">Time</span><span class="kv-val">{formatDumpTime(dumpsSelected.timestamp)}</span></div>
            <pre class="log-body">{dumpsSelected.text}</pre>
          </div>
        {/if}
      {:else if active === 'Domains'}
        <div class="section-head"><h3><span class="sec-num">01</span>Local domains</h3></div>
        {#if connected && domains.length === 0}
          <div class="empty-state">
            <div class="empty-icon">◎</div>
            <h2>No domains configured.</h2>
            <p>Link a project to a domain from the Projects page to see it here.</p>
          </div>
        {:else if connected}
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Domain</th><th>Project</th><th>SSL</th><th>DNS</th><th>Serving</th><th>Expires</th><th>Action</th></tr></thead>
              <tbody>
                {#each domains as d (`${d.domain} ${d.project}`)}
                  <tr>
                    <td data-domain-cell={d.domain} tabindex="-1"><strong>{d.domain}</strong></td>
                    <td class="mono-cell">{d.project}</td>
                    <td>
                      {#if d.secured}<span class="status-cell"><span class="dot green"></span>Secured</span>
                      {:else}<span class="status-cell"><span class="dot amber"></span>Not secured</span>{/if}
                    </td>
                    <td>
                      <span class="status-cell">
                        <span class="dot" class:green={dnsDot(d) === 'green'} class:amber={dnsDot(d) === 'amber'} class:gray={dnsDot(d) === 'gray'}></span>
                        {dnsTextFor(d)}
                      </span>
                    </td>
                    <td>
                      <span class="status-cell">
                        <span class="dot" class:green={proxyDot(d) === 'green'} class:amber={proxyDot(d) === 'amber'} class:gray={proxyDot(d) === 'gray'}></span>
                        {proxyTextFor(d)}
                      </span>
                    </td>
                    <td>{formatExpiry(d.expires_at)}</td>
                    <td>
                      {#if !d.secured}<button
                        class="text-action"
                        onclick={() => doSecure(d)}
                        aria-disabled={busy === `secure-${d.domain}`}
                      >{busy === `secure-${d.domain}` ? 'Securing…' : 'Secure'}</button>{/if}
                      <button class="text-action" onclick={() => doOpen(d)}>Open</button>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
        <div class="panel">
          <div class="panel-head"><h3>How local HTTPS works</h3></div>
          <div class="env-row"><span class="env-num">1</span><strong>Link a project</strong><small>Map a folder to a name like app.test.</small></div>
          <div class="env-row"><span class="env-num">2</span><strong>Secure the domain</strong><small>Click Secure next to the domain, or run herd domains secure name.test in a terminal, to create a local certificate.</small></div>
          <div class="env-row"><span class="env-num">3</span><strong>Open https://name.test</strong><small>Install the resolver and start the TLS proxy first (herd dns install, herd proxy start), then trust the local CA once with herd trust install. Browsers using the system trust store then open it without a warning; Firefox keeps its own store and may still warn.</small></div>
        </div>
        <div class="note-panel info" style="margin-top: 16px;">Certificates are created locally with the daemon's own CA (OpenSSL). No data leaves this machine.</div>
      {:else if active === 'Containers'}
        <div class="note-panel info">No container runtime is connected yet. Connect Docker or Podman to list containers running on this machine.</div>
        <div class="empty-state">
          <div class="empty-illustration">
            <div class="stack-bars">
              <div class="stack-bar"><i></i><b></b></div>
              <div class="stack-bar"><i></i><b></b></div>
              <div class="stack-bar"><i></i><b></b></div>
            </div>
          </div>
          <h2>No containers yet</h2>
          <p>Docker or Podman is not connected yet, so no containers are listed here. Connect a container runtime to see and manage local containers.</p>
          <button class="btn-primary" disabled title="Container runtimes are not connected yet.">Connect a runtime</button>
        </div>
      {:else if active === 'Plugins'}
        <div class="note-panel info">Plugins are third-party extensions. Only install plugins from sources you trust.</div>
        <div class="empty-state">
          <div class="empty-illustration">
            <div class="tile-grid">
              <span class="tile">✦</span><span class="tile">▣</span>
              <span class="tile">▤</span><span class="tile dashed"></span>
            </div>
          </div>
          <h2>No plugins installed</h2>
          <p>No plugins are installed yet. Plugins extend Herd with new runtimes, services, and commands.</p>
          <button class="btn-primary" disabled title="The plugin registry is not available yet.">Browse plugins</button>
        </div>
      {:else if active === 'Settings'}
        <div class="settings-grid">
          <div class="settings-nav">
            {#each settingsNav as section}
              <button class:active={settingsSection === section} onclick={() => { settingsSection = section; }}>{section}</button>
            {/each}
          </div>
          <div class="settings-cards">
            {#if settingsSection === 'General'}
              <div class="panel">
                <div class="panel-head"><h3>General</h3></div>
                <div class="kv-row"><span class="kv-key">Version</span><span class="kv-val">v0.1.0</span></div>
                <div class="kv-row"><span class="kv-key">Protocol</span><span class="kv-val">{connected ? `JSON-RPC 2.0 · version ${daemonProtocol}` : 'Not connected'}</span></div>
                <div class="kv-row"><span class="kv-key">Machine</span><span class="kv-val">Local machine · 127.0.0.1:47831</span></div>
              </div>
            {:else if settingsSection === 'Daemon'}
              <div class="panel">
                <div class="panel-head"><h3>Daemon</h3></div>
                <div class="kv-row"><span class="kv-key">Status</span><span class="kv-val">{connected ? 'Connected' : 'Not connected'}</span></div>
                <div class="kv-row"><span class="kv-key">Address</span><span class="kv-val mono">127.0.0.1:47831</span></div>
                <div class="kv-row"><span class="kv-key">Token</span><span class="kv-val mono">daemon.token</span></div>
                {#if !connected}
                  <div style="margin-top: 16px;"><button class="btn-primary" onclick={startDaemon} disabled={starting}>{starting ? 'Starting...' : 'Start daemon'}</button></div>
                {/if}
              </div>
              <div class="panel">
                <div class="panel-head"><h3>Appearance</h3></div>
                <div class="kv-row">
                  <span class="kv-key">Theme</span>
                  <span style="display: flex; gap: 8px;">
                    {#each ['Light', 'Dark', 'System'] as choice}
                      <button
                        class="seg"
                        class:active={theme === choice.toLowerCase()}
                        onclick={() => setThemeChoice(choice.toLowerCase() as ThemeChoice)}
                      >{choice}</button>
                    {/each}
                  </span>
                </div>
                <p class="panel-sub" style="margin-top: 10px; margin-bottom: 0;">System follows the OS theme. The choice is stored in this app only.</p>
              </div>
            {:else if settingsSection === 'DNS & Proxy'}
              <div class="panel">
                <div class="panel-head"><h3>DNS</h3></div>
                {#if !dnsStatus}
                  <p class="panel-sub">DNS status unknown. Refresh the lists to load it.</p>
                {:else if dnsStatus.running}
                  <div class="kv-row"><span class="kv-key">Status</span><span class="kv-val">Running on :{dnsStatus.port}</span></div>
                  <div class="kv-row"><span class="kv-key">Upstream</span><span class="kv-val mono">{dnsStatus.upstream ?? '-'}:{dnsStatus.upstream_port ?? '-'}</span></div>
                  <div class="kv-row"><span class="kv-key">Answered</span><span class="kv-val">{dnsStatus.domains} domain{dnsStatus.domains === 1 ? '' : 's'}</span></div>
                {:else}
                  <div class="kv-row"><span class="kv-key">Status</span><span class="kv-val">Not running</span></div>
                  <div class="kv-row"><span class="kv-key">Answered</span><span class="kv-val">{dnsStatus.domains} domain{dnsStatus.domains === 1 ? '' : 's'} linked</span></div>
                {/if}
                <div style="margin-top: 16px; display: flex; gap: 8px; flex-wrap: wrap;">
                  {#if dnsStatus?.running}
                    <button class="btn-small" onclick={doDnsStop} aria-disabled={busy === 'dns-stop'}>{busy === 'dns-stop' ? 'Stopping…' : 'Stop DNS'}</button>
                  {:else}
                    <button class="btn-small" onclick={doDnsStart} aria-disabled={busy === 'dns-start'}>{busy === 'dns-start' ? 'Starting…' : 'Start DNS'}</button>
                  {/if}
                  <button class="btn-small" onclick={doDnsInstall} aria-disabled={busy === 'dns-install'}>{busy === 'dns-install' ? 'Installing…' : 'Install resolver'}</button>
                  <button class="btn-small" onclick={doDnsUninstall} aria-disabled={busy === 'dns-uninstall'}>{busy === 'dns-uninstall' ? 'Uninstalling…' : 'Uninstall resolver'}</button>
                </div>
                <p class="panel-sub" style="margin-top: 10px; margin-bottom: 0;">Install resolver registers .test with the OS resolver. It needs privilege: when the daemon cannot do it itself, its error names the exact command to run.</p>
              </div>
              <div class="panel">
                <div class="panel-head"><h3>Proxy</h3></div>
                {#if !proxyStatus}
                  <p class="panel-sub">Proxy status unknown. Refresh the lists to load it.</p>
                {:else if proxyStatus.running}
                  <div class="kv-row"><span class="kv-key">Status</span><span class="kv-val">Running on :{proxyStatus.port}</span></div>
                  <div class="kv-row"><span class="kv-key">TLS</span><span class="kv-val">{proxyStatus.tls_port == null ? 'Disabled' : `On :${proxyStatus.tls_port}`}</span></div>
                {:else}
                  <div class="kv-row"><span class="kv-key">Status</span><span class="kv-val">Not running</span></div>
                {/if}
                <div style="margin-top: 16px; display: flex; gap: 8px; flex-wrap: wrap;">
                  {#if proxyStatus?.running}
                    <button class="btn-small" onclick={doProxyStop} aria-disabled={busy === 'proxy-stop'}>{busy === 'proxy-stop' ? 'Stopping…' : 'Stop proxy'}</button>
                  {:else}
                    <button class="btn-small" onclick={doProxyStart} aria-disabled={busy === 'proxy-start'}>{busy === 'proxy-start' ? 'Starting…' : 'Start proxy'}</button>
                  {/if}
                </div>
                <p class="panel-sub" style="margin-top: 10px; margin-bottom: 0;">Start uses the daemon defaults (port 80, TLS 443). Ports below 1024 need privilege.</p>
              </div>
              <div class="panel">
                <div class="panel-head"><h3>Doctor</h3><button class="btn-small" onclick={doDoctor} aria-disabled={doctorLoading}>{doctorLoading ? 'Checking…' : 'Run doctor'}</button></div>
                {#if doctorError}
                  <p class="panel-sub">Doctor failed: {doctorError}</p>
                {:else if doctor}
                  <div class="kv-row"><span class="kv-key">DNS direct</span><span class="kv-val">{doctor.dns.direct_answer}</span></div>
                  <p class="panel-sub">{doctor.dns.direct_detail}</p>
                  <div class="kv-row"><span class="kv-key">Registered</span><span class="kv-val">{doctor.dns.resolver_registered}</span></div>
                  <p class="panel-sub">{doctor.dns.registration_detail}</p>
                  <div class="kv-row"><span class="kv-key">System resolves</span><span class="kv-val">{doctor.dns.system_resolves}</span></div>
                  <p class="panel-sub">{doctor.dns.system_detail}</p>
                  <div class="kv-row"><span class="kv-key">Proxy</span><span class="kv-val">{doctor.proxy.running ? `Running on :${doctor.proxy.port}` : 'Not running'}</span></div>
                  <div class="kv-row"><span class="kv-key">CA trusted</span><span class="kv-val">{doctor.ca.trusted}</span></div>
                  <p class="panel-sub">{doctor.ca.detail}</p>
                {:else}
                  <p class="panel-sub">Run doctor to check the DNS, proxy, and CA layers. Each check reports what it actually found.</p>
                {/if}
              </div>
              <div class="panel">
                <div class="panel-head"><h3>Trust</h3></div>
                {#if doctor}
                  <div class="kv-row"><span class="kv-key">CA</span><span class="kv-val">{doctor.ca.exists ? 'Exists' : 'No CA yet'}</span></div>
                  <div class="kv-row"><span class="kv-key">Trusted</span><span class="kv-val">{doctor.ca.trusted}</span></div>
                  <p class="panel-sub">{doctor.ca.detail}</p>
                {:else}
                  <p class="panel-sub">Run doctor above to see whether the local CA exists and is trusted.</p>
                {/if}
                <div style="margin-top: 16px; display: flex; gap: 8px; flex-wrap: wrap;">
                  <button class="btn-small" onclick={doTrustInstall} aria-disabled={busy === 'trust-install'}>{busy === 'trust-install' ? 'Installing…' : 'Install trust'}</button>
                  <button class="btn-small" onclick={doTrustUninstall} aria-disabled={busy === 'trust-uninstall'}>{busy === 'trust-uninstall' ? 'Uninstalling…' : 'Uninstall trust'}</button>
                </div>
                <p class="panel-sub" style="margin-top: 10px; margin-bottom: 0;">Both actions change the system trust store and ask first.</p>
              </div>
            {:else if settingsSection === 'Runtimes'}
              <div class="panel">
                <div class="panel-head"><h3>Runtimes</h3></div>
                {#if runtimes.length === 0}
                  <p class="panel-sub">No runtimes detected yet.</p>
                {:else}
                  {#each runtimes as r (r.name)}
                    <div class="kv-row"><span class="kv-key">{r.display}</span><span class="kv-val mono">{r.version}</span></div>
                  {/each}
                {/if}
              </div>
            {:else if settingsSection === 'Domains'}
              <div class="panel">
                <div class="panel-head"><h3>Domains</h3></div>
                {#if domains.length === 0}
                  <p class="panel-sub">No domains configured yet.</p>
                {:else}
                  {#each domains as d (`${d.domain} ${d.project}`)}
                    <div class="kv-row"><span class="kv-key mono">{d.domain}</span><span class="kv-val">{d.secured ? 'Secured' : 'Not secured'}</span></div>
                  {/each}
                {/if}
              </div>
            {:else if settingsSection === 'Parked Paths'}
              <div class="panel">
                <div class="panel-head"><h3>Parked Paths</h3></div>
                <p class="panel-sub">Folders whose subfolders are served as name.test.</p>
                {#if parkedPaths().length === 0}
                  <p class="panel-sub">No parked paths yet.</p>
                {:else}
                  {#each parkedPaths() as pp (pp.dir)}
                    <div class="kv-row">
                      <span class="kv-key mono">{pp.dir}</span>
                      <span class="kv-val">{pp.count} project{pp.count === 1 ? '' : 's'}</span>
                      <button class="text-action" style="margin-left: auto;" disabled title="Unpark from the CLI.">Forget</button>
                    </div>
                  {/each}
                {/if}
                <div style="margin-top: 16px;"><button class="btn-secondary" disabled title="Park a project from the Projects page.">Add path</button></div>
              </div>
            {/if}
          </div>
        </div>
      {/if}
      <footer><span>© 2026 Meow Labs</span></footer>
    </section>
  </main>
</div>
