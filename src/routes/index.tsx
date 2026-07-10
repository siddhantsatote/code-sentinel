import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useMemo, useRef, useState } from "react";

export const Route = createFileRoute("/")({
  component: Console,
});

type Severity = "critical" | "high" | "medium" | "low" | "info";

type Finding = {
  id: string;
  title: string;
  severity: Severity;
  location: string;
  description: string;
  recommendation: string;
  tool: string;
  chainsTo?: string[];
  timestamp: number;
};

type LogLine = {
  t: number;
  kind: "plan" | "tool" | "result" | "chain" | "stop";
  text: string;
};

const SEVERITY_META: Record<Severity, { label: string; color: string; ring: string; bar: string }> = {
  critical: { label: "CRITICAL", color: "text-critical", ring: "border-critical/60 bg-critical/10", bar: "bg-critical" },
  high:     { label: "HIGH",     color: "text-warn",     ring: "border-warn/60 bg-warn/10",         bar: "bg-warn" },
  medium:   { label: "MEDIUM",   color: "text-signal",   ring: "border-signal/60 bg-signal/10",     bar: "bg-signal" },
  low:      { label: "LOW",      color: "text-info",     ring: "border-info/60 bg-info/10",         bar: "bg-info" },
  info:     { label: "INFO",     color: "text-muted-foreground", ring: "border-border bg-muted/40", bar: "bg-muted-foreground" },
};

const SAMPLE_TARGETS = [
  "api.acme-bank.internal",
  "github.com/orgs/nova-labs",
  "shop.pretzel.dev",
  "10.0.14.221/24",
];

const RUNBOOK: Array<Omit<Finding, "timestamp"> & { delay: number; log: string[] }> = [
  {
    id: "F-01",
    delay: 900,
    tool: "dep-scan",
    title: "Vulnerable transitive: lodash <4.17.21 (prototype pollution)",
    severity: "medium",
    location: "package-lock.json → lodash@4.17.15",
    description: "Dependency scan surfaced a known prototype-pollution CVE reachable through the auth middleware's deep-merge call.",
    recommendation: "Pin lodash ≥ 4.17.21 and add a resolutions override; add a test that freezes Object.prototype in CI.",
    log: [
      "PLAN → dep-scan first: cheap, high signal on any codebase.",
      "TOOL dep-scan running against lockfile…",
      "RESULT 1 medium in lodash@4.17.15 (CVE-2020-8203).",
    ],
  },
  {
    id: "F-02",
    delay: 1600,
    tool: "secret-scan",
    title: "AWS access key committed in infra/terraform.tfvars",
    severity: "critical",
    location: "infra/terraform.tfvars:14",
    description: "Long-lived IAM key with s3:* and iam:PassRole discovered in git history at commit a91f2c3. Key is still active per STS probe.",
    recommendation: "Rotate the key immediately, purge from history (git-filter-repo), enforce push-protection, move to OIDC-federated deploys.",
    chainsTo: ["F-04"],
    log: [
      "PLAN → secret-scan next; leaked creds compound with any exposed endpoint.",
      "TOOL secret-scan (entropy + regex) across 4,812 files, 312 commits…",
      "RESULT ⚠ AKIA-prefixed key, entropy 4.9, matched against STS: ACTIVE.",
    ],
  },
  {
    id: "F-03",
    delay: 2300,
    tool: "sast",
    title: "SQL injection in /api/reports search parameter",
    severity: "high",
    location: "src/server/routes/reports.ts:57",
    description: "User-controlled `q` is concatenated into a raw SQL string. Parameterization is bypassed on the search path.",
    recommendation: "Replace string concat with a parameterized query (pg placeholders) and add a Zod schema for the query object.",
    log: [
      "PLAN → SAST on server routes; look for unvalidated sinks.",
      "TOOL semgrep ruleset: taint-tracking + sql-string-concat…",
      "RESULT taint from req.query.q → db.raw() with no sanitizer.",
    ],
  },
  {
    id: "F-04",
    delay: 3200,
    tool: "dynamic-probe",
    title: "IDOR: /api/v1/users/:id returns any profile with a valid token",
    severity: "critical",
    location: "GET https://api.target/api/v1/users/{id}",
    description: "With a low-priv user's bearer token, iterating :id from 1000→1010 returned full profile PII for accounts the caller does not own (200 OK, expected payload shape).",
    recommendation: "Enforce authorization at the resource layer — check ownership or role on every read. Add a contract test that low-priv tokens receive 403 for foreign IDs.",
    chainsTo: ["F-02"],
    log: [
      "PLAN → probe /users/:id with lower-priv token, then unauth.",
      "TOOL dynamic-probe: 11 IDs, read-only GETs only.",
      "RESULT 11/11 returned 200 with full record. Auth bypass confirmed.",
      "CHAIN F-04 + F-02 → attacker with leaked AWS key can also enumerate PII via API. Blast radius = full user table.",
    ],
  },
  {
    id: "F-05",
    delay: 4000,
    tool: "config-audit",
    title: "CORS allows * with credentials on /api/*",
    severity: "high",
    location: "src/server/middleware/cors.ts",
    description: "`Access-Control-Allow-Origin: *` is served alongside `Allow-Credentials: true`, letting any origin ride a logged-in session.",
    recommendation: "Set an explicit allow-list of origins; never combine wildcard origin with credentials.",
    log: [
      "PLAN → config audit for headers and cookies.",
      "TOOL header-scan of /api routes…",
      "RESULT ACAO=* with credentials on 14 routes.",
    ],
  },
  {
    id: "F-06",
    delay: 4700,
    tool: "config-audit",
    title: "Session cookie missing Secure and SameSite",
    severity: "low",
    location: "Set-Cookie: sid=…",
    description: "Defense-in-depth: cookie set without Secure or SameSite, permitting cross-site inclusion on downgrade.",
    recommendation: "Set `Secure; HttpOnly; SameSite=Lax` (or Strict) and scope to the auth origin.",
    log: [
      "RESULT cookie flags weak; low on its own.",
    ],
  },
  {
    id: "F-07",
    delay: 5400,
    tool: "meta",
    title: "Investigation budget exhausted — stopping",
    severity: "info",
    location: "codebreaker://session",
    description: "6 findings across 4 tool categories. Two chains identified. Further probes would be speculative.",
    recommendation: "Ship the dossier; re-run after fixes land, focusing on the /api authorization layer.",
    log: [
      "STOP → signal over noise. Ending run.",
    ],
  },
];

function useTicker(active: boolean) {
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (!active) return;
    const id = window.setInterval(() => setTick((t) => t + 1), 250);
    return () => window.clearInterval(id);
  }, [active]);
  return tick;
}

function Console() {
  const [target, setTarget] = useState("api.acme-bank.internal");
  const [running, setRunning] = useState(false);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [log, setLog] = useState<LogLine[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [filter, setFilter] = useState<Severity | "all">("all");
  const [startedAt, setStartedAt] = useState<number | null>(null);
  const timers = useRef<number[]>([]);
  const tick = useTicker(running);

  const elapsed = useMemo(() => {
    if (!startedAt) return "00:00";
    void tick;
    const s = Math.floor((Date.now() - startedAt) / 1000);
    return `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
  }, [startedAt, tick]);

  const counts = useMemo(() => {
    const c: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of findings) c[f.severity]++;
    return c;
  }, [findings]);

  const filtered = filter === "all" ? findings : findings.filter((f) => f.severity === filter);
  const selectedFinding = findings.find((f) => f.id === selected) ?? filtered[0];

  function reset() {
    timers.current.forEach((id) => window.clearTimeout(id));
    timers.current = [];
    setFindings([]);
    setLog([]);
    setSelected(null);
    setStartedAt(null);
    setRunning(false);
  }

  function start() {
    reset();
    const t0 = Date.now();
    setStartedAt(t0);
    setRunning(true);
    setLog([{ t: 0, kind: "plan", text: `> codebreaker init  target=${target}  mode=readonly` }]);

    RUNBOOK.forEach((step) => {
      const id = window.setTimeout(() => {
        setLog((prev) => [
          ...prev,
          ...step.log.map((text) => ({
            t: Date.now() - t0,
            kind: text.startsWith("PLAN") ? "plan"
              : text.startsWith("TOOL") ? "tool"
              : text.startsWith("CHAIN") ? "chain"
              : text.startsWith("STOP") ? "stop"
              : "result",
            text,
          } as LogLine)),
        ]);
        if (step.tool !== "meta") {
          const f: Finding = { ...step, timestamp: Date.now() };
          setFindings((prev) => [...prev, f]);
          setSelected((cur) => cur ?? f.id);
        }
        if (step.delay >= RUNBOOK[RUNBOOK.length - 1].delay) {
          setRunning(false);
        }
      }, step.delay);
      timers.current.push(id);
    });
  }

  useEffect(() => () => timers.current.forEach((id) => window.clearTimeout(id)), []);

  return (
    <main className="min-h-screen">
      <Header elapsed={elapsed} running={running} />

      <div className="mx-auto max-w-[1400px] px-6 pb-24">
        <Intake target={target} setTarget={setTarget} running={running} onStart={start} onReset={reset} />

        <SeverityStrip counts={counts} total={findings.length} filter={filter} setFilter={setFilter} />

        <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)_minmax(0,1fr)]">
          <FindingsList
            findings={filtered}
            selectedId={selectedFinding?.id ?? null}
            onSelect={setSelected}
            running={running}
          />
          <Dossier finding={selectedFinding} findings={findings} onSelect={setSelected} />
          <AgentLog log={log} running={running} />
        </div>

        <EvidenceChain findings={findings} onSelect={setSelected} />

        <Footer />
      </div>
    </main>
  );
}

function Header({ elapsed, running }: { elapsed: string; running: boolean }) {
  return (
    <header className="sticky top-0 z-30 border-b border-border/60 bg-background/80 backdrop-blur">
      <div className="mx-auto flex max-w-[1400px] items-center gap-4 px-6 py-3">
        <div className="flex items-center gap-3">
          <div className="grid h-9 w-9 place-items-center rounded-md border border-signal/60 bg-signal/10">
            <span className="mono text-signal font-semibold">CB</span>
          </div>
          <div>
            <div className="mono text-xs uppercase tracking-[0.24em] text-muted-foreground">Codebreaker</div>
            <div className="font-display text-lg leading-none">Autonomous Recon Console</div>
          </div>
        </div>

        <div className="ml-auto flex items-center gap-2">
          <span className="chip">
            <span className={`inline-block h-1.5 w-1.5 rounded-full ${running ? "bg-signal pulse-dot" : "bg-muted-foreground"}`} />
            {running ? "engaged" : "standby"}
          </span>
          <span className="chip mono">t+{elapsed}</span>
          <span className="chip">read-only probes</span>
        </div>
      </div>

      <Ticker />
    </header>
  );
}

function Ticker() {
  const items = [
    "OSINT · SAST · DAST · SCA · Secret-scan · Header-audit",
    "Rule: signal over noise",
    "Rule: never destructive",
    "Rule: chain small weaknesses into serious exploits",
    "Rule: stop when the budget is spent, not before",
  ];
  const line = items.join("  ·  ");
  return (
    <div className="overflow-hidden border-t border-border/60 bg-surface/60">
      <div className="flex whitespace-nowrap mono text-[10px] uppercase tracking-[0.24em] text-muted-foreground py-1.5" style={{ animation: "ticker 40s linear infinite" }}>
        <span className="px-6">{line}</span>
        <span className="px-6">{line}</span>
      </div>
    </div>
  );
}

function Intake({
  target, setTarget, running, onStart, onReset,
}: { target: string; setTarget: (v: string) => void; running: boolean; onStart: () => void; onReset: () => void }) {
  return (
    <section className="panel relative mt-6 overflow-hidden p-6">
      {running && <div className="sweep absolute inset-0 pointer-events-none" />}
      <div className="grid grid-cols-1 gap-6 md:grid-cols-[minmax(0,1fr)_auto]">
        <div>
          <div className="flex items-center gap-3">
            <span className="stamp text-critical">Case File · Draft</span>
            <span className="chip">op-id CB-{new Date().getFullYear()}-{String(Math.floor(Math.random() * 900) + 100)}</span>
          </div>
          <h1 className="mt-4 font-display text-3xl leading-tight md:text-4xl">
            Investigate a target the way an attacker would.
          </h1>
          <p className="mt-2 max-w-xl text-sm text-muted-foreground">
            Enter a codebase, repo, or endpoint. The agent plans, picks tools by intent, and chains weak signals into exploit paths — reporting only what a security engineer would actually act on.
          </p>

          <div className="mt-5 flex flex-col gap-3 sm:flex-row">
            <label className="panel flex-1 flex items-center gap-3 px-4 py-3">
              <span className="mono text-signal">▸</span>
              <input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                disabled={running}
                className="mono flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground/70"
                placeholder="host, repo url, or CIDR"
                aria-label="Target"
              />
              <span className="mono text-xs text-muted-foreground">↵</span>
            </label>
            <button
              onClick={running ? onReset : onStart}
              className={`mono px-5 py-3 text-xs uppercase tracking-[0.18em] rounded-md border transition-all ${
                running
                  ? "border-critical/60 bg-critical/10 text-critical hover:bg-critical/20"
                  : "border-signal/60 bg-signal text-signal-foreground hover:brightness-110"
              }`}
            >
              {running ? "abort" : "run recon"}
            </button>
          </div>

          <div className="mt-3 flex flex-wrap gap-2">
            <span className="mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground self-center">try</span>
            {SAMPLE_TARGETS.map((s) => (
              <button
                key={s}
                onClick={() => !running && setTarget(s)}
                className="chip hover:border-signal/60 hover:text-signal transition-colors"
              >
                {s}
              </button>
            ))}
          </div>
        </div>

        <aside className="panel bg-surface-2 p-4 md:min-w-[260px]">
          <div className="mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">Rules of Engagement</div>
          <ul className="mt-3 space-y-2 text-sm">
            {[
              ["Read-only", "no destructive actions"],
              ["Evidence-based", "no theoretical findings"],
              ["Chained", "combine weak signals"],
              ["Bounded", "stop when budget spent"],
            ].map(([k, v]) => (
              <li key={k} className="flex items-start gap-3">
                <span className="mt-1 h-1.5 w-1.5 rounded-full bg-signal" />
                <div>
                  <div className="font-medium">{k}</div>
                  <div className="text-xs text-muted-foreground">{v}</div>
                </div>
              </li>
            ))}
          </ul>
        </aside>
      </div>
    </section>
  );
}

function SeverityStrip({
  counts, total, filter, setFilter,
}: { counts: Record<Severity, number>; total: number; filter: Severity | "all"; setFilter: (v: Severity | "all") => void }) {
  const order: Array<Severity | "all"> = ["all", "critical", "high", "medium", "low", "info"];
  return (
    <div className="mt-6 grid grid-cols-2 gap-2 md:grid-cols-6">
      {order.map((k) => {
        const active = filter === k;
        const label = k === "all" ? "TOTAL" : SEVERITY_META[k].label;
        const count = k === "all" ? total : counts[k];
        const meta = k === "all" ? null : SEVERITY_META[k];
        return (
          <button
            key={k}
            onClick={() => setFilter(k)}
            className={`panel px-4 py-3 text-left transition-all ${active ? "border-signal/70 shadow-[0_0_0_1px_var(--signal)]" : "hover:border-border/80"}`}
          >
            <div className="flex items-center justify-between">
              <span className={`mono text-[10px] uppercase tracking-[0.16em] ${meta?.color ?? "text-muted-foreground"}`}>{label}</span>
              {meta && <span className={`h-1.5 w-1.5 rounded-full ${meta.bar}`} />}
            </div>
            <div className="mt-1 font-display text-2xl">{count}</div>
          </button>
        );
      })}
    </div>
  );
}

function FindingsList({
  findings, selectedId, onSelect, running,
}: { findings: Finding[]; selectedId: string | null; onSelect: (id: string) => void; running: boolean }) {
  return (
    <section className="panel flex min-h-[520px] flex-col">
      <div className="flex items-center justify-between border-b border-border/60 px-4 py-3">
        <div className="mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">Findings Feed</div>
        <div className="mono text-[10px] text-muted-foreground">{findings.length} item{findings.length === 1 ? "" : "s"}</div>
      </div>
      <div className="flex-1 overflow-y-auto p-2">
        {findings.length === 0 && (
          <EmptyState running={running} />
        )}
        <ul className="space-y-2">
          {findings.map((f) => {
            const meta = SEVERITY_META[f.severity];
            const active = f.id === selectedId;
            return (
              <li key={f.id}>
                <button
                  onClick={() => onSelect(f.id)}
                  className={`w-full rounded-md border p-3 text-left transition-all ${
                    active ? "border-signal/60 bg-signal/5" : "border-border/60 hover:border-border hover:bg-surface"
                  }`}
                >
                  <div className="flex items-start gap-3">
                    <span className={`mt-1 inline-block h-2 w-2 shrink-0 rounded-full ${meta.bar}`} />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className={`mono text-[10px] uppercase tracking-[0.14em] ${meta.color}`}>{meta.label}</span>
                        <span className="mono text-[10px] text-muted-foreground">· {f.id} · {f.tool}</span>
                      </div>
                      <div className="mt-1 truncate text-sm font-medium">{f.title}</div>
                      <div className="mono mt-1 truncate text-[11px] text-muted-foreground">{f.location}</div>
                    </div>
                  </div>
                </button>
              </li>
            );
          })}
        </ul>
      </div>
    </section>
  );
}

function EmptyState({ running }: { running: boolean }) {
  return (
    <div className="grid h-full place-items-center px-6 py-16 text-center">
      <div>
        <div className="mx-auto grid h-12 w-12 place-items-center rounded-full border border-border/60 bg-surface">
          <span className="mono text-signal">{running ? "…" : "∅"}</span>
        </div>
        <div className="mt-3 mono text-[11px] uppercase tracking-[0.2em] text-muted-foreground">
          {running ? "listening for signals" : "no findings yet"}
        </div>
        <div className="mt-1 text-xs text-muted-foreground max-w-[220px]">
          {running ? "Tools are running. Findings appear here as evidence lands." : "Run recon to populate the feed."}
        </div>
      </div>
    </div>
  );
}

function Dossier({
  finding, findings, onSelect,
}: { finding: Finding | undefined; findings: Finding[]; onSelect: (id: string) => void }) {
  if (!finding) {
    return (
      <section className="panel min-h-[520px] grid place-items-center text-center px-8">
        <div>
          <div className="stamp text-muted-foreground">Awaiting Evidence</div>
          <p className="mt-4 max-w-sm text-sm text-muted-foreground">
            Select a finding from the feed to open its dossier — location, description, recommendation, and any chained exploit paths.
          </p>
        </div>
      </section>
    );
  }
  const meta = SEVERITY_META[finding.severity];
  const chains = (finding.chainsTo ?? []).map((id) => findings.find((f) => f.id === id)).filter(Boolean) as Finding[];

  return (
    <section className="panel relative min-h-[520px] scan-line">
      <div className={`border-b border-border/60 px-5 py-4 ${meta.ring} border-l-2`}>
        <div className="flex flex-wrap items-center gap-2">
          <span className={`mono text-[10px] uppercase tracking-[0.18em] ${meta.color}`}>{meta.label}</span>
          <span className="mono text-[10px] text-muted-foreground">· {finding.id}</span>
          <span className="chip ml-auto">{finding.tool}</span>
        </div>
        <h2 className="mt-2 font-display text-xl leading-snug">{finding.title}</h2>
      </div>

      <div className="space-y-5 px-5 py-5">
        <Field label="Location">
          <code className="mono block break-all rounded-md border border-border/60 bg-surface-2 px-3 py-2 text-xs">
            {finding.location}
          </code>
        </Field>

        <Field label="Description">
          <p className="text-sm leading-relaxed text-foreground/90">{finding.description}</p>
        </Field>

        <Field label="Recommendation">
          <div className="rounded-md border-l-2 border-ok/70 bg-ok/5 px-3 py-2 text-sm leading-relaxed">
            {finding.recommendation}
          </div>
        </Field>

        {chains.length > 0 && (
          <Field label="Chains To">
            <div className="flex flex-wrap gap-2">
              {chains.map((c) => (
                <button key={c.id} onClick={() => onSelect(c.id)} className="chip hover:border-signal/60 hover:text-signal">
                  <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_META[c.severity].bar}`} />
                  {c.id} — {c.title.slice(0, 42)}{c.title.length > 42 ? "…" : ""}
                </button>
              ))}
            </div>
            <p className="mt-2 text-xs text-muted-foreground italic">
              A single low finding is uninteresting alone; chained, it becomes the exploit path.
            </p>
          </Field>
        )}
      </div>
    </section>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">{label}</div>
      <div className="mt-2">{children}</div>
    </div>
  );
}

function AgentLog({ log, running }: { log: LogLine[]; running: boolean }) {
  const scroller = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (scroller.current) scroller.current.scrollTop = scroller.current.scrollHeight;
  }, [log.length]);

  return (
    <section className="panel flex min-h-[520px] flex-col">
      <div className="flex items-center justify-between border-b border-border/60 px-4 py-3">
        <div className="mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">Agent Trace</div>
        <div className="mono text-[10px] text-muted-foreground">stdout · live</div>
      </div>
      <div ref={scroller} className="flex-1 overflow-y-auto px-4 py-3 mono text-[12px] leading-relaxed">
        {log.length === 0 && (
          <div className="text-muted-foreground/70">
            <span className="cursor-blink">awaiting run</span>
          </div>
        )}
        {log.map((l, i) => {
          const color =
            l.kind === "plan" ? "text-info"
            : l.kind === "tool" ? "text-signal"
            : l.kind === "chain" ? "text-warn"
            : l.kind === "stop" ? "text-critical"
            : "text-foreground/85";
          return (
            <div key={i} className="flex gap-3 py-0.5">
              <span className="text-muted-foreground/60 shrink-0">{fmt(l.t)}</span>
              <span className={color}>{l.text}</span>
            </div>
          );
        })}
        {running && (
          <div className="pt-1 text-signal">
            <span className="cursor-blink">reasoning</span>
          </div>
        )}
      </div>
    </section>
  );
}

function fmt(ms: number) {
  if (!ms) return "00.000";
  const s = ms / 1000;
  return s.toFixed(3).padStart(6, "0");
}

function EvidenceChain({ findings, onSelect }: { findings: Finding[]; onSelect: (id: string) => void }) {
  const chained = findings.filter((f) => f.chainsTo && f.chainsTo.length > 0);
  return (
    <section className="panel mt-6 p-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <div className="mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">Exploit Chains</div>
          <h3 className="mt-1 font-display text-2xl">Where small weaknesses become serious.</h3>
          <p className="mt-1 max-w-xl text-sm text-muted-foreground">
            The agent's core move: after each result, ask whether this evidence opens a path to something worse.
          </p>
        </div>
        <span className="chip">{chained.length} chain{chained.length === 1 ? "" : "s"}</span>
      </div>

      <div className="mt-6 grid grid-cols-1 gap-4 md:grid-cols-2">
        {chained.length === 0 && (
          <div className="col-span-full rounded-md border border-dashed border-border/70 bg-surface/40 p-8 text-center text-sm text-muted-foreground">
            No chains built yet. Run recon to surface exploit paths.
          </div>
        )}
        {chained.map((f) => {
          const targets = (f.chainsTo ?? []).map((id) => findings.find((x) => x.id === id)).filter(Boolean) as Finding[];
          return (
            <article key={f.id} className="panel bg-surface-2 p-5">
              <div className="mono text-[10px] uppercase tracking-[0.16em] text-muted-foreground">chain from</div>
              <button onClick={() => onSelect(f.id)} className="mt-1 text-left">
                <div className="flex items-center gap-2">
                  <span className={`h-2 w-2 rounded-full ${SEVERITY_META[f.severity].bar}`} />
                  <span className="mono text-[11px] text-muted-foreground">{f.id}</span>
                  <span className={`mono text-[10px] ${SEVERITY_META[f.severity].color}`}>{SEVERITY_META[f.severity].label}</span>
                </div>
                <div className="mt-1 font-medium hover:text-signal">{f.title}</div>
              </button>
              <div className="my-3 flex items-center gap-2 text-muted-foreground/70">
                <span className="h-px flex-1 bg-border" />
                <span className="mono text-[10px] uppercase tracking-[0.2em]">combines with</span>
                <span className="h-px flex-1 bg-border" />
              </div>
              {targets.map((t) => (
                <button key={t.id} onClick={() => onSelect(t.id)} className="block w-full text-left">
                  <div className="flex items-center gap-2">
                    <span className={`h-2 w-2 rounded-full ${SEVERITY_META[t.severity].bar}`} />
                    <span className="mono text-[11px] text-muted-foreground">{t.id}</span>
                    <span className={`mono text-[10px] ${SEVERITY_META[t.severity].color}`}>{SEVERITY_META[t.severity].label}</span>
                  </div>
                  <div className="mt-1 font-medium hover:text-signal">{t.title}</div>
                </button>
              ))}
              <div className="mt-4 rounded-md border border-critical/40 bg-critical/5 p-3 text-xs text-foreground/90">
                <span className="mono text-[10px] uppercase tracking-[0.18em] text-critical">Impact</span>
                <p className="mt-1">
                  Chained severity elevates to <b className="text-critical">CRITICAL</b>. An unauthenticated attacker gains a path to privileged data without any single finding being individually exploitable at that level.
                </p>
              </div>
            </article>
          );
        })}
      </div>
    </section>
  );
}

function Footer() {
  return (
    <footer className="mt-16 border-t border-border/60 pt-6 pb-4">
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-muted-foreground">
        <div className="mono uppercase tracking-[0.2em]">codebreaker · autonomous recon · v0.1</div>
        <div className="mono">signal &gt; noise · never destructive · stop when done</div>
      </div>
    </footer>
  );
}
