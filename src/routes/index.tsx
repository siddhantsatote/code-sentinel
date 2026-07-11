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
  "https://github.com/siddhantsatote/aetheron.git",
  "https://github.com/psf/requests",
  "https://github.com/pallets/flask",
  "https://github.com/django/django",
];

const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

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
  const [target, setTarget] = useState("https://github.com/expressjs/express");
  const [running, setRunning] = useState(false);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [log, setLog] = useState<LogLine[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [filter, setFilter] = useState<Severity | "all">("all");
  const [startedAt, setStartedAt] = useState<number | null>(null);
  const [manifestContent, setManifestContent] = useState("");
  const [targetBaseUrl, setTargetBaseUrl] = useState("");
  const sseRef = useRef<EventSource | null>(null);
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
    if (sseRef.current) {
      sseRef.current.close();
      sseRef.current = null;
    }
    setFindings([]);
    setLog([]);
    setSelected(null);
    setStartedAt(null);
    setRunning(false);
  }

  async function start() {
    reset();
    const t0 = Date.now();
    setStartedAt(t0);
    setRunning(true);
    setLog([{ t: 0, kind: "plan", text: `> codebreaker init  target=${target}  mode=readonly` }]);

    try {
      const resp = await fetch(`${API_BASE}/api/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repo_url: target,
          manifest_content: manifestContent,
          target_base_url: targetBaseUrl,
        }),
      });
      if (!resp.ok) throw new Error(`API returned ${resp.status}`);
      const data = await resp.json();
      const scanId = data.scan_id;

      const evtSource = new EventSource(`${API_BASE}/api/scan/${scanId}/stream`);
      sseRef.current = evtSource;

      const t0ms = Date.now();
      evtSource.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          const elapsed = Date.now() - t0ms;

          if (msg.type === "reasoning") {
            setLog((prev) => [...prev, { t: elapsed, kind: "plan", text: msg.data.text }]);
          } else if (msg.type === "tool_call") {
            const inputStr = JSON.stringify(msg.data.input).slice(0, 120);
            setLog((prev) => [...prev, { t: elapsed, kind: "tool", text: `TOOL ${msg.data.tool} ${inputStr}` }]);
          } else if (msg.type === "tool_result") {
            setLog((prev) => [...prev, { t: elapsed, kind: "result", text: `RESULT ${msg.data.tool} completed` }]);
          } else if (msg.type === "finding") {
            const f: Finding = {
              id: msg.data.id || `F-${Math.random().toString(36).slice(2, 8)}`,
              title: msg.data.title,
              severity: msg.data.severity,
              location: msg.data.location || "",
              description: msg.data.description || "",
              recommendation: msg.data.recommendation || "",
              tool: msg.data.tool,
              chainsTo: msg.data.chainsTo || [],
              timestamp: elapsed,
            };
            setFindings((prev) => {
              const exists = prev.find((x) => x.id === f.id);
              if (exists) {
                return prev.map((x) => x.id === f.id ? { ...x, chainsTo: f.chainsTo } : x);
              }
              return [...prev, f];
            });
            setSelected((cur) => cur ?? f.id);
            setLog((prev) => [...prev, { t: elapsed, kind: "result", text: `FINDING [${msg.data.severity}] ${msg.data.title}` }]);
          } else if (msg.type === "done") {
            setLog((prev) => [...prev, { t: elapsed, kind: "stop", text: `STOP scan complete. ${msg.data.findings_count} findings.` }]);
            setRunning(false);
            evtSource.close();
            sseRef.current = null;
          } else if (msg.type === "error") {
            setLog((prev) => [...prev, { t: elapsed, kind: "stop", text: `ERROR ${msg.data.text}` }]);
            setRunning(false);
            evtSource.close();
            sseRef.current = null;
          }
        } catch (e) {
          console.error("SSE parse error", e);
        }
      };

      evtSource.onerror = () => {
        setRunning(false);
        evtSource.close();
        sseRef.current = null;
      };
    } catch (e) {
      setLog((prev) => [...prev, { t: Date.now(), kind: "stop", text: `ERROR could not reach backend: ${e}` }]);
      setRunning(false);
    }
  }

  useEffect(() => () => { if (sseRef.current) sseRef.current.close(); }, []);

  return (
    <main className="min-h-screen">
      <Header elapsed={elapsed} running={running} />

      <div className="mx-auto max-w-[1400px] px-6 pb-24">
        <IntakeInner
          target={target} setTarget={setTarget}
          running={running} onStart={start} onReset={reset}
          manifestContent={manifestContent} setManifestContent={setManifestContent}
          targetBaseUrl={targetBaseUrl} setTargetBaseUrl={setTargetBaseUrl}
        />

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

function IntakeInner({ target, setTarget, running, onStart, onReset, manifestContent, setManifestContent, targetBaseUrl, setTargetBaseUrl }: {
  target: string; setTarget: (v: string) => void;
  running: boolean; onStart: () => void; onReset: () => void;
  manifestContent: string; setManifestContent: (v: string) => void;
  targetBaseUrl: string; setTargetBaseUrl: (v: string) => void;
}) {
  const [opId, setOpId] = useState("---");
  useEffect(() => {
    setOpId(`CB-${new Date().getFullYear()}-${String(Math.floor(Math.random() * 900) + 100)}`);
  }, []);
  return <Intake target={target} setTarget={setTarget} running={running} onStart={onStart} onReset={onReset}
    manifestContent={manifestContent} setManifestContent={setManifestContent}
    targetBaseUrl={targetBaseUrl} setTargetBaseUrl={setTargetBaseUrl} opId={opId} />;
}

function Intake({
  target, setTarget, running, onStart, onReset,
  manifestContent, setManifestContent, targetBaseUrl, setTargetBaseUrl, opId,
}: {
  target: string; setTarget: (v: string) => void;
  running: boolean; onStart: () => void; onReset: () => void;
  manifestContent: string; setManifestContent: (v: string) => void;
  targetBaseUrl: string; setTargetBaseUrl: (v: string) => void;
  opId: string;
}) {
  return (
    <section className="panel relative mt-6 overflow-hidden p-6">
      {running && <div className="sweep absolute inset-0 pointer-events-none" />}
      <div className="grid grid-cols-1 gap-6 md:grid-cols-[minmax(0,1fr)_auto]">
        <div>
          <div className="flex items-center gap-3">
            <span className="stamp text-critical">Case File · Draft</span>
            <span className="chip">op-id {opId}</span>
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

          <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
            <label className="panel flex items-center gap-3 px-4 py-3">
              <span className="mono text-info text-xs">↗</span>
              <input
                value={targetBaseUrl}
                onChange={(e) => setTargetBaseUrl(e.target.value)}
                disabled={running}
                className="mono flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground/70"
                placeholder="target base URL (for dynamic probes)"
                aria-label="Target base URL"
              />
            </label>
            <label className="panel flex items-center gap-3 px-4 py-3">
              <span className="mono text-warn text-xs">{ }</span>
              <textarea
                value={manifestContent}
                onChange={(e) => setManifestContent(e.target.value)}
                disabled={running}
                className="mono flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground/70 resize-none"
                placeholder="paste requirements.txt or package.json content"
                aria-label="Manifest content"
                rows={1}
              />
            </label>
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
                      <div className="mono mt-1 text-[11px] text-muted-foreground truncate">{f.location}</div>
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
          const displayText = l.kind === "plan" ? summarizeLine(l.text) : l.text;
          return (
            <div key={i} className="flex gap-3 py-0.5">
              <span className="text-muted-foreground/60 shrink-0">{fmt(l.t)}</span>
              <span className={`${color} min-w-0 break-words whitespace-pre-wrap`}>{displayText}</span>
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

function summarizeLine(text: string): string {
  if (text.length <= 160) return text;
  const trimmed = text.slice(0, 160).replace(/\s+\S*$/, "");
  return trimmed + " …";
}

function buildImpactDescription(source: Finding, targets: Finding[]): string {
  const maxSeverity = targets.reduce((max, t) => {
    const order = ["info", "low", "medium", "high", "critical"];
    return order.indexOf(t.severity) > order.indexOf(max) ? t.severity : max;
  }, source.severity);

  const sourceCategory = categorizeFinding(source);
  const targetCategories = targets.map(categorizeFinding);
  const allCategories = [sourceCategory, ...targetCategories];

  const hasSecret = allCategories.includes("secret");
  const hasDependency = allCategories.includes("dependency");
  const hasSast = allCategories.includes("sast");
  const hasConfig = allCategories.includes("config");

  if (hasSecret && hasDependency) {
    return `A leaked credential (${source.title}) combined with a vulnerable dependency (${targets[0].title}) allows an attacker to authenticate and exploit known CVEs — escalating from no access to full system compromise.`;
  }
  if (hasSecret && hasSast) {
    return `A hardcoded secret (${source.title}) plus a code-level flaw (${targets[0].title}) means an attacker can extract credentials from source and chain them with the vulnerability for privileged access.`;
  }
  if (hasDependency && hasSast) {
    return `A vulnerable dependency (${source.title}) paired with unsafe code patterns (${targets[0].title}) creates a remote execution path — the dependency provides the entry point, the code flaw provides the trigger.`;
  }
  if (hasConfig && hasDependency) {
    return `A misconfiguration (${source.title}) exposes an attack surface that a vulnerable dependency (${targets[0].title}) can be leveraged against — turning a low-severity config issue into exploitable access.`;
  }
  if (hasConfig && hasSast) {
    return `An insecure configuration (${source.title}) combined with a code vulnerability (${targets[0].title}) bypasses intended security boundaries — the config removes guards that the code flaw would otherwise be contained by.`;
  }
  if (hasSecret) {
    return `The exposed credential (${source.title}) can be used to authenticate directly, granting the attacker the same access as the credential owner. Rotate immediately and audit access logs.`;
  }
  if (hasDependency) {
    return `The vulnerable dependency (${source.title}) has known exploits in the wild. An attacker can use public CVE tooling to trigger ${targets[0]?.title || "associated vulnerabilities"} and escalate privileges.`;
  }
  if (hasSast) {
    return `The code-level issue (${source.title}) can be chained with ${targets[0]?.title || "downstream weaknesses"} — together they bypass input validation and authorization checks that would block each individually.`;
  }
  if (hasConfig) {
    return `The misconfiguration (${source.title}) weakens the security posture, enabling ${targets[0]?.title || "further exploitation"} that would otherwise be mitigated by proper hardening.`;
  }

  const sevLabel = maxSeverity.toUpperCase();
  return `These findings compound: ${source.title} provides initial access, and ${targets.map(t => t.title).join(" + ")} extends the attack chain to ${sevLabel} severity. An attacker can chain these sequentially to reach privileged resources.`;
}

function categorizeFinding(f: Finding): string {
  const t = f.tool.toLowerCase();
  if (t.includes("gitleaks") || f.title.toLowerCase().includes("secret") || f.title.toLowerCase().includes("leak") || f.title.toLowerCase().includes("credential") || f.title.toLowerCase().includes("hardcoded")) return "secret";
  if (t.includes("osv") || t.includes("dependency") || f.title.toLowerCase().includes("dependency") || f.title.toLowerCase().includes("vulnerable")) return "dependency";
  if (t.includes("semgrep") || t.includes("sast") || f.title.toLowerCase().includes("injection") || f.title.toLowerCase().includes("traversal") || f.title.toLowerCase().includes("xss")) return "sast";
  if (t.includes("authz") || f.title.toLowerCase().includes("config") || f.title.toLowerCase().includes("missing") || f.title.toLowerCase().includes("insecure")) return "config";
  return "other";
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
                <p className="mt-1">{buildImpactDescription(f, targets)}</p>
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
