import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useMemo, useRef, useState } from "react";

export const Route = createFileRoute("/scan/$id")({
  component: ScanPage,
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

const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

function ScanPage() {
  const { id } = Route.useParams();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [log, setLog] = useState<LogLine[]>([]);
  const [status, setStatus] = useState<string>("pending");
  const [selected, setSelected] = useState<string | null>(null);
  const [filter, setFilter] = useState<Severity | "all">("all");
  const [startedAt, setStartedAt] = useState<number | null>(null);
  const scroller = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (scroller.current) scroller.current.scrollTop = scroller.current.scrollHeight;
  }, [log.length]);

  useEffect(() => {
    const evtSource = new EventSource(`${API_BASE}/api/scan/${id}/stream`);

    evtSource.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        const t = Date.now();

        if (data.type === "reasoning") {
          setLog((prev) => [...prev, { t, kind: "plan", text: data.data.text }]);
        } else if (data.type === "tool_call") {
          const inputStr = JSON.stringify(data.data.input).slice(0, 120);
          setLog((prev) => [...prev, { t, kind: "tool", text: `TOOL ${data.data.tool} ${inputStr}` }]);
        } else if (data.type === "tool_result") {
          setLog((prev) => [...prev, { t, kind: "result", text: `RESULT ${data.data.tool} completed` }]);
        } else if (data.type === "finding") {
          const f: Finding = {
            id: data.data.id || `F-${Math.random().toString(36).slice(2, 8)}`,
            title: data.data.title,
            severity: data.data.severity,
            location: data.data.location || "",
            chainsTo: data.data.chainsTo || [],
            description: data.data.description || "",
            recommendation: data.data.recommendation || "",
            tool: data.data.tool,
            timestamp: t,
          };
          setFindings((prev) =>
            prev.some((x) => x.id === f.id)
              ? prev.map((x) => (x.id === f.id ? f : x))
              : [...prev, f],
          );
          setSelected((cur) => cur ?? f.id);
          setLog((prev) => [...prev, { t, kind: "result", text: `FINDING [${data.data.severity}] ${data.data.title}` }]);
        } else if (data.type === "done") {
          setStatus("completed");
          setLog((prev) => [...prev, { t, kind: "stop", text: `STOP scan complete. ${data.data.findings_count} findings.` }]);
          evtSource.close();
        } else if (data.type === "error") {
          setLog((prev) => [...prev, { t, kind: "stop", text: `ERROR ${data.data.text}` }]);
        }
      } catch (e) {
        console.error("SSE parse error", e);
      }
    };

    evtSource.onerror = () => {
      setStatus("completed");
      evtSource.close();
    };

    setStartedAt(Date.now());

    return () => evtSource.close();
  }, [id]);

  useEffect(() => {
    fetch(`${API_BASE}/api/scan/${id}`)
      .then((r) => r.json())
      .then((data) => {
        setStatus(data.status);
        if (data.findings?.length) {
          setFindings(data.findings);
          setSelected(data.findings[0].id);
        }
      })
      .catch(() => {});
  }, [id]);

  const counts = useMemo(() => {
    const c: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of findings) c[f.severity]++;
    return c;
  }, [findings]);

  const filtered = filter === "all" ? findings : findings.filter((f) => f.severity === filter);
  const selectedFinding = findings.find((f) => f.id === selected) ?? filtered[0];
  const running = status === "pending" || status === "running";

  return (
    <main className="min-h-screen">
      <header className="sticky top-0 z-30 border-b border-border/60 bg-background/80 backdrop-blur">
        <div className="mx-auto flex max-w-[1400px] items-center gap-4 px-6 py-3">
          <div className="flex items-center gap-3">
            <div className="grid h-9 w-9 place-items-center rounded-md border border-signal/60 bg-signal/10">
              <span className="mono text-signal font-semibold">CB</span>
            </div>
            <div>
              <div className="mono text-xs uppercase tracking-[0.24em] text-muted-foreground">Codebreaker</div>
              <div className="font-display text-lg leading-none">Scan {id.slice(0, 16)}</div>
            </div>
          </div>
          <div className="ml-auto flex items-center gap-2">
            <span className="chip">
              <span className={`inline-block h-1.5 w-1.5 rounded-full ${running ? "bg-signal pulse-dot" : "bg-muted-foreground"}`} />
              {status}
            </span>
            <a href="/" className="chip hover:border-signal/60 hover:text-signal">new scan</a>
          </div>
        </div>
      </header>

      <div className="mx-auto max-w-[1400px] px-6 pb-24">
        <div className="mt-6 grid grid-cols-2 gap-2 md:grid-cols-6">
          {(["all", "critical", "high", "medium", "low", "info"] as const).map((k) => {
            const active = filter === k;
            const label = k === "all" ? "TOTAL" : SEVERITY_META[k].label;
            const count = k === "all" ? findings.length : counts[k];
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

        <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)_minmax(0,1fr)]">
          <section className="panel flex min-h-[520px] flex-col">
            <div className="flex items-center justify-between border-b border-border/60 px-4 py-3">
              <div className="mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">Findings Feed</div>
              <div className="mono text-[10px] text-muted-foreground">{findings.length} item{findings.length === 1 ? "" : "s"}</div>
            </div>
            <div className="flex-1 overflow-y-auto p-2">
              {findings.length === 0 && (
                <div className="grid h-full place-items-center px-6 py-16 text-center">
                  <div>
                    <div className="mx-auto grid h-12 w-12 place-items-center rounded-full border border-border/60 bg-surface">
                      <span className="mono text-signal">{running ? "…" : "∅"}</span>
                    </div>
                    <div className="mt-3 mono text-[11px] uppercase tracking-[0.2em] text-muted-foreground">
                      {running ? "listening for signals" : "no findings"}
                    </div>
                  </div>
                </div>
              )}
              <ul className="space-y-2">
                {filtered.map((f) => {
                  const meta = SEVERITY_META[f.severity];
                  const active = f.id === selected;
                  return (
                    <li key={f.id}>
                      <button
                        onClick={() => setSelected(f.id)}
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

          <section className="panel relative min-h-[520px] scan-line">
            {selectedFinding ? (
              <>
                <div className={`border-b border-border/60 px-5 py-4 ${SEVERITY_META[selectedFinding.severity].ring} border-l-2`}>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`mono text-[10px] uppercase tracking-[0.18em] ${SEVERITY_META[selectedFinding.severity].color}`}>
                      {SEVERITY_META[selectedFinding.severity].label}
                    </span>
                    <span className="mono text-[10px] text-muted-foreground">· {selectedFinding.id}</span>
                    <span className="chip ml-auto">{selectedFinding.tool}</span>
                  </div>
                  <h2 className="mt-2 font-display text-xl leading-snug">{selectedFinding.title}</h2>
                </div>
                <div className="space-y-5 px-5 py-5">
                  <div>
                    <div className="mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">Location</div>
                    <div className="mt-2">
                      <code className="mono block break-all rounded-md border border-border/60 bg-surface-2 px-3 py-2 text-xs">
                        {selectedFinding.location}
                      </code>
                    </div>
                  </div>
                  <div>
                    <div className="mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">Description</div>
                    <div className="mt-2">
                      <p className="text-sm leading-relaxed text-foreground/90">{selectedFinding.description}</p>
                    </div>
                  </div>
                  <div>
                    <div className="mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">Recommendation</div>
                    <div className="mt-2">
                      <div className="rounded-md border-l-2 border-ok/70 bg-ok/5 px-3 py-2 text-sm leading-relaxed">
                        {selectedFinding.recommendation}
                      </div>
                    </div>
                  </div>
                </div>
              </>
            ) : (
              <div className="grid h-full place-items-center text-center px-8">
                <div>
                  <div className="stamp text-muted-foreground">Awaiting Evidence</div>
                  <p className="mt-4 max-w-sm text-sm text-muted-foreground">
                    Select a finding from the feed to open its dossier.
                  </p>
                </div>
              </div>
            )}
          </section>

          <section className="panel flex min-h-[520px] flex-col">
            <div className="flex items-center justify-between border-b border-border/60 px-4 py-3">
              <div className="mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">Agent Trace</div>
              <div className="mono text-[10px] text-muted-foreground">stdout · live</div>
            </div>
            <div ref={scroller} className="flex-1 overflow-y-auto px-4 py-3 mono text-[12px] leading-relaxed">
              {log.length === 0 && (
                <div className="text-muted-foreground/70">
                  <span className="cursor-blink">connecting</span>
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
                    <span className="text-muted-foreground/60 shrink-0">{fmt(l.t - (startedAt ?? l.t))}</span>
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
        </div>
      </div>
    </main>
  );
}

function fmt(ms: number) {
  if (!ms || ms < 0) return "00.000";
  const s = ms / 1000;
  return s.toFixed(3).padStart(6, "0");
}
