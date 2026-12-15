// The Diagnostics page's rules, without React: what the filters send to the API, and the same filters on sample
// events. The API serves the server's recent log events (GET /v1/admin/diagnostics/logs) on a self-hosted install.
import type { DiagnosticExportFormat, DiagnosticLog, DiagnosticLogFilter } from "@locksmith/control-plane-client";
import type { FilterValue } from "@locksmith-hq/ui/filter-bar";

/** The Level filter: its words and the API's level names, most severe first. */
export const LEVELS: [label: string, level: string][] = [
  ["Critical", "critical"],
  ["Error", "error"],
  ["Warning", "warn"],
  ["Info", "info"],
  ["Debug", "debug"],
  ["Trace", "trace"],
];

/** The When filter, and the export's range: a window ending now, in seconds. */
export const WINDOWS: [label: string, secs: number][] = [
  ["Last 15 minutes", 15 * 60],
  ["Last hour", 3600],
  ["Last 24 hours", 86_400],
];

/** The export's formats: the value the API takes, its name and what it is for. */
export const FORMATS: [format: DiagnosticExportFormat, label: string, about: string][] = [
  ["ndjson", "JSON lines", "One event per line. Most log tools read it."],
  ["otlp-json", "OpenTelemetry JSON", "For an OpenTelemetry collector or a tool that reads OTLP."],
  ["csv", "CSV", "For a spreadsheet."],
];

/** A trace id: 32 hex digits. Typed in the search, it is sent as the trace filter. */
const TRACE_ID = /^[0-9a-f]{32}$/i;

/** The API filter for the picked filters and the search text, at `now` (epoch seconds). */
export function logFilterOf(f: FilterValue, q: string, now = Date.now() / 1000): DiagnosticLogFilter {
  const out: DiagnosticLogFilter = {};
  const levels = LEVELS.filter(([l]) => (f.level ?? []).includes(l)).map(([, v]) => v);
  if (levels.length) out.level = levels;
  const win = WINDOWS.find(([w]) => w === (f.when ?? [])[0])?.[1];
  if (win) out.from = new Date((now - win) * 1000).toISOString();
  const text = q.trim();
  if (TRACE_ID.test(text)) out.trace_id = text.toLowerCase();
  else if (text) out.q = text.slice(0, 200);
  return out;
}

/** The export's filter: the page's level and search filters, over the range picked in the modal (null: all kept). */
export function exportFilterOf(page: DiagnosticLogFilter, range: number | null, now = Date.now() / 1000) {
  const { from: _from, ...rest } = page;
  return range ? { ...rest, from: new Date((now - range) * 1000).toISOString() } : rest;
}

/** The same filter on an event in the browser (sample data). */
export function matchesLog(e: DiagnosticLog, f: DiagnosticLogFilter): boolean {
  if (f.level?.length && !f.level.includes(e.severity_text.toLowerCase())) return false;
  if (f.from && Date.parse(e.timestamp) < Date.parse(f.from)) return false;
  if (f.to && Date.parse(e.timestamp) >= Date.parse(f.to)) return false;
  if (f.trace_id && e.trace_id !== f.trace_id) return false;
  if (f.q) {
    const q = f.q.toLowerCase();
    const values = [
      e.body,
      ...Object.values(e.attributes ?? {}).map((v) => (typeof v === "string" ? v : JSON.stringify(v))),
    ];
    if (!values.some((v) => v.toLowerCase().includes(q))) return false;
  }
  return true;
}

/** How a level reads, and whether it needs attention. */
export function levelOf(severity: string): { label: string; tone?: "warning" | "danger" } {
  const s = severity.toUpperCase();
  if (s === "CRITICAL" || s === "FATAL") return { label: "Critical", tone: "danger" };
  if (s === "ERROR") return { label: "Error", tone: "danger" };
  if (s === "WARN") return { label: "Warning", tone: "warning" };
  return { label: s.charAt(0) + s.slice(1).toLowerCase() };
}

/** An attribute's value as text: strings as they are, anything else as JSON. */
export const attributeText = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v));

/** Sample events for the console without a server: what a server's own log holds, nothing secret. */
export function sampleLogs(now = Date.now()): DiagnosticLog[] {
  const at = (minutesAgo: number) => new Date(now - minutesAgo * 60_000).toISOString();
  const api = "locksmith-api";
  return [
    {
      id: "6",
      timestamp: at(2),
      severity_text: "INFO",
      severity_number: 9,
      body: "request finished",
      attributes: {
        "http.route": "/v1/projects",
        "http.response.status_code": 200,
        "code.namespace": "ls_control_plane::http",
      },
      trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
      span_id: "00f067aa0ba902b7",
      service: api,
    },
    {
      id: "5",
      timestamp: at(9),
      severity_text: "CRITICAL",
      severity_number: 21,
      body: "secret read failed",
      attributes: {
        critical_flow: "secret.read",
        "error.type": "store_unavailable",
        "code.namespace": "ls_control_plane::secrets",
      },
      trace_id: "0af7651916cd43dd8448eb211c80319c",
      span_id: "b7ad6b7169203331",
      service: api,
    },
    {
      id: "4",
      timestamp: at(14),
      severity_text: "WARN",
      severity_number: 13,
      body: "slow database query",
      attributes: { "db.operation": "SELECT", duration_ms: 812, "code.namespace": "ls_control_plane::db" },
      service: api,
    },
    {
      id: "3",
      timestamp: at(31),
      severity_text: "INFO",
      severity_number: 9,
      body: "user signed in",
      attributes: {
        "user.email": "[REDACTED]",
        "client.address": "[REDACTED]",
        "code.namespace": "ls_control_plane::auth",
      },
      service: api,
    },
    {
      id: "2",
      timestamp: at(95),
      severity_text: "ERROR",
      severity_number: 17,
      body: "email not delivered",
      attributes: { "smtp.reply": "451 try again later", "code.namespace": "ls_control_plane::mailer" },
      service: api,
    },
    {
      id: "1",
      timestamp: at(180),
      severity_text: "INFO",
      severity_number: 9,
      body: "server started",
      attributes: { "service.version": "1.0.0", "code.namespace": "ls_control_plane::server" },
      service: api,
    },
    {
      id: "8",
      timestamp: at(26 * 60),
      severity_text: "INFO",
      severity_number: 9,
      body: "server stopped for an update",
      attributes: { "service.version": "0.9.4", "code.namespace": "ls_control_plane::server" },
      service: api,
    },
    {
      id: "7",
      timestamp: at(50 * 60),
      severity_text: "DEBUG",
      severity_number: 5,
      body: "configuration loaded",
      attributes: { "config.source": "/etc/locksmith/locksmith.toml", "code.namespace": "ls_control_plane::config" },
      service: api,
    },
  ];
}
