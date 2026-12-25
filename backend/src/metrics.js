// RC6 ContextTrace: a small, dependency-free metrics registry exposed at GET /metrics in
// Prometheus text format. It is a local counter registry, not an OpenTelemetry SDK: no
// distributed traces, no OTLP export.
export function createMetrics() {
  const counters = new Map();
  const durations = new Map();
  const startedAt = Date.now();
  const inc = (key, by = 1) => counters.set(key, (counters.get(key) ?? 0) + by);
  const label = value => String(value).replace(/["\\\n]/g, '_');

  function middleware() {
    return (req, res, next) => {
      const start = process.hrtime.bigint();
      res.on('finish', () => {
        const ms = Number(process.hrtime.bigint() - start) / 1e6;
        const route = (req.route?.path ? (req.baseUrl || '') + req.route.path : req.path)
          .replace(/\/[0-9a-f-]{36}/g, '/:id');
        inc(`http_requests_total{method="${label(req.method)}",route="${label(route)}",status="${res.statusCode}"}`);
        const key = `route="${label(route)}"`;
        const entry = durations.get(key) ?? { count: 0, sum: 0, max: 0 };
        entry.count += 1; entry.sum += ms; entry.max = Math.max(entry.max, ms);
        durations.set(key, entry);
      });
      next();
    };
  }

  function render() {
    const lines = [];
    for (const [key, value] of counters) lines.push(key + ' ' + value);
    for (const [key, entry] of durations) {
      lines.push('http_request_duration_ms_count{' + key + '} ' + entry.count);
      lines.push('http_request_duration_ms_sum{' + key + '} ' + entry.sum.toFixed(3));
      lines.push('http_request_duration_ms_max{' + key + '} ' + entry.max.toFixed(3));
    }
    lines.push('process_uptime_seconds ' + ((Date.now() - startedAt) / 1000).toFixed(3));
    return lines.join('\n') + '\n';
  }

  return { middleware, render, snapshot: () => ({
    counters: Object.fromEntries(counters), durations: Object.fromEntries(durations) }) };
}
