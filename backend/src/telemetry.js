import { trace, SpanKind, SpanStatusCode } from '@opentelemetry/api';
import { NodeTracerProvider, BatchSpanProcessor } from '@opentelemetry/sdk-trace-node';
import { OTLPTraceExporter } from '@opentelemetry/exporter-trace-otlp-http';

// Explicit opt-in. Fixed low-cardinality route templates only; no headers,
// credentials, tenant identifiers, source text, prompts, or response bodies.
export function startTelemetry(env=process.env) {
  if (!env.CONTEXTODIAN_OTLP_TRACES_URL) return null;
  const url=new URL(env.CONTEXTODIAN_OTLP_TRACES_URL);
  if(!['http:','https:'].includes(url.protocol)||url.username||url.password||url.search||url.hash)
    throw Error('Invalid CONTEXTODIAN_OTLP_TRACES_URL');
  const provider=new NodeTracerProvider({spanProcessors:[new BatchSpanProcessor(new OTLPTraceExporter({url:url.href,timeoutMillis:5000}))]});
  provider.register();
  return provider;
}
export function traceRequests(req,res,next) {
  const tracer=trace.getTracer('contextodian-http','3.0.0-rc6');
  tracer.startActiveSpan('HTTP request',{kind:SpanKind.SERVER},span=>{
    let ended=false;
    const end=()=>{
      if(ended)return; ended=true;
      const route=req.route?.path;
      span.setAttribute('http.request.method',req.method);
      if(typeof route==='string')span.setAttribute('http.route',(req.baseUrl||'')+route);
      span.setAttribute('http.response.status_code',res.statusCode);
      if(!res.writableFinished || res.statusCode>=500)span.setStatus({code:SpanStatusCode.ERROR});
      span.end();
    };
    res.once('finish',end);res.once('close',end);
    next();
  });
}
