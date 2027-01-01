// Test support (not part of the package API): in-memory OpenTelemetry providers registered as the
// global ones, so tests can inspect the spans and metrics a component records.
import { INVALID_SPAN_CONTEXT, metrics, trace, type Span, type Tracer, type TracerProvider as ApiTracerProvider } from '@opentelemetry/api';
import { InMemorySpanExporter, SimpleSpanProcessor, TracerProvider, type ReadableSpan } from '@opentelemetry/sdk-trace';
import { AggregationTemporality, InMemoryMetricExporter, MeterProvider, PeriodicExportingMetricReader } from '@opentelemetry/sdk-metrics';

export function useSpanRecorder(): { spans(): ReadableSpan[]; dispose(): Promise<void> } {
  const exporter = new InMemorySpanExporter();
  const provider = new TracerProvider({ spanProcessors: [new SimpleSpanProcessor({ exporter })] });
  trace.disable();
  trace.setGlobalTracerProvider(provider);
  return {
    spans: () => exporter.getFinishedSpans(),
    dispose: async () => {
      trace.disable();
      await provider.shutdown();
    },
  };
}

/**
 * Registers a global tracer that throws, as a misbehaving application tracer would: 'start' when a
 * span is started; 'span' from every method of a span it did start, which claims to be recording;
 * 'after' once an active span's callback has returned or thrown. Or a wrapper that misbehaves
 * without throwing: 'drop' runs the callback but returns undefined (swallowing what it threw);
 * 'skip' never runs it; 'late' runs it only after startActiveSpan has returned. Nothing traced should
 * fail, or change what it does, because of it.
 */
export function useFailingTracer(failAt: 'start' | 'span' | 'after' | 'drop' | 'skip' | 'late' = 'span'): { dispose(): void } {
  const boom = (): never => { throw new Error('the tracing backend is down'); };
  const span = {
    spanContext: () => INVALID_SPAN_CONTEXT, isRecording: () => failAt === 'span' || boom(),
    setAttribute: boom, setAttributes: boom, addEvent: boom, addLink: boom, addLinks: boom, setStatus: boom, updateName: boom,
    recordException: boom, end: boom,
  } as unknown as Span;
  const quiet = trace.wrapSpanContext(INVALID_SPAN_CONTEXT);
  const started = (): Span => (failAt === 'start' ? boom() : failAt === 'span' ? span : quiet);
  const tracer = {
    startSpan: started,
    startActiveSpan: (_name: string, ...rest: unknown[]) => {
      const callback = rest.at(-1) as (span: Span) => unknown;
      if (failAt === 'skip') return undefined;
      if (failAt === 'late') {
        setImmediate(() => {
          try {
            const result = callback(started());
            if (result instanceof Promise) result.catch(() => undefined);
          } catch {
            // nobody to tell
          }
        });
        return undefined;
      }
      if (failAt === 'drop') {
        try {
          const result = callback(started());
          if (result instanceof Promise) result.catch(() => undefined);
        } catch {
          // dropped
        }
        return undefined;
      }
      const result = callback(started());
      return failAt === 'after' ? boom() : result;
    },
  } as unknown as Tracer;
  trace.disable();
  trace.setGlobalTracerProvider({ getTracer: () => tracer } as ApiTracerProvider);
  return { dispose: () => { trace.disable(); } };
}

export function useMetricRecorder(): { collect(): Promise<Map<string, number>>; dispose(): Promise<void> } {
  const exporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
  const reader = new PeriodicExportingMetricReader({ exporter, exportIntervalMillis: 60_000 });
  const provider = new MeterProvider({ readers: [reader] });
  metrics.disable();
  metrics.setGlobalMeterProvider(provider);
  return {
    // Every data point's value, keyed "scope|metric|attr=value,...".
    collect: async () => {
      const { resourceMetrics } = await reader.collect();
      const points = new Map<string, number>();
      for (const scope of resourceMetrics.scopeMetrics) {
        for (const metric of scope.metrics) {
          for (const point of metric.dataPoints) {
            // Code-unit order, not localeCompare: the key must be the same on every machine.
            const attributes = Object.entries(point.attributes)
              .map(([k, v]) => `${k}=${String(v)}`)
              .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
              .join(',');
            points.set(`${scope.scope.name}|${metric.descriptor.name}|${metric.descriptor.unit}|${attributes}`, point.value as number);
          }
        }
      }
      return points;
    },
    dispose: async () => {
      metrics.disable();
      await provider.shutdown();
    },
  };
}
