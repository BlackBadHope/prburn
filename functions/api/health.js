/**
 * Cloudflare Pages Function: GET /api/health
 * Read-only, zero-secret health check endpoint.
 */

import { BENCHMARK_META } from '../_meta.js';

export async function onRequestGet() {
  return new Response(
    JSON.stringify({
      ok: true,
      app: BENCHMARK_META.app,
      version: BENCHMARK_META.version,
      benchmark_repos: BENCHMARK_META.benchmark_repos,
      total_prs_analyzed: BENCHMARK_META.total_prs_analyzed,
      generated_at_utc: BENCHMARK_META.generated_at_utc,
    }),
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'X-Frame-Options': 'DENY',
      },
    }
  );
}

export async function onRequestHead(context) {
  const res = await onRequestGet(context);
  return new Response(null, { status: res.status, headers: res.headers });
}
