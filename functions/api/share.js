/**
 * Cloudflare Pages Function: GET /api/share?repo=owner/repo&slop=43&burn=1240[&format=svg]
 * Stateless share metadata validator (returns JSON summary or SVG badge when format=svg).
 * Zero outbound requests (zero SSRF), strict regex, canonical pinned origin, <= 16 KB cap.
 */

import {
  validateBadgeQuery,
  renderStatelessBadgeSvg,
  buildSvgResponse,
  resolveCanonicalOrigin,
  jsonError,
} from '../_badge_core.js';

export async function onRequestGet({ request, env }) {
  const checked = validateBadgeQuery(request.url);
  if (!checked.ok) {
    return jsonError(checked.status, checked.code, checked.message);
  }

  if (checked.format === 'svg') {
    try {
      const svg = renderStatelessBadgeSvg(checked);
      return buildSvgResponse(svg);
    } catch {
      return jsonError(500, 'BADGE_RENDER_ERROR', 'Unable to render badge safely.');
    }
  }

  const origin = resolveCanonicalOrigin(request.url, env);
  const slopParam = checked.slop === null ? 'na' : String(checked.slop);
  const badgePath = `/api/badge?repo=${encodeURIComponent(checked.repo)}&slop=${slopParam}&burn=${checked.burn}`;
  const badgeUrl = `${origin}${badgePath}`;

  return new Response(
    JSON.stringify({
      ok: true,
      provenance: 'self_reported_stateless',
      repo: checked.repo,
      slop_index: checked.slop,
      grade: checked.grade,
      monthly_burn_usd: checked.burn,
      badge_path: badgePath,
      badge_markdown: `![PRBurn ${checked.repo}](${badgeUrl})`,
      deep_link: `${origin}/?repo=${checked.repo}`,
    }),
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'public, max-age=300',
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
