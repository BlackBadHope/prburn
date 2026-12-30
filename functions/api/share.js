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
  escapeXml,
  formatUsdCompact,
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
  const deepLink = `${origin}/?repo=${checked.repo}`;
  const sampleNote =
    checked.sampleSize !== null
      ? `n=${checked.sampleSize} PRs${checked.windowDays !== null ? ` · ${checked.windowDays}d` : ''}`
      : 'sample size unverified';
  const metricSummary =
    checked.slop === null
      ? `Slop N/A (Unscored · ${sampleNote})`
      : `Slop ${checked.slop}/100 (${checked.grade}) · ${formatUsdCompact(checked.burn)}/mo estimate (${sampleNote})`;
  const assumptionsSummary =
    'Estimate basis (default model): $0.016/min CI × 14 min × 2.4 runs/PR, $115/hr review (18 min/PR), 2.2× rework multiplier.';
  let extrapolationWarning = null;
  if (checked.sampleSize !== null && checked.sampleSize < 10) {
    extrapolationWarning = `Low-confidence estimate warning: small sample (n=${checked.sampleSize} < 10 PRs${checked.windowDays !== null ? `, ${checked.windowDays}d window` : ''}); monthly burn extrapolation is directional only.`;
  } else if (checked.windowDays !== null && checked.windowDays < 7) {
    extrapolationWarning = `Low-confidence estimate warning: short ${checked.windowDays}d window (<7d floor); monthly burn extrapolation is directional only.`;
  } else if (checked.sampleSize === null) {
    extrapolationWarning =
      'Estimate warning: stateless share links do not server-verify sample size or window; treat monthly burn as a directional estimate only.';
  }
  const disclaimer =
    'Self-reported stateless query parameters (estimate only; not server-verified against GitHub).';
  const ogTitle = `PRBurn (self-reported) — ${checked.repo}`;
  const ogDescription = `Self-reported unverified PRBurn estimate for ${checked.repo}: ${metricSummary}. ${assumptionsSummary}`;

  if (checked.format === 'html') {
    const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>${escapeXml(ogTitle)}</title>
  <meta name="description" content="${escapeXml(ogDescription)}">
  <meta property="og:title" content="${escapeXml(ogTitle)}">
  <meta property="og:description" content="${escapeXml(ogDescription)}">
  <meta property="og:type" content="website">
  <meta property="og:url" content="${escapeXml(deepLink)}">
  <meta property="og:image" content="${escapeXml(badgeUrl)}">
</head>
<body>
  <main>
    <h1>${escapeXml(ogTitle)}</h1>
    <p><strong>Self-reported estimate:</strong> ${escapeXml(metricSummary)}</p>
    <p>${escapeXml(assumptionsSummary)}</p>
    ${extrapolationWarning ? `<p><strong>Warning:</strong> ${escapeXml(extrapolationWarning)}</p>` : ''}
    <p>${escapeXml(disclaimer)}</p>
    <p><img src="${escapeXml(badgePath)}" alt="${escapeXml(`${ogTitle}: ${metricSummary}`)}"></p>
    <p><a href="${escapeXml(deepLink)}">Inspect live in PRBurn</a></p>
  </main>
</body>
</html>`;
    return new Response(html, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'public, max-age=300',
        'Content-Security-Policy': "default-src 'none'; style-src 'none'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; sandbox",
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'X-Frame-Options': 'DENY',
      },
    });
  }

  return new Response(
    JSON.stringify({
      ok: true,
      provenance: 'self_reported_stateless',
      self_reported: true,
      is_estimate: true,
      sample_size: checked.sampleSize,
      window_days: checked.windowDays,
      assumptions_summary: assumptionsSummary,
      extrapolation_warning: extrapolationWarning,
      disclaimer,
      og_title: ogTitle,
      og_description: ogDescription,
      repo: checked.repo,
      slop_index: checked.slop,
      grade: checked.grade,
      monthly_burn_usd: checked.burn,
      badge_path: badgePath,
      badge_markdown: `![PRBurn ${checked.repo}](${badgeUrl}) *(self-reported estimate)*`,
      deep_link: deepLink,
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
