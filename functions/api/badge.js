/**
 * Cloudflare Pages Function: GET /api/badge?repo=owner/repo&slop=43&burn=1240
 * Pure stateless XML-escaped SVG badge renderer. Zero outbound requests, <= 16 KB cap.
 */

import { validateBadgeQuery, renderStatelessBadgeSvg, buildSvgResponse, jsonError } from '../_badge_core.js';

export async function onRequestGet({ request }) {
  const checked = validateBadgeQuery(request.url);
  if (!checked.ok) {
    return jsonError(checked.status, checked.code, checked.message);
  }
  try {
    const svg = renderStatelessBadgeSvg(checked);
    return buildSvgResponse(svg);
  } catch {
    return jsonError(500, 'BADGE_RENDER_ERROR', 'Unable to render badge safely.');
  }
}

export async function onRequestHead(context) {
  const res = await onRequestGet(context);
  return new Response(null, { status: res.status, headers: res.headers });
}
