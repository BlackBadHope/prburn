/**
 * Pure stateless validation + SVG badge rendering core for Cloudflare Pages Functions.
 * Zero network fetches (zero SSRF), strict regex, numeric bounds, <= 16 KB hard cap.
 */

import { escapeXml, formatUsdCompact } from '../public/guardrails.js';

export const STRICT_REPO_RE = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
export const MAX_URL_LENGTH = 2048;
export const MAX_SVG_BYTES = 16 * 1024;
export const MAX_BURN_USD = 10_000_000;

export function jsonError(status, code, message) {
  return new Response(
    JSON.stringify({ ok: false, error: code, message }),
    {
      status,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
      },
    }
  );
}

export function validateBadgeQuery(requestUrl) {
  if (typeof requestUrl !== 'string' || requestUrl.length > MAX_URL_LENGTH) {
    return { ok: false, status: 414, code: 'URL_TOO_LONG', message: 'Request URL exceeds 2048 character safety limit.' };
  }

  let parsed;
  try {
    parsed = new URL(requestUrl);
  } catch {
    return { ok: false, status: 400, code: 'INVALID_URL', message: 'Malformed request URL.' };
  }

  const rawRepo = (parsed.searchParams.get('repo') || '').trim();
  if (!rawRepo || !STRICT_REPO_RE.test(rawRepo) || rawRepo.includes('..')) {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_REPO',
      message: 'Query parameter "repo" must match owner/repo (alphanumeric, dot, underscore, hyphen; max 100 chars each).',
    };
  }

  const [owner, name] = rawRepo.split('/');
  if (owner === '.' || owner === '..' || name === '.' || name === '..') {
    return { ok: false, status: 400, code: 'INVALID_REPO', message: 'Path traversal segments are not allowed.' };
  }

  const rawSlop = parsed.searchParams.get('slop');
  if (rawSlop === null || rawSlop.trim() === '') {
    return { ok: false, status: 400, code: 'INVALID_SLOP', message: 'Query parameter "slop" (0..100) is required.' };
  }
  const slop = Number(rawSlop);
  if (!Number.isFinite(slop) || slop < 0 || slop > 100) {
    return { ok: false, status: 400, code: 'INVALID_SLOP', message: 'Query parameter "slop" must be a finite number between 0 and 100.' };
  }

  const rawBurn = parsed.searchParams.get('burn') ?? '0';
  const burn = Number(rawBurn);
  if (!Number.isFinite(burn) || burn < 0 || burn > MAX_BURN_USD) {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_BURN',
      message: `Query parameter "burn" must be a finite number between 0 and ${MAX_BURN_USD}.`,
    };
  }

  const roundedSlop = Math.round(slop);
  const roundedBurn = Math.round(burn);

  let grade = 'A';
  let color = '#1D6F4E';
  if (roundedSlop >= 70) {
    grade = 'F';
    color = '#C93B2B';
  } else if (roundedSlop >= 50) {
    grade = 'D';
    color = '#C4531A';
  } else if (roundedSlop >= 35) {
    grade = 'C';
    color = '#B86B11';
  } else if (roundedSlop >= 20) {
    grade = 'B';
    color = '#2E6B8A';
  }

  return {
    ok: true,
    repo: rawRepo,
    slop: roundedSlop,
    burn: roundedBurn,
    grade,
    color,
    format: (parsed.searchParams.get('format') || '').toLowerCase(),
  };
}

export function renderStatelessBadgeSvg({ repo, slop, burn, grade, color }) {
  const leftLabel = `PRBurn · ${repo}`;
  const rightLabel = `Slop ${slop}/100 (${grade}) · ${formatUsdCompact(burn)}/mo`;

  const leftWidth = Math.max(108, Math.min(320, Math.round(leftLabel.length * 6.7 + 20)));
  const rightWidth = Math.max(150, Math.min(260, Math.round(rightLabel.length * 6.6 + 20)));
  const totalWidth = leftWidth + rightWidth;

  const escLeft = escapeXml(leftLabel);
  const escRight = escapeXml(rightLabel);
  const escTitle = escapeXml(`${leftLabel}: ${rightLabel}`);

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="24" role="img" aria-label="${escTitle}">
  <title>${escTitle}</title>
  <clipPath id="prburn-r">
    <rect width="${totalWidth}" height="24" rx="4" fill="#ffffff"/>
  </clipPath>
  <g clip-path="url(#prburn-r)">
    <rect width="${leftWidth}" height="24" fill="#17191C"/>
    <rect x="${leftWidth}" width="${rightWidth}" height="24" fill="${color}"/>
    <rect width="${totalWidth}" height="24" fill="none" stroke="#000000" stroke-opacity="0.18"/>
  </g>
  <g fill="#F6F4EF" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11" font-weight="600">
    <text x="${Math.round(leftWidth / 2)}" y="16">${escLeft}</text>
    <text x="${Math.round(leftWidth + rightWidth / 2)}" y="16">${escRight}</text>
  </g>
</svg>`;

  if (new TextEncoder().encode(svg).byteLength > MAX_SVG_BYTES) {
    throw new Error('SVG_SIZE_EXCEEDED');
  }
  return svg;
}

export function buildSvgResponse(svg) {
  return new Response(svg, {
    status: 200,
    headers: {
      'Content-Type': 'image/svg+xml; charset=utf-8',
      'Cache-Control': 'public, max-age=300, s-maxage=600',
      'Content-Security-Policy': "default-src 'none'; style-src 'none'; sandbox",
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    },
  });
}
