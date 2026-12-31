/**
 * Pure stateless validation + SVG badge rendering core for Cloudflare Pages Functions.
 * Self-contained (zero imports from pages_build_output_dir `public/`), zero network fetches
 * (zero SSRF), strict regex + decimal bounds, <= 16 KB hard cap.
 */

export const STRICT_REPO_RE = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
export const STRICT_DECIMAL_RE = /^\d{1,8}(?:\.\d{1,4})?$/;
export const MAX_URL_LENGTH = 2048;
export const MAX_SVG_BYTES = 16 * 1024;
export const MAX_BURN_USD = 10_000_000;
export const CANONICAL_PUBLIC_ORIGIN = 'https://prburn.pages.dev';

const CONTROL_CHARS_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;

export function escapeXml(value) {
  return String(value ?? '')
    .replace(CONTROL_CHARS_RE, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatUsdCompact(amount) {
  const n = Math.max(0, Math.round(Number(amount) || 0));
  if (n >= 1_000_000) return `$${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 10_000) return `$${(n / 1_000).toFixed(1)}k`;
  if (n >= 1_000) return `$${(n / 1_000).toFixed(2).replace(/\.?0+$/, '')}k`;
  return `$${n}`;
}

export function truncateBadgeRepo(repo, maxChars = 36) {
  const s = String(repo || 'owner/repo');
  if (s.length <= maxChars) return s;
  return `${s.slice(0, maxChars - 1)}…`;
}

/**
 * Resolves a safe canonical public origin without trusting arbitrary proxy Host headers.
 */
export function resolveCanonicalOrigin(requestUrl, env = {}) {
  const configured = typeof env?.PUBLIC_ORIGIN === 'string' ? env.PUBLIC_ORIGIN.trim() : '';
  if (configured) {
    try {
      const u = new URL(configured);
      if (u.protocol === 'https:' && /^[a-z0-9.-]+$/i.test(u.hostname)) {
        return u.origin;
      }
    } catch {
      // fall through
    }
  }

  try {
    const u = new URL(requestUrl);
    const host = u.hostname.toLowerCase();
    const isAllowed =
      (u.protocol === 'https:' && (host === 'prburn.pages.dev' || host.endsWith('.prburn.pages.dev'))) ||
      ((u.protocol === 'http:' || u.protocol === 'https:') && (host === 'localhost' || host === '127.0.0.1'));
    if (isAllowed) return u.origin;
  } catch {
    // fall through
  }

  return CANONICAL_PUBLIC_ORIGIN;
}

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
        'X-Frame-Options': 'DENY',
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

  const rawRepo = parsed.searchParams.get('repo') || '';
  if (!rawRepo || rawRepo !== rawRepo.trim() || !STRICT_REPO_RE.test(rawRepo) || rawRepo.includes('..')) {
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
  if (rawSlop === null || rawSlop === '') {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_SLOP',
      message: 'Query parameter "slop" must be a decimal number between 0 and 100, or "na".',
    };
  }

  let roundedSlop = null;
  let grade = 'N/A';
  let color = '#4C525C';

  if (rawSlop.toLowerCase() !== 'na') {
    if (!STRICT_DECIMAL_RE.test(rawSlop)) {
      return {
        ok: false,
        status: 400,
        code: 'INVALID_SLOP',
        message: 'Query parameter "slop" must be a decimal number between 0 and 100, or "na".',
      };
    }
    const slop = Number(rawSlop);
    if (!Number.isFinite(slop) || slop < 0 || slop > 100) {
      return { ok: false, status: 400, code: 'INVALID_SLOP', message: 'Query parameter "slop" must be between 0 and 100.' };
    }
    roundedSlop = Math.round(slop);
    grade = 'A';
    color = '#1D6F4E';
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
  }

  const rawBurn = parsed.searchParams.get('burn') ?? '0';
  if (!STRICT_DECIMAL_RE.test(rawBurn)) {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_BURN',
      message: `Query parameter "burn" must be a non-negative decimal number up to ${MAX_BURN_USD}.`,
    };
  }
  const burn = Number(rawBurn);
  if (!Number.isFinite(burn) || burn < 0 || burn > MAX_BURN_USD) {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_BURN',
      message: `Query parameter "burn" must be between 0 and ${MAX_BURN_USD}.`,
    };
  }

  const roundedBurn = roundedSlop === null ? 0 : Math.round(burn);

  let sampleSize = null;
  const rawN = parsed.searchParams.get('n');
  if (rawN !== null && rawN !== '') {
    if (!/^\d{1,6}$/.test(rawN)) {
      return {
        ok: false,
        status: 400,
        code: 'INVALID_SAMPLE_SIZE',
        message: 'Optional query parameter "n" must be a non-negative integer up to 100000.',
      };
    }
    const nVal = Number(rawN);
    if (!Number.isInteger(nVal) || nVal < 0 || nVal > 100000) {
      return {
        ok: false,
        status: 400,
        code: 'INVALID_SAMPLE_SIZE',
        message: 'Optional query parameter "n" must be between 0 and 100000.',
      };
    }
    sampleSize = nVal;
  }

  let windowDays = null;
  const rawDays = parsed.searchParams.get('days');
  if (rawDays !== null && rawDays !== '') {
    if (!STRICT_DECIMAL_RE.test(rawDays)) {
      return {
        ok: false,
        status: 400,
        code: 'INVALID_WINDOW_DAYS',
        message: 'Optional query parameter "days" must be a positive decimal up to 3650.',
      };
    }
    const dVal = Number(rawDays);
    if (!Number.isFinite(dVal) || dVal <= 0 || dVal > 3650) {
      return {
        ok: false,
        status: 400,
        code: 'INVALID_WINDOW_DAYS',
        message: 'Optional query parameter "days" must be greater than 0 and at most 3650.',
      };
    }
    windowDays = Math.round(dVal * 10) / 10;
  }

  return {
    ok: true,
    repo: rawRepo,
    slop: roundedSlop,
    burn: roundedBurn,
    grade,
    color,
    sampleSize,
    windowDays,
    format: (parsed.searchParams.get('format') || '').toLowerCase(),
  };
}

export function renderStatelessBadgeSvg({ repo, slop, burn, grade, color }) {
  const displayRepo = truncateBadgeRepo(repo, 22);
  const leftLabel = `PRBurn (self-reported) · ${displayRepo}`;
  const fullLeftLabel = `PRBurn (self-reported) · ${repo}`;
  const rightLabel =
    slop === null || slop === undefined
      ? 'Slop N/A · Unscored'
      : `Slop ${slop}/100 (${grade}) · ${formatUsdCompact(burn)}/mo est.`;

  const leftWidth = Math.max(112, Math.round(leftLabel.length * 6.8 + 22));
  const rightWidth = Math.max(154, Math.round(rightLabel.length * 6.8 + 22));
  const totalWidth = leftWidth + rightWidth;

  const escLeft = escapeXml(leftLabel);
  const escRight = escapeXml(rightLabel);
  const escTitle = escapeXml(`${fullLeftLabel}: ${rightLabel}`);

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
      'X-Frame-Options': 'DENY',
    },
  });
}
