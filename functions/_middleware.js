/**
 * Cloudflare Pages Functions global middleware.
 * Enforces strict security headers and read-only HTTP method allowlist on all /api/* routes,
 * since public/_headers only applies to static assets in Cloudflare Pages.
 */

export async function onRequest(context) {
  const { request, next } = context;
  const pathname = new URL(request.url).pathname;

  if (pathname.startsWith('/api/')) {
    const method = request.method.toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') {
      return new Response(
        JSON.stringify({
          ok: false,
          error: 'METHOD_NOT_ALLOWED',
          message: 'Only GET and HEAD requests are supported on read-only PRBurn API endpoints.',
        }),
        {
          status: 405,
          headers: {
            Allow: 'GET, HEAD',
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer',
            'X-Frame-Options': 'DENY',
          },
        }
      );
    }

    const res = await next();
    const headers = new Headers(res.headers);
    if (!headers.has('X-Content-Type-Options')) headers.set('X-Content-Type-Options', 'nosniff');
    if (!headers.has('Referrer-Policy')) headers.set('Referrer-Policy', 'no-referrer');
    if (!headers.has('X-Frame-Options')) headers.set('X-Frame-Options', 'DENY');
    return new Response(res.body, {
      status: res.status,
      statusText: res.statusText,
      headers,
    });
  }

  return next();
}
