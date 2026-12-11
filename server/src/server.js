// Entry point: HTTP server that serves the API under /api and the website from ../web.
import http from 'node:http';
import { config } from './config.js';
import { openDb } from './db.js';
import { seed } from './seed.js';
import { buildRoutes } from './routes.js';
import { HttpError, send, clientIp, corsHeaders, securityHeaders, serveStatic } from './http.js';

export function createApp({ db = openDb(), log = console.log } = {}) {
  seed(db, log);
  const router = buildRoutes();

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    const cors = corsHeaders(req);
    const started = Date.now();
    res.on('finish', () => {
      if (url.pathname.startsWith('/api/') && !config.quiet) log(`${req.method} ${url.pathname} ${res.statusCode} ${Date.now() - started}ms`);
    });

    if (!url.pathname.startsWith('/api/')) {
      if ((req.method === 'GET' || req.method === 'HEAD') && serveStatic(req, res, url.pathname)) return;
      return send(res, 404, { error: 'غير موجود' }, securityHeaders);
    }
    if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }

    const m = router.match(req.method, url.pathname);
    if (!m) return send(res, 404, { error: 'المسار غير موجود' }, cors);
    if (m === 'method') return send(res, 405, { error: 'الطريقة غير مسموحة' }, cors);

    const ctx = { req, res, url, db, params: m.params, ip: clientIp(req), user: null };
    try {
      let out;
      for (const h of m.handlers) out = await h(ctx);
      if (res.headersSent) return;
      const [status, data] = Array.isArray(out) && typeof out[0] === 'number' ? out : [200, out];
      send(res, status, data ?? null, { ...cors, ...securityHeaders });
    } catch (e) {
      if (e instanceof HttpError) return send(res, e.status, { error: e.message, ...e.extra }, cors);
      if (String(e.message).includes('UNIQUE constraint')) return send(res, 409, { error: 'القيمة مستخدمة مسبقاً' }, cors);
      log('ERROR', e);
      send(res, 500, { error: 'خطأ داخلي في الخادم' }, cors);
    }
  });
  return { server, db };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { server } = createApp();
  server.listen(config.port, config.host, () => {
    console.log(`Nabd FM server on http://localhost:${config.port}  (web: ${config.webDir})${config.demo ? '  [DEMO DATA]' : ''}`);
  });
  const stop = () => server.close(() => process.exit(0));
  process.on('SIGTERM', stop); process.on('SIGINT', stop);
}
