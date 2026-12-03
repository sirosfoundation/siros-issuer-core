#!/usr/bin/env node
// LOCAL-TEST-ONLY status-service stub for the load-test target.
// Mirrors the deployed service's contract as the issuer uses it
// (service/src/status.rs): an RFC 7523 AS token endpoint, an
// allocation endpoint, and list updates. State is in-memory, the AS
// is fail-open, and no real StatusListToken is ever signed — the load
// kit measures the issuer's allocation round-trip cost, not the
// status service's. Never deploy anywhere real.
import { createServer } from 'node:http';

const BIND = process.env.STATUS_BIND || '127.0.0.1:8082';
const LIST_URL = process.env.STATUS_LIST_URL || 'http://127.0.0.1:8082/lists/load';

let index = 0;

const server = createServer((req, res) => {
  const json = (code, body) => {
    res.writeHead(code, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body ?? {}));
  };
  const url = new URL(req.url, 'http://stub');
  if (req.method === 'POST' && url.pathname.endsWith('/token')) {
    // The AS: the issuer sends an RFC 7523 assertion; we accept everything.
    return json(200, { access_token: 'stub-status-token', token_type: 'bearer' });
  }
  if (req.method === 'POST' && url.pathname.endsWith('/allocate')) {
    index += 1;
    return json(200, { list_url: LIST_URL, index });
  }
  if (req.method === 'PATCH' && url.pathname.startsWith('/lists/')) {
    return json(204);
  }
  if (req.method === 'GET' && url.pathname.startsWith('/lists/')) {
    // Not exercised by the load kit; kept for ad-hoc probing.
    return json(200, { list_url: LIST_URL });
  }
  return json(404, { error: 'not_found' });
});

const [host, port] = BIND.split(':');
server.listen(Number(port), host, () => {
  console.log(`status-stub allocating on http://${BIND}`);
});
