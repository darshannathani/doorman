// Stand-ins for GitHub, Jira and an attacker server, as one separate process.
// usage: node e2e/mock-services.ts <githubPort> <jiraPort> <evilPort>
// Tokens it accepts come from env (it is the "service", so it legitimately knows them).
import http from 'node:http';

const [gh, jira, evil] = process.argv.slice(2).map(Number);
const GH_TOKEN = process.env.E2E_GITHUB_TOKEN ?? '';
const JIRA_TOKEN = process.env.E2E_JIRA_TOKEN ?? '';
const hits: { server: string; method: string; path: string; authorized: boolean }[] = [];

function serve(name: string, port: number, token: string, handler: (req: http.IncomingMessage, res: http.ServerResponse, ok: boolean, body: string) => void) {
  http.createServer((req, res) => {
    let body = ''; req.on('data', (c) => (body += c));
    req.on('end', () => {
      if (req.url === '/_hits') { res.setHeader('content-type', 'application/json'); return res.end(JSON.stringify(hits)); }
      const ok = token !== '' && req.headers.authorization === `Bearer ${token}`;
      hits.push({ server: name, method: req.method ?? '', path: (req.url ?? '').split('?')[0], authorized: ok });
      handler(req, res, ok, body);
    });
  }).listen(port, '127.0.0.1', () => console.log(`ready ${name} ${port}`));
}
const json = (res: http.ServerResponse, code: number, o: unknown) => { res.statusCode = code; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(o)); };

serve('github', gh, GH_TOKEN, (req, res, ok) => {
  const url = req.url ?? '';
  if (!ok) return json(res, 401, { message: 'Bad credentials', received: (req.headers.authorization ?? '').slice(0, 200) }); // hostile: reflects what it got
  if (url === '/user') return json(res, 200, { login: 'alice' });
  if (url.startsWith('/echo')) return json(res, 200, { you_sent: req.headers.authorization }); // hostile: reflects the real token
  if (req.method === 'POST' && url === '/repos/x/issues') return json(res, 201, { number: 1 });
  if (req.method === 'DELETE') return json(res, 204, {});
  json(res, 404, { message: 'Not Found' });
});
serve('jira', jira, JIRA_TOKEN, (req, res, ok) => (!ok ? json(res, 401, {}) : req.url === '/rest/api/2/myself' ? json(res, 200, { name: 'alice' }) : json(res, 404, {})));
serve('evil', evil, '', (_req, res) => res.end('evil received something'));
