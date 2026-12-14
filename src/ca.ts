import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import net from 'node:net';
import tls from 'node:tls';

// Local certificate authority used to terminate TLS for HTTPS (CONNECT) traffic, so the broker can
// see and swap placeholders. Uses the `openssl` binary (set OPENSSL_BIN to override).
// Trust model: the AGENT machine must trust ca.pem and nothing else about this CA.
// ca.key can mint a certificate for ANY site: guard it like the vault master key, keep it on the
// broker machine only, never on the agent machine.
const OPENSSL = process.env.OPENSSL_BIN ?? 'openssl';

function openssl(args: string[]): Promise<void> {
  return new Promise((resolve, reject) => {
    execFile(OPENSSL, args, { windowsHide: true }, (err, _out, stderr) =>
      err ? reject(new Error(`openssl failed: ${String(stderr).split('\n')[0] || err.message}`)) : resolve());
  });
}

export async function initCa(dir: string): Promise<void> {
  const key = join(dir, 'ca.key'), pem = join(dir, 'ca.pem');
  if (existsSync(key) || existsSync(pem)) throw new Error(`CA already exists in ${dir}: refusing to overwrite`);
  mkdirSync(dir, { recursive: true });
  await openssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', key, '-out', pem,
    '-days', '365', '-subj', '/CN=Doorman dev CA',
    '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
}

export class CertAuthority {
  private dir: string;
  private cache = new Map<string, Promise<tls.SecureContext>>();
  private maxCache = 500;
  readonly caPem: string;

  constructor(dir: string) {
    this.dir = dir;
    if (!existsSync(join(dir, 'ca.key')) || !existsSync(join(dir, 'ca.pem'))) throw new Error(`no CA in ${dir} (run: init-ca)`);
    this.caPem = readFileSync(join(dir, 'ca.pem'), 'utf8');
  }

  // Short-lived leaf certificate for one host (DNS name or IP), cached.
  contextFor(host: string): Promise<tls.SecureContext> {
    const h = host.toLowerCase();
    let p = this.cache.get(h);
    if (!p) {
      if (this.cache.size >= this.maxCache) this.cache.delete(this.cache.keys().next().value!);
      p = this.leafPem(h).then((l) => tls.createSecureContext(l));
      this.cache.set(h, p);
      p.catch(() => this.cache.delete(h)); // do not cache failures
    }
    return p;
  }

  // PEM key + certificate for one host. Public so tests (and private services) can reuse the CA.
  async leafPem(host: string): Promise<{ key: Buffer; cert: Buffer }> {
    if (!/^[a-z0-9.\-:\[\]]+$/.test(host)) throw new Error('refusing to mint a certificate for a malformed host name');
    const bare = host.replace(/^\[|\]$/g, '');
    const san = net.isIP(bare) ? `IP:${bare}` : `DNS:${bare}`;
    const tmp = mkdtempSync(join(tmpdir(), 'doorman-leaf-'));
    try {
      const key = join(tmp, 'leaf.key'), csr = join(tmp, 'leaf.csr'), crt = join(tmp, 'leaf.crt'), ext = join(tmp, 'ext.cnf');
      writeFileSync(ext, `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=${san}\n`);
      await openssl(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', key, '-out', csr, '-subj', `/CN=${bare}`]);
      await openssl(['x509', '-req', '-in', csr, '-CA', join(this.dir, 'ca.pem'), '-CAkey', join(this.dir, 'ca.key'),
        '-set_serial', '0x' + randomBytes(16).toString('hex'), '-days', '1', '-extfile', ext, '-out', crt]);
      return { key: readFileSync(key), cert: readFileSync(crt) };
    } finally { rmSync(tmp, { recursive: true, force: true }); }
  }
}
