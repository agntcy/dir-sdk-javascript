// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest';

import { execFileSync } from 'node:child_process';
import { X509Certificate, createPrivateKey } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import * as http2 from 'node:http2';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { createClient } from '@connectrpc/connect';
import type { X509SVID } from 'spiffe';

import { Config, models } from '../src';
import { X509SvidSource, type SvidStream } from '../src/client/transport/x509Source';
import { createX509TransportFromSource as fromSource } from '../src/client/transport/channels';

function svid(tag: string): X509SVID {
  const bytes = (s: string): Uint8Array => new TextEncoder().encode(s);
  return {
    spiffeId: `spiffe://example.org/${tag}`,
    hint: '',
    x509Svid: bytes(`cert-${tag}`),
    x509SvidKey: bytes(`key-${tag}`),
    bundle: bytes('bundle'),
  };
}

/**
 * A scripted Workload API: each call to open() takes the next step (the last
 * step repeats). An array of SVIDs is delivered and the stream then ends;
 * 'hang' keeps it open until aborted.
 */
function scripted(
  steps: ('fail' | 'end' | 'hang' | X509SVID[])[],
): SvidStream & { opened: number } {
  const stream = {
    opened: 0,
    open(signal: AbortSignal): AsyncIterable<{ svids: X509SVID[] }> {
      const step = steps[Math.min(stream.opened, steps.length - 1)];
      stream.opened++;
      return {
        async *[Symbol.asyncIterator]() {
          if (step === 'fail') {
            throw new Error('PermissionDenied: no identity issued');
          }
          if (step === 'hang') {
            await new Promise<void>((resolve) => {
              signal.addEventListener('abort', () => resolve(), { once: true });
            });
            return;
          }
          if (step !== 'end') {
            for (const s of step) {
              yield { svids: [s] };
            }
          }
        },
      };
    },
  };
  return stream;
}

/** A Workload API whose single stream stays open; push() sends a message on it. */
// eslint-disable-next-line no-unused-vars
function controllable(): SvidStream & { push(...svids: X509SVID[]): void } {
  // eslint-disable-next-line no-unused-vars
  let deliver: ((svids: X509SVID[]) => void) | null = null;
  const queue: X509SVID[][] = [];
  return {
    push(...svids) {
      queue.push(svids);
      deliver?.(svids);
    },
    open(signal) {
      return {
        async *[Symbol.asyncIterator]() {
          for (;;) {
            const next = queue.shift();
            if (next !== undefined) {
              yield { svids: next };
              continue;
            }
            const gone = await new Promise<boolean>((resolve) => {
              deliver = () => resolve(false);
              signal.addEventListener('abort', () => resolve(true), { once: true });
            });
            deliver = null;
            if (gone) {
              return;
            }
          }
        },
      };
    },
  };
}

const fast = { retryInitialMs: 5, retryMaxMs: 20 };

describe('X509SvidSource', () => {
  const sources: X509SvidSource[] = [];
  const make = (stream: SvidStream): X509SvidSource => {
    const s = new X509SvidSource(stream, fast);
    sources.push(s);
    return s;
  };
  afterEach(() => {
    sources.splice(0).forEach((s) => {
      s.close();
    });
  });

  test('waits for the first SVID while SPIRE has not issued the identity', async () => {
    const stream = scripted(['fail', 'fail', 'end', [svid('a')]]);
    const source = make(stream);
    const first = await source.waitForFirst(2000);
    expect(first.spiffeId).toBe('spiffe://example.org/a');
    expect(stream.opened).toBe(4);
  });

  test('gives up after the timeout and reports the last error', async () => {
    const source = make(scripted(['fail']));
    await expect(source.waitForFirst(60)).rejects.toThrow(/within 0\.06s.*no identity issued/);
  });

  test('ignores messages without SVIDs', async () => {
    const source = make(scripted([[], [svid('a')]]));
    // an empty message is skipped, not treated as an SVID
    const first = await source.waitForFirst(2000);
    expect(first.spiffeId).toBe('spiffe://example.org/a');
  });

  test('reports a rotated SVID once, and skips an identical resend', async () => {
    const seen: string[] = [];
    const stream = controllable();
    const source = make(stream);
    source.onUpdate((v) => seen.push(v.spiffeId));
    stream.push(svid('a'));
    await source.waitForFirst(2000);
    stream.push(svid('a'));
    stream.push(svid('b'));
    await expect.poll(() => source.svid?.spiffeId).toBe('spiffe://example.org/b');
    expect(seen).toEqual(['spiffe://example.org/a', 'spiffe://example.org/b']);
  });

  test('re-opens the stream after it ends and picks up the next SVID', async () => {
    const stream = scripted([[svid('a')], [svid('b')], 'hang']);
    const source = make(stream);
    await expect.poll(() => source.svid?.spiffeId).toBe('spiffe://example.org/b');
    expect(stream.opened).toBeGreaterThanOrEqual(2);
  });

  test('keeps the last SVID when the stream fails afterwards', async () => {
    const source = make(scripted([[svid('a')], 'fail']));
    await source.waitForFirst(2000);
    await new Promise((r) => setTimeout(r, 60));
    expect(source.svid?.spiffeId).toBe('spiffe://example.org/a');
  });

  test('close stops retrying and unblocks waiters', async () => {
    const stream = scripted(['fail']);
    const source = make(stream);
    const waiting = source.waitForFirst(10_000);
    await expect.poll(() => stream.opened).toBeGreaterThan(1);
    source.close();
    await expect(waiting).rejects.toThrow(/failed to fetch X\.509-SVID/);
    const opened = stream.opened;
    await new Promise((r) => setTimeout(r, 60));
    expect(stream.opened).toBe(opened);
  });
});

// ---- mutual TLS against a real HTTP/2 server --------------------------------

const hasOpenssl = ((): boolean => {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

interface Pki {
  dir: string;
  caCert: string;
  // eslint-disable-next-line no-unused-vars
  issue(cn: string, san?: string): { cert: string; key: string };
}

function makePki(): Pki {
  const dir = mkdtempSync(join(tmpdir(), 'dir-sdk-x509-'));
  const run = (...args: string[]): void => {
    execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
  };
  run(
    'req',
    '-x509',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-nodes',
    '-keyout',
    'ca.key',
    '-out',
    'ca.pem',
    '-days',
    '2',
    '-subj',
    '/CN=test-ca',
    '-addext',
    'basicConstraints=critical,CA:TRUE',
    '-addext',
    'keyUsage=critical,keyCertSign,cRLSign',
  );
  return {
    dir,
    caCert: readFileSync(join(dir, 'ca.pem'), 'utf8'),
    issue(cn, san) {
      const base = cn.replace(/[^a-z0-9]/gi, '_');
      run(
        'req',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:prime256v1',
        '-nodes',
        '-keyout',
        `${base}.key`,
        '-out',
        `${base}.csr`,
        '-subj',
        `/CN=${cn}`,
      );
      const ext = join(dir, `${base}.ext`);
      writeFileSync(
        ext,
        `${san !== undefined ? `subjectAltName=${san}\n` : ''}extendedKeyUsage=serverAuth,clientAuth\n`,
      );
      run(
        'x509',
        '-req',
        '-in',
        `${base}.csr`,
        '-CA',
        'ca.pem',
        '-CAkey',
        'ca.key',
        '-CAcreateserial',
        '-out',
        `${base}.pem`,
        '-days',
        '2',
        '-extfile',
        ext,
      );
      return {
        cert: readFileSync(join(dir, `${base}.pem`), 'utf8'),
        key: readFileSync(join(dir, `${base}.key`), 'utf8'),
      };
    },
  };
}

function toSvid(pki: Pki, cn: string): X509SVID {
  const { cert, key } = pki.issue(cn);
  return {
    spiffeId: `spiffe://example.org/${cn}`,
    hint: '',
    x509Svid: new Uint8Array(new X509Certificate(cert).raw),
    x509SvidKey: new Uint8Array(createPrivateKey(key).export({ type: 'pkcs8', format: 'der' })),
    bundle: new Uint8Array(new X509Certificate(pki.caCert).raw),
  };
}

describe.skipIf(!hasOpenssl)('x509 transport over mutual TLS', () => {
  let pki: Pki;
  let server: http2.Http2SecureServer;
  let port: number;
  const peers: string[] = [];
  const sessions = new Set<http2.ServerHttp2Session>();

  beforeAll(async () => {
    pki = makePki();
    const serverCreds = pki.issue('localhost', 'DNS:localhost,IP:127.0.0.1');
    server = http2.createSecureServer({
      cert: serverCreds.cert,
      key: serverCreds.key,
      ca: pki.caCert,
      requestCert: true,
      rejectUnauthorized: true,
    });
    server.on('session', (session) => sessions.add(session));
    server.on('stream', (stream) => {
      const socket = stream.session?.socket as import('node:tls').TLSSocket;
      peers.push(String(socket.getPeerCertificate().subject.CN));
      stream.respond(
        { ':status': 200, 'content-type': 'application/grpc' },
        { waitForTrailers: true },
      );
      stream.on('wantTrailers', () => {
        stream.sendTrailers({ 'grpc-status': '0' });
      });
      stream.end(Buffer.alloc(5));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    port = (server.address() as AddressInfo).port;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    sessions.forEach((x) => x.destroy());
    rmSync(pki.dir, { recursive: true, force: true });
  });

  const config = (timeoutSeconds = 5): Config => {
    const c = new Config(`127.0.0.1:${String(port)}`, '/unused', 'x509');
    c.tlsServerName = 'localhost';
    c.spiffeSvidTimeout = timeoutSeconds;
    return c;
  };

  test('the same client presents the rotated SVID', async () => {
    const stream = controllable();
    stream.push(toSvid(pki, 'workload-1'));
    const transport = await fromSource(config(), new X509SvidSource(stream, fast));
    const sync = createClient(models.store_v1.SyncService, transport);
    const call = (): Promise<unknown> => sync.getSync({ syncId: 'x' });

    await call();
    expect(peers[peers.length - 1]).toBe('workload-1');

    // SPIRE rotates: the same client must present the new SVID from now on.
    stream.push(toSvid(pki, 'workload-2'));
    await expect
      .poll(async () => {
        await call();
        return peers[peers.length - 1];
      })
      .toBe('workload-2');
    transport.close();
  });

  test('client creation waits for a late first SVID', async () => {
    const svidLate = toSvid(pki, 'late');
    const source = new X509SvidSource(scripted(['fail', 'fail', [svidLate]]), fast);
    const transport = await fromSource(config(), source);
    const sync = createClient(models.store_v1.SyncService, transport);
    await sync.getSync({ syncId: 'x' });
    expect(peers[peers.length - 1]).toBe('late');
    transport.close();
  });

  test('client creation fails once the SVID timeout has passed', async () => {
    const source = new X509SvidSource(scripted(['fail']), fast);
    await expect(fromSource(config(0.05), source)).rejects.toThrow(/no identity issued/);
  });

  test('Config reads the SVID timeout from the environment', () => {
    const before = process.env.DIRECTORY_CLIENT_SPIFFE_SVID_TIMEOUT;
    process.env.DIRECTORY_CLIENT_SPIFFE_SVID_TIMEOUT = '7.5';
    try {
      expect(Config.loadFromEnv().spiffeSvidTimeout).toBe(7.5);
    } finally {
      if (before === undefined) {
        delete process.env.DIRECTORY_CLIENT_SPIFFE_SVID_TIMEOUT;
      } else {
        process.env.DIRECTORY_CLIENT_SPIFFE_SVID_TIMEOUT = before;
      }
    }
    expect(new Config().spiffeSvidTimeout).toBe(30);
  });
});
