// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

import { afterAll, afterEach, beforeAll, describe, expect, test, vi } from 'vitest';

import { X509Certificate } from 'node:crypto';
import { rmSync } from 'node:fs';
import * as http2 from 'node:http2';
import type { AddressInfo } from 'node:net';

import { createClient } from '@connectrpc/connect';

import { Config, models } from '../src';
import { createJwtTransportFromSource } from '../src/client/transport/channels';
import {
  X509BundleSource,
  splitDerCertificates,
  type BundleStream,
} from '../src/client/transport/x509Source';
import { hasOpenssl, makePki, type Pki } from './helpers/pki';

// The JWT-SVID comes from the Workload API on every request; these tests are
// about the trust bundle, so the interceptor is replaced.
vi.mock('../src/client/transport/interceptors', () => ({
  createBearerAuthInterceptor: () => (next: unknown) => next,
  createJwtAuthInterceptor: () => (next: unknown) => next,
}));

interface Message {
  bundles: Record<string, Uint8Array>;
}

const der = (cert: string): Uint8Array => new Uint8Array(new X509Certificate(cert).raw);
const concat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};

/** Each open() takes the next step (the last repeats); an array is delivered, then the stream ends. */
function scripted(steps: ('fail' | 'hang' | Message[])[]): BundleStream & { opened: number } {
  const stream = {
    opened: 0,
    open(signal: AbortSignal): AsyncIterable<Message> {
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
          yield* step;
        },
      };
    },
  };
  return stream;
}

/** A single stream that stays open; push() sends a message on it. */
// eslint-disable-next-line no-unused-vars
function controllable(): BundleStream & { push(message: Message): void } {
  // eslint-disable-next-line no-unused-vars
  let deliver: ((m: Message) => void) | null = null;
  const queue: Message[] = [];
  return {
    push(message) {
      queue.push(message);
      deliver?.(message);
    },
    open(signal) {
      return {
        async *[Symbol.asyncIterator]() {
          for (;;) {
            const next = queue.shift();
            if (next !== undefined) {
              yield next;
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

describe('splitDerCertificates', () => {
  test.skipIf(!hasOpenssl)('splits concatenated certificates and keeps each intact', () => {
    const a = makePki();
    const b = makePki();
    try {
      const parts = splitDerCertificates(concat(der(a.caCert), der(b.caCert)));
      expect(parts).toHaveLength(2);
      expect(Buffer.from(parts[0]).equals(Buffer.from(der(a.caCert)))).toBe(true);
      expect(Buffer.from(parts[1]).equals(Buffer.from(der(b.caCert)))).toBe(true);
    } finally {
      rmSync(a.dir, { recursive: true, force: true });
      rmSync(b.dir, { recursive: true, force: true });
    }
  });

  test('returns nothing for empty input and rejects malformed data', () => {
    expect(splitDerCertificates(new Uint8Array())).toEqual([]);
    expect(() => splitDerCertificates(new Uint8Array([1, 2, 3]))).toThrow(/malformed/);
    // declares 16 bytes but carries 1
    expect(() => splitDerCertificates(new Uint8Array([0x30, 0x10, 0x00]))).toThrow(/malformed/);
  });
});

describe('X509BundleSource', () => {
  const sources: X509BundleSource[] = [];
  const make = (stream: BundleStream): X509BundleSource => {
    const s = new X509BundleSource(stream, fast);
    sources.push(s);
    return s;
  };
  afterEach(() => {
    sources.splice(0).forEach((s) => {
      s.close();
    });
  });

  test.skipIf(!hasOpenssl)('merges the bundles of every trust domain', async () => {
    const a = makePki();
    const b = makePki();
    try {
      const source = make(
        scripted([
          [{ bundles: { 'b.example': der(b.caCert), 'a.example': der(a.caCert) } }],
          'hang',
        ]),
      );
      const certs = await source.waitForFirst(2000);
      expect(certs).toHaveLength(2);
    } finally {
      rmSync(a.dir, { recursive: true, force: true });
      rmSync(b.dir, { recursive: true, force: true });
    }
  });

  test('skips messages without certificates', async () => {
    const pki = hasOpenssl ? makePki() : null;
    if (pki === null) {
      return;
    }
    try {
      const source = make(
        scripted([
          [
            { bundles: {} },
            { bundles: { x: new Uint8Array() } },
            { bundles: { x: der(pki.caCert) } },
          ],
          'hang',
        ]),
      );
      expect(await source.waitForFirst(2000)).toHaveLength(1);
    } finally {
      rmSync(pki.dir, { recursive: true, force: true });
    }
  });

  test('retries while SPIRE has not issued the identity, then times out with the reason', async () => {
    const stream = scripted(['fail']);
    const source = make(stream);
    await expect(source.waitForFirst(80)).rejects.toThrow(
      /X\.509 trust bundle.*within 0\.08s.*no identity issued/,
    );
    expect(stream.opened).toBeGreaterThan(1);
  });
});

describe.skipIf(!hasOpenssl)('jwt transport over TLS', () => {
  let oldCa: Pki;
  let newCa: Pki;
  let server: http2.Http2SecureServer;
  let port: number;
  const sessions = new Set<http2.ServerHttp2Session>();

  beforeAll(async () => {
    oldCa = makePki();
    newCa = makePki();
    // The server's certificate comes from the *new* CA, as after a CA rotation.
    const creds = newCa.issue('localhost', 'DNS:localhost,IP:127.0.0.1');
    server = http2.createSecureServer({ cert: creds.cert, key: creds.key });
    server.on('session', (session) => sessions.add(session));
    server.on('stream', (stream) => {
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
    sessions.forEach((s) => {
      s.destroy();
    });
    rmSync(oldCa.dir, { recursive: true, force: true });
    rmSync(newCa.dir, { recursive: true, force: true });
  });

  const config = (timeoutSeconds = 5): Config => {
    const c = new Config(`127.0.0.1:${String(port)}`, '/unused', 'jwt', 'audience');
    c.tlsServerName = 'localhost';
    c.spiffeSvidTimeout = timeoutSeconds;
    return c;
  };
  const getSync = (transport: Awaited<ReturnType<typeof createJwtTransportFromSource>>) =>
    createClient(models.store_v1.SyncService, transport).getSync({ syncId: 'x' });

  test('the same client trusts the new CA once the bundle rotates', async () => {
    const stream = controllable();
    stream.push({ bundles: { 'example.org': der(oldCa.caCert) } });
    const transport = await createJwtTransportFromSource(
      config(),
      new X509BundleSource(stream, fast),
    );

    // Only the old CA is trusted, so the server's certificate is rejected.
    await expect(getSync(transport)).rejects.toThrow();

    // SPIRE rotates the CA: the bundle now carries the old and the new authority.
    stream.push({ bundles: { 'example.org': concat(der(oldCa.caCert), der(newCa.caCert)) } });
    await expect
      .poll(() =>
        getSync(transport).then(
          () => true,
          () => false,
        ),
      )
      .toBe(true);
    transport.close();
  });

  test('client creation waits for a late first bundle', async () => {
    const late = { bundles: { 'example.org': der(newCa.caCert) } };
    const source = new X509BundleSource(scripted(['fail', 'fail', [late], 'hang']), fast);
    const transport = await createJwtTransportFromSource(config(), source);
    await getSync(transport);
    transport.close();
  });

  test('client creation fails once the timeout has passed', async () => {
    const source = new X509BundleSource(scripted(['fail']), fast);
    await expect(createJwtTransportFromSource(config(0.05), source)).rejects.toThrow(
      /X\.509 trust bundle.*no identity issued/,
    );
  });
});
