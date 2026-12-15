// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

import { createClient as createClientSpiffe, type X509SVID } from 'spiffe';

/** Source of X.509-SVIDs, as exposed by the SPIFFE Workload API. */
export interface SvidStream {
  /** Opens one `FetchX509SVID` call and yields its response messages. */
  // eslint-disable-next-line no-unused-vars
  open(signal: AbortSignal): AsyncIterable<{ svids: X509SVID[] }>;
}

/** Source of X.509 trust bundles, as exposed by the SPIFFE Workload API. */
export interface BundleStream {
  /** Opens one `FetchX509Bundles` call and yields its response messages. */
  // eslint-disable-next-line no-unused-vars
  open(signal: AbortSignal): AsyncIterable<{ bundles: Record<string, Uint8Array> }>;
}

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve();
      return;
    }
    const timer = setTimeout(done, ms);
    function done(): void {
      clearTimeout(timer);
      signal.removeEventListener('abort', done);
      resolve();
    }
    signal.addEventListener('abort', done, { once: true });
  });
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/** True when two SVIDs carry the same certificate, key and trust bundle. */
export function sameSvid(a: X509SVID, b: X509SVID): boolean {
  return (
    sameBytes(a.x509Svid, b.x509Svid) &&
    sameBytes(a.x509SvidKey, b.x509SvidKey) &&
    sameBytes(a.bundle, b.bundle)
  );
}

function workloadApiStream(socket: string): SvidStream {
  const client = createClientSpiffe(socket);
  return {
    open: (signal) => ({
      [Symbol.asyncIterator]: () =>
        client.fetchX509SVID({}, { abort: signal }).responses[Symbol.asyncIterator](),
    }),
  };
}

function workloadApiBundleStream(socket: string): BundleStream {
  const client = createClientSpiffe(socket);
  return {
    open: (signal) => ({
      [Symbol.asyncIterator]: () =>
        client.fetchX509Bundles({}, { abort: signal }).responses[Symbol.asyncIterator](),
    }),
  };
}

/**
 * Splits concatenated ASN.1 DER certificates, as the Workload API delivers
 * them, into one buffer per certificate.
 */
export function splitDerCertificates(der: Uint8Array): Uint8Array[] {
  const certs: Uint8Array[] = [];
  let offset = 0;
  while (offset < der.length) {
    if (der[offset] !== 0x30 || offset + 2 > der.length) {
      throw new Error('malformed DER certificate data');
    }
    let length = der[offset + 1];
    let header = 2;
    if (length >= 0x80) {
      const count = length & 0x7f;
      if (count === 0 || count > 4 || offset + 2 + count > der.length) {
        throw new Error('malformed DER certificate data');
      }
      length = 0;
      for (let i = 0; i < count; i++) {
        length = length * 256 + der[offset + 2 + i];
      }
      header += count;
    }
    const end = offset + header + length;
    if (end > der.length) {
      throw new Error('malformed DER certificate data');
    }
    certs.push(der.slice(offset, end));
    offset = end;
  }
  return certs;
}

export interface WorkloadSourceOptions {
  /** First delay before re-opening a failed stream. Default 500 ms. */
  retryInitialMs?: number;
  /** Upper bound of the retry delay. Default 5000 ms. */
  retryMaxMs?: number;
}

/** @deprecated Use {@link WorkloadSourceOptions}. */
export type X509SvidSourceOptions = WorkloadSourceOptions;

/**
 * Keeps a Workload API stream open and remembers its latest value, so that
 * rotations reach the transport. A failed or ended stream is re-opened with
 * backoff, and the last value is kept while it is down.
 */
class WorkloadSource<M, V> {
  private current: V | null = null;
  private lastError: unknown = null;
  // eslint-disable-next-line no-unused-vars
  private readonly listeners = new Set<(value: V) => void>();
  private readonly waiters = new Set<() => void>();
  private readonly abort = new AbortController();
  private readonly retryInitialMs: number;
  private readonly retryMaxMs: number;

  // eslint-disable-next-line no-unused-vars
  private readonly stream: { open(signal: AbortSignal): AsyncIterable<M> };
  // eslint-disable-next-line no-unused-vars
  private readonly pick: (message: M) => V | null;
  // eslint-disable-next-line no-unused-vars
  private readonly same: (a: V, b: V) => boolean;
  private readonly what: string;

  constructor(
    // eslint-disable-next-line no-unused-vars
    stream: { open(signal: AbortSignal): AsyncIterable<M> },
    // eslint-disable-next-line no-unused-vars
    pick: (message: M) => V | null,
    // eslint-disable-next-line no-unused-vars
    same: (a: V, b: V) => boolean,
    what: string,
    options: WorkloadSourceOptions,
  ) {
    this.stream = stream;
    this.pick = pick;
    this.same = same;
    this.what = what;
    this.retryInitialMs = options.retryInitialMs ?? 500;
    this.retryMaxMs = options.retryMaxMs ?? 5000;
    void this.run();
  }

  /** The latest value, or null while SPIRE has issued none. */
  protected get latest(): V | null {
    return this.current;
  }

  /** Calls `listener` whenever SPIRE sends a value that differs from the last one. */
  // eslint-disable-next-line no-unused-vars
  onUpdate(listener: (value: V) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /**
   * Resolves with the first value. While SPIRE has not issued it (for example
   * "no identity issued") the stream is retried until `timeoutMs` has passed.
   */
  async waitForFirst(timeoutMs: number): Promise<V> {
    if (this.current === null) {
      await new Promise<void>((resolve) => {
        const done = (): void => {
          clearTimeout(timer);
          this.waiters.delete(done);
          resolve();
        };
        const timer = setTimeout(done, timeoutMs);
        this.waiters.add(done);
      });
    }
    if (this.current === null) {
      const reason = this.lastError instanceof Error ? `: ${this.lastError.message}` : '';
      throw new Error(
        `failed to fetch ${this.what} from SPIRE within ${String(timeoutMs / 1000)}s${reason}`,
      );
    }
    return this.current;
  }

  /** Stops following the Workload API. */
  close(): void {
    this.abort.abort();
    this.listeners.clear();
    this.wake();
  }

  private wake(): void {
    for (const waiter of this.waiters) {
      waiter();
    }
    this.waiters.clear();
  }

  private async run(): Promise<void> {
    const signal = this.abort.signal;
    let delay = this.retryInitialMs;
    while (!signal.aborted) {
      try {
        for await (const message of this.stream.open(signal)) {
          const next = this.pick(message);
          if (next === null) {
            continue;
          }
          delay = this.retryInitialMs;
          this.lastError = null;
          const changed = this.current === null || !this.same(this.current, next);
          this.current = next;
          this.wake();
          if (changed) {
            for (const listener of [...this.listeners]) {
              listener(next);
            }
          }
        }
      } catch (e) {
        if (signal.aborted) {
          return;
        }
        this.lastError = e;
      }
      await sleep(delay, signal);
      delay = Math.min(delay * 2, this.retryMaxMs);
    }
  }
}

/** Follows the default X.509-SVID, including rotations of the SVID and its trust bundle. */
export class X509SvidSource extends WorkloadSource<{ svids: X509SVID[] }, X509SVID> {
  constructor(stream: SvidStream | string, options: WorkloadSourceOptions = {}) {
    super(
      typeof stream === 'string' ? workloadApiStream(stream) : stream,
      (message) => (message.svids.length > 0 ? message.svids[0] : null),
      sameSvid,
      'X.509-SVID',
      options,
    );
  }

  /** The latest SVID, or null while none has been issued. */
  get svid(): X509SVID | null {
    return this.latest;
  }
}

function sameCertificates(a: Uint8Array[], b: Uint8Array[]): boolean {
  return a.length === b.length && a.every((cert, i) => sameBytes(cert, b[i]));
}

/**
 * Follows the X.509 trust bundles of every trust domain the workload knows,
 * as a flat list of DER certificates. During a CA rotation the list holds the
 * old and the new authority together.
 */
export class X509BundleSource extends WorkloadSource<
  { bundles: Record<string, Uint8Array> },
  Uint8Array[]
> {
  constructor(stream: BundleStream | string, options: WorkloadSourceOptions = {}) {
    super(
      typeof stream === 'string' ? workloadApiBundleStream(stream) : stream,
      (message) => {
        const certs = Object.keys(message.bundles)
          .sort()
          .flatMap((domain) => splitDerCertificates(new Uint8Array(message.bundles[domain])));
        return certs.length > 0 ? certs : null;
      },
      sameCertificates,
      'X.509 trust bundle',
      options,
    );
  }

  /** The latest trust bundle certificates, or null while none have been delivered. */
  get certificates(): Uint8Array[] | null {
    return this.latest;
  }
}
