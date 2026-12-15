// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

import { createClient as createClientSpiffe, type X509SVID } from 'spiffe';

/** Source of X.509-SVIDs, as exposed by the SPIFFE Workload API. */
export interface SvidStream {
  /** Opens one `FetchX509SVID` call and yields its response messages. */
  // eslint-disable-next-line no-unused-vars
  open(signal: AbortSignal): AsyncIterable<{ svids: X509SVID[] }>;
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

export interface X509SvidSourceOptions {
  /** First delay before re-opening a failed stream. Default 500 ms. */
  retryInitialMs?: number;
  /** Upper bound of the retry delay. Default 5000 ms. */
  retryMaxMs?: number;
}

/**
 * Keeps the Workload API `FetchX509SVID` stream open and remembers the latest
 * default X.509-SVID, so that rotations of the SVID or of the trust bundle
 * reach the transport. A failed or ended stream is re-opened with backoff.
 */
export class X509SvidSource {
  private current: X509SVID | null = null;
  private lastError: unknown = null;
  // eslint-disable-next-line no-unused-vars
  private readonly listeners = new Set<(svid: X509SVID) => void>();
  private readonly waiters = new Set<() => void>();
  private readonly abort = new AbortController();
  private readonly retryInitialMs: number;
  private readonly retryMaxMs: number;

  constructor(stream: SvidStream | string, options: X509SvidSourceOptions = {}) {
    const source = typeof stream === 'string' ? workloadApiStream(stream) : stream;
    this.retryInitialMs = options.retryInitialMs ?? 500;
    this.retryMaxMs = options.retryMaxMs ?? 5000;
    void this.run(source);
  }

  /** The latest SVID, or null while none has been issued. */
  get svid(): X509SVID | null {
    return this.current;
  }

  /** Calls `listener` whenever SPIRE sends an SVID that differs from the last one. */
  // eslint-disable-next-line no-unused-vars
  onUpdate(listener: (svid: X509SVID) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /**
   * Resolves with the first SVID. While SPIRE has not issued the identity
   * ("no identity issued") the stream is retried until `timeoutMs` has passed.
   */
  async waitForFirst(timeoutMs: number): Promise<X509SVID> {
    if (this.current !== null) {
      return this.current;
    }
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
        `failed to fetch X.509-SVID from SPIRE within ${String(timeoutMs / 1000)}s${reason}`,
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

  private async run(source: SvidStream): Promise<void> {
    const signal = this.abort.signal;
    let delay = this.retryInitialMs;
    while (!signal.aborted) {
      try {
        for await (const message of source.open(signal)) {
          if (message.svids.length === 0) {
            continue;
          }
          delay = this.retryInitialMs;
          this.lastError = null;
          const next = message.svids[0];
          const changed = this.current === null || !sameSvid(this.current, next);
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
