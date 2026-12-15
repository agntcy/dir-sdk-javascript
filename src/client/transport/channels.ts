// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'node:fs';
import type * as http2 from 'node:http2';

import type { ContextValues, StreamResponse, Transport, UnaryResponse } from '@connectrpc/connect';
import type {
  DescMessage,
  DescMethodStreaming,
  DescMethodUnary,
  MessageInitShape,
} from '@bufbuild/protobuf';
import { createGrpcTransport as createConnectGrpcTransport } from '@connectrpc/connect-node';
import type { X509SVID } from 'spiffe';

import type { Config } from '../config.js';
import type { OAuthTokenHolder } from '../auth/oauthPkce.js';
import { createBearerAuthInterceptor, createJwtAuthInterceptor } from './interceptors.js';
import { X509BundleSource, X509SvidSource, splitDerCertificates } from './x509Source.js';

function convertToPEM(bytes: Uint8Array, label: string): string {
  let binary = '';
  const len = bytes.byteLength;
  for (let i = 0; i < len; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  const base64String = btoa(binary);
  const lines = base64String.match(/.{1,64}/g) ?? [];
  return [`-----BEGIN ${label}-----`, ...lines, `-----END ${label}-----`].join('\n');
}

/** One PEM block per DER certificate, so chains and bundles with several certificates parse. */
function certificatesToPEM(der: Uint8Array | Uint8Array[]): string {
  const certs = Array.isArray(der) ? der : splitDerCertificates(der);
  return certs.map((cert) => convertToPEM(cert, 'CERTIFICATE')).join('\n');
}

function secureNodeOptions(
  config: Config,
  base: http2.SecureClientSessionOptions,
): http2.SecureClientSessionOptions {
  const out: http2.SecureClientSessionOptions = { ...base };
  const sn = config.tlsServerName.trim();
  if (sn !== '') {
    out.servername = sn;
  }
  return out;
}

export function createOidcTransport(config: Config, holder: OAuthTokenHolder): Transport {
  let ca: string | undefined;
  if (config.tlsCaFile !== '') {
    try {
      ca = readFileSync(config.tlsCaFile).toString();
    } catch (e) {
      throw new Error(`Failed to read TLS CA file: ${(e as Error).message}`, { cause: e });
    }
  }
  const nodeBase: http2.SecureClientSessionOptions = {};
  if (ca !== undefined) {
    nodeBase.ca = ca;
  }
  return createConnectGrpcTransport({
    baseUrl: config.serverAddress,
    interceptors: [createBearerAuthInterceptor(holder)],
    nodeOptions: secureNodeOptions(config, nodeBase),
  });
}

/**
 * Transport that follows SVID rotation: calls go to the current inner
 * transport, and `update` swaps in one built from a newer SVID. Connections
 * already open keep working; new connections use the new certificate.
 */
export class RotatingTransport implements Transport {
  private inner: Transport;
  private readonly source: { close(): void } | null;

  constructor(inner: Transport, source: { close(): void } | null = null) {
    this.inner = inner;
    this.source = source;
  }

  update(next: Transport): void {
    this.inner = next;
  }

  unary<I extends DescMessage, O extends DescMessage>(
    method: DescMethodUnary<I, O>,
    signal: AbortSignal | undefined,
    timeoutMs: number | undefined,
    header: HeadersInit | undefined,
    input: MessageInitShape<I>,
    contextValues?: ContextValues,
  ): Promise<UnaryResponse<I, O>> {
    return this.inner.unary(method, signal, timeoutMs, header, input, contextValues);
  }

  stream<I extends DescMessage, O extends DescMessage>(
    method: DescMethodStreaming<I, O>,
    signal: AbortSignal | undefined,
    timeoutMs: number | undefined,
    header: HeadersInit | undefined,
    input: AsyncIterable<MessageInitShape<I>>,
    contextValues?: ContextValues,
  ): Promise<StreamResponse<I, O>> {
    return this.inner.stream(method, signal, timeoutMs, header, input, contextValues);
  }

  /** Stops following the Workload API; the current transport stays usable. */
  close(): void {
    this.source?.close();
  }
}

function x509TransportFor(config: Config, svid: X509SVID): Transport {
  return createConnectGrpcTransport({
    baseUrl: config.serverAddress,
    nodeOptions: secureNodeOptions(config, {
      ca: certificatesToPEM(svid.bundle),
      cert: certificatesToPEM(svid.x509Svid),
      key: convertToPEM(svid.x509SvidKey, 'PRIVATE KEY'),
    }),
  });
}

/**
 * Builds the x509 transport from a source: waits for the first SVID (up to
 * `config.spiffeSvidTimeout` seconds) and then follows its rotations.
 */
export async function createX509TransportFromSource(
  config: Config,
  source: X509SvidSource,
): Promise<RotatingTransport> {
  let first: X509SVID;
  try {
    first = await source.waitForFirst(config.spiffeSvidTimeout * 1000);
  } catch (e) {
    source.close();
    throw e;
  }
  const transport = new RotatingTransport(x509TransportFor(config, first), source);
  source.onUpdate((svid) => {
    transport.update(x509TransportFor(config, svid));
  });
  return transport;
}

async function createX509Transport(config: Config): Promise<Transport> {
  if (config.spiffeEndpointSocket === '') {
    throw new Error('SPIFFE socket path is required for X.509 authentication');
  }
  return createX509TransportFromSource(config, new X509SvidSource(config.spiffeEndpointSocket));
}

function jwtTransportFor(config: Config, bundle: Uint8Array[]): Transport {
  return createConnectGrpcTransport({
    baseUrl: config.serverAddress,
    interceptors: [createJwtAuthInterceptor(config)],
    nodeOptions: secureNodeOptions(config, {
      ca: certificatesToPEM(bundle),
    }),
  });
}

/**
 * Builds the jwt transport from a trust bundle source: waits for the first
 * bundle (up to `config.spiffeSvidTimeout` seconds) and then follows its
 * rotations. The JWT-SVID itself is fetched on every request.
 */
export async function createJwtTransportFromSource(
  config: Config,
  source: X509BundleSource,
): Promise<RotatingTransport> {
  let first: Uint8Array[];
  try {
    first = await source.waitForFirst(config.spiffeSvidTimeout * 1000);
  } catch (e) {
    source.close();
    throw e;
  }
  const transport = new RotatingTransport(jwtTransportFor(config, first), source);
  source.onUpdate((bundle) => {
    transport.update(jwtTransportFor(config, bundle));
  });
  return transport;
}

async function createJWTTransport(config: Config): Promise<Transport> {
  if (config.spiffeEndpointSocket === '') {
    throw new Error('SPIFFE socket path is required for JWT authentication');
  }
  return createJwtTransportFromSource(config, new X509BundleSource(config.spiffeEndpointSocket));
}

async function createTLSTransport(config: Config): Promise<Transport> {
  if (config.tlsCaFile === '') {
    throw new Error('TLS CA file is required for TLS authentication');
  }
  if (config.tlsCertFile === '') {
    throw new Error('TLS certificate file is required for TLS authentication');
  }
  if (config.tlsKeyFile === '') {
    throw new Error('TLS key file is required for TLS authentication');
  }

  let root_ca: string;
  let cert_chain: string;
  let private_key: string;

  try {
    root_ca = readFileSync(config.tlsCaFile).toString();
    cert_chain = readFileSync(config.tlsCertFile).toString();
    private_key = readFileSync(config.tlsKeyFile).toString();
  } catch (e) {
    console.error('Error reading file:', (e as Error).message);
    throw e;
  }

  return createConnectGrpcTransport({
    baseUrl: config.serverAddress,
    nodeOptions: secureNodeOptions(config, {
      ca: root_ca,
      cert: cert_chain,
      key: private_key,
    }),
  });
}

export async function createGrpcTransport(
  config: Config,
  options?: { oidcTokenHolder?: OAuthTokenHolder },
): Promise<Transport> {
  switch (config.authMode) {
    case '':
      return createConnectGrpcTransport({
        baseUrl: config.serverAddress,
      });

    case 'jwt':
      return await createJWTTransport(config);

    case 'x509':
      return await createX509Transport(config);

    case 'tls':
      return await createTLSTransport(config);

    case 'oidc': {
      const holder = options?.oidcTokenHolder;
      if (holder === undefined) {
        throw new Error('createGrpcTransport: authMode oidc requires options.oidcTokenHolder');
      }
      return createOidcTransport(config, holder);
    }

    default:
      throw new Error(`Unsupported auth mode: ${config.authMode}`);
  }
}
