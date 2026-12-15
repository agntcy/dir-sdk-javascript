# JavaScript / TypeScript SDK

[![npm version](https://img.shields.io/npm/v/agntcy-dir.svg)](https://www.npmjs.com/package/agntcy-dir)

The Directory JavaScript SDK (`agntcy-dir`) provides a high-level client for interacting with the
Directory gRPC API from Node.js applications. The package ships TypeScript types and works with
both JavaScript and TypeScript projects.

!!! note

    The SDK targets Node.js only and does not work in browser or edge-runtime environments.

Source and issue tracker: [github.com/agntcy/dir-sdk-javascript](https://github.com/agntcy/dir-sdk-javascript)

## Features

| API | Methods |
|-----|---------|
| **Store** | `push`, `pull`, `lookup`, `delete`, `push_referrer`, `pull_referrer`, `deleteReferrer` |
| **Search** | `searchRecords`, `searchCIDs` |
| **Routing** | `publish`, `unpublish`, `list`, `searchRouting` |
| **Publication** | `create_publication`, `get_publication`, `list_publication` |
| **Naming** | `resolve`, `getVerificationInfo` |
| **Sync** | `create_sync`, `get_sync`, `list_syncs`, `delete_sync` |
| **Events** | `listen` (async iterable server-stream) |
| **Signing** | `sign` (native, key or OIDC), `verify` (local, or cached server result with `fromServer`) |

## Installation

Requires [Node.js](https://nodejs.org/en/) and [npm](https://www.npmjs.com/).

1. Initialize the project:

    ```bash
    npm init -y
    ```

1. Add the SDK:

    ```bash
    npm install agntcy-dir
    ```

## Configuration

The `Config` constructor accepts positional parameters. All parameters have defaults, so you only
need to pass what differs from the defaults.

### Environment variables

```bash
# Insecure (local development)
export DIRECTORY_CLIENT_SERVER_ADDRESS="localhost:8888"

# X.509 / SPIFFE
export DIRECTORY_CLIENT_SERVER_ADDRESS="localhost:8888"
export DIRECTORY_CLIENT_AUTH_MODE="x509"
export DIRECTORY_CLIENT_SPIFFE_SOCKET_PATH="/tmp/agent.sock"
# Seconds to wait for SPIRE to issue the first X.509-SVID, or trust bundle in jwt mode (default 30)
export DIRECTORY_CLIENT_SPIFFE_SVID_TIMEOUT="30"

# JWT / SPIFFE
export DIRECTORY_CLIENT_AUTH_MODE="jwt"
export DIRECTORY_CLIENT_SPIFFE_SOCKET_PATH="/tmp/agent.sock"
export DIRECTORY_CLIENT_JWT_AUDIENCE="spiffe://example.org/dir-server"

# TLS (custom CA / mTLS)
export DIRECTORY_CLIENT_AUTH_MODE="tls"
export DIRECTORY_CLIENT_TLS_CA_FILE="/path/to/ca.crt"
export DIRECTORY_CLIENT_TLS_CERT_FILE="/path/to/client.crt"
export DIRECTORY_CLIENT_TLS_KEY_FILE="/path/to/client.key"
```

Then create a client from the environment:

```js
import { Client } from 'agntcy-dir';

const client = new Client();  // reads DIRECTORY_CLIENT_* env vars
```

### Direct instantiation

```js
import { Config, Client } from 'agntcy-dir';

// Insecure (local development only)
const config = new Config("localhost:8888");
const client = new Client(config);

// X.509 with SPIRE
const x509Config = new Config(
    "localhost:8888",        // serverAddress
    "/tmp/agent.sock",       // spiffeEndpointSocket
    "x509"                   // authMode
);
const x509Transport = await Client.createGRPCTransport(x509Config);
const x509Client = new Client(x509Config, x509Transport);

// JWT with SPIRE
const jwtConfig = new Config(
    "localhost:8888",
    "/tmp/agent.sock",
    "jwt",
    "spiffe://example.org/dir-server"  // jwtAudience
);
const jwtTransport = await Client.createGRPCTransport(jwtConfig);
const jwtClient = new Client(jwtConfig, jwtTransport);
```

## OAuth 2.0 / OIDC bearer auth

Use `authMode: 'oidc'` when your deployment expects a Bearer token on gRPC (e.g. via an
Envoy gateway that validates OIDC tokens).

```bash
export DIRECTORY_CLIENT_AUTH_MODE="oidc"
export DIRECTORY_CLIENT_SERVER_ADDRESS="directory.example.com:443"
export DIRECTORY_CLIENT_OIDC_ISSUER="https://your-idp-provider.example.com"
export DIRECTORY_CLIENT_OIDC_CLIENT_ID="your-app-client-id"
# Optional — use a random placeholder for public clients:
export DIRECTORY_CLIENT_OIDC_CLIENT_SECRET="random-non-secret-string"
export DIRECTORY_CLIENT_OIDC_REDIRECT_URI="http://localhost:8484/callback"
# Optional: comma-separated extra scopes
# export DIRECTORY_CLIENT_OIDC_SCOPES="openid,profile,email"
# Optional: non-interactive use — skip the browser flow
export DIRECTORY_CLIENT_AUTH_TOKEN="your-access-token"
```

**Interactive PKCE login** (opens a browser):

```js
import { Client } from 'agntcy-dir';

// After exporting the variables above (or building a Config with authMode: 'oidc'):
const client = new Client();
if (!client.hasCachedOAuthToken()) {
    await client.authenticateOAuthPkce();
}
```

**Non-interactive** (CI / pre-issued token):

```js
import { Config, Client } from 'agntcy-dir';

const config = new Config(
    "directory.example.com:443",
    undefined,   // spiffeEndpointSocket
    "oidc",      // authMode
    undefined,   // jwtAudience
    undefined,   // tlsCaFile
    undefined,   // tlsCertFile
    undefined,   // tlsKeyFile
    "your-access-token"  // authToken
);
const client = new Client(config);
```

Interactive sessions are cached at `$XDG_CONFIG_HOME/dirctl/auth-token.json` (or
`~/.config/dirctl/auth-token.json`) and shared with the `dirctl` CLI.

## Usage

### Store — push and pull records

```js
import { Client } from 'agntcy-dir';

const client = new Client();

// Push a record
const encoder = new TextEncoder();
const record = { blob: encoder.encode(JSON.stringify({ name: "my-agent", version: "1.0.0" })) };

const refs = await client.push([record]);
const cid = refs[0].cid;
console.log(`Pushed record CID: ${cid}`);

// Pull it back
const records = await client.pull(refs);

// Look up metadata only (no content download)
const metas = await client.lookup(refs);
```

### Routing — publish and discover

```js
// Publish a CID to the routing layer
await client.publish({ cid });

// List published records
const responses = await client.list({});
for (const resp of responses) {
    console.log(resp.cid);
}

// Search the routing layer
const results = await client.searchRouting({ query: "my skill" });

// Unpublish
await client.unpublish({ cid });
```

### Search

```js
// Full-text / semantic record search
const results = await client.searchRecords({ query: "my-agent" });

// CID-only search
const cids = await client.searchCIDs({ query: "my-agent" });
```

### Naming — resolve and verify

```js
// Resolve a name to a record reference
const resp = await client.resolve({ name: "my-agent", version: "1.0.0" });
console.log(resp.ref.cid);

// Get signing/verification metadata
const info = await client.getVerificationInfo({ name: "my-agent", version: "1.0.0" });
```

### Events — real-time streaming

```js
const stream = client.listen({});
for await (const event of stream) {
    console.log(event);
}
```

### Runtime discovery — find running workloads

`RuntimeClient` talks to the runtime discovery API (`agntcy.dir.runtime.v1.DiscoveryService`) served
by [dir-runtime](https://github.com/agntcy/dir-runtime) and `dirctl daemon`. It connects to
dir-runtime's own address (`http://localhost:8888` by default), separately from `Client`, so
Directory credentials are never sent to it.

```js
import { RuntimeClient } from 'agntcy-dir';

const runtime = new RuntimeClient('http://localhost:8888');

// List workloads, optionally filtered by labels, runtime types and locator protocols
const workloads = await runtime.listWorkloads({
    labels: { 'org.agntcy/discover': 'true' },
    runtimeTypes: ['kubernetes'],
    locatorProtocols: ['tcp'],
});
for (const w of workloads) {
    console.log(w.id, w.name, w.locators.map((l) => l.url));
}

// Get one workload by hostname or ID
const workload = await runtime.getWorkload({ id: workloads[0].id });
```

### Signing and verification

```js
import { create } from '@bufbuild/protobuf';
import { models } from 'agntcy-dir';

// Sign a record natively with a cosign key (PEM content or a key file path).
// The public key and the signature are pushed to the store as referrers.
await client.sign(create(models.sign_v1.SignRequestSchema, {
    recordRef: { cid },
    provider: {
        request: {
            case: 'key',
            value: { privateKey: 'cosign.key', password: Buffer.from('key-password') },
        },
    },
}));

// Keyless signing with an OIDC token (Fulcio certificate, Rekor and TSA)
await client.sign(create(models.sign_v1.SignRequestSchema, {
    recordRef: { cid },
    provider: { request: { case: 'oidc', value: { idToken: process.env.OIDC_TOKEN } } },
}));

// Verify the record signatures locally (key, OIDC identity or any provider)
const resp = await client.verify(create(models.sign_v1.VerifyRequestSchema, {
    recordRef: { cid },
}));
console.log(resp.success, resp.signers);

// Or fetch the server-side (cached) verification result
await client.verify(create(models.sign_v1.VerifyRequestSchema, {
    recordRef: { cid },
    fromServer: true,
}));
```

## Error handling

gRPC errors from `@connectrpc/connect` are thrown as `ConnectError`. Check `error.code` against
the `Code` enum:

```js
import { Client } from 'agntcy-dir';
import { ConnectError, Code } from '@connectrpc/connect';

try {
    const records = await client.pull([ref]);
} catch (e) {
    if (e instanceof ConnectError) {
        if (e.code === Code.NotFound) {
            console.error("Record not found");
        } else if (e.code === Code.Unavailable) {
            console.error("Server unavailable");
        } else {
            console.error(`gRPC error ${e.code}: ${e.message}`);
        }
    }
}
```

Common codes: `Code.NotFound`, `Code.AlreadyExists`, `Code.Unavailable`,
`Code.PermissionDenied`, `Code.InvalidArgument`.

## Prerequisites

- [Node.js](https://nodejs.org/en/) 22.22.2, 24.15.0 or higher
- [npm](https://www.npmjs.com/) package manager
- A running Directory server — see [Quickstart](dir-quickstart.md) or
  [Kubernetes Deployment](dir-deployment-kubernetes.md)

## Examples

### `examples/example.js`

**Source:** [`examples/example.js`](https://github.com/agntcy/dir-sdk-javascript/blob/main/examples/example.js)

Demonstrates the core store and routing workflow end-to-end:

1. Pushes two OASF records and prints their references
2. Pulls the records back and prints their content
3. Looks up record metadata (without re-downloading content)
4. Searches CIDs by skill ID
5. Searches CIDs by annotation key:value (`env:prod`)
6. Publishes the records to the routing layer
7. Lists routing entries filtered by skill path
8. Unpublishes the records
9. Deletes both records from the store

**Run:**

```bash
cd examples
npm install
npm run example
```
