# Changelog

[agntcy/dir]: https://github.com/agntcy/dir
[agntcy/dir-sdk-javascript]: https://github.com/agntcy/dir-sdk-javascript

## Unreleased

## 1.9.3 (2026-12-15)

This is an SDK-only release. It still targets the Directory v1.9.2 API; there is no Directory v1.9.3, and SDK versions can run ahead of Directory's.

### Fixed

- x509 mode follows SPIFFE X.509-SVID rotation: the transport keeps the Workload API `FetchX509SVID` stream open and
  presents the current SVID and trust bundle on new connections, so a long-lived `Client` keeps connecting after the
  SVID it started with has expired. Client creation now waits for SPIRE to issue the first SVID (retrying on
  "no identity issued") up to `spiffeSvidTimeout` seconds (`DIRECTORY_CLIENT_SPIFFE_SVID_TIMEOUT`, default 30).
- jwt mode follows rotations of the trust bundle the same way, instead of reading it once, so a CA rotation no longer
  leaves a long-lived `Client` trusting only the old authority. It also waits for the first bundle (same timeout)
  instead of failing at once with "no bundles returned", and trusts the bundles of every trust domain rather than
  only the first.
- Certificate chains and trust bundles with several certificates are split into one PEM block per certificate, so
  intermediates and the old and new CA during a rotation are all parsed.

### Added

- `Client.close()` stops following the Workload API in x509 mode.
- `Config.spiffeSvidTimeout`, appended as the last `Config` constructor parameter.

## 1.9.2 (2026-11-27)

### Added

- `RuntimeClient` for the runtime discovery API (`agntcy.dir.runtime.v1.DiscoveryService`): `getWorkload` and
  `listWorkloads` with all `ListWorkloadsRequest` filters. It connects to dir-runtime's own address, separately
  from `Client`, so Directory credentials are never sent to it. Models are exported as `models.runtime_v1`.

## 1.8.1 (2026-10-21)

### Changed

- **Breaking:** signing and verification are implemented natively in TypeScript and no longer shell out to `dirctl`.
  `Client.sign` is now asynchronous and returns a `SignResponse`; `Client.verify` without `fromServer` verifies
  signatures locally against the record referrers.
- **Breaking:** removed the `dirctlPath` and `dockerConfig` configuration options (`Config` constructor parameters,
  `DockerConfig`, `DIRCTL_PATH`, `DIRCTL_IMAGE`, `DIRCTL_IMAGE_TAG`).
- Minimum Node.js version is now `22.22.2` (required by `sigstore`).

### Added

- Native cosign key signing (encrypted cosign keys and plain PEM keys) and OIDC keyless signing via `sigstore`.
- Native key, OIDC and any-provider verification mirroring the Go client.

## 1.8.0 (2026-10-16)

### Changed

- **Breaking:** use identity instead of naming API (#138).
- Updated `@buf/agntcy_dir.bufbuild_es` to track [agntcy/dir][agntcy/dir] `v1.8.0`.
- Bumped the directory chart and `dirctl` image used in CI to `v1.8.0`.

## 1.5.0 (2026-06-18)

### Added

- `AIFinderService` client methods: `listAgents`, `getAgent`, `exportAgent`, and `getWellKnownCatalog`.
- `catalog_v1` model re-exports for AI Catalog protobuf types.
- Integration tests for AI Finder against catalog-projectable OASF records.

### Changed

- Updated `@buf/agntcy_dir.bufbuild_es` to track [agntcy/dir][agntcy/dir] `v1.5.0`.
- Bumped the directory chart and `dirctl` image used in CI to `v1.5.0`.

## 1.4.0 (2026-06-12)

### Added

- `searchRouting` for network-wide `RoutingService.Search`.
- `deleteReferrer` for `StoreService.DeleteReferrer`.
- Annotation-based search support (`RecordQueryType.ANNOTATION`) in tests and examples.

### Changed

- Updated `@buf/agntcy_dir.bufbuild_es` to track [agntcy/dir][agntcy/dir] `v1.4.0`.
- Bumped the directory chart and `dirctl` image used in CI to `v1.4.0`.

## 1.3.0 (2026-05-12)

### Changed

- Updated `@buf/agntcy_dir.bufbuild_es` buf-generated SDK to track
  [agntcy/dir][agntcy/dir] `v1.3.0`.
- Bumped the directory chart and `dirctl` image used in CI to `v1.3.0`.

### Removed

- Removed unused `.cz.toml` Commitizen configuration.

## 1.2.1 (2026-04-15)

### Added

The Directory JavaScript SDK has been migrated from the [agntcy/dir][agntcy/dir]
repository to the [agntcy/dir-sdk-javascript][agntcy/dir-sdk-javascript] repository.
