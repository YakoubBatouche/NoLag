# Historical 0.1.0 fixture lockfile

This committed lockfile is a generated pnpm v9 lockfile pinned to **pnpm 9.15.0**.
It matches the historical 0.1.0 desktop dependency manifest plus the build-only
`@tauri-apps/cli: 2.13.1` dependency applied by
`Prepare-NoLagLegacyInstallerFixture.ps1`. The legacy source revision predates
a tracked pnpm lockfile, so CI copies this fixture lock into an isolated checkout
of commit `8311a2e40abfe4aa3f421b3344ee5779b20d6126` and installs with
`pnpm install --frozen-lockfile`. Dependency versions and integrity hashes are
committed; CI cannot silently resolve newer packages.
