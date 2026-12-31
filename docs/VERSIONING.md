# Version source

The root `package.json` `version` is the only release version a human
chooses. Everything else is derived or checked:

- `package.json` (`badtower`, `"private": false`, plus exact `@badtower/station-core` and `@badtower/plugin-cordinary` dependency pins)
- `packages/station-core/package.json` (`@badtower/station-core`, `"private": false`)
- `packages/plugin-cordinary/package.json` (`@badtower/plugin-cordinary`, `"private": false`, plus exact `@badtower/station-core` dependency pin)
- `apps/station/package.json` (`badtower-station`, `"private": true`, plus exact `@badtower/station-core` and `@badtower/plugin-cordinary` dependency pins)
- `package-lock.json` (root and each workspace entry, names, versions, and internal `@badtower/*` dependency pins)
- the newest `## [<version>]` heading in `CHANGELOG.md`

`npm run check:version` fails if any of those disagree. It runs first in
`npm run check` and in the CI `source` and `release` workflows, so a bump
cannot land half-applied.

## Bumping and releasing

1. Change the root `package.json` version and its `@badtower/*` dependency versions.
2. Change every workspace manifest (`packages/station-core`, `packages/plugin-cordinary`, `apps/station`) and its `@badtower/*` dependency pins to the same version.
3. Refresh the lockfile (`npm install --package-lock-only`) so `package-lock.json` matches.
4. Add a `CHANGELOG.md` entry with `## [<version>]` as the newest heading.
5. Run `npm run check:version` and `npm run check`.
6. Tag `v<version>` to trigger `.github/workflows/release.yml`, which re-verifies the tag and publishes `@badtower/station-core`, `@badtower/plugin-cordinary`, and `badtower` in topological order via npm OIDC Trusted Publishing (`--provenance --access public`).

The current source version is `0.0.0-preview.0`. It is a preview
baseline, not a claim that a tag, image, or hosted deployment exists.

## Native contract version is separate

The native contract has its own `major.minor` identifier (`1.0`) and its
own change rules in `NATIVE-CONTRACT.md`. A package release may ship the
same contract version; a contract change must update the contract
constant, docs, test and changelog in the same commit. Do not use the
package version to decide native wire compatibility.
