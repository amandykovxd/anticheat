---
layout: default
title: Verifying Releases
---

# Verifying releases

The `release` workflow (`.github/workflows/release.yml`) runs when a `v*` tag
is pushed. It builds every package from the tag with the same jobs as
`build-and-test`, then attaches to the GitHub release:

- the packages (`anticheat-x64.zip`, `anticheat-Win32.zip`,
  `anticheat-macos.zip`, `anticheat-linux-x64.zip`,
  `AcTelemetry-unsigned-x64.zip`);
- the engine integration packages, built by
  `tools/package_engine_integrations.py` from the integration examples and
  the x64 collector of the same build (`anticheat-unreal-plugin.zip`,
  `anticheat-godot-addon.zip`, `anticheat-unity-package.zip`,
  `anticheat-unity-package.tgz`), from v0.6.0 on.
  They and `anticheat-x64.zip` / `anticheat-Win32.zip` include
  `attestation-digest.txt`, the collector's `--version` and
  `--print-attestation-digest` output written by CI from the packaged exe,
  for registering the release with `--trusted-collector`;
- `SHA256SUMS` for those packages;
- `<file>.sigstore.json`: a Sigstore bundle per file, signed keylessly with
  the workflow's GitHub OIDC identity;
- `multiple.intoto.jsonl`: SLSA v1 build provenance from
  `slsa-framework/slsa-github-generator`, covering every package and
  `SHA256SUMS`.

Check a downloaded file's signature with
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```sh
cosign verify-blob \
  --bundle anticheat-x64.zip.sigstore.json \
  --certificate-identity-regexp '^https://github.com/amandykovxd/anticheat/.github/workflows/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  anticheat-x64.zip
```

For a release built by the release workflow you can pin the identity exactly:
`--certificate-identity https://github.com/amandykovxd/anticheat/.github/workflows/release.yml@refs/tags/vX.Y.Z`.

Check the build provenance with
[slsa-verifier](https://github.com/slsa-framework/slsa-verifier):

```sh
slsa-verifier verify-artifact \
  --provenance-path multiple.intoto.jsonl \
  --source-uri github.com/amandykovxd/anticheat \
  --source-tag vX.Y.Z \
  anticheat-x64.zip
```

Then compare the packages with `sha256sum --check SHA256SUMS`.

`v0.4.0` and `v0.5.0` were published before the release workflow existed.
Their assets were signed afterwards by the `sign-existing-release` workflow,
which downloads the published files and signs them as they are. Those
signatures (identity `.../sign-existing-release.yml@refs/heads/main`) attest
only that the maintainers' workflow signed those exact bytes after
publication; they say nothing about how the files were built, and those
releases have no SLSA provenance.

The kernel driver in `AcTelemetry-unsigned-x64.zip` is not Authenticode
signed; a Sigstore signature does not make it loadable. See
[Driver signing and deployment](security-model.md#driver-signing-and-deployment).
