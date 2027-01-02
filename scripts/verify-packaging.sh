#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

version="$(cargo metadata --locked --no-deps --format-version 1 | node -e \
  "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const m=JSON.parse(s);process.stdout.write(m.packages.find(p=>p.name==='gcrelay').version)})")"
work_dir="$(mktemp -d /tmp/glacialcast-package.XXXXXX)"
trap 'find "${work_dir}" -depth -delete 2>/dev/null || true' EXIT

archive="$(GLACIALCAST_DIST_DIR="${work_dir}/dist" \
  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${repo_root}/target}" scripts/build-release.sh)"
archive_name="${archive##*/}"
(
  cd "${work_dir}/dist"
  sha256sum --check "${archive_name}.sha256"
)

mkdir -p "${work_dir}/extracted"
tar -xzf "${archive}" -C "${work_dir}/extracted"
bundle_root="$(find "${work_dir}/extracted" -mindepth 1 -maxdepth 1 -type d -print -quit)"

for binary in gcpub gcrelay gcview; do
  actual="$("${bundle_root}/bin/${binary}" --version)"
  [[ "${actual}" == "${binary} ${version}" ]] || {
    echo "${binary} reported ${actual@Q}, expected ${version}" >&2
    exit 1
  }
done

node - "${bundle_root}/SBOM.spdx.json" "${version}" <<'NODE'
const fs = require('fs');
const document = JSON.parse(fs.readFileSync(process.argv[2]));
const version = process.argv[3];
if (document.spdxVersion !== 'SPDX-2.3') throw new Error('unexpected SPDX version');
for (const name of ['gcpub', 'gcrelay', 'gcview']) {
  if (!document.packages.some(pkg => pkg.name === name && pkg.versionInfo === version)) {
    throw new Error(`SBOM is missing ${name}`);
  }
}
const dependsOn = (app, library) => document.relationships.some(item =>
  item.relationshipType === 'DEPENDS_ON' &&
  item.spdxElementId === document.packages.find(pkg => pkg.name === app).SPDXID &&
  item.relatedSpdxElement === `SPDXRef-Native-${library}`);
for (const name of ['GBM', 'PipeWire', 'OpenH264']) {
  if (!document.packages.some(pkg => pkg.name === name) || !dependsOn('gcpub', name)) {
    throw new Error(`SBOM is missing the publisher's ${name} dependency`);
  }
}
if (dependsOn('gcview', 'OpenH264')) {
  throw new Error('gcview embeds its decoder and requires no system OpenH264');
}
NODE

for expected in LICENSE README.md SECURITY.md SBOM.spdx.json scripts/install.py \
  deploy/gcpub.service deploy/gcrelay.service deploy/glacialcast-share.service \
  docs/architecture.md docs/compatibility.md docs/internet-deployment.md docs/native-streaming.md \
  docs/recordings.md docs/release-operations.md docs/support-matrix.md docs/testing-demo-guide.md \
  packaging/client.toml.example packaging/share.toml.example \
  packaging/server.toml.example; do
  [[ -f "${bundle_root}/${expected}" ]] || {
    echo "release archive is missing ${expected}" >&2
    exit 1
  }
done

if command -v uv >/dev/null; then
  uv run --script scripts/verify-install.py "${bundle_root}"
else
  python3 scripts/verify-install.py "${bundle_root}"
fi

packaging/verify-systemd.sh
echo "PASS: release archive versions, checksum, SBOM, contents, installer and service units are valid"
