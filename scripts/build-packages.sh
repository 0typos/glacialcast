#!/usr/bin/env bash
# Build the desktop and relay packages. Neither enables a service.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

command -v nfpm >/dev/null || {
  echo "nfpm is required: https://nfpm.goreleaser.com/install/" >&2
  exit 2
}

version="$(
  cargo metadata --locked --no-deps --format-version 1 \
    | node -e \
      "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const m=JSON.parse(s);process.stdout.write(m.packages.find(p=>p.name==='gcrelay').version)})"
)"
dist_dir="${GLACIALCAST_DIST_DIR:-${repo_root}/dist}"

case "$(uname -m)" in
  x86_64) package_arch="amd64" ;;
  aarch64) package_arch="arm64" ;;
  *)
    echo "unsupported architecture $(uname -m)" >&2
    exit 2
    ;;
esac

# Both nFPM manifests and the glibc check read target/release.
cargo build --workspace --release --locked --target-dir target

staging="${repo_root}/target/package-staging/systemd"
mkdir -p "${staging}" "${dist_dir}"

# Use the same units as a manual installation with the package binary prefix.
for name in gcrelay gcpub glacialcast-share; do
  unit="${staging}/${name}.service"
  sed 's#/usr/local/bin/#/usr/bin/#g' "deploy/${name}.service" | install -m644 /dev/stdin "${unit}"
  ! grep -q '/usr/local/bin/' "${unit}" || {
    echo "${unit} still refers to /usr/local/bin" >&2
    exit 1
  }
  grep -q '^ExecStart=/usr/bin/' "${unit}" || {
    echo "${unit} has no ExecStart under /usr/bin" >&2
    exit 1
  }
done

# The glibc a binary actually needs, taken from the binary rather than assumed.
# A package that declares a bare libc6 dependency installs happily on an older
# distribution and then fails to execute, which is a worse outcome than
# refusing to install: verified on Debian 12, where binaries built against
# glibc 2.39 install and then cannot start. Whatever host builds the release,
# the dependency describes it truthfully.
minimum_glibc="$(
  for binary in gcrelay gcpub gcview; do
    objdump -T "target/release/${binary}" 2>/dev/null \
      | grep -o 'GLIBC_[0-9.]*' \
      | sed 's/GLIBC_//'
  done | sort -V | tail -1
)"
[[ -n "${minimum_glibc}" ]] || {
  echo "could not determine the required glibc version from the built binaries" >&2
  exit 1
}
echo "packages will require glibc >= ${minimum_glibc}" >&2

export GLACIALCAST_VERSION="${version}"
export GLACIALCAST_PACKAGE_ARCH="${package_arch}"
export GLACIALCAST_LIBC_DEB="libc6 (>= ${minimum_glibc})"
export GLACIALCAST_LIBC_RPM="libc.so.6(GLIBC_${minimum_glibc})(64bit)"

for component in server client; do
  for format in rpm deb; do
    nfpm package \
      --config "packaging/nfpm-${component}.yaml" \
      --packager "${format}" \
      --target "${dist_dir}"
  done
done

(
  cd "${dist_dir}"
  for artifact in *.rpm *.deb; do
    [[ -e "${artifact}" ]] || continue
    sha256sum "${artifact}" >"${artifact}.sha256"
  done
)

printf '%s\n' "${dist_dir}"/*.rpm "${dist_dir}"/*.deb
