#!/usr/bin/env bash
set -euo pipefail

missing_commands=()
for command_name in cargo rustc cc clang pkg-config; do
  if ! command -v "${command_name}" >/dev/null 2>&1; then
    missing_commands+=("${command_name}")
  fi
done

missing_modules=()
if command -v pkg-config >/dev/null; then
  for module in libpipewire-0.3 gbm; do
    pkg-config --exists "${module}" || missing_modules+=("${module}")
  done
fi

if (( ${#missing_commands[@]} + ${#missing_modules[@]} > 0 )); then
  {
    (( ${#missing_commands[@]} == 0 )) || echo "missing commands: ${missing_commands[*]}"
    (( ${#missing_modules[@]} == 0 )) || echo "missing pkg-config modules: ${missing_modules[*]}"
    echo "Use rustup for the Rust toolchain in rust-toolchain.toml."
    echo "Fedora: sudo dnf install gcc clang clang-devel pkgconf-pkg-config pipewire-devel mesa-libgbm-devel"
    echo "Ubuntu: sudo apt install build-essential clang libclang-dev pkg-config libpipewire-0.3-dev libgbm-dev libexpat1-dev"
  } >&2
  exit 1
fi

echo "PASS: found the gcpub build commands and the PipeWire and GBM pkg-config modules"
