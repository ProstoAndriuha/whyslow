#!/usr/bin/env sh
set -eu

REPO="ProstoAndriuha/whyslow"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) TARGET="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

if [ "$(uname -s)" != "Linux" ]; then
  echo "whyslow only supports Linux." >&2
  exit 1
fi

VERSION="${VERSION:-latest}"
if [ "$VERSION" = "latest" ]; then
  URL="https://github.com/${REPO}/releases/latest/download/whyslow-${TARGET}.tar.gz"
else
  URL="https://github.com/${REPO}/releases/download/${VERSION}/whyslow-${TARGET}.tar.gz"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading whyslow (${TARGET})..."
curl -fsSL "$URL" -o "${TMP_DIR}/whyslow.tar.gz"
tar -xzf "${TMP_DIR}/whyslow.tar.gz" -C "$TMP_DIR"

if [ -w "$INSTALL_DIR" ]; then
  mv "${TMP_DIR}/whyslow" "${INSTALL_DIR}/whyslow"
else
  sudo mv "${TMP_DIR}/whyslow" "${INSTALL_DIR}/whyslow"
fi

chmod +x "${INSTALL_DIR}/whyslow"
echo "Installed whyslow to ${INSTALL_DIR}/whyslow"
echo "Run: sudo whyslow -d 10s"
