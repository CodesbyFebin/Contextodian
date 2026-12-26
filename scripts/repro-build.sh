#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../frontend"
export TZ=UTC LC_ALL=C SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
npm run build -- --outDir "$tmp/first"
npm run build -- --outDir "$tmp/second"
(cd "$tmp/first"; find . -type f -print0 | sort -z | xargs -0 sha256sum) > "$tmp/first.sha"
(cd "$tmp/second"; find . -type f -print0 | sort -z | xargs -0 sha256sum) > "$tmp/second.sha"
cmp "$tmp/first.sha" "$tmp/second.sha"
mkdir -p ../build-evidence
cp "$tmp/first.sha" ../build-evidence/SHA256SUMS
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -C "$tmp/first" -cf ../build-evidence/frontend.tar .
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -C "$tmp/second" -cf "$tmp/second.tar" .
cmp ../build-evidence/frontend.tar "$tmp/second.tar"
sha256sum ../build-evidence/frontend.tar
