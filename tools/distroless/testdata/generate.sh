#!/usr/bin/env bash
# Makes the test files that come from GnuPG, dpkg-deb and GNU tar:
#
#   tools/distroless/testdata/generate.sh
#
# dpkg-deb.txt and gnu-tar.txt are the same every time. The files of GnuPG are not, since
# this makes a new key and then deletes it.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
out=$PWD
tmp=$(mktemp -d)
trap 'GNUPGHOME=$tmp/gnupg gpgconf --kill all || true; rm -rf "$tmp"' EXIT
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1700000000

# Writes data as text: `\n` is a newline, `\x01` is a byte, and `{5}` is five zero bytes. Line
# breaks have no meaning. `fixtures` in src/testutil.rs reads this.
readable() {
  perl -0777 -pe 's/[^\n\0 -~]|[\\{}]/sprintf("\\x%02x", ord($&))/ge; s/\n/\\n\n/g; s/\0+/"{".length($&)."}\n"/ge'
}

# GNU tar: a file of 1 MiB with ten pieces of data, and holes between them.
truncate --size=1M "$tmp/sparse"
for i in {0..9}; do
  printf data | dd of="$tmp/sparse" bs=1 seek=$((i * 90000)) conv=notrunc status=none
done
{
  echo "# A sparse file in the formats of $(tar --version | head -n 1), from generate.sh."
  for format in gnu 0.0 0.1 1.0; do
    args=(--format=gnu)
    if [[ $format != gnu ]]; then
      args=(--format=pax "--sparse-version=$format"
        --pax-option='delete=atime,delete=ctime,exthdr.name=pax')
    fi
    echo "== $format"
    # The names in the pax formats have the process ID, which is always 1 in a new namespace.
    unshare --map-root-user --pid --fork \
      tar --create --sparse "${args[@]}" --mtime="@$SOURCE_DATE_EPOCH" --mode=0644 \
      --owner=root:0 --group=root:0 --directory="$tmp" sparse | readable
  done
} >"$out/gnu-tar.txt"

# dpkg-deb: a package with one file.
mkdir -p "$tmp/package/DEBIAN"
printf '%s\n' 'Package: a' 'Version: 1' 'Architecture: all' \
  'Maintainer: a <a@example.com>' 'Description: a' >"$tmp/package/DEBIAN/control"
printf x >"$tmp/package/file"
chmod -R u=rwX,go=rX "$tmp/package"
{
  echo "# A package of dpkg-deb $(dpkg-deb --version | sed -n '1s/.*version \([^ ]*\).*/\1/p'), from generate.sh."
  echo "== none"
  dpkg-deb -Znone --root-owner-group --build "$tmp/package" "$tmp/a.deb" >/dev/null
  readable <"$tmp/a.deb"
} >"$out/dpkg-deb.txt"

# GnuPG: a key, and signatures of `TEXT` in src/pgp/tests.rs.
export GNUPGHOME=$tmp/gnupg
mkdir -m 700 "$GNUPGHOME"
sign() {
  gpg --batch --quiet --no-emit-version --pinentry-mode=loopback --passphrase='' \
    --faked-system-time=20240101T000000 "$@"
}
sign --quick-generate-key test@example.com ed25519 sign 0
printf '%s\n' 'Origin: Test' 'Suite: stable' '- dash' 'SHA256:' ' abc 1 main/Packages' >"$tmp/text"
sign --armor --export >"$out/gnupg.asc"
sign --clearsign <"$tmp/text" >"$out/gnupg.InRelease"
sign --armor --detach-sign <"$tmp/text" >"$out/gnupg.sig.asc"
sign --armor --detach-sign --textmode <"$tmp/text" >"$out/gnupg.text.sig.asc"
