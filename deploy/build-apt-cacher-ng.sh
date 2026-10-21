#!/usr/bin/env bash
# Rebuild Debian's apt-cacher-ng 3.7.5-1 with one patch: every new HTTPS upstream
# connection otherwise leaks its TLS state (Debian #1133890, about 110 KiB each),
# and the daemon reaches its MemoryMax within days. Run this on a build host with
# the package's build dependencies; install the result on the mirror with dpkg -i
# and hold it, so a distribution upgrade cannot restore the leaking binary.
set -Eeuo pipefail
umask 022
[[ $# == 1 && -d $1 && ! -L $1 && -z $(ls -A -- "$1") ]] || { echo "usage: $0 EMPTY_OUTPUT_DIRECTORY" >&2; exit 2; }
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
output=$(cd -- "$1" && pwd -P)
version=3.7.5-1+sudo1
patch=apt-cacher-ng-free-upstream-tls.patch
for command in curl sha256sum dpkg-source dpkg-checkbuilddeps dpkg-buildpackage fakeroot; do
    command -v "$command" >/dev/null || { echo "Missing build tool: $command" >&2; exit 2; }
done
printf '%s  %s\n' eabddc543d853a01017bda22c40b9150fe38aeb528bc7572e50dace8d3ca8037 "$source_dir/$patch" | sha256sum --quiet -c -
work=$(mktemp -d /var/tmp/sudo-acng-build.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
pool=https://deb.debian.org/debian/pool/main/a/apt-cacher-ng
for file in apt-cacher-ng_3.7.5.orig.tar.xz apt-cacher-ng_3.7.5-1.debian.tar.xz apt-cacher-ng_3.7.5-1.dsc; do
    curl --fail --silent --show-error --proto '=https' --proto-redir '=https' \
        --connect-timeout 20 --max-time 180 --max-filesize 4000000 "$pool/$file" --output "$work/$file"
done
# The pinned digests replace the .dsc signature check, so no keyring is needed.
(cd "$work" && sha256sum --quiet -c -) <<'EOF'
2e4887d6870396334992accd331e12cba86dfef857532f610bb0635a8e32900d  apt-cacher-ng_3.7.5.orig.tar.xz
b0823eb2ddf6283ac3ebf30fb22db2a285d2601f91bacf0b387747d6adbafa78  apt-cacher-ng_3.7.5-1.debian.tar.xz
1fa12cd538126fce81ffffe18400266d75f81ca8d728dc4f623c4b488900d648  apt-cacher-ng_3.7.5-1.dsc
EOF
dpkg-source --no-check -x "$work/apt-cacher-ng_3.7.5-1.dsc" "$work/src" >/dev/null
cd "$work/src"
dpkg-checkbuilddeps
install -d debian/patches
cp -- "$source_dir/$patch" debian/patches/
printf '%s\n' "$patch" >> debian/patches/series
# A fixed date sets SOURCE_DATE_EPOCH, so rebuilds from the same pins install identical
# programs; only the documentation's example dbgenerator.tar.xz differs between builds.
{
    printf 'apt-cacher-ng (%s) trixie; urgency=medium\n\n' "$version"
    printf '  * Free upstream TLS connection state (Debian #1133890).\n\n'
    printf ' -- Kevin Tan <51069261+KevinTan2025@users.noreply.github.com>  Thu, 22 Oct 2026 00:00:00 +0000\n\n'
    cat debian/changelog
} > "$work/changelog"
mv -- "$work/changelog" debian/changelog
dpkg-source --before-build . >/dev/null
grep -q 'BIO_set_ssl(m_bio, ssl, BIO_CLOSE);' src/tcpconnect.cc
DEB_BUILD_OPTIONS=nocheck dpkg-buildpackage -b -uc -us -rfakeroot >"$work/build.log" 2>&1 || { tail -n 40 -- "$work/build.log" >&2; exit 1; }
package=apt-cacher-ng_${version}_$(dpkg --print-architecture).deb
[[ $(dpkg-deb -f "$work/$package" Version) == "$version" ]]
install -m 0644 -- "$work/$package" "$output/$package"
cd -- "$output"
sha256sum -- "$package"
