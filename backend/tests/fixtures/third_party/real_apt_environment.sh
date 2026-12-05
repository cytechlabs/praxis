#!/bin/sh
# Disposable APT verification: a local third-party repository with two revisions
# of a package, a multiarch library, and a second repository carrying the same
# version. Prints the real output of every command the product parses.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq dpkg-dev apt-utils python3 >/dev/null 2>&1
dpkg --add-architecture i386
mk() { # name version arch
  d=/tmp/build/$1_$2_$3; mkdir -p "$d/DEBIAN"
  printf 'Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: t <t@example.com>\nMulti-Arch: same\nDescription: t\n' "$1" "$2" "$3" > "$d/DEBIAN/control"
  mkdir -p "$4"; dpkg-deb -b "$d" "$4/$1_$2_$3.deb" >/dev/null
}
R1=/srv/repo1; R2=/srv/repo2
mk vendorapp 1.0.0-1 amd64 $R1; mk vendorapp 1.0.4-1 amd64 $R1
mk vendorlib 1.0.0-1 amd64 $R1; mk vendorlib 1.0.0-1 i386 $R1
mk vendorlib 1.0.4-1 amd64 $R1; mk vendorlib 1.0.4-1 i386 $R1
mk vendorapp 1.0.4-1 amd64 $R2
for r in $R1 $R2; do (cd "$r" && dpkg-scanpackages -m . /dev/null 2>/dev/null > Packages && apt-ftparchive release . > Release); done
(cd $R1 && python3 -m http.server 8001 >/dev/null 2>&1 &) ; (cd $R2 && python3 -m http.server 8002 >/dev/null 2>&1 &); sleep 1
# install the old revisions from repo1 only
echo "deb [trusted=yes] http://127.0.0.1:8001/ ./" > /etc/apt/sources.list.d/vendor.list
apt-get update 2>&1 | grep -i "127\|^E:\|^W:"
# make the old revisions the installed ones
apt-get install -y -qq vendorapp=1.0.0-1 vendorlib=1.0.0-1 vendorlib:i386=1.0.0-1 2>&1 | tail -3
echo "== list_installed"; dpkg-query -W -f='${Package}\t${Version}\t${Status}\t${Architecture}\t${Source}\n' | grep 'install ok installed' | grep vendor
echo "== apt list --upgradable"; LC_ALL=C apt list --upgradable 2>/dev/null
echo "== apt-cache policy vendorapp vendorlib vendorlib:i386"; LC_ALL=C apt-cache policy -- vendorapp vendorlib vendorlib:i386
# second repository carries the same candidate version
echo "deb [trusted=yes] http://localhost:8002/ ./" > /etc/apt/sources.list.d/other.list
apt-get update -qq >/dev/null 2>&1
echo "== policy with two repos"; LC_ALL=C apt-cache policy -- vendorapp
# the same version from a second repository at a higher, unequal priority
printf 'Package: *\nPin: origin localhost\nPin-Priority: 600\n' > /etc/apt/preferences.d/localhost
echo "== policy with unequal priorities"; LC_ALL=C apt-cache policy -- vendorapp
rm /etc/apt/preferences.d/localhost
# a pin that changes the Candidate
printf 'Package: vendorapp\nPin: origin 127.0.0.1\nPin-Priority: 1001\n' > /etc/apt/preferences.d/pin
echo "== policy with pin"; LC_ALL=C apt-cache policy -- vendorapp
rm /etc/apt/preferences.d/pin
echo "== explicit arch headers"; LC_ALL=C apt-cache policy -- vendorlib:amd64 vendorlib:i386 vendorapp:amd64 tzdata:all 2>&1 | grep -E "^[A-Za-z]|Candidate"
echo "== missing package"; LC_ALL=C apt-cache policy -- nosuchpkg:amd64; echo rc=$?
echo "== dpkg native arch"; dpkg --print-architecture
if [ -n "${PRODUCT_INSTALL:-}" ]; then
  echo "== product install"; sh -c "$PRODUCT_INSTALL" 2>&1 | tail -3
  echo "== installed after"; dpkg-query -W -f='${Package}:${Architecture} ${Version}\n' | grep vendor
fi
