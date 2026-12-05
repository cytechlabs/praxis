#!/bin/sh
# Disposable DNF verification: a local third-party repository with epoch,
# release and architecture variants, a second repository with the same NEVRA,
# and the exact commands the product parses or runs.
set -eu
# Run a command once with its output in a log. A failure shows the end of the
# log and returns the status of the command.
checked() { # log command...
  log=$1; shift
  status=0
  "$@" >"$log" 2>&1 || status=$?
  if [ "$status" -ne 0 ]; then
    echo "command failed with status $status: $*" >&2
    tail -n 20 "$log" >&2 || :
    return "$status"
  fi
}
checked /tmp/tools.log dnf -y -q install rpm-build createrepo_c python3
mkspec() { # name epoch version release arch repodir
  spec="/tmp/$1-$3-$4-$5.spec"
  cat > "$spec" <<SPEC
Name: $1
$( [ "$2" != none ] && echo "Epoch: $2" )
Version: $3
Release: $4
Summary: t
License: MIT
BuildArch: $5
%description
t
%files
SPEC
  checked "$spec.log" rpmbuild -bb --target "$5" --define "_topdir /tmp/rpmb" --define "_rpmdir $6" "$spec"
}
R1=/srv/r1; R2=/srv/r2; mkdir -p "$R1" "$R2"
mkspec vendorapp none 1.0.0 1 x86_64 "$R1"
mkspec vendorapp none 1.0.4 1 x86_64 "$R1"
mkspec vendorepoch 1 2.0.0 1 x86_64 "$R1"
mkspec vendorepoch 2 1.0.0 1 x86_64 "$R1"
mkspec vendorlib none 1.0.0 1 x86_64 "$R1"
mkspec vendorlib none 1.0.4 1 x86_64 "$R1"
mkspec vendorapp none 1.0.4 1 x86_64 "$R2"
for r in "$R1" "$R2"; do createrepo_c -q "$r"; done
(cd "$R1" && python3 -m http.server 8001 >/dev/null 2>&1 &); (cd "$R2" && python3 -m http.server 8002 >/dev/null 2>&1 &); sleep 1
cat > /etc/yum.repos.d/vendor.repo <<REPO
[vendor]
name=vendor
baseurl=http://127.0.0.1:8001
enabled=1
gpgcheck=0
REPO
checked /tmp/vendor.log dnf -y -q install vendorapp-1.0.0-1.x86_64 vendorlib-1.0.0-1.x86_64 vendorepoch-1:2.0.0-1.x86_64
tail -n 3 /tmp/vendor.log
echo "== rpm -qa"; rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\t%{INSTALLTIME:date}\t%{EPOCH}\t%{ARCH}\t%{SOURCERPM}\n' | grep vendor
echo "== installed origin"; dnf -q repoquery --installed --qf '%{name}\t%{arch}\t%{epoch}:%{version}-%{release}\t%{from_repo}\n' vendorapp vendorepoch vendorlib bash
echo "== dnf check-update"
# 0 means no updates and 100 means updates are available. Anything else failed.
status=0
dnf check-update >/tmp/check-update.out 2>/tmp/check-update.err || status=$?
case "$status" in
  0 | 100) ;;
  *)
    echo "dnf check-update failed with status $status" >&2
    tail -n 10 /tmp/check-update.out >&2 || :
    tail -n 10 /tmp/check-update.err >&2 || :
    exit "$status"
    ;;
esac
sed '/^$/d' /tmp/check-update.out
echo "rc=$status"
echo "== repoquery --upgrades"; dnf -q repoquery --upgrades --qf '%{name}\t%{arch}\t%{epoch}:%{version}-%{release}\t%{repoid}\n' vendorapp vendorlib vendorepoch
echo "== repoquery --upgrades one arch"; dnf -q repoquery --upgrades --qf '%{name}\t%{arch}\t%{epoch}:%{version}-%{release}\t%{repoid}\n' --arch=x86_64 vendorlib
cat > /etc/yum.repos.d/other.repo <<REPO
[other]
name=other
baseurl=http://127.0.0.1:8002
enabled=1
gpgcheck=0
REPO
echo "== repoquery two repos"; dnf -q repoquery --upgrades --qf '%{name}\t%{arch}\t%{epoch}:%{version}-%{release}\t%{repoid}\n' vendorapp
echo "== repoquery none-upgrade name"; dnf -q repoquery --upgrades --qf '%{name}\t%{arch}\t%{epoch}:%{version}-%{release}\t%{repoid}\n' nosuchpkg; echo "rc=$?"
if [ -n "${PRODUCT_INSTALL:-}" ]; then
  echo "== product install"
  checked /tmp/product.log sh -c "$PRODUCT_INSTALL"
  tail -n 3 /tmp/product.log
  echo "== installed after"; rpm -qa --qf '%{NAME}-%{EPOCH}:%{VERSION}-%{RELEASE}.%{ARCH}\n' | grep vendor
fi
