#!/bin/sh
# Disposable DNF verification: a local third-party repository with epoch,
# release and architecture variants, a second repository with the same NEVRA,
# and the exact commands the product parses or runs.
set -eu
dnf -y -q install rpm-build createrepo_c python3 >/dev/null 2>&1
mkspec() { # name epoch version release arch
  cat > /tmp/$1-$3-$4-$5.spec <<SPEC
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
  rpmbuild -bb --target $5 --define "_topdir /tmp/rpmb" --define "_rpmdir $6" /tmp/$1-$3-$4-$5.spec >/dev/null 2>&1 || rpmbuild -bb --target $5 --define "_topdir /tmp/rpmb" --define "_rpmdir $6" /tmp/$1-$3-$4-$5.spec 2>&1 | tail -5
}
R1=/srv/r1; R2=/srv/r2; mkdir -p $R1 $R2
mkspec vendorapp none 1.0.0 1 x86_64 $R1
mkspec vendorapp none 1.0.4 1 x86_64 $R1
mkspec vendorepoch 1 2.0.0 1 x86_64 $R1
mkspec vendorepoch 2 1.0.0 1 x86_64 $R1
mkspec vendorlib none 1.0.0 1 x86_64 $R1
mkspec vendorlib none 1.0.4 1 x86_64 $R1
mkspec vendorapp none 1.0.4 1 x86_64 $R2
for r in $R1 $R2; do createrepo_c -q $r; done
(cd $R1 && python3 -m http.server 8001 >/dev/null 2>&1 &); (cd $R2 && python3 -m http.server 8002 >/dev/null 2>&1 &); sleep 1
cat > /etc/yum.repos.d/vendor.repo <<REPO
[vendor]
name=vendor
baseurl=http://127.0.0.1:8001
enabled=1
gpgcheck=0
REPO
dnf -y -q install vendorapp-1.0.0-1.x86_64 vendorlib-1.0.0-1.x86_64 vendorepoch-1:2.0.0-1.x86_64 2>&1 | tail -3
echo "== rpm -qa"; rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\t%{INSTALLTIME:date}\t%{EPOCH}\t%{ARCH}\t%{SOURCERPM}\n' | grep vendor
echo "== installed origin"; dnf -q repoquery --installed --qf '%{name}\t%{arch}\t%{epoch}:%{version}-%{release}\t%{from_repo}\n' vendorapp vendorepoch vendorlib bash
echo "== dnf check-update"; dnf check-update 2>/dev/null | grep -v "^$"; echo rc=$?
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
echo "== repoquery none-upgrade name"; dnf -q repoquery --upgrades --qf '%{name}\t%{arch}\t%{epoch}:%{version}-%{release}\t%{repoid}\n' nosuchpkg; echo rc=$?
if [ -n "${PRODUCT_INSTALL:-}" ]; then
  echo "== product install"; sh -c "$PRODUCT_INSTALL" 2>&1 | tail -3
  echo "== installed after"; rpm -qa --qf '%{NAME}-%{EPOCH}:%{VERSION}-%{RELEASE}.%{ARCH}\n' | grep vendor
fi
