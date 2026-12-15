#!/bin/sh
# HR-26's measurement (D4, P4-4-L8): the patched build the project ships,
# and nothing else. zeek-patch/build.sh builds three images and 75 controls
# from one tree, which a measurement does not need; this builds the one
# image, C2A (Zeek 9.0.1 with hr23-fc-dispatch.patch and then
# hr25-resync.patch), from the same inputs, in the same order and with the
# same Dockerfile target, after build.sh's own `verify` has checked every
# input against build.env (the tarball by SHA-256, its signature by gpgv
# against the committed key, both patches with no fuzz and no offset).
# Usage: build_patched.sh WORK     writes WORK/image.txt (the image ID) and
#                                  WORK/build.txt (the record of what was built)
# Needs: sh, curl, sha256sum, tar, patch, gpg, gpgv, docker. The only network
# is the two release URLs and Docker Hub. Evidence class: CI-Linux.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
zp=$here/../engine-linux/zeek-patch
work=$1
mkdir -p "$work"
work=$(cd "$work" && pwd)
sh "$zp/build.sh" verify "$work"
. "$zp/build.env"
tarball=$work/zeek-src/$(basename "$ZEEK_TARBALL_URL")
ctx=$work/zeek-ctx
rm -rf "$ctx"
mkdir -p "$ctx"
tar xzf "$tarball" -C "$ctx"
cp "$zp/hr23-fc-dispatch.patch" "$zp/hr25-resync.patch" "$zp/COPYING" "$ctx/"
cp -R "$zp/controls" "$ctx/"
docker build --progress=plain --target c2a --build-arg "BASE_IMAGE=$BASE_IMAGE" -t otsec-zeek:c2a -f "$zp/Dockerfile" "$ctx"
id=$(docker image inspect -f '{{.Id}}' otsec-zeek:c2a)
echo "$id" > "$work/image.txt"
{
  echo "image: $id (otsec-zeek:c2a, the Dockerfile's c2a target)"
  echo "base image: $BASE_IMAGE"
  echo "tarball: $ZEEK_TARBALL_URL sha256 $ZEEK_TARBALL_SHA256"
  echo "patch: hr23-fc-dispatch.patch sha256 $HR23_PATCH_SHA256, then hr25-resync.patch sha256 $HR25_PATCH_SHA256"
  echo "zeek --version: $(docker run --rm --network none "$id" zeek --version)"
  echo "zeek binary sha256: $(docker run --rm --network none "$id" sha256sum /usr/local/zeek/bin/zeek | cut -c1-64)"
} | tee "$work/build.txt"
