# ClusterFuzzLite build image. The digest pins base-builder:v1 so builds are
# reproducible; Dependabot (docker, /.clusterfuzzlite) proposes updates.
FROM gcr.io/oss-fuzz-base/base-builder:v1@sha256:d9bf91061d4c1d572020257beac08ab3ec891031ef1b1ca66bc83ca06c34a82e

COPY . $SRC/anticheat
WORKDIR $SRC/anticheat
COPY .clusterfuzzlite/build.sh $SRC/
