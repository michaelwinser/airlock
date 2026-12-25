#!/usr/bin/env bash
# Starts SeaweedFS's S3 gateway on 127.0.0.1:8333, with test/s3/s3.json's
# one identity, and creates the bucket $1. For the nightly S3 test
# (internal/cp/blobstore/s3_test.go) and for running it by hand:
#
#   test/s3/start.sh airlock-nightly
#   AWS_ACCESS_KEY_ID=airlock-nightly AWS_SECRET_ACCESS_KEY=airlock-nightly-secret-0 \
#   S3_URL='s3://airlock-nightly?endpoint=http://127.0.0.1:8333&region=us-east-1&use_path_style=true' \
#     go test -tags s3 -run TestRealS3 ./internal/cp/blobstore/
#   docker rm -f airlock-s3
set -euo pipefail
cd "$(dirname "$0")"
image=chrislusf/seaweedfs:3.97 # Apache-2.0; pinned
docker rm -f airlock-s3 >/dev/null 2>&1 || true
docker run -d --name airlock-s3 -p 127.0.0.1:8333:8333 -v "$PWD/s3.json:/etc/seaweedfs/s3.json:ro" \
  "$image" server -dir=/data -s3 -s3.port=8333 -s3.config=/etc/seaweedfs/s3.json >/dev/null
for _ in $(seq 60); do
  if echo "s3.bucket.create -name $1" | docker exec -i airlock-s3 weed shell 2>/dev/null | grep -v -i error >/dev/null &&
    echo "s3.bucket.list" | docker exec -i airlock-s3 weed shell 2>/dev/null | grep -q "$1"; then
    exit 0
  fi
  sleep 2
done
docker logs airlock-s3
exit 1
