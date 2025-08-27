#!/bin/bash

docker compose down
rm -rf certs deamon/certs
./gen_certs.sh
docker rm -f sbom-tracelet-1 2>/dev/null || true
docker rm -f sbom-tracelet-2 2>/dev/null || true
docker rm -f sbom-tracelet-3 2>/dev/null || true
docker rm -f sbom-tracelet-4 2>/dev/null || true
docker rm -f sbom-tracelet-5 2>/dev/null || true
docker rm -f sbom-tracelet-6 2>/dev/null || true
dokcer rm -f sbom-tracelet-7 2>/dev/null || true
docker rm -f sbom-tracelet-8 2>/dev/null || true
docker rm -f sbom-tracelet-9 2>/dev/null || true
docker rm -f sbom-tracelet-10 2>/dev/null || true
docker rm -f sbom-tracelet-11 2>/dev/null || true
docker rm -f sbom-tracelet-12 2>/dev/null || true
docker rm -f sbom-tracelet-13 2>/dev/null || true
docker rm -f sbom-tracelet-14 2>/dev/null || true
docker rm -f sbom-tracelet-15 2>/dev/null || true

docker rm -f sbom-emqx 2>/dev/null || true
docker compose up -d --force-recreate --build
