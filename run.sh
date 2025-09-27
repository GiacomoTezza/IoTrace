#!/bin/bash

# Get the parameter: number of tracelets
set -e
if [ $# -ne 1 ]; then
    echo "Usage: $0 <number_of_tracelets>"
    exit 1
fi
NUM_TRACELETS=$1
if ! [[ "$NUM_TRACELETS" =~ ^[0-9]+$ ]] ; then
   echo "Error: <number_of_tracelets> must be a positive integer." >&2; exit 1
fi


docker compose down
rm -rf certs deamon/certs
./gen_certs.sh $NUM_TRACELETS
# docker rm -f sbom-tracelet-1 2>/dev/null || true
# docker rm -f sbom-tracelet-2 2>/dev/null || true
# docker rm -f sbom-tracelet-3 2>/dev/null || true
# docker rm -f sbom-tracelet-4 2>/dev/null || true
# docker rm -f sbom-tracelet-5 2>/dev/null || true
# docker rm -f sbom-tracelet-6 2>/dev/null || true
# dokcer rm -f sbom-tracelet-7 2>/dev/null || true
# docker rm -f sbom-tracelet-8 2>/dev/null || true
# docker rm -f sbom-tracelet-9 2>/dev/null || true
# docker rm -f sbom-tracelet-10 2>/dev/null || true
# docker rm -f sbom-tracelet-11 2>/dev/null || true
# docker rm -f sbom-tracelet-12 2>/dev/null || true
# docker rm -f sbom-tracelet-13 2>/dev/null || true
# docker rm -f sbom-tracelet-14 2>/dev/null || true
# docker rm -f sbom-tracelet-15 2>/dev/null || true

for i in $(docker ps -a --filter "name=sbom-tracelet-" --format "{{.Names}}"); do
    docker rm -f $i 2>/dev/null || true
done

docker rm -f sbom-emqx 2>/dev/null || true
docker compose up -d --force-recreate --build
