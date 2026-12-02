# RO prepared OSM data

Data preparation and normal E2E are independent. In the existing QDIP independent
real E2E workflow, select workflow_dispatch mode ro-data-preparation for an
intentional dataset refresh or changed preparation recipe. The preparation lane
publishes public OSM-derived data-only scratch images, never application runtime
images, private code, secrets or customer data. It serializes writers by data kind
and reuses an existing immutable version instead of overwriting it.

Ordinary RO pull-request runs (or manual serviceops-ro-sdk03 mode) resolve exact
registry digests using read-only packages permission. A missing version fails
immediately with DATA_NOT_PREPARED. The test job cannot trigger any OSM import,
and it does not wait on a long preparation job. Existing national E2E acceptance
is not weakened. It still uses actual road graphs, actual index readiness,
and all original tenant/route/field-schedule assertions.

Each tag includes RO_DATASET_REVISION and the data recipe content hash
(linux/amd64). Bump the dataset revision deliberately to refresh source OSM
data. OSM data © OpenStreetMap contributors (ODbL), extracts from BBBike and
Geofabrik. The first preparation may take a long time. Never interpret a missing
data artifact as a product test pass. No production deployment is changed.

On the existing pre-merge branch, an explicit commit message [ro-data-prepare]
also triggers the separate preparation lane. Other pushes never trigger data imports.
The geocoder download resumes partial transfers, verifies the provider checksum and
publishes bounded region/byte/HTTP progress only. Existing graph keys are unchanged.

## Production provider release assembly

Railway cannot pull a private data-only GHCR image without registry credentials.
The qualified national graph and geocoder data are also exported from their exact
OCI digests into public GitHub Release assets (ODbL attribution, no application
code or customer data). The release workflow validates its data-only payload,
checks graph provenance and publishes the checksum manifest only with a complete
release. Production uses static assembly Dockerfiles which verify the pinned
manifest SHA-256, every archive part and allowlisted archive entries before
copying the data into the unchanged provider runtime. No source download or
index/graph regeneration is part of production assembly. The normal RO E2E uses
the exact production assembly Dockerfiles for these two providers, and retains
the private registry path for the existing city graphs.
