# RO prepared OSM data

The existing RO integration job now depends on a separate four-way data preparation lane.
Each immutable GHCR tag includes the explicit workflow RO_DATASET_REVISION and the
applicable data recipe content hash (linux/amd64). Reruns and unrelated Core/ServiceOps
changes reuse that artifact. Bump the dataset revision deliberately to refresh source
OSM data. This workflow never overwrites an existing tag.

Only scratch targets containing public OSM-derived graph or SQLite files and source
checksums are published to ghcr.io/qdip-ai/qdip-e2e-ro-data. OSM data is © OpenStreetMap
contributors (ODbL), extracts from BBBike and Geofabrik. No private code, runtime images,
tokens or customer data are published. The national index must pass its existing
real self-lookup gate before publication. Test jobs consume exact registry digests from
this run, assemble the existing runtime images, check actual index readiness, and run
the original tenant/route/field-schedule E2E against real road graphs. Registry failures,
missing manifests or mismatched recipes fail closed.

The initial warm-up is expensive; subsequent data hits do not download OSM or rebuild
graphs/index. GitHub Packages permissions must permit this trusted same-repository
workflow to create and pull its package. No production deployment is changed.
