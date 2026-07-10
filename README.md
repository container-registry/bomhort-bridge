# bomhort-bridge

PoC webhook bridge between Harbor and [BOMHort](https://github.com/seebom-labs/BOMHort).

```
image push → Harbor (Trivy generates SBOM accessory)
           → SCANNING_COMPLETED webhook → bomhort-bridge
           → pulls sbom.harbor accessory from the registry
           → drops SBOM JSON into BOMHort's watched SBOM_DIR
           → BOMHort ingestion-watcher picks it up
```

No changes to Harbor or BOMHort are needed — this validates the data-model
mapping before any v1.3 spec / push-endpoint work.

## Run

```bash
export HARBOR_URL=http://localhost:8090
export HARBOR_USERNAME='robot$bomhort-bridge'   # or admin for a quick test
export HARBOR_PASSWORD='<secret>'
export SBOM_DIR=/path/to/BOMHort/sboms          # the dir BOMHort watches
export WEBHOOK_AUTH='topsecret'                 # optional shared secret
go run .
```

Listens on `:9099` (override with `LISTEN_ADDR`). `INSECURE_SKIP_VERIFY=true`
for self-signed HTTPS Harbor.

## Harbor setup (once)

1. **Robot account** with `pull` permission on the project (or use admin creds
   for the PoC).
2. **Project → Webhooks → New Webhook**:
   - Notify type: `http`
   - Event type: check **Scanning finished** (fires as `SCANNING_COMPLETED`)
   - Endpoint URL: `http://<bridge-host>:9099/webhook`
     (from inside the Harbor docker network, `localhost` won't resolve — use
     the host IP or `host.docker.internal`)
   - Auth Header: same value as `WEBHOOK_AUTH`
3. Make sure the project generates SBOMs: **Interrogation Services / project
   scanner** must be Trivy with SBOM generation (or trigger "Generate SBOM"
   on an artifact manually).

## Verify end-to-end

1. Start BOMHort (`docker compose up -d` in its repo) and point `SBOM_DIR` at
   its `sboms/` directory.
2. Push an image to the project and wait for the SBOM scan to finish.
3. Bridge log shows `dropped <project>__<repo>@<digest>.spdx.json`.
4. Re-run BOMHort's ingestion (its watcher is one-shot: `docker compose run
   ingestion-watcher` or wait for its scheduled run) and check the row appears
   in the dashboard.
5. Idempotency: re-scan the same digest — same filename, content-hash dedup
   in BOMHort, no duplicate row.

## Notes

- Files are named `<project>__<repo>@<artifact-digest>.spdx.json` — one
  file per artifact digest, so re-scans overwrite instead of duplicating.
- Writes go to a `_`-prefixed temp file first (BOMHort's watcher ignore
  prefix), then rename — the watcher never ingests a half-written file.
- Normalized output: before writing, the per-run scan metadata
  (`creationInfo.created`, `documentNamespace`, per-annotation
  `annotationDate`) is pinned to fixed values. Trivy's raw output isn't
  byte-stable across runs, which would defeat BOMHort's content-hash dedup
  and re-ingest every re-scan as a duplicate row. With normalization,
  re-scans of an unchanged artifact produce identical bytes — dedup works
  downstream with no state kept anywhere.
- Vulnerability-scan completions (same `SCANNING_COMPLETED` type, no
  `sbom_overview`) are ignored.
