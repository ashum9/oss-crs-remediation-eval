.PHONY: sync test lint verify-schemas audit-real-cves audit-calibrated audit-registry preflight render-charts render-report live-experiment replay manifest verify-manifest all clean

UV ?= uv

sync:
	$(UV) sync --all-groups

lint:
	$(UV) run ruff check src tests mcp
	$(UV) run ruff format --check src tests mcp

test:
	$(UV) run pytest

verify-schemas:
	$(UV) run oss-crs-eval verify-schemas --oss-crs-root ../oss-crs

audit-real-cves:
	$(UV) run oss-crs-eval audit-real-cves --out-file results/real_cves_audit.json

audit-calibrated:
	$(UV) run oss-crs-eval audit-calibrated --out-dir results

audit-registry:
	$(UV) run oss-crs-eval audit-registry --oss-crs-root ../oss-crs

preflight:
	$(UV) run oss-crs-eval preflight --compose crs/compose/airgapped-3arm.compose.yaml --host-cpus 8
	$(UV) run oss-crs-eval preflight --compose crs/compose/meta-ai-muse-3arm.compose.yaml --host-cpus 8

render-charts:
	$(UV) run oss-crs-eval render-charts

render-report:
	$(UV) run oss-crs-eval render-report

live-experiment:
	$(UV) run oss-crs-eval live-experiment --out-dir results

replay:
	$(UV) run oss-crs-eval replay --out-dir results

manifest:
	$(UV) run oss-crs-eval manifest --results-dir results

verify-manifest:
	$(UV) run oss-crs-eval verify-manifest --results-dir results

all: lint verify-schemas preflight test replay audit-calibrated audit-registry render-charts render-report manifest verify-manifest

clean:
	rm -rf .work .pytest_cache .ruff_cache
