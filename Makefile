.PHONY: run test verify sandbox-build web-build

PYTHON ?= python

run:
	uvicorn polygraph_mcp.api:app --host 0.0.0.0 --port 8000

test:
	$(PYTHON) -m pytest -q -m "not integration"

verify:
	$(PYTHON) -m polygraph_mcp.verify

sandbox-build:
	bash scripts/setup_sandbox.sh

web-build:
	cd web_ui && npm run build
