# `make verify` is the one command to run before committing.
PY := .venv/bin/python
export RECON_ENGINE := local
export PYTHON := $(PY)

.PHONY: setup verify test check lint lab
setup: ## create .venv with the pinned BBOT and the test tools
	python3 -m venv .venv
	$(PY) -m pip install -q "bbot==$$(cat .bbot-version)" -r requirements-dev.txt

verify: lint check test ## everything that needs no Docker and no network

lint:
	.venv/bin/shellcheck bbot.sh tests/lab.sh
check: ## validate presets and scope files, never scans
	./bbot.sh check
test:
	$(PY) -m pytest -q

lab: ## end-to-end test against a private lab (needs Docker)
	RECON_ENGINE=docker tests/lab.sh
