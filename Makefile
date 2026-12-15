PYTHON ?= python3

.PHONY: verify verify-offline verify-public lint format types test measure lab public

verify: verify-offline verify-public

verify-offline: lint format types test measure lab

lint:
	$(PYTHON) -m ruff check src tests

format:
	$(PYTHON) -m ruff format --check src tests

types:
	$(PYTHON) -m mypy

test:
	$(PYTHON) -m pytest

measure:
	$(PYTHON) scripts/check_measure.py

lab:
	$(PYTHON) scripts/check_lab.py

public: verify-public

verify-public:
	$(PYTHON) scripts/check_public.py
