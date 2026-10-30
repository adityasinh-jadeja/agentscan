.DEFAULT_GOAL := all
.PHONY: install lint format test test-ci clean build docker all help

PYTHON ?= python
PACKAGE  = agentscan

# ---------------------------------------------------------------------------
# Development
# ---------------------------------------------------------------------------

## Install the package in editable mode with dev dependencies
install:
	$(PYTHON) -m pip install -e ".[dev]"

## Run linters (ruff + mypy) without modifying files
lint:
	ruff check src/ tests/
	ruff format --check src/ tests/
	mypy src/

## Auto-fix lint issues and reformat code
format:
	ruff check --fix src/ tests/
	ruff format src/ tests/

# ---------------------------------------------------------------------------
# Testing
# ---------------------------------------------------------------------------

## Run tests with coverage report
test:
	pytest --cov=$(PACKAGE) --cov-report=term-missing tests/

## Run tests with coverage and JUnit XML output (for CI)
test-ci:
	pytest --cov=$(PACKAGE) --cov-report=xml:coverage.xml --junitxml=junit.xml tests/

# ---------------------------------------------------------------------------
# Build & Release
# ---------------------------------------------------------------------------

## Remove build artifacts and caches
clean:
	rm -rf dist/ build/ *.egg-info src/*.egg-info
	rm -rf .pytest_cache .mypy_cache .ruff_cache
	rm -rf htmlcov coverage.xml junit.xml .coverage
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true

## Build source distribution and wheel
build: clean
	$(PYTHON) -m build

## Build Docker image
docker:
	docker build -t $(PACKAGE):latest .

# ---------------------------------------------------------------------------
# Composite targets
# ---------------------------------------------------------------------------

## Run all quality checks (lint + test)
all: lint test

# ---------------------------------------------------------------------------
# Help
# ---------------------------------------------------------------------------

## Show this help message
help:
	@echo "Available targets:"
	@echo ""
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/^## /  /'
	@echo ""
	@echo "Usage: make <target>"
