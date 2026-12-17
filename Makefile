PYTHON ?= python

.PHONY: install test lint types fmt check cov demo demos recipe tools diff build release-check clean

install:
	python -m pip install -e '.[dev]'

test:
	python -m pytest -q

cov:
	python -m pytest -q --cov=tapewright --cov-report=term-missing

lint:
	ruff check src tests examples
	ruff format --check src tests examples
	mypy

fmt:
	ruff format src tests examples
	ruff check --fix src tests examples

check: lint test
	$(PYTHON) -m tapewright.cli verify $$(git ls-files '*.tape.json')
	$(PYTHON) -m tapewright.cli lint --fail-on any $$(git ls-files '*.tape.json')

demo:
	python examples/03_offline_demo.py

demos: demo
	python examples/04_side_effect_demo.py

recipe:
	python -m pytest examples/recipe -q

tools:
	$(PYTHON) -m tapewright.cli tools $$(git ls-files 'examples/recipe/*.tape.json')

diff:
	@echo "usage: make diff LEFT=<a.tape.json> RIGHT=<b.tape.json>"
	@test -n "$(LEFT)" -a -n "$(RIGHT)" || (echo "both LEFT and RIGHT are required" && exit 2)
	$(PYTHON) -m tapewright.cli diff "$(LEFT)" "$(RIGHT)"

build:
	python -m build

release-check: check build
	python -m twine check --strict dist/*
	python -m venv /tmp/tw-release-check
	/tmp/tw-release-check/bin/pip install -q dist/*.whl
	/tmp/tw-release-check/bin/tapewright --version
	/tmp/tw-release-check/bin/tapewright verify $$(git ls-files '*.tape.json')

clean:
	rm -rf dist build *.egg-info .pytest_cache .mypy_cache .ruff_cache htmlcov .coverage
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
