.PHONY: install test lint typecheck format

install:
	python3 -m pip install -e ".[dev]"

test:
	pytest

lint:
	ruff check .

typecheck:
	mypy src

format:
	ruff format .
