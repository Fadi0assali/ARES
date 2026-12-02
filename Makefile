.PHONY: install test plugins api clean

install:
	pip install -e ".[dev,api]"

test:
	python -m pytest -q

api:
	python cli.py api

plugins:
	python cli.py plugins

clean:
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
	rm -rf .pytest_cache
