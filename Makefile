.PHONY: run test diag clean

run:
	python3 -m src.app

test:
	python3 -m pytest -v

diag:
	python3 -m src.cli diagnostics

clean:
	rm -rf .pytest_cache opstriage.db __pycache__ src/__pycache__ tests/__pycache__
