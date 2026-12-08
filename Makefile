.PHONY: corpus verify-seal bench test chart all

PYTHON ?= python
PYTHONPATH := src

corpus:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) scripts/build_corpus.py

verify-seal:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m smuggle_graph.cli verify

bench:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m smuggle_graph.cli bench --out results/bench_v01_deterministic.json

chart:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m smuggle_graph.cli chart --in results/bench_v01_deterministic.json --out docs/pareto_frontier.svg

test:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m unittest discover -s tests -p "test_*.py" -v

all: verify-seal bench chart test
