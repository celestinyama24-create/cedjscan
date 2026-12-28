.PHONY: bench-hidden bench-variants

bench-hidden:
	python tests/bench_hidden.py --output artifacts/hidden-bench.json

bench-variants:
	python tests/bench_variants.py --output artifacts/variants-report.json
