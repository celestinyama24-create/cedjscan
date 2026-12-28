.PHONY: bench-hidden bench-variants benchmark-table

bench-hidden:
	python tests/bench_hidden.py --output artifacts/hidden-bench.json

bench-variants:
	python tests/bench_variants.py --output artifacts/variants-report.json

benchmark-table:
	python tests/render_benchmark_table.py --hidden artifacts/hidden-bench.json --variants artifacts/variants-report.json --reference artifacts/pygoat-reference-bench.json --reference artifacts/flask-webgoat-reference-bench.json --reference artifacts/vulpy-reference-bench.json --requests artifacts/requests-report.json --output artifacts/benchmark-table.md
