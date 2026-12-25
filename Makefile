.PHONY: build check

build:
	blood build --release -o runb

check:
	blood check
	blood test
	blood lint
	python3 -B tests/coverage_map.py
