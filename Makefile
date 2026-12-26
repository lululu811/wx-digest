PYTHON ?= $(shell if [ -x .venv/bin/python ]; then printf '%s' .venv/bin/python; else printf '%s' python3; fi)

.PHONY: build-helper install test clean

build-helper:
	cd helper && go build -o ../bin/wxdat ./cmd/wxdat

install:
	$(PYTHON) -m pip install -e ".[all]"

test:
	$(PYTHON) -W error::ResourceWarning -m unittest discover -s tests -v

clean:
	rm -rf build dist *.egg-info wx_digest.egg-info .pytest_cache
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -f bin/wxdat
