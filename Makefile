.PHONY: build-helper install test clean

build-helper:
	cd helper && go build -o ../bin/wxdat ./cmd/wxdat

install:
	python3 -m pip install -e ".[all]"

test:
	python3 -W error::ResourceWarning -m unittest discover -s tests -v

clean:
	rm -rf build dist *.egg-info wx_digest.egg-info .pytest_cache
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -f bin/wxdat
