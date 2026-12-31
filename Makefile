JAIL := ./scripts/jail.sh
GOLANGCI_VERSION := v2.12.2
GOLANGCI := ./bin/golangci-lint

# RACE are the flags of go test for the race detector. Most of its time went into regexp, so
# that package of the standard library is not watched. The library gives it only strings,
# which nothing can change. A race on a []byte given to regexp, or on Longest() of a shared
# one, would not be seen.
RACE := -race -timeout 20m -gcflags=regexp/...=-race=false

.PHONY: fmt-check vet lint test cover tools python-reference crosslang

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	$(JAIL) go vet ./...

tools: $(GOLANGCI)
$(GOLANGCI):
	mkdir -p bin
	curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/HEAD/install.sh \
	  | sh -s -- -b ./bin $(GOLANGCI_VERSION)

lint: tools
	$(JAIL) $(GOLANGCI) run

test:
	$(JAIL) go test $(RACE) ./...

cover:
	$(JAIL) go test $(RACE) -coverprofile=coverage.out ./...
	$(JAIL) go run ./scripts/coveragegate -profile coverage.out -min 90

# python-reference installs the Python library at test/crosslang/PYTHON_COMMIT
# into tmp/python-reference, for crosslang. Needs git, uv and net-snmp.
python-reference:
	./scripts/python-reference.sh

# crosslang runs each library, CLI and MCP server against the other's, or
# against the same fake switch, in a network namespace with nothing outside it.
# Only some tests, or fewer at once: CROSSLANG_FLAGS="-run ^TestWrites -parallel 2".
# It is behind a build tag because it needs the Python library: run
# python-reference first, or set NGSW_PYTHON_BIN to the bin directory of another
# installed checkout.
# The flags reach go test as they are, so a pattern may have any character but
# a space in it. -count=1 because go test does not see it when gngsw or worker.py
# changes, which the tests run as programs of their own.
override export CROSSLANG_FLAGS := $(value CROSSLANG_FLAGS)
crosslang:
	set -f; $(JAIL) go test -count=1 -timeout 15m -tags crosslang $$CROSSLANG_FLAGS ./test/crosslang/...
