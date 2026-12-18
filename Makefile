.PHONY: build test lint schema docker verify suite traffic

REQUESTS ?= 160
CONCURRENCY ?= 8
RPS ?= 0

build:
	CGO_ENABLED=0 go build -trimpath -o gateway ./cmd/gateway

test:
	go test -race $(TESTFLAGS) ./...

lint:
	go vet ./...

schema:
	mkdir -p schemas
	go run ./cmd/schemagen > schemas/gateway.schema.json.tmp
	mv schemas/gateway.schema.json.tmp schemas/gateway.schema.json

docker:
	docker build -t gateway:test .

verify: build
	./gateway verify --self-test --output json

traffic: build
	./gateway simulate --requests "$(REQUESTS)" --concurrency "$(CONCURRENCY)" --rps "$(RPS)" --output json

suite: TESTFLAGS = -count=1
suite: lint test verify traffic
