.DEFAULT_GOAL := check

BINARY := bin/authlint

.PHONY: check fmt test vet race build demo

check: fmt test vet build

fmt:
	@test -z "$(shell gofmt -l .)"

test:
	go test ./...

vet:
	go vet ./...

race:
	go test -race ./...

build:
	mkdir -p bin
	go build -o $(BINARY) ./cmd/authlint

demo: build
	@set +e; $(BINARY) --token-file ./examples/invalid-none.jwt --config ./examples/demo-policy.json; status=$$?; test $$status -eq 2
