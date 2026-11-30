.PHONY: test test-live scan run fmt

test:
	go test -short ./...

test-live:
	go test ./...

fmt:
	gofmt -w $(shell find . -name '*.go')

scan:
	go run ./cmd/scan -tranco-n 500

run:
	go run ./cmd/pqscan
