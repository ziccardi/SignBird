.PHONY: build check

build:
	go build -o bin/signbird ./cmd/signbird

check:
	go test ./...
	go vet ./...
