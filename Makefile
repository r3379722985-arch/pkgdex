APP := pkgdex
VERSION := 1.0.8
LDFLAGS := -s -w -X pkgdex/internal/engine.Version=$(VERSION)

.PHONY: build test test-race vet tidy clean

tidy:
	go mod tidy

test:
	go test -v ./...

test-race:
	go test -v -race ./...

vet:
	go vet ./...

build:
	go build -trimpath -ldflags="$(LDFLAGS)" -o $(APP) ./cmd/pkgdex

clean:
	rm -f $(APP) $(APP).exe
