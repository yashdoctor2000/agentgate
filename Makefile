.PHONY: build test vet fmt run clean

build:
	go build -o bin/ ./cmd/...

test:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

run: build
	bin/agentgate serve

clean:
	rm -rf bin data
