.PHONY: build test vet clean
build:
	go build -trimpath -o bin/kuvio-provider ./cmd/kuvio-provider
test:
	go test ./...
vet:
	go vet ./...
clean:
	rm -rf bin
