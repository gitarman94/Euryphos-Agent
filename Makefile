.PHONY: fmt test vet build linux windows darwin clean

fmt:
	gofmt -w cmd

test:
	go test ./...

vet:
	go vet ./...

build:
	mkdir -p bin
	go build -trimpath -o bin/euryphos-agent ./cmd/euryphos-agent

linux:
	mkdir -p dist
	GOOS=linux GOARCH=amd64 go build -trimpath -o dist/euryphos-agent-linux-amd64 ./cmd/euryphos-agent

windows:
	mkdir -p dist
	GOOS=windows GOARCH=amd64 go build -trimpath -o dist/euryphos-agent-windows-amd64.exe ./cmd/euryphos-agent

darwin:
	mkdir -p dist
	GOOS=darwin GOARCH=arm64 go build -trimpath -o dist/euryphos-agent-darwin-arm64 ./cmd/euryphos-agent

clean:
	rm -rf bin dist
