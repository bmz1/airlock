.PHONY: build build-linux-daemon test run-local clean

BIN_DIR := bin

build:
	@mkdir -p $(BIN_DIR)
	go build -o $(BIN_DIR)/airlock-server ./cmd/airlock-server
	go build -o $(BIN_DIR)/airlockd ./cmd/airlockd
	go build -o $(BIN_DIR)/airlock ./cmd/airlock

build-linux-daemon:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/airlockd-linux-amd64 ./cmd/airlockd

test:
	go test -race -v ./...

run-local:
	AIRLOCK_PROVIDER=local AIRLOCK_ADDR=127.0.0.1:8088 go run ./cmd/airlock-server

clean:
	rm -rf $(BIN_DIR) airlock.db airlock.db-wal airlock.db-shm
