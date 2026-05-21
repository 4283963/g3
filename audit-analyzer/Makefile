OBJ_DIR := ./build

.PHONY: all build clean

all: build

build:
	go build -o $(OBJ_DIR)/g3-analyzer ./cmd/analyzer

clean:
	rm -rf $(OBJ_DIR)
	go clean
