.PHONY: all build clean build-probe build-analyzer build-storage deploy

all: build

build: build-probe build-analyzer build-storage

build-probe:
	@echo "Building kernel-ebpf-probe..."
	@cd kernel-ebpf-probe && $(MAKE) build

build-analyzer:
	@echo "Building audit-analyzer..."
	@cd audit-analyzer && $(MAKE) build

build-storage:
	@echo "Building storage-engine..."
	@cd storage-engine && $(MAKE) build

deploy:
	@echo "Deploying all services..."
	@docker-compose up -d

clean:
	@echo "Cleaning all build artifacts..."
	@cd kernel-ebpf-probe && $(MAKE) clean
	@cd audit-analyzer && $(MAKE) clean
	@cd storage-engine && $(MAKE) clean
