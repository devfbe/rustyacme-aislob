.PHONY: all build test clean run help

# Default target
all: build

# Build the project
build:
	@echo "Building rustyacme..."
	cargo build --release

# Run tests
test:
	@echo "Running unit tests..."
	cargo test -- --test-threads=1

# Run tests with output
test-verbose:
	@echo "Running unit tests (verbose)..."
	cargo test -- --test-threads=1 --nocapture

# Run the server
run:
	@echo "Starting rustyacme server..."
	cargo run

# Run the server in release mode
run-release:
	@echo "Starting rustyacme server (release mode)..."
	cargo run --release

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	cargo clean

# Check code without building
check:
	@echo "Checking code..."
	cargo check

# Format code
fmt:
	@echo "Formatting code..."
	cargo fmt

# Lint code
lint:
	@echo "Running clippy..."
	cargo clippy -- -D warnings

# Help
help:
	@echo "Available targets:"
	@echo "  make          - Build the project (default)"
	@echo "  make build    - Build the project in release mode"
	@echo "  make test     - Run unit tests"
	@echo "  make test-verbose - Run unit tests with output"
	@echo "  make run      - Run the server in debug mode"
	@echo "  make run-release - Run the server in release mode"
	@echo "  make clean    - Clean build artifacts"
	@echo "  make check    - Check code without building"
	@echo "  make fmt      - Format code"
	@echo "  make lint     - Run clippy linter"
	@echo "  make help     - Show this help message"

