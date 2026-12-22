.PHONY: help
help: ## Prints help for targets
	@cat $(MAKEFILE_LIST) | \
		grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-30s\033[0m %s\n", $$1, $$2}'

.PHONY: test
test: ## Run race tests and vet both modules, and write coverage.out
	go test -race -coverprofile=coverage.out ./...
	go vet ./...
	go -C test/e2e test -race ./...
	go -C test/e2e vet ./...

VERSION ?= dev
REVISION ?= unknown
export VERSION REVISION

.PHONY: build
build: ## Build bin/cilium-knock-controller with optional VERSION and REVISION
	CGO_ENABLED=0 go build -trimpath -buildvcs=false \
		-ldflags="-s -w -X main.version=$$VERSION -X main.commit=$$REVISION" \
		-o bin/cilium-knock-controller ./cmd/controller

.PHONY: candidate
candidate: ## Build and verify both Linux platforms under dist/candidate
	docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION --build-arg REVISION \
		--output type=oci,tar=false,dest=dist/candidate/image \
		--output type=local,dest=dist/candidate/fs .
	bash .github/scripts/verify.sh

SUITE ?= gateway

.PHONY: e2e
e2e: ## Run the gateway suite or set SUITE=providers or SUITE=providers-form
	bash test/e2e/run.sh "$(SUITE)"
