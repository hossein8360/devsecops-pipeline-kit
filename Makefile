.PHONY: test lint policy build sbom-scan sign-local verify clean

SHELL := /usr/bin/env bash

test:
	@./scripts/verify-local.sh test

lint:
	@./scripts/verify-local.sh lint

policy:
	@./scripts/verify-local.sh policy

build:
	@./scripts/verify-local.sh build

sbom-scan:
	@./scripts/verify-local.sh sbom-scan

sign-local:
	@./scripts/verify-local.sh sign-local

verify:
	@./scripts/verify-local.sh verify

clean:
	@rm -rf build .trivycache *.sarif *.key *.pub
