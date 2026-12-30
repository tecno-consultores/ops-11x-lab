# SPDX-License-Identifier: MIT
# Rule Zero Makefile for ops-11x-lab (QA_MAX_CONCURRENT_CONTAINERS=1, pinned @sha256: images).

.PHONY: all scenario sandbox clean qa-lint qa-test qa-all help

QA_UID := $(shell id -u)
QA_GID := $(shell id -g)
QA_MAX_CONCURRENT_CONTAINERS := 1
QA_BASH_IMAGE ?= sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d
QA_PYTHON_IMAGE ?= sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7
LAB_UPSTREAM_DIR ?= $(CURDIR)/../ops-11x
SCENARIO ?= 01-virgin-stateless-topology

export QA_MAX_CONCURRENT_CONTAINERS

all:
	@./harness/run-lab.sh --json all

scenario:
	@./harness/run-lab.sh --json scenario "$(SCENARIO)"

sandbox:
	@./harness/run-lab.sh sandbox

clean:
	@./harness/run-lab.sh clean

qa-lint:
	@docker run --rm --restart=no --init --network none --read-only \
		--tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
		--cap-drop=ALL --security-opt=no-new-privileges:true \
		-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp \
		-v "$(CURDIR):/lab:ro" -w /lab "$(QA_BASH_IMAGE)" \
		bash -euo pipefail -c 'shellcheck -x harness/*.sh && shfmt -i 2 -ci -d harness/*.sh'
	@docker run --rm --restart=no --init --network none --read-only \
		--tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
		--cap-drop=ALL --security-opt=no-new-privileges:true \
		-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e MYPYPATH=/upstream:/lab/harness \
		-v "$(CURDIR):/lab:ro" -v "$(LAB_UPSTREAM_DIR):/upstream:ro" -w /lab "$(QA_PYTHON_IMAGE)" \
		bash -euo pipefail -c '\
			ruff check --select E,F,I,B,S,UP,RUF --cache-dir /tmp/.ruff_cache harness/*.py && \
			ruff format --check --cache-dir /tmp/.ruff_cache harness/*.py && \
			mypy --strict --cache-dir /tmp/.mypy_cache harness/*.py && \
			test -z "$$(radon cc --min B -s harness/*.py)" && \
			test -z "$$(radon mi --min B -s harness/*.py)" && \
			bandit -q harness/*.py'

qa-test:
	@docker run --rm --restart=no --init --network none --read-only \
		--tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
		--cap-drop=ALL --security-opt=no-new-privileges:true \
		-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp \
		-v "$(CURDIR):/lab:ro" -w /lab "$(QA_BASH_IMAGE)" \
		bats tests/bats/harness.bats

qa-all: qa-lint qa-test all clean

help:
	@./harness/run-lab.sh help
