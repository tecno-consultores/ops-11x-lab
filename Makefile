# SPDX-License-Identifier: MIT
# Rule Zero Makefile for ops-11x-lab (QA_MAX_CONCURRENT_CONTAINERS=1, pinned @sha256: images, .NOTPARALLEL).

.NOTPARALLEL:
.PHONY: all scenario sandbox clean qa-lint qa-test qa-all help

QA_UID := $(shell id -u)
QA_GID := $(shell id -g)
QA_MAX_CONCURRENT_CONTAINERS := 1
QA_CPU_LIMIT ?= 2.0
QA_MEM_LIMIT ?= 2g
QA_PIDS_LIMIT ?= 256
QA_BASH_IMAGE ?= sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d
QA_PYTHON_IMAGE ?= sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7
LAB_UPSTREAM_DIR ?= $(CURDIR)/../ops-11x
LAB_LOCK_FILE ?= /tmp/ops-11x-lab-run-$(QA_UID).lock
SCENARIO ?= 01-virgin-stateless-topology

export QA_MAX_CONCURRENT_CONTAINERS

define RULE_ZERO_PREFLIGHT
	@bash -euo pipefail -c '\
		test "$(QA_UID)" -ne 0 || { echo "ERROR: Rule Zero forbids root (UID 0)." >&2; exit 2; }; \
		[[ "$(1)" =~ ^[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64}$$ ]] || { echo "ERROR: Image must be @sha256-pinned: $(1)" >&2; exit 2; }'
endef

all:
	@./harness/run-lab.sh --json all

scenario:
	@./harness/run-lab.sh --json scenario "$(SCENARIO)"

sandbox:
	@./harness/run-lab.sh sandbox

clean:
	@./harness/run-lab.sh clean

qa-lint:
	$(call RULE_ZERO_PREFLIGHT,$(QA_BASH_IMAGE))
	$(call RULE_ZERO_PREFLIGHT,$(QA_PYTHON_IMAGE))
	@bash -euo pipefail -c '\
		source "$(CURDIR)/harness/_sandbox-path-guard.sh"; \
		LOCK_ABS=""; validate_lock_file_dest "$(LAB_LOCK_FILE)" "$(CURDIR)" "$(LAB_UPSTREAM_DIR)" LOCK_ABS || exit 2; \
		umask 0077; exec 9>>"$$LOCK_ABS"; flock -n 9 || { echo "ERROR: Rule Zero lock active: $$LOCK_ABS" >&2; exit 2; }; \
		docker run --rm --restart=no --init --network none --read-only \
			--tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
			--cpus="$(QA_CPU_LIMIT)" --memory="$(QA_MEM_LIMIT)" --pids-limit="$(QA_PIDS_LIMIT)" \
			--cap-drop=ALL --security-opt=no-new-privileges:true \
			-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp \
			-v "$(CURDIR):/lab:ro" -w /lab "$(QA_BASH_IMAGE)" \
			bash -euo pipefail -c "shellcheck -x harness/*.sh && shfmt -i 2 -ci -d harness/*.sh"; \
		test -d "$(LAB_UPSTREAM_DIR)/engine" || { echo "ERROR: Missing upstream engine dir" >&2; exit 1; }; \
		while IFS= read -r -d "" ef; do \
			case "$$(basename "$$ef")" in *.example|*.sample|*.template) continue ;; esac; \
			echo "ERROR [SEC-01]: Unexpected secret file inside upstream engine/: $$ef" >&2; exit 2; \
		done < <(find "$(LAB_UPSTREAM_DIR)/engine" \( -type f -o -type l \) -name ".env*" -print0 2>/dev/null); \
		docker run --rm --restart=no --init --network none --read-only \
			--tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
			--cpus="$(QA_CPU_LIMIT)" --memory="$(QA_MEM_LIMIT)" --pids-limit="$(QA_PIDS_LIMIT)" \
			--cap-drop=ALL --security-opt=no-new-privileges:true \
			-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e MYPYPATH=/upstream:/lab/harness \
			-v "$(CURDIR):/lab:ro" -v "$(LAB_UPSTREAM_DIR)/engine:/upstream/engine:ro" -w /lab "$(QA_PYTHON_IMAGE)" \
			bash -euo pipefail -c "ruff check --select E,F,I,B,S,UP,RUF --cache-dir /tmp/.ruff_cache harness/*.py && ruff format --check --cache-dir /tmp/.ruff_cache harness/*.py && mypy --strict --cache-dir /tmp/.mypy_cache harness/*.py && cc_out=\"\$$(radon cc --min B -s harness/*.py)\" && test -z \"\$$cc_out\" && mi_out=\"\$$(radon mi --min B -s harness/*.py)\" && test -z \"\$$mi_out\" && bandit -q harness/*.py"'

qa-test:
	$(call RULE_ZERO_PREFLIGHT,$(QA_BASH_IMAGE))
	@bash -euo pipefail -c '\
		source "$(CURDIR)/harness/_sandbox-path-guard.sh"; \
		LOCK_ABS=""; validate_lock_file_dest "$(LAB_LOCK_FILE)" "$(CURDIR)" "$(LAB_UPSTREAM_DIR)" LOCK_ABS || exit 2; \
		umask 0077; exec 9>>"$$LOCK_ABS"; flock -n 9 || { echo "ERROR: Rule Zero lock active: $$LOCK_ABS" >&2; exit 2; }; \
		docker run --rm --restart=no --init --network none --read-only \
			--tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
			--cpus="$(QA_CPU_LIMIT)" --memory="$(QA_MEM_LIMIT)" --pids-limit="$(QA_PIDS_LIMIT)" \
			--cap-drop=ALL --security-opt=no-new-privileges:true \
			-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp \
			-v "$(CURDIR):/lab:ro" -w /lab "$(QA_BASH_IMAGE)" \
			bats tests/bats/harness.bats'

qa-all: qa-lint qa-test all clean

help:
	@./harness/run-lab.sh help
