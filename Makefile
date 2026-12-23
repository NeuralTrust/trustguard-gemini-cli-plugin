.PHONY: build dist test test-dev-release lint install-local uninstall-local install-antigravity release-plan

VERSION ?= dev

build: ## Build the trustguard-gemini-cli hook binary into ./bin/
	@mkdir -p bin
	go build -buildvcs=false -trimpath -ldflags "-s -w" -o bin/trustguard-gemini-cli ./cli

dist: ## Cross-compile every release binary into ./dist/ (VERSION=X.Y.Z)
	@scripts/build-dist.sh $(VERSION)

test: test-dev-release ## Run the test suite
	go test -race ./cli/
	sh tests/bootstrap-hook.sh
	sh tests/install-antigravity-hooks.sh
	sh tests/antigravity-events.sh

test-dev-release: ## Check release planning and both clients in a temporary repository
	python3 -B tests/dev-release.py

lint: ## Vet the sources
	go vet ./cli/
	node --check hooks/trustguard-hook.js
	python3 -c "import ast, pathlib; ast.parse(pathlib.Path('scripts/install-antigravity-hooks.py').read_text())"

release-plan: ## Print what the Release workflow would do (mode + version)
	@python3 scripts/release.py plan

# Links the extension from this checkout and puts the binary where the
# bootstrap looks first, so hook events run the local build.
install-local: build ## Link the extension + install the local binary for testing
	@mkdir -p "$(HOME)/.trustguard/bin"
	@cp bin/trustguard-gemini-cli "$(HOME)/.trustguard/bin/trustguard-gemini-cli"
	@chmod 0755 "$(HOME)/.trustguard/bin/trustguard-gemini-cli"
	gemini extensions link "$(CURDIR)"
	@echo "linked $(CURDIR) — start a new Gemini CLI session and run /hooks panel"

install-antigravity: build ## Install hooks and a local binary, then smoke-test PreToolUse
	@mkdir -p "$(HOME)/.trustguard/bin"
	@cp bin/trustguard-gemini-cli "$(HOME)/.trustguard/bin/trustguard-gemini-cli"
	@chmod 0755 "$(HOME)/.trustguard/bin/trustguard-gemini-cli"
	python3 scripts/install-antigravity-hooks.py --user

uninstall-local: ## Remove the linked extension and the local binary
	-gemini extensions uninstall trustguard
	@rm -f "$(HOME)/.trustguard/bin/trustguard-gemini-cli"
	@echo "removed local TrustGuard Gemini CLI install"
