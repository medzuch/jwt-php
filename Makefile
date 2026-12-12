# Makefile — convenience wrappers around docker compose + composer.
# These are *optional*. Everything works with raw docker/composer commands too.
#
# Common targets:
#   make build       — build the dev image
#   make up          — start the container
#   make sh          — interactive shell inside the container
#   make install     — composer install
#   make test        — run the full test suite
#   make qa          — fast quality gate (CS + PHPStan + tests)
#   make qa-full     — full quality gate including mutation testing
#   make qa-84       — run the fast quality gate on PHP 8.4 (own container
#                      and own vendor/)
#   make qa-85       — the same on PHP 8.5, the ceiling of the supported
#                      window (own container and own vendor/)
#   make down        — stop and remove the container
#
# Pass extra args with ARGS="...":
#   make test ARGS="--filter=ParserTest"

.DEFAULT_GOAL := help

DC      := docker compose
EXEC    := $(DC) exec -T php
# PHP 8.4 and 8.5 live behind compose profiles, so they never start with plain `up`.
DC84    := $(DC) --profile php84
EXEC84  := $(DC84) exec -T php84
DC85    := $(DC) --profile php85
EXEC85  := $(DC85) exec -T php85

# Fuzzing knobs (override on the command line): make fuzz TARGET=json_decode RUNS=200000
TARGET  ?= jwt_parser
RUNS    ?=

.PHONY: help build up down sh install update test test-coverage test-mutation \
        fuzz qa qa-full qa-84 test-84 qa-85 test-85 phpstan cs cs-fix clean

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*##"; printf "Available targets:\n\n"} \
	     /^[a-zA-Z0-9_-]+:.*?##/ {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build the dev image
	$(DC) build

up: ## Start the container in the background
	$(DC) up -d

down: ## Stop and remove the container
	$(DC) down

sh: ## Interactive shell inside the container
	$(DC) exec php sh

install: ## composer install
	$(EXEC) composer install

update: ## composer update
	$(EXEC) composer update

test: ## Run the full test suite (ARGS="..." for extra phpunit args)
	$(EXEC) vendor/bin/phpunit $(ARGS)

test-coverage: ## Run tests with HTML coverage (uses Xdebug)
	$(DC) exec -T -e XDEBUG_MODE=coverage php vendor/bin/phpunit --coverage-html=var/coverage --coverage-text

test-mutation: ## Run Infection mutation tests (ARGS="..." to override thresholds)
	$(EXEC) php -d memory_limit=512M vendor/bin/infection --threads=max $(ARGS)

fuzz: ## Fuzz a parser target (TARGET=jwt_parser RUNS=200000; omit RUNS for unbounded)
	$(EXEC) sh tests/Fuzz/run.sh $(TARGET) $(RUNS)

phpstan: ## Run PHPStan
	$(EXEC) composer phpstan

cs: ## Check code style (no changes)
	$(EXEC) composer cs:check

cs-fix: ## Apply code-style fixes
	$(EXEC) composer cs:fix

qa: ## Fast quality gate (CS + PHPStan + tests)
	$(EXEC) composer qa

qa-full: ## Full quality gate (CS + PHPStan + coverage + mutation)
	$(EXEC) composer qa:full

qa-84: ## Fast quality gate on PHP 8.4 (starts the php84 service, installs its own vendor/)
	$(DC84) up -d php84
	$(EXEC84) composer install --no-interaction
	$(EXEC84) composer qa

test-84: ## Run the test suite on PHP 8.4 (ARGS="..." for extra phpunit args)
	$(DC84) up -d php84
	$(EXEC84) composer install --no-interaction
	$(EXEC84) vendor/bin/phpunit $(ARGS)

qa-85: ## Fast quality gate on PHP 8.5 (starts the php85 service, installs its own vendor/)
	$(DC85) up -d php85
	$(EXEC85) composer install --no-interaction
	$(EXEC85) composer qa

test-85: ## Run the test suite on PHP 8.5 (ARGS="..." for extra phpunit args)
	$(DC85) up -d php85
	$(EXEC85) composer install --no-interaction
	$(EXEC85) vendor/bin/phpunit $(ARGS)

clean: ## Remove generated artefacts
	rm -rf var vendor composer.lock
