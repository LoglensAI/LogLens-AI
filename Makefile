DC := docker compose -f docker-compose.dev.yml

.PHONY: help build dev shell test bench lint fmt prod-build clean

help: ## Show this list of targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	  | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

build: ## Build the dev/test images (as your UID/GID)
	$(DC) build --build-arg UID=$$(id -u) --build-arg GID=$$(id -g)

dev: ## Open a shell in the dev container
	$(DC) run --rm dev

shell: dev ## Same as dev

test: ## Run the test suite in the test container
	$(DC) run --rm test

bench: ## Run the benchmarks in the bench container
	$(DC) run --rm bench

lint: ## Lint and format-check src/ tests/ ci/ with ruff
	ruff check src tests ci
	ruff format --check src tests ci

fmt: ## Format src/ tests/ ci/ with ruff
	ruff format src tests ci
	ruff check --fix src tests ci

prod-build: ## Build the production image loglensai/loglens:latest
	docker build -t loglensai/loglens:latest .

clean: ## Remove dev containers, volumes and local images
	$(DC) down -v --rmi local 2>/dev/null || true
