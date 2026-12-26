# Pinned: older versions ignore the entrypoint in .air.toml.
AIR ?= go run github.com/air-verse/air@v1.68.0

.PHONY: dev

# Live reload with air. Variables are read from .env when the file exists.
dev:
	set -a; if [ -f .env ]; then . ./.env; fi; set +a; $(AIR)
