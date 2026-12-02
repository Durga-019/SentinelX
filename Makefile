DOCKER_COMPOSE ?= docker compose

.PHONY: help build up down logs seed test clean ps restart

help:
	@echo "SentinelX Operations Makefile"
	@echo ""
	@echo "Available commands:"
	@echo "  make build    - Build all service Docker images"
	@echo "  make up       - Start all SentinelX services in detached mode"
	@echo "  make down     - Stop and remove containers and networks"
	@echo "  make logs     - Tail logs across all services"
	@echo "  make seed     - Initialize schema and seed database with sample SOC data"
	@echo "  make test     - Run backend and frontend test suites"
	@echo "  make clean    - Stop containers and remove volumes, orphans, and build caches"
	@echo "  make ps       - Show status of running services"
	@echo "  make restart  - Restart all services"

build:
	$(DOCKER_COMPOSE) build

up:
	$(DOCKER_COMPOSE) up -d --build

down:
	$(DOCKER_COMPOSE) down

logs:
	$(DOCKER_COMPOSE) logs -f

seed:
	$(DOCKER_COMPOSE) exec -T db psql -U sentinelx -d sentinelx -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/init.sql

test:
	$(DOCKER_COMPOSE) exec -T backend pytest -v

clean:
	$(DOCKER_COMPOSE) down -v --remove-orphans

ps:
	$(DOCKER_COMPOSE) ps

restart:
	$(DOCKER_COMPOSE) restart
