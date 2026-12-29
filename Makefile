.PHONY: dev down logs test fmt

dev:
	docker compose up --build

down:
	docker compose down

logs:
	docker compose logs -f api worker dashboard

test:
	go test ./...

fmt:
	gofmt -w apps internal pkg
