FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/infrapilot-worker ./apps/worker

FROM postgres:17.6-alpine
COPY --from=builder /out/infrapilot-worker /usr/local/bin/infrapilot-worker
USER postgres
ENTRYPOINT ["/usr/local/bin/infrapilot-worker"]
