FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/infrapilot-api ./apps/api

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/infrapilot-api /infrapilot-api
COPY docs/openapi/openapi.yaml /docs/openapi/openapi.yaml
EXPOSE 8080
ENTRYPOINT ["/infrapilot-api"]
