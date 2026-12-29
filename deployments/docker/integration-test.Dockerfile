FROM golang:1.26-alpine

WORKDIR /src
COPY go.mod go.sum go.work ./
RUN go mod download
COPY . .

CMD ["go", "test", "./apps/api", "./apps/worker", "-run", "Integration", "-count=1"]
