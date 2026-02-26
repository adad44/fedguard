# Build stage
FROM golang:1.22-alpine AS builder

WORKDIR /app

# Copy go mod files
COPY go.mod go.sum ./
RUN go mod download

# Copy source
COPY . .

# Build the dashboard server
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o bin/dashboard ./dashboard/cmd/server

# Final stage
FROM alpine:latest

RUN apk --no-cache add ca-certificates

WORKDIR /app

# Copy binary and static files
COPY --from=builder /app/bin/dashboard /app/dashboard
COPY --from=builder /app/dashboard/web /app/dashboard/web

# Create reports directory
RUN mkdir -p /data/reports

ENV FEDGUARD_DASHBOARD_PORT=8080
ENV FEDGUARD_REPORTS_DIR=/data/reports

EXPOSE 8080

VOLUME ["/data/reports"]

CMD ["/app/dashboard"]