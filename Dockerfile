FROM golang:1.27.2 AS builder

WORKDIR /build

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 go build -buildvcs=false -o /build/ ./cmd/mc-router ./cmd/nethernet-router ./cmd/mc-router-supervisor

FROM cgr.dev/chainguard/static
# The NetherNet DaemonSet runs this image with command: ["/nethernet-router"], which
# replaces this entrypoint. mc-router runs under the supervisor as PID 1, so an in-place
# handover (SIGUSR2) can replace the router process without restarting the container.
ENTRYPOINT ["/mc-router-supervisor", "--", "/mc-router"]
COPY --from=builder /build/mc-router /mc-router
COPY --from=builder /build/nethernet-router /nethernet-router
COPY --from=builder /build/mc-router-supervisor /mc-router-supervisor
