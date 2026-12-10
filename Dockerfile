FROM golang:1.27.2 AS builder
# The router's version, logged at start and in HANDOVER_IN / HANDOVER_OUT; the handover
# script checks it. Pass the release tag: --build-arg VERSION=<tag>.
ARG VERSION=dev

WORKDIR /build

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 go build -buildvcs=false -ldflags "-X main.version=${VERSION}" -o /build/ ./cmd/mc-router ./cmd/nethernet-router ./cmd/mc-router-supervisor

FROM cgr.dev/chainguard/static
# The NetherNet DaemonSet runs this image with command: ["/nethernet-router"], which
# replaces this entrypoint. mc-router runs under the supervisor as PID 1, so an in-place
# handover (SIGUSR2) can replace the router process without restarting the container.
ENTRYPOINT ["/mc-router-supervisor", "--", "/mc-router"]
COPY --from=builder /build/mc-router /mc-router
COPY --from=builder /build/nethernet-router /nethernet-router
COPY --from=builder /build/mc-router-supervisor /mc-router-supervisor
