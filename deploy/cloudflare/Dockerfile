# The hub and hubctl, and nothing else. Cloudflare runs linux/amd64.
FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '-s -w' -o /out/bin/ ./cmd/... && mkdir -p /out/run/context-hub

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/bin/ /usr/local/bin/
COPY --from=build --chown=65532:65532 --chmod=0700 /out/run/context-hub /run/context-hub
USER 65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/hub", "-container"]
