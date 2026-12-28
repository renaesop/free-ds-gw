FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=secret,id=proxy_ca,target=/etc/ssl/certs/ca-certificates.crt go mod download
COPY *.go ./
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/free-ds-gw . && mkdir /out/data

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/free-ds-gw /free-ds-gw
COPY --from=build --chown=65532:65532 /out/data /data
COPY --chmod=0444 config.json /config.json
USER 65532:65532
EXPOSE 8787
ENTRYPOINT ["/free-ds-gw"]
CMD ["-listen", "0.0.0.0:8787"]
