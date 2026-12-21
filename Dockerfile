FROM golang:1.27-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY sdk ./sdk
RUN mkdir /data && go build -trimpath -o /gateway ./cmd/gateway

FROM build AS fixtures-build
RUN go build -trimpath -o /fixtures ./cmd/fixtures

FROM gcr.io/distroless/static-debian12:nonroot AS fixtures
COPY --from=fixtures-build /fixtures /fixtures
ENTRYPOINT ["/fixtures"]

FROM gcr.io/distroless/static-debian12:nonroot AS gateway
COPY --from=build /gateway /gateway
COPY --from=build --chown=65532:65532 /data /data
WORKDIR /data
EXPOSE 8080 8081
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s CMD ["/gateway", "healthcheck"]
ENTRYPOINT ["/gateway"]
CMD ["serve", "--config", "/data/gateway.yaml"]
