FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY sdk ./sdk
RUN CGO_ENABLED=0 go build -trimpath -o /gateway ./cmd/gateway

FROM alpine:3.23
RUN apk add --no-cache ca-certificates su-exec
COPY --from=build /gateway /usr/local/bin/gateway
COPY deploy/cloud.sh /usr/local/bin/cloud.sh
WORKDIR /data
EXPOSE 8080
# Initialize just the dedicated state directory on the mounted disk, not the whole volume.
ENTRYPOINT ["/bin/sh", "-ec", "if [ ! -d agentgw ]; then mkdir -m 700 agentgw && chown 65532:65532 agentgw; fi; cd agentgw; exec su-exec 65532:65532 sh /usr/local/bin/cloud.sh"]
