FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS builder
WORKDIR /app
COPY . .
RUN mkdir /geo && sh release/geodata.sh /geo
ARG TARGETOS
ARG TARGETARCH
ENV CGO_ENABLED=0
RUN GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -buildvcs=false -mod=readonly -trimpath -ldflags "-s -w -buildid=" -o /out/xrayq .

FROM alpine:latest
RUN apk add --no-cache ca-certificates tzdata \
    && cp /usr/share/zoneinfo/Asia/Shanghai /etc/localtime
COPY --from=builder /geo/ /usr/local/share/xray/
COPY --from=builder /out/xrayq /usr/local/bin/xrayq
ENTRYPOINT ["xrayq", "--config", "/etc/XrayQ/config.yml"]
