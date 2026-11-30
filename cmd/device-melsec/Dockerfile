# SPDX-License-Identifier: Apache-2.0
# device-melsec image, built from the repo root: make docker-melsec
# Based on the EdgeX device-simple Dockerfile (EdgeX Foundry, Apache-2.0).

ARG BASE=golang:1.27-alpine3.24
FROM ${BASE} AS builder
WORKDIR /src
RUN apk add --update --no-cache make git
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN make cmd/device-melsec/device-melsec

FROM alpine:3.24
LABEL license='SPDX-License-Identifier: Apache-2.0'
RUN apk add --update --no-cache dumb-init && apk --no-cache upgrade
WORKDIR /
COPY --from=builder /src/LICENSE /LICENSE
COPY --from=builder /src/cmd/device-melsec/Attribution.txt /Attribution.txt
COPY --from=builder /src/cmd/device-melsec/device-melsec /device-melsec
COPY --from=builder /src/cmd/device-melsec/res/ /res
COPY --from=builder /src/cmd/device-melsec/samples/ /samples
EXPOSE 59998
ENTRYPOINT ["/device-melsec"]
CMD ["-cp=keeper.http://edgex-core-keeper:59890", "--registry"]
