FROM golang:1.26-alpine AS build
RUN apk add --no-cache git
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=true -o /out/wepwawet ./cmd/wepwawet

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /out/wepwawet /usr/local/bin/wepwawet
ENTRYPOINT ["/usr/local/bin/wepwawet"]
CMD ["server"]
