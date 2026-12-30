FROM golang:1.25-alpine AS build
WORKDIR /src
COPY main.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/hello main.go

FROM scratch
COPY --from=build /out/hello /hello
EXPOSE 8080
ENTRYPOINT ["/hello"]
