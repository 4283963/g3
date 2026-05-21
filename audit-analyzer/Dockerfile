FROM golang:1.21-alpine

WORKDIR /app

RUN apk add --no-cache git make clang llvm bpftool

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN make build

EXPOSE 9090

CMD ["./build/g3-analyzer"]
