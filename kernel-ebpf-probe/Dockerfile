FROM golang:1.21-alpine

WORKDIR /app

RUN apk add --no-cache git make clang llvm bpftool libc-dev linux-headers

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN make build

CMD ["./build/g3-probe"]
