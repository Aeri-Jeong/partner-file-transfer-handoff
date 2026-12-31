# 빌드
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /pft ./cmd/pft

# 실행: 셸도 패키지 관리자도 없는 이미지, 루트가 아닌 사용자
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /pft /pft
USER 65532:65532
ENTRYPOINT ["/pft"]
