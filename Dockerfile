# 使用 Release 工作流已经编译好的 Linux 二进制文件。
FROM alpine:3.22

RUN apk add --no-cache ca-certificates tzdata \
    && mkdir -p /data

WORKDIR /app

COPY dist/netedgemanager_linux_amd64 /app/netedgemanager
RUN chmod 0755 /app/netedgemanager

EXPOSE 80 443 9090
VOLUME ["/data"]

ENTRYPOINT ["/app/netedgemanager", "-data", "/data"]
