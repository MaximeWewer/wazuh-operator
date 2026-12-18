FROM alpine:3.23

RUN apk add --no-cache curl tar gzip ca-certificates rclone sqlite socat && \
    # kubectl
    curl -LO "https://dl.k8s.io/release/$(curl -Ls https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl" && \
    chmod +x kubectl && mv kubectl /usr/local/bin/
