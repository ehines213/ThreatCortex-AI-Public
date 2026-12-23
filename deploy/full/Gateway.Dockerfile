FROM nginx:stable-alpine-slim@sha256:2192246648c6f5e77d39051cc572201eca0eb006a4bad0347eeab4768415b682
# Verify exact files before installing. apk independently verifies Alpine signatures.
RUN --network=none --mount=type=bind,target=/stage cd /stage && \
    sha256sum -c gateway.sha256 && \
    apk --no-network add --upgrade $(awk '{print $2}' gateway.sha256) && \
    command -v wget && nginx -v
USER 1000:1000
