FROM postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325 AS upstream
# The standalone upstream gosu helper is outside APK. Neither service uses it.
RUN --network=none test -x /usr/local/bin/gosu && rm /usr/local/bin/gosu
RUN --network=none --mount=type=bind,target=/stage cd /stage && \
    sha256sum -c postgres.sha256 && \
    apk --no-network add --upgrade $(awk '{print $2}' postgres.sha256)
FROM scratch
COPY --from=upstream / /
ENV LANG=C.UTF-8 PGDATA=/var/lib/postgresql/data/cluster
STOPSIGNAL SIGINT
USER 70:70
RUN --network=none set -eu; test "$(id -un)" = postgres; \
    for tool in postgres initdb psql pg_dump pg_restore; do \
        "$tool" --version | grep -q ' 17[.]'; \
    done; \
    test ! -e /usr/bin/perl
