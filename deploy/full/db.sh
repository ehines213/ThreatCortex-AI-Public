#!/bin/sh
set -eu
if [ ! -s "$PGDATA/PG_VERSION" ]; then
    initdb --auth-host=scram-sha-256 --auth-local=peer --encoding=UTF8 --locale=C.UTF-8 --locale-provider=builtin --builtin-locale=C.UTF-8 --data-checksums
fi
exec postgres -c listen_addresses='*' -c hba_file=/etc/tc_hba.conf \
    -c unix_socket_directories=/var/run/postgresql -c unix_socket_permissions=0700 \
    -c log_statement=none -c log_min_error_statement=panic -c log_parameter_max_length_on_error=0 \
    -c max_connections=48 -c shared_buffers=128MB
