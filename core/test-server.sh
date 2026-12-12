#!/bin/sh
# Starts or stops a throwaway Vaultwarden container for live integration tests.
#
#   ./test-server.sh start    # prints export lines for NW_TEST_SERVER and NW_TEST_MAIL_PORT
#   ./test-server.sh stop
#
# Listens on localhost by default and stores data in tmpfs so all state is discarded on stop.
# Set NW_TEST_IMAGE to override the Docker image, NW_TEST_PORT to change the port, or
# NW_TEST_BIND to bind a non-loopback interface reachable from another machine/VM.
#
# Outgoing email is sent to NW_TEST_MAIL_PORT on the host, where the test suite runs a local
# SMTP listener to capture two-step login codes. NW_TEST_MAIL_HOST overrides the host address
# as seen from inside the container.
set -eu

NAME=nw-test-vaultwarden
# Pinned image tag so tests run against a known Vaultwarden version until updated.
IMAGE=${NW_TEST_IMAGE:-vaultwarden/server:1.37.5}
PORT=${NW_TEST_PORT:-8181}
BIND=${NW_TEST_BIND:-127.0.0.1}
MAIL_HOST=${NW_TEST_MAIL_HOST:-host.docker.internal}
MAIL_PORT=${NW_TEST_MAIL_PORT:-8125}

case "${1:-}" in
start)
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    # Integration tests log in rapidly from one IP, which trips default rate limits.
    # Vaultwarden silently ignores overly large burst values, so keep them moderate.
    # Add host-gateway mapping so Linux containers can resolve host.docker.internal.
    docker run -d --name "$NAME" -p "$BIND:$PORT:80" \
        --add-host=host.docker.internal:host-gateway \
        -e SIGNUPS_ALLOWED=true \
        -e WEB_VAULT_ENABLED=false \
        -e ROCKET_PORT=80 \
        -e "DOMAIN=http://$BIND:$PORT" \
        -e I_REALLY_WANT_VOLATILE_STORAGE=true \
        -e LOGIN_RATELIMIT_SECONDS=1 \
        -e LOGIN_RATELIMIT_MAX_BURST=1000 \
        -e UNAUTHENTICATED_RATELIMIT_SECONDS=1 \
        -e UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000 \
        -e "SMTP_HOST=$MAIL_HOST" \
        -e "SMTP_PORT=$MAIL_PORT" \
        -e SMTP_SECURITY=off \
        -e SMTP_FROM=vaultwarden@example.com \
        -e SMTP_TIMEOUT=5 \
        --tmpfs /data \
        "$IMAGE" >/dev/null

    attempts=0
    until curl -fsS -o /dev/null "http://$BIND:$PORT/alive" 2>/dev/null; do
        attempts=$((attempts + 1))
        if [ "$attempts" -ge 60 ]; then
            echo "Vaultwarden test server failed to start; see: docker logs $NAME" >&2
            exit 1
        fi
        sleep 0.5
    done
    echo "export NW_TEST_SERVER=http://$BIND:$PORT NW_TEST_MAIL_PORT=$MAIL_PORT"
    ;;
stop)
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    ;;
*)
    echo "usage: $0 start|stop" >&2
    exit 2
    ;;
esac
