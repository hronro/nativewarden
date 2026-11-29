#!/bin/sh
# Starts or stops a throwaway Vaultwarden for the live tests.
#
#   ./test-server.sh start    # prints the NW_TEST_SERVER line to export
#   ./test-server.sh stop
#
# The server listens on localhost only and keeps its data in memory, so everything in it is gone
# when it stops. Set NW_TEST_IMAGE to use another image and NW_TEST_PORT to use another port.
# To test from another machine, such as a virtual machine, set NW_TEST_BIND to the address of
# the interface that machine can reach.
#
# It sends its email to NW_TEST_MAIL_PORT on the machine running the tests, where the tests
# themselves listen for it. That is how the tests read two-step login codes. NW_TEST_MAIL_HOST
# names that machine as the container sees it.
set -eu

NAME=nw-test-vaultwarden
# A named version, so that what the tests run against only changes when this line does.
IMAGE=${NW_TEST_IMAGE:-vaultwarden/server:1.37.5}
PORT=${NW_TEST_PORT:-8181}
BIND=${NW_TEST_BIND:-127.0.0.1}
MAIL_HOST=${NW_TEST_MAIL_HOST:-host.docker.internal}
MAIL_PORT=${NW_TEST_MAIL_PORT:-8125}

case "${1:-}" in
start)
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    # The tests log in many times a second from one address, which the default rate limits
    # refuse. Vaultwarden silently ignores a burst value that is too large, so keep these modest.
    # On Linux, a container only knows the machine running it by this name if told to.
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
            echo "the server did not come up; see: docker logs $NAME" >&2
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
