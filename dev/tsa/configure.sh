#!/usr/bin/env bash
set -euo pipefail

docker compose exec -T step-ca sh /signbird-tsa/issue.sh |
    docker compose exec -T signserver-tsa sh /signbird-tsa/install.sh
