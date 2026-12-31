#!/usr/bin/env bash
# 시연용 실행: 화면을 빌드하고 모든 방을 이 PC 에 띄운다. 운영에 쓰지 않는다.
# 필요한 것: JDK 21, Maven 3.9, Node.js 20 이상
set -euo pipefail
cd "$(dirname "$0")"
(cd frontend && npm install --no-audit --no-fund && npm run build)
(cd backend && mvn -q -DskipTests package)
exec java -jar backend/target/pft.jar devstack
