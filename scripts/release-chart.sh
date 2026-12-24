#!/usr/bin/env bash
# Stage, version, test and package without changing chart sources.
set -euo pipefail
: "${VERSION:?set VERSION without v prefix}"
: "${IMAGE_REPOSITORY:?set lowercase image repository}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || exit 1
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
cp -R deploy/helm/warmor "$stage/warmor"
# helm package --app-version alone does not change values.yaml image tags.
python3 - "$stage/warmor/values.yaml" "$VERSION" "$IMAGE_REPOSITORY" <<'PY'
import re
import sys
from pathlib import Path

path, version, repository = sys.argv[1:]
text = Path(path).read_text()
text, tags = re.subn(r'(?m)^(\s+)tag:.*$', lambda m: f'{m[1]}tag: "{version}"', text)

def replace_repository(match):
    indent, current = match.group(1), match.group(2)
    suffix = ""
    if current.endswith("-controller"):
        suffix = "-controller"
    elif current.endswith("-server"):
        suffix = "-server"
    elif current != "ghcr.io/yasindce1998/warmor":
        raise SystemExit(f"unexpected chart image repository: {current}")
    return f"{indent}repository: {repository}{suffix}"

text, repos = re.subn(r'(?m)^(\s+)repository:\s*(\S+)\s*$', replace_repository, text)
if (tags, repos) != (3, 3):
    raise SystemExit("chart image layout changed: update release-chart.sh")
Path(path).write_text(text)
PY
mkdir -p dist
helm package "$stage/warmor" --version "$VERSION" --app-version "$VERSION" --destination dist
package="dist/warmor-${VERSION}.tgz"
helm lint "$package"
helm template warmor "$package" --set controller.enabled=true > "$stage/rendered-controller.yaml"
helm template warmor "$package" \
  --set server.enabled=true \
  --set server.tlsSecretName=server-tls \
  --set server.jwtSecretName=server-jwt \
  --set server.agentTLSSecretName=agent-tls > "$stage/rendered-server.yaml"
python3 - "$stage/rendered-controller.yaml" "$stage/rendered-server.yaml" "$VERSION" "$IMAGE_REPOSITORY" <<'PY'
import re
import sys
from pathlib import Path

controller_text = Path(sys.argv[1]).read_text()
server_text = Path(sys.argv[2]).read_text()
version, repository = sys.argv[3:]
pattern = r'(?m)^\s+image: ["\']?([^"\'\s]+)'
controller_images = re.findall(pattern, controller_text)
server_images = re.findall(pattern, server_text)
expected_controller = {f"{repository}:{version}", f"{repository}-controller:{version}"}
expected_server = {f"{repository}:{version}", f"{repository}-server:{version}"}
if set(controller_images) != expected_controller:
    raise SystemExit(f"unexpected rendered controller-mode release images: {controller_images}")
if set(server_images) != expected_server:
    raise SystemExit(f"unexpected rendered server-mode release images: {server_images}")
PY
