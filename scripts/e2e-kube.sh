#!/usr/bin/env bash
# The self-hosted install on Kubernetes: a one-node cluster in Docker (k3s) with the Helm chart of this checkout, at the
# addresses the self-hosted bundle has. The presets of the run-e2e skill then run on it unchanged:
#   scripts/e2e-kube.sh --up                      about 3 minutes once the images are built
#   scripts/e2e-dev.sh --on onprem --review       (or --full, --look, --explore)
#   scripts/e2e-kube.sh kubectl get pods          kubectl in the cluster, in the install's namespace
#   scripts/e2e-kube.sh helm upgrade ...          Helm on the cluster; the charts are under /charts
#   scripts/e2e-kube.sh --down
# The secret sync operator is `helm install sync /charts/locksmith-operator` with `--set url=http://locksmith:8080`.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
node=locksmith-e2e-kube
ns=locksmith
state="$root/target/e2e-dev/kube"
marker="$root/target/e2e-dev/onprem"
K3S_IMAGE=rancher/k3s:v1.31.5-k3s1
HELM_IMAGE=alpine/helm:3.16.4
# What that k3s runs of its own, then what the chart runs. They are loaded into the cluster, which pulls nothing.
images=(rancher/mirrored-pause:3.6 rancher/mirrored-coredns-coredns:1.12.0 rancher/local-path-provisioner:v0.0.30
  rancher/mirrored-library-busybox:1.36.1 postgres:18.7 valkey/valkey:8.1.4-alpine)
ours=(ghcr.io/locksmith-hq/locksmith:e2e ghcr.io/locksmith-hq/locksmith-keycloak:e2e)

k() { docker exec -i "$node" kubectl "$@"; }
helm() {
  docker run --rm -i --network "container:$node" -v "$root/infra/helm:/charts:ro" -v "$state/kubeconfig:/kubeconfig:ro" \
    -e KUBECONFIG=/kubeconfig "$HELM_IMAGE" "$@" -n "$ns"
}
down() {
  docker rm -f -v "$node" >/dev/null 2>&1 || true
  rm -rf "$state"
  # The bundle's own folder has its compose file: that install is not this script's.
  [ -f "$marker/compose.yaml" ] || rm -rf "$marker"
}
ready() {
  for _ in $(seq 1 60); do
    if docker exec "$node" kubectl get nodes 2>/dev/null | grep -q ' Ready'; then return 0; fi
    sleep 2
  done
  echo "e2e-kube: the cluster did not start" >&2
  docker logs --tail 20 "$node" >&2
  return 1
}

case "${1:---up}" in
  --down) down; exit 0 ;;
  kubectl) shift; k -n "$ns" "$@"; exit ;;
  helm) shift; helm "$@"; exit ;;
  --up) ;;
  *) sed -n '2,10p' "$0" >&2; exit 2 ;;
esac

if docker inspect "$node" >/dev/null 2>&1; then
  if [ -s "$marker/setup-link" ] && curl -sf -m 5 -o /dev/null http://localhost:8080/readyz; then
    echo "e2e-kube: up already; start over with --down" >&2
    exit 0
  fi
  echo "e2e-kube: a cluster is there but does not work; remove it with scripts/e2e-kube.sh --down, then --up" >&2
  exit 1
fi
if [ -f "$marker/compose.yaml" ]; then
  echo "e2e-kube: the self-hosted bundle is up on these ports; remove it and its data with scripts/e2e-dev.sh --on onprem --down" >&2
  exit 1
fi
# Builds the two images from this checkout when their inputs changed, and shows the ports are free.
bash scripts/e2e-dev.sh --on onprem --up
bash scripts/e2e-dev.sh --on onprem --down
trap 'echo "e2e-kube: failed; look with scripts/e2e-kube.sh kubectl get pods,events, then --down" >&2' ERR

mkdir -p "$state" "$marker"
for i in "$K3S_IMAGE" "$HELM_IMAGE" "${images[@]}"; do
  docker image inspect "$i" >/dev/null 2>&1 || docker pull -q "$i" >/dev/null
done
# Its images and volumes share this machine's disk: a full one is no reason to throw pods out.
cat >"$state/config.yaml" <<'YAML'
kubelet-arg:
  - eviction-hard=nodefs.available<1%,imagefs.available<1%
  - image-gc-high-threshold=100
  - image-gc-low-threshold=99
YAML
docker run -d --name "$node" --privileged --tmpfs /run --tmpfs /var/run \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 -p 127.0.0.1:8180:8180 \
  -v "$state/config.yaml:/etc/rancher/k3s/config.yaml:ro" \
  "$K3S_IMAGE" server --disable traefik --disable metrics-server --snapshotter native >/dev/null
ready
# In a sandbox without CAP_SYS_RESOURCE no pod can start until containerd leaves the memory killer's scores alone.
docker exec "$node" sh -c 'cd /var/lib/rancher/k3s/agent/etc/containerd &&
  sed "/sandbox_image/a\  restrict_oom_score_adj = true" config.toml >config.toml.tmpl'
docker restart "$node" >/dev/null
ready
platform="linux/$(docker version -f '{{.Server.Arch}}')"
for i in "${images[@]}" "${ours[@]}"; do
  docker save --platform "$platform" "$i" | docker exec -i "$node" ctr -n k8s.io images import --platform "$platform" - >/dev/null
done
k delete pod -n kube-system --all >/dev/null
(umask 077 && docker exec "$node" cat /etc/rancher/k3s/k3s.yaml >"$state/kubeconfig")

# The fake outside services of the tests: a name for this machine, and the authority of their certificates.
bash tests/playwright/stacks/mock-tls.sh
host="$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')"
k -n kube-system get configmap coredns -o jsonpath='{.data.NodeHosts}' >"$state/hosts"
printf '\n%s host.docker.internal\n' "$host" >>"$state/hosts"
k -n kube-system create configmap coredns --from-file=NodeHosts=/dev/stdin --dry-run=client -o yaml <"$state/hosts" |
  k -n kube-system patch configmap coredns --type merge --patch-file /dev/stdin >/dev/null
k create namespace "$ns" >/dev/null
k -n "$ns" create configmap fake-ca --from-file=ca.pem=/dev/stdin \
  <"${LOCKSMITH_DEV_MOCK_TLS:-$HOME/.locksmith-dev/mock-tls}/ca.pem" >/dev/null
openssl rand -hex 24 | tr -d '\n' | k -n "$ns" create secret generic database --from-file=password=/dev/stdin >/dev/null

helm install locksmith /charts/locksmith --set postgresql.auth.existingSecret=database \
  --set image.tag=e2e,image.pullPolicy=Never,keycloakImage.tag=e2e,keycloakImage.pullPolicy=Never,updateCheck=false \
  --set 'gateway.internalHosts={host.docker.internal}' --set gateway.caConfigMap=fake-ca >/dev/null
for d in statefulset/locksmith-postgres deploy/locksmith deploy/locksmith-keycloak; do
  k -n "$ns" rollout status "$d" --timeout=300s >/dev/null
done
# As the chart's notes say, and again each time a pod is replaced.
for f in "locksmith 8080:8080" "locksmith-gateway 8081:8081" "locksmith-keycloak 8180:8080"; do
  docker exec -d "$node" sh -c \
    "while :; do kubectl -n $ns port-forward --address 0.0.0.0 svc/${f% *} ${f#* } >/dev/null 2>&1; sleep 0.3; done"
done
for url in http://localhost:8080/readyz http://localhost:8081/healthz \
  http://localhost:8180/realms/locksmith/.well-known/openid-configuration; do
  for _ in $(seq 1 60); do curl -sf -o /dev/null "$url" && continue 2; sleep 2; done
  echo "e2e-kube: $url did not come up" >&2
  exit 1
done
(umask 077 && k -n "$ns" logs deploy/locksmith -c api | grep -o 'http://[^ ]*/#/setup/[A-Za-z0-9_-]*' | tail -n1 >"$marker/setup-link")
echo "e2e-kube: up. Console http://localhost:8080, gateway :8081, sign-in :8180; run scripts/e2e-dev.sh --on onprem --review" >&2
