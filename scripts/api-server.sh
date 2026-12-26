#!/usr/bin/env bash
# Start a local Kubernetes API server without nodes: manifests are validated,
# nothing can run. Prints the kubectl command to pass to --kubectl.
set -euo pipefail

for port in 26443 23790 23800; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "Port $port is in use. Is another test server still running?" >&2
    exit 1
  fi
done

version=${K8S_VERSION:-1.35.0}
dir=${1:-.cluster}
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)

if [ ! -x "$dir/bin/kube-apiserver" ]; then
  mkdir -p "$dir/bin"
  curl -sSfL "https://github.com/kubernetes-sigs/controller-tools/releases/download/envtest-v$version/envtest-v$version-linux-amd64.tar.gz" |
    tar xz -C "$dir/bin" --strip-components=2
fi

token=$(openssl rand -hex 16)
echo "$token,admin,1,system:masters" >"$dir/tokens.csv"
openssl genrsa -out "$dir/sa.key" 2048 2>/dev/null
openssl rsa -in "$dir/sa.key" -pubout -out "$dir/sa.pub" 2>/dev/null

etcd=http://127.0.0.1:23790
peer=http://127.0.0.1:23800
rm -rf "$dir/etcd"
nohup "$dir/bin/etcd" --data-dir "$dir/etcd" --listen-client-urls $etcd --advertise-client-urls $etcd \
  --listen-peer-urls $peer --initial-advertise-peer-urls $peer --initial-cluster default=$peer \
  >"$dir/etcd.log" 2>&1 &
echo $! >"$dir/etcd.pid"
nohup "$dir/bin/kube-apiserver" --etcd-servers=$etcd --bind-address=127.0.0.1 --secure-port=26443 \
  --cert-dir="$dir/certs" --token-auth-file="$dir/tokens.csv" --authorization-mode=RBAC \
  --service-account-issuer=https://localhost --service-account-key-file="$dir/sa.pub" \
  --service-account-signing-key-file="$dir/sa.key" --service-cluster-ip-range=10.0.0.0/24 \
  --allow-privileged=true --disable-admission-plugins=ServiceAccount \
  >"$dir/api-server.log" 2>&1 &
echo $! >"$dir/api-server.pid"

kubectl="$dir/bin/kubectl --server=https://127.0.0.1:26443 --token=$token --insecure-skip-tls-verify"
for _ in $(seq 60); do
  kill -0 "$(cat "$dir/api-server.pid")" 2>/dev/null || break
  if $kubectl create namespace demo >/dev/null 2>&1; then
    echo "$kubectl"
    exit 0
  fi
  sleep 1
done
echo "The API server did not start, see $dir/api-server.log" >&2
exit 1
