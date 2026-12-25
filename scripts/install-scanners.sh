#!/usr/bin/env bash
# Download the scanners for Linux x86-64 into a folder. Checkov comes from pip.
set -euo pipefail

bin=${1:-.scanners}
mkdir -p "$bin"
TRIVY=${TRIVY:-0.77.0} KUBE_LINTER=${KUBE_LINTER:-0.8.3} KUBE_SCORE=${KUBE_SCORE:-1.20.0} KUBESEC=${KUBESEC:-2.15.0}
gh=https://github.com

curl -sSfL "$gh/aquasecurity/trivy/releases/download/v$TRIVY/trivy_${TRIVY}_Linux-64bit.tar.gz" | tar xz -C "$bin" trivy
curl -sSfL "$gh/stackrox/kube-linter/releases/download/v$KUBE_LINTER/kube-linter-linux.tar.gz" | tar xz -C "$bin" kube-linter
curl -sSfL "$gh/controlplaneio/kubesec/releases/download/v$KUBESEC/kubesec_linux_amd64.tar.gz" | tar xz -C "$bin" kubesec
curl -sSfL -o "$bin/kube-score" "$gh/zegl/kube-score/releases/download/v$KUBE_SCORE/kube-score_${KUBE_SCORE}_linux_amd64"
chmod +x "$bin"/*
