#!/usr/bin/env bash
# Download the scanners for Linux x86-64 into a folder. Checkov comes from pip.
set -euo pipefail

bin=${1:-.scanners}
mkdir -p "$bin/policies"
TRIVY=${TRIVY:-0.77.0} KUBESCAPE=${KUBESCAPE:-4.0.23} KUBESCAPE_RULES=${KUBESCAPE_RULES:-v2.0.39}
KUBE_LINTER=${KUBE_LINTER:-0.8.3} POLARIS=${POLARIS:-10.2.9} KUBE_SCORE=${KUBE_SCORE:-1.20.0} KUBESEC=${KUBESEC:-2.15.0}
gh=https://github.com

fetch() { curl -sSfL --retry 3 "$gh/$1"; }
fetch "aquasecurity/trivy/releases/download/v$TRIVY/trivy_${TRIVY}_Linux-64bit.tar.gz" | tar xz -C "$bin" trivy
fetch "kubescape/kubescape/releases/download/v$KUBESCAPE/kubescape_${KUBESCAPE}_linux_amd64.tar.gz" | tar xz -C "$bin" kubescape
fetch "stackrox/kube-linter/releases/download/v$KUBE_LINTER/kube-linter-linux.tar.gz" | tar xz -C "$bin" kube-linter
fetch "FairwindsOps/polaris/releases/download/v$POLARIS/polaris_${POLARIS}_linux_amd64.tar.gz" | tar xz -C "$bin" polaris
fetch "controlplaneio/kubesec/releases/download/v$KUBESEC/kubesec_linux_amd64.tar.gz" | tar xz -C "$bin" kubesec
fetch "zegl/kube-score/releases/download/v$KUBE_SCORE/kube-score_${KUBE_SCORE}_linux_amd64" >"$bin/kube-score"
# Kubescape reads its rules from here when KUBESCAPE_POLICIES names the folder.
fetch "kubescape/regolibrary/releases/download/$KUBESCAPE_RULES/allcontrols" >"$bin/policies/allcontrols.json"
chmod +x "$bin"/{trivy,kubescape,kube-linter,polaris,kubesec,kube-score}
