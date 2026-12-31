#!/usr/bin/env bash
# Install Docker Engine and Compose inside Ubuntu (WSL).
#   wsl -d Ubuntu --cd <project folder> -- sudo bash configs/docker/install.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run this with sudo."; exit 1; }
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y docker.io docker-buildx docker-compose-v2
systemctl enable --now docker
user="${SUDO_USER:-}"
if [ -n "$user" ] && [ "$user" != root ]; then
  # lets this user run docker without sudo; inside Ubuntu that is the same power as sudo
  usermod -aG docker "$user"
fi
docker --version
docker compose version
echo "Docker is ready."
