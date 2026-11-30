#!/bin/bash
echo "=== SYSTEM INFO ==="
hostnamectl
uptime
lscpu | grep "Model name\|CPU(s):"
free -h
df -h -x tmpfs -x devtmpfs

echo -e "\n=== NETWORK & INTERFACES ==="
ip -brief address
ip route

echo -e "\n=== LISTENING PORTS & SERVICES ==="
ss -tulnp

echo -e "\n=== ACTIVE CONNECTIONS (OUTBOUND/INBOUND) ==="
ss -tunap | grep ESTAB

echo -e "\n=== FIREWALL RULES ==="
sudo ufw status verbose 2>/dev/null || sudo iptables -L -n -v 2>/dev/null

echo -e "\n=== RUNNING SYSTEMD SERVICES ==="
systemctl list-units --type=service --state=running --no-pager

echo -e "\n=== DOCKER CONTAINERS & NETWORKS ==="
if command -v docker &> /dev/null; then
    docker ps -a --format "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"
    docker network ls
fi

echo -e "\n=== CRON JOBS ==="
crontab -l 2>/dev/null
ls -la /etc/cron.* 2>/dev/null

echo -e "\n=== MANUALLY INSTALLED PACKAGES ==="
if command -v apt-mark &> /dev/null; then
    apt-mark showmanual
elif command -v dnf &> /dev/null; then
    dnf repoquery --userinstalled
fi
