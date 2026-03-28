#!/bin/bash
# linux-hardening.sh
# Security hardening script for AKS Linux nodes (Ubuntu 20.04/22.04)
# Opus Shropshire - Biometric Platform
# Run as root during node provisioning

set -euo pipefail

LOG_FILE="/var/log/hardening.log"
exec 1> >(tee -a "$LOG_FILE") 2>&1

echo "[$(date)] Starting security hardening..."

# ============================================================
# 1. DISABLE ROOT SSH LOGIN
# ============================================================
echo "[$(date)] Hardening SSH configuration..."

# Disable root login
sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
sed -i 's/^#*X11Forwarding.*/X11Forwarding no/' /etc/ssh/sshd_config
sed -i 's/^#*MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config
sed -i 's/^#*ClientAliveInterval.*/ClientAliveInterval 300/' /etc/ssh/sshd_config
sed -i 's/^#*ClientAliveCountMax.*/ClientAliveCountMax 2/' /etc/ssh/sshd_config
sed -i 's/^#*Protocol.*/Protocol 2/' /etc/ssh/sshd_config
sed -i 's/^#*PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config

# Restrict SSH to specific ciphers and MACs
echo "Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr" >> /etc/ssh/sshd_config
echo "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256" >> /etc/ssh/sshd_config
echo "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512" >> /etc/ssh/sshd_config

systemctl restart sshd
echo "[$(date)] SSH hardening complete."

# ============================================================
# 2. PASSWORD POLICY
# ============================================================
echo "[$(date)] Setting password policy..."

apt-get install -y libpam-pwquality 2>/dev/null || true

cat > /etc/security/pwquality.conf << 'EOF'
minlen = 14
dcredit = -1
ucredit = -1
ocredit = -1
lcredit = -1
maxrepeat = 3
gecoscheck = 1
EOF

# Set password aging
sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 90/' /etc/login.defs
sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS 7/' /etc/login.defs
sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE 14/' /etc/login.defs

echo "[$(date)] Password policy set."

# ============================================================
# 3. ENABLE AUDITD
# ============================================================
echo "[$(date)] Configuring auditd..."

apt-get install -y auditd audispd-plugins 2>/dev/null || true

cat > /etc/audit/rules.d/hardening.rules << 'EOF'
# Delete all existing rules
-D

# Buffer size
-b 8192

# Failure mode (2 = panic on failure)
-f 2

# Monitor authentication events
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity

# Monitor sudoers
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers

# Monitor SSH configuration
-w /etc/ssh/sshd_config -p wa -k sshd

# Monitor privileged commands
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k privileged

# Monitor file deletions
-a always,exit -F arch=b64 -S unlink -S unlinkat -S rename -S renameat -F auid>=1000 -F auid!=4294967295 -k delete

# Monitor network changes
-w /etc/hosts -p wa -k network
-w /etc/network/ -p wa -k network
-a always,exit -F arch=b64 -S sethostname -S setdomainname -k network

# Monitor kernel module loading
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
-a always,exit -F arch=b64 -S init_module -S delete_module -k modules

# Monitor container-related syscalls
-a always,exit -F arch=b64 -S clone -F a0&268435456 -k container_create
-a always,exit -F arch=b64 -S unshare -k namespace_change

# Make rules immutable (requires reboot to change)
-e 2
EOF

systemctl enable auditd
systemctl restart auditd
echo "[$(date)] auditd configured and enabled."

# ============================================================
# 4. CONFIGURE FIREWALL (UFW)
# ============================================================
echo "[$(date)] Configuring UFW firewall..."

apt-get install -y ufw 2>/dev/null || true

ufw --force reset
ufw default deny incoming
ufw default allow outgoing

# Allow SSH from management CIDR only
ufw allow from 10.0.0.0/8 to any port 22 proto tcp

# Allow Kubernetes API server communication
ufw allow from 10.0.1.0/24 to any port 10250 proto tcp  # kubelet
ufw allow from 10.0.1.0/24 to any port 10255 proto tcp  # kubelet read-only
ufw allow from 10.0.1.0/24 to any port 2379:2380 proto tcp  # etcd

# Allow application traffic
ufw allow 443/tcp
ufw allow 80/tcp

# Allow Azure Load Balancer health probes
ufw allow from 168.63.129.16 to any

ufw --force enable
echo "[$(date)] UFW firewall configured."

# ============================================================
# 5. KERNEL PARAMETER HARDENING
# ============================================================
echo "[$(date)] Hardening kernel parameters..."

cat > /etc/sysctl.d/99-hardening.conf << 'EOF'
# IP forwarding - required for Kubernetes but restrict external
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 0

# ASLR - Address Space Layout Randomization
kernel.randomize_va_space = 2

# Disable IP source routing
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0

# Disable ICMP redirect acceptance
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0

# Disable sending redirects
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# Enable reverse path filtering
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# Disable IPv6 router advertisements
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0

# TCP SYN flood protection
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_syn_retries = 5

# Disable core dumps
kernel.core_pattern = |/bin/false
fs.suid_dumpable = 0

# Restrict access to kernel logs
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2

# Protect against ptrace
kernel.yama.ptrace_scope = 1

# Disable magic sysrq key
kernel.sysrq = 0

# Restrict perf events
kernel.perf_event_paranoid = 3

# Network memory tuning
net.core.somaxconn = 65535
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
EOF

sysctl --system
echo "[$(date)] Kernel parameters hardened."

# ============================================================
# 6. DISABLE UNNECESSARY SERVICES
# ============================================================
echo "[$(date)] Disabling unnecessary services..."

SERVICES_TO_DISABLE=(
  "bluetooth"
  "cups"
  "avahi-daemon"
  "rpcbind"
  "nfs-server"
  "postfix"
)

for svc in "${SERVICES_TO_DISABLE[@]}"; do
  if systemctl is-enabled "$svc" 2>/dev/null; then
    systemctl disable --now "$svc" || true
    echo "  Disabled: $svc"
  fi
done

echo "[$(date)] Unnecessary services disabled."

# ============================================================
# 7. FILE PERMISSIONS HARDENING
# ============================================================
echo "[$(date)] Hardening file permissions..."

chmod 700 /root
chmod 600 /etc/crontab
chmod 700 /etc/cron.d /etc/cron.daily /etc/cron.weekly /etc/cron.monthly
chmod 644 /etc/passwd
chmod 640 /etc/shadow
chmod 644 /etc/group
chmod 640 /etc/gshadow

echo "[$(date)] File permissions hardened."

echo "[$(date)] Security hardening COMPLETE."
