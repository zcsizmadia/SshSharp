#!/bin/sh
# Sets the throwaway account's password from TEST_PASSWORD, then runs the server in the foreground with logs on stderr.
set -e
echo "sshsharp:$TEST_PASSWORD" | chpasswd
if command -v dropbear > /dev/null 2>&1; then
  mkdir -p /etc/dropbear
  # Every host key is made before the server starts, as on a real server. With -R alone Dropbear makes each type when a client
  # first asks for it, and an RSA key took about 7 s on a busy runner: longer than a host key scan waits (5 s, as ssh-keyscan -T),
  # so the scan test failed whenever it was the first to ask for RSA. -R stays, for any type this Dropbear knows that is not listed.
  # RSA and ECDSA must be made here (a failure stops the container, so the fix cannot silently do nothing); Ed25519 may be missing
  # from an old Dropbear.
  for type in rsa ecdsa ed25519; do
    key="/etc/dropbear/dropbear_${type}_host_key"
    if [ ! -f "$key" ]; then
      if ! dropbearkey -t "$type" -f "$key" > /dev/null 2>&1; then
        if [ "$type" = ed25519 ]; then
          echo "dropbearkey cannot make an ed25519 key; left to -R" >&2
        else
          echo "dropbearkey could not make the $type host key" >&2
          exit 1
        fi
      fi
    fi
  done
  exec dropbear -F -E -R -p 22
fi
# AsyncSSH runs as the test account, so it listens on an unprivileged port (2222); it checks the password itself.
if [ "$SSH_SERVER" = "asyncssh" ]; then
  cd /home/sshsharp
  exec su-exec sshsharp env HOME=/home/sshsharp USER=sshsharp PORT=2222 python3 /asyncssh_server.py
fi
# MINA SSHD too: as the test account, on port 2222, checking the password itself.
if [ "$SSH_SERVER" = "mina" ]; then
  cd /home/sshsharp
  exec su-exec sshsharp env HOME=/home/sshsharp USER=sshsharp PORT=2222 java -cp '/mina/*' /MinaServer.java
fi
# Erlang/OTP ssh too, with host keys of each type made for it in a directory the account owns.
if [ "$SSH_SERVER" = "erlang" ]; then
  cd /home/sshsharp
  KEYS=/home/sshsharp/hostkeys
  su-exec sshsharp sh -c "mkdir -p $KEYS && for t in ed25519 ecdsa rsa; do ssh-keygen -q -N '' -t \$t -f $KEYS/ssh_host_\${t}_key; done"
  exec su-exec sshsharp env HOME=/home/sshsharp USER=sshsharp PORT=2222 HOSTKEY_DIR=$KEYS escript /erlang_server.escript
fi
# P-256, which the interop tests ask for: from 10.7 on, ssh-keygen -A makes a P-384 ECDSA key.
[ -f /etc/ssh/ssh_host_ecdsa_key ] || ssh-keygen -q -N '' -t ecdsa -b 256 -f /etc/ssh/ssh_host_ecdsa_key
ssh-keygen -A
# sshd takes the first value of each keyword, and Alpine's default file turns forwarding off: drop those lines before appending. Its
# Subsystem line names an sftp-server binary that may not be installed, and a second definition would be fatal: use internal-sftp.
sed -i '/^AllowTcpForwarding/d;/^AllowStreamLocalForwarding/d;/^Subsystem/d' /etc/ssh/sshd_config
cat >> /etc/ssh/sshd_config <<CONFIG
PasswordAuthentication yes
MaxStartups 200:30:300
MaxSessions 64
AllowTcpForwarding yes
AllowStreamLocalForwarding yes
Subsystem sftp internal-sftp
RekeyLimit ${REKEY_LIMIT:-32K}
KexAlgorithms +diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
LogLevel DEBUG1
CONFIG
# OpenSSH 9.8+ shuts out an address after failed or unauthenticated connections, which the tests make on purpose.
if /usr/sbin/sshd -T 2>/dev/null | grep -qi '^persourcepenalties '; then
  echo "PerSourcePenalties no" >> /etc/ssh/sshd_config
fi
exec /usr/sbin/sshd -D -e
