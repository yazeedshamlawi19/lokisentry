#!/bin/bash
# Start the log service first, then SSH in the foreground
set -e
mkdir -p /run/sshd /var/log/ssh
touch /var/log/ssh/auth.log
rm -f /run/rsyslogd.pid
rsyslogd
exec /usr/sbin/sshd -D
