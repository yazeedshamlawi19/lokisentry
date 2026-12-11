FROM ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server rsyslog nftables \
 && rm -rf /var/lib/apt/lists/*
COPY sshd_config /etc/ssh/sshd_config
COPY rsyslog.conf /etc/rsyslog.conf
COPY users.txt /tmp/users.txt
# Create the lab accounts (test passwords, used only inside this isolated lab)
RUN cut -d: -f1 /tmp/users.txt | xargs -n1 useradd -m -s /bin/bash \
 && chpasswd < /tmp/users.txt \
 && rm /tmp/users.txt
COPY entrypoint.sh /entrypoint.sh
CMD ["bash", "/entrypoint.sh"]
