FROM ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-paramiko iproute2 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /lab
COPY start.sh /start.sh
CMD ["bash", "/start.sh"]
