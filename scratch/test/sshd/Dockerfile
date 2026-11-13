FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssh-client \
    && rm -rf /var/lib/apt/lists/* && useradd -m -s /bin/sh spike \
    && passwd -d spike && mkdir -p /run/sshd && rm -f /etc/ssh/ssh_host_*key*
COPY sshd_config /etc/ssh/sshd_config
CMD ["sh", "-c", "ssh-keygen -A && exec /usr/sbin/sshd -D -e"]
