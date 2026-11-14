FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/sh agent-ops && passwd -d agent-ops \
    && useradd -m -s /bin/sh other-user && passwd -d other-user \
    && useradd -m -s /bin/sh recovery && passwd -d recovery \
    && mkdir -p /run/sshd /home/recovery/.ssh \
    && chown recovery:recovery /home/recovery/.ssh && chmod 700 /home/recovery/.ssh \
    && rm -f /etc/ssh/ssh_host_*key*
COPY sshd_config /etc/ssh/sshd_config
CMD ["/bin/sh", "-c", "ssh-keygen -A && /usr/sbin/sshd -t && exec /usr/sbin/sshd -D -e"]
