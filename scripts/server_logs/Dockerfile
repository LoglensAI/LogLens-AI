# About 60 real servers in one image, to make them log: see collect.sh.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d; apt-get update -q; \
  for p in python3 procps curl netcat-openbsd apache2-utils dnsutils \
  nginx-light apache2 haproxy varnish squid lighttpd redis-server redis-sentinel memcached postgresql pgbouncer pgpool2 \
  mariadb-server rabbitmq-server mosquitto etcd-server zookeeperd nats-server beanstalkd gearman-job-server influxdb \
  bind9 unbound dnsmasq dovecot-imapd exim4-daemon-light proftpd-core openssh-server samba slapd tomcat10 php8.3-fpm \
  prometheus prometheus-alertmanager prometheus-node-exporter docker-registry collectd-core syslog-ng-core monit supervisor \
  fail2ban openvpn strongswan-starter avahi-daemon prosody asterisk freeradius snmpd tinyproxy stunnel4 cron \
  kea-dhcp4-server isc-dhcp-server ntpsec; \
  do DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends $p > /dev/null 2>&1 && echo "OK $p" || echo "NO $p"; done; \
  rm -rf /var/lib/apt/lists/*
