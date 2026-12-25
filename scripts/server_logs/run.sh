#!/bin/bash
# real servers: start, use, break. Each writes to /out/<name>.log
O=/out; mkdir -p $O /run/php /run/mysqld /run/named /run/sshd /run/dbus /t; chmod 777 /t; cd /t
go(){ n=$1; s=$2; shift 2; timeout -k 3 $s "$@" >> $O/$n.log 2>&1; }
bg(){ n=$1; s=$2; shift 2; (timeout -k 3 $s "$@" >> $O/$n.log 2>&1 &) ; }
hit(){ for i in $(seq ${2:-30}); do (exec 3<>/dev/tcp/127.0.0.1/$1; printf 'GET /%s HTTP/1.0\r\nHost: x\r\n\r\n\x00\xff junk\r\n' $i >&3; timeout 0.1 cat <&3 >/dev/null) 2>/dev/null; done; }
py(){ python3 "$@"; }
occupy(){ (timeout ${2:-15} python3 -c "import socket,time;s=socket.socket();s.setsockopt(1,2,1);s.bind(('0.0.0.0',$1));s.listen();time.sleep(99)" &) ; sleep .5; }
# --- web
mkdir -p www; echo hi > www/index.html; chmod -R a+rX /t
cat > nginx.conf <<C
error_log /dev/stderr debug; pid /t/nginx.pid; daemon off; events{} http{ access_log /dev/stdout; server{ listen 8081; root /t/www; location /up{proxy_pass http://127.0.0.1:9;} location /big{client_max_body_size 1k;proxy_pass http://127.0.0.1:8081/;} location /loop{ rewrite ^ /loop last;} } }
C
sed 's/ debug;/ info;/' nginx.conf > ngi.conf
bg nginx 20 nginx -c /t/ngi.conf; sleep 1; for p in / /none /up/x /loop /index.html/ /../etc; do for i in 1 2 3; do curl -s localhost:8081$p >/dev/null; done; done; head -c 5000 /dev/urandom | curl -s --data-binary @- localhost:8081/big >/dev/null; hit 8081 20; go nginx 4 nginx -c /t/ngi.conf; echo 'http{ bad' > b.conf; go nginx 3 nginx -c /t/b.conf
bg apache 25 bash -c '. /etc/apache2/envvars; mkdir -p $APACHE_RUN_DIR $APACHE_LOCK_DIR; echo "Listen 8082
ErrorLog /dev/stderr
LogLevel info
ServerName x
DocumentRoot /t/www
PidFile /t/ap.pid
IncludeOptional /etc/apache2/mods-enabled/*.load
IncludeOptional /etc/apache2/mods-enabled/*.conf
<Directory /t/www>
Require all granted
</Directory>
<Location /no>
Require all denied
</Location>" > /t/ap.conf; apache2 -f /t/ap.conf -D FOREGROUND'; sleep 2; for p in / /none /no /%00 /../..; do curl -s localhost:8082$p >/dev/null; done; hit 8082 30; go apache 3 bash -c '. /etc/apache2/envvars; apache2 -f /t/ap.conf -D FOREGROUND -c "Bogus x"'; go apache 4 bash -c '. /etc/apache2/envvars; apache2 -f /t/ap.conf -D FOREGROUND'
printf 'server.modules=("mod_accesslog","mod_proxy")\nserver.document-root="/t/www"\nserver.port=8083\nserver.errorlog="/dev/stderr"\ndebug.log-request-handling="enable"\n$HTTP["url"]=~"^/up"{proxy.server=(""=>(("host"=>"127.0.0.1","port"=>9)))}\n' > l.conf; bg lighttpd 12 lighttpd -D -f l.conf; sleep 1; for p in / /none /up; do curl -s localhost:8083$p >/dev/null; done; hit 8083; go lighttpd 3 lighttpd -D -f l.conf
cat > h.cfg <<C
global
 log stdout format raw local0 debug
defaults
 mode http
 log global
 option httplog
 timeout connect 200ms
 timeout client 500ms
 timeout server 500ms
frontend f
 bind :8084
 use_backend dead if { path_beg /d }
 default_backend ok
backend ok
 option httpchk
 server a 127.0.0.1:8081 check inter 300
 server b 127.0.0.1:8082 check inter 300
backend dead
 server z 127.0.0.1:9 check inter 300
C
bg nginx 20 nginx -c /t/ngi.conf; bg haproxy 25 haproxy -f h.cfg; sleep 1; for i in $(seq 40); do curl -s localhost:8084/ >/dev/null; curl -s localhost:8084/d >/dev/null; done; hit 8084; sleep 20; go haproxy 3 haproxy -f b.conf
bg varnish 15 varnishd -F -a :8085 -b 127.0.0.1:8081 -n /t/v; sleep 2; hit 8085; go varnish 3 varnishd -F -a :8085 -b nowhere.invalid:1
printf 'http_port 3128\ncache_dir ufs /t/sq 10 4 4\nhttp_access allow all\naccess_log stdio:/dev/stdout\ncache_log /dev/stderr\npid_filename /t/sq.pid\ndebug_options ALL,1\n' > sq.conf; mkdir -p sq; chown -R proxy sq; chmod 777 .; go squid 8 squid -N -z -f sq.conf; bg squid 15 squid -N -f /t/sq.conf; sleep 3; for u in http://127.0.0.1:8081/ http://nowhere.invalid/ http://127.0.0.1:9/; do curl -s -x localhost:3128 $u >/dev/null; done; hit 3128; go squid 4 squid -N -f /t/sq.conf
printf 'Port 8888\nLogLevel Info\nTimeout 2\nMaxClients 5\n' > tp.conf; bg tinyproxy 12 tinyproxy -d -c tp.conf; sleep 1; for u in http://127.0.0.1:8081/ http://nowhere.invalid/ http://127.0.0.1:9/; do curl -s -x localhost:8888 $u >/dev/null; done; hit 8888; go tinyproxy 3 tinyproxy -d -c tp.conf
# --- data
mkdir -p rd; bg redis 25 redis-server --port 6390 --loglevel debug --dir /t/rd --maxmemory 3mb --save 1 1; sleep 1; redis-cli -p 6390 debug populate 20000 >/dev/null; redis-cli -p 6390 config set maxmemory 1mb >/dev/null; hit 6390 20; redis-cli -p 6390 replicaof 127.0.0.1 9 >/dev/null; sleep 3; redis-cli -p 6390 replicaof no one >/dev/null; redis-cli -p 6390 config set dir /proc >/dev/null; redis-cli -p 6390 set a b >/dev/null;redis-cli -p 6390 bgsave >/dev/null; sleep 2; go redis 3 redis-server --port 6390; go redis 3 redis-server --port 6391 --bogus 1; redis-cli -p 6390 shutdown nosave
printf 'port 26390\nsentinel monitor m 127.0.0.1 9 1\nsentinel down-after-milliseconds m 500\nsentinel failover-timeout m 1000\n' > se.conf; go redis-sentinel 10 redis-server /t/se.conf --sentinel
bg memcached 10 memcached -u memcache -vv -m 1 -c 5 -p 11311; sleep 1; hit 11311; go memcached 3 memcached -u memcache -vv -p 11311
P=/usr/lib/postgresql/16/bin; rm -rf pg; mkdir pg; chown postgres pg; su postgres -c "$P/initdb -D /t/pg -A scram-sha-256 --pwfile=<(echo x)" >/dev/null; cat >> pg/postgresql.conf <<C
port=5440
log_line_prefix='%m [%p] %q%u@%d '
log_min_messages=info
log_connections=on
log_checkpoints=on
log_lock_waits=on
deadlock_timeout=200ms
max_connections=10
checkpoint_timeout=30
log_min_duration_statement=0
log_temp_files=0
work_mem=64kB
unix_socket_directories='/t'
C
chmod 777 /t; bg postgres 70 su postgres -c "$P/postgres -D /t/pg"; sleep 3; export PGPASSWORD=x; Q="psql -h 127.0.0.1 -p 5440 -U postgres -v ON_ERROR_STOP=0"
$Q -c "create table t(id int primary key,v text not null)" -c "insert into t select i,md5(i::text) from generate_series(1,20000) i" -c "insert into t values(1,'x')" -c "insert into t values(99999,null)" -c "select * from nope" -c "select 1/0" -c "selec 1" -c "select nocol from t" -c "select 'a'::int" -c "create index concurrently i on t(v)" -c "select * from t order by v" -c "set statement_timeout=50; select pg_sleep(1)" -c "drop table nope" -c "alter system set work_mem='x'" -c "select pg_reload_conf()" -c "vacuum full t" >/dev/null 2>&1
($Q -c "begin; lock t; select pg_sleep(2); commit" >/dev/null 2>&1 &); sleep .3; $Q -c "select count(*) from t" >/dev/null 2>&1; PGPASSWORD=bad $Q -c "" >/dev/null 2>&1; psql -h 127.0.0.1 -p 5440 -U nobody -c "" >/dev/null 2>&1; $Q -d nodb -c "" >/dev/null 2>&1; for i in $(seq 14); do ($Q -c "select pg_sleep(2)" >/dev/null 2>&1 &); done; sleep 3; for i in 1 2; do ($Q -c "begin; update t set v='a' where id=$i; select pg_sleep(1); update t set v='b' where id=$((3-i)); commit" >/dev/null 2>&1 &); done; sleep 3; pkill -9 -f "postgres: postgres" ; $Q -c "select pg_sleep(5)" >/dev/null 2>&1 & sleep 1; pkill -9 -f "postgres: checkpointer"; sleep 5; go postgres 3 su postgres -c "$P/postgres -D /t/pg"
printf '[databases]\na=host=127.0.0.1 port=5440 dbname=postgres\nb=host=127.0.0.1 port=9\n[pgbouncer]\nlisten_addr=127.0.0.1\nlisten_port=6432\nauth_type=any\nauth_file=/t/u\nmax_client_conn=5\ndefault_pool_size=2\nquery_wait_timeout=2\nserver_connect_timeout=1\nverbose=1\n' > pb.ini; echo '"postgres" "x"' > u; bg pgbouncer 15 su postgres -c "pgbouncer /t/pb.ini"; sleep 1; for d in a b c; do for i in 1 2 3 4; do (timeout 3 psql -h 127.0.0.1 -p 6432 -U postgres -d $d -c "select pg_sleep(.3)" >/dev/null 2>&1 &); done; sleep 1; done; hit 6432; sleep 3
mkdir -p my; chown mysql my /run/mysqld; mariadb-install-db --datadir=/t/my --user=mysql >/dev/null 2>&1; bg mariadb 45 mariadbd --user=mysql --datadir=/t/my --port=3310 --socket=/t/my.sock --log-warnings=9 --max-connections=8 --general-log=1 --general-log-file=/out/mariadb-general.log --innodb-lock-wait-timeout=1; sleep 6; M="mariadb -S /t/my.sock -f"; $M -e "create database s; use s; create table t(id int primary key) engine=innodb; insert into t values(1),(2); insert into t values(1); select * from nope; selec; grant all on *.* to 'a'@'%' identified by 'b'" >/dev/null 2>&1; for i in $(seq 12); do ($M -e "select sleep(2)" >/dev/null 2>&1 &); done; mariadb -h127.0.0.1 -P3310 -ux -py -e "" >/dev/null 2>&1; hit 3310 15; sleep 3; go mariadb 5 mariadbd --user=mysql --datadir=/t/my --port=3310 --socket=/t/my2.sock; pkill -9 mariadbd; sleep 1; bg mariadb 12 mariadbd --user=mysql --datadir=/t/my --port=3310 --socket=/t/my.sock; sleep 6; go mariadb 3 mariadbd --user=mysql --datadir=/nodir; go mariadb 4 mariadbd --user=mysql --datadir=/t/my --bogus=1
bg etcd 25 etcd --data-dir /t/etcd --listen-client-urls http://127.0.0.1:2390 --advertise-client-urls http://127.0.0.1:2390 --listen-peer-urls http://127.0.0.1:2391; sleep 3; hit 2390; go etcd 6 etcd --data-dir /t/etcd2 --listen-client-urls http://127.0.0.1:2390 --advertise-client-urls http://127.0.0.1:2390 --listen-peer-urls http://127.0.0.1:2391; go etcd 8 etcd --name a --data-dir /t/etcd3 --initial-cluster a=http://127.0.0.1:2395,b=http://127.0.0.1:9,c=http://127.0.0.1:10 --listen-peer-urls http://127.0.0.1:2395 --initial-advertise-peer-urls http://127.0.0.1:2395 --listen-client-urls http://127.0.0.1:2396 --advertise-client-urls http://127.0.0.1:2396
bg influxdb 15 influxd; sleep 4; hit 8086; curl -s -XPOST 'localhost:8086/query' --data-urlencode "q=selec" >/dev/null; curl -s -XPOST localhost:8086/write?db=none --data-binary 'x' >/dev/null; go influxdb 4 influxd
# --- queues
printf 'listener 1884\nallow_anonymous false\npassword_file /t/none\nlog_type all\n' > mq.conf; go mosquitto 3 mosquitto -v -c mq.conf; printf 'listener 1884\nallow_anonymous true\nlog_type all\nmax_connections 3\n' > mq.conf; bg mosquitto 10 mosquitto -v -c mq.conf; sleep 1; hit 1884; go mosquitto 3 mosquitto -v -c mq.conf
bg nats 15 nats-server -DV -p 4223 --max_payload 10; sleep 1; hit 4223; (printf 'CONNECT {}\r\nPUB a 100\r\n'; sleep 1) | timeout 2 nc 127.0.0.1 4223 2>/dev/null; go nats 3 nats-server -DV -p 4223; go nats 6 nats-server -DV -p 4224 -cluster nats://127.0.0.1:4299 -routes nats://127.0.0.1:9
bg beanstalkd 5 beanstalkd -VVV -p 11301; sleep 1; hit 11301; go beanstalkd 2 beanstalkd -VVV -p 11301; bg gearmand 6 gearmand --verbose DEBUG -l stderr -p 4731; sleep 1; hit 4731; go gearmand 3 gearmand --verbose DEBUG -l stderr -p 4731
HOME=/t/rb; mkdir -p /t/rb; export HOME RABBITMQ_NODENAME=r@localhost RABBITMQ_LOGS=- RABBITMQ_MNESIA_BASE=/t/rb/m RABBITMQ_LOG_BASE=/t/rb RABBITMQ_NODE_PORT=5673 RABBITMQ_PID_FILE=/t/rb/pid RABBITMQ_FEATURE_FLAGS_FILE=/t/rb/ff RABBITMQ_ENABLED_PLUGINS_FILE=/t/rb/pl; bg rabbitmq 45 /usr/lib/rabbitmq/bin/rabbitmq-server; sleep 20; hit 5673 30; go rabbitmq 15 env RABBITMQ_NODENAME=q@localhost RABBITMQ_MNESIA_BASE=/t/rb/m2 /usr/lib/rabbitmq/bin/rabbitmq-server
bg zookeeper 15 bash -c 'printf "tickTime=500\ndataDir=/t/zk\nclientPort=2182\nadmin.enableServer=false\n" > /t/zoo.cfg; java -cp "/usr/share/java/*:/etc/zookeeper/conf" org.apache.zookeeper.server.quorum.QuorumPeerMain /t/zoo.cfg'; sleep 5; hit 2182; go zookeeper 5 bash -c 'java -cp "/usr/share/java/*:/etc/zookeeper/conf" org.apache.zookeeper.server.quorum.QuorumPeerMain /t/zoo.cfg'; printf "tickTime=300\ninitLimit=3\nsyncLimit=2\ndataDir=/t/zk2\nclientPort=2183\nserver.1=127.0.0.1:2888:3888\nserver.2=127.0.0.1:9:10\nserver.3=127.0.0.1:11:12\nadmin.enableServer=false\n" > zoo2.cfg; mkdir -p zk2; echo 1 > zk2/myid; go zookeeper 14 java -cp "/usr/share/java/*:/etc/zookeeper/conf" org.apache.zookeeper.server.quorum.QuorumPeerMain /t/zoo2.cfg
unset HOME; export HOME=/root
# --- names, mail, login
printf 'options{directory "/t";listen-on port 5355{127.0.0.1;};pid-file none;recursion yes;};\nzone "a.test"{type master;file "/t/a.zone";};\nzone "b.test"{type slave;masters{127.0.0.1 port 9;};file "/t/bz";};zone "c.test"{type master;file "/t/none";};\n' > n.conf; printf '$TTL 5\n@ IN SOA a. b. 1 1 1 1 1\n IN NS ns\nns IN A 1.1.1.1\nx IN A bad\n' > a.zone; go bind9 12 named -g -c /t/n.conf & sleep 2; for n in x.a.test example.com nx.b.test; do timeout 2 dig @127.0.0.1 -p 5355 $n >/dev/null 2>&1; done; go bind9 3 named -g -c /t/b.conf; wait %1 2>/dev/null
printf 'server:\n port: 5356\n verbosity: 3\n chroot: ""\n username: ""\n directory: "/t"\n pidfile: ""\nforward-zone:\n name: "."\n forward-addr: 127.0.0.1@9\n' > ub.conf; bg unbound 10 unbound -d -c ub.conf; sleep 1; py - <<'Y'
import socket
s=socket.socket(2,2); s.settimeout(.3)
for n in (b"example",b"nowhere",b"x"*60):
    try: s.sendto(b"\1\2\1\0\0\1\0\0\0\0\0\0"+bytes([len(n)])+n+b"\3com\0\0\1\0\1",("127.0.0.1",5356)); s.recv(500)
    except OSError: pass
Y
go unbound 3 unbound -d -c b.conf; bg dnsmasq 6 dnsmasq -k --log-facility=- --log-queries -p 5357 -S 127.0.0.1#9 -i lo; sleep 5; go dnsmasq 2 dnsmasq -k --log-facility=- -p 5357 --bogus
ssh-keygen -A >/dev/null; bg sshd 14 /usr/sbin/sshd -D -e -p 2223 -o LogLevel=DEBUG -o MaxAuthTries=2 -o LoginGraceTime=2; sleep 1; for u in root bob admin; do timeout 3 ssh -o StrictHostKeyChecking=no -o BatchMode=yes -p 2223 $u@127.0.0.1 true 2>/dev/null; done; hit 2223 20; sleep 3; go sshd 2 /usr/sbin/sshd -D -e -p 2223; go sshd 2 /usr/sbin/sshd -D -e -o Bogus=1
bg slapd 8 slapd -d stats,config -h ldap://127.0.0.1:3890; sleep 2; hit 3890; go slapd 3 slapd -d 1 -h ldap://127.0.0.1:3890 -f /none
bg freeradius 8 freeradius -X; sleep 3; echo "User-Name=x,User-Password=y" | timeout 2 radclient 127.0.0.1 auth testing123 >/dev/null 2>&1; go freeradius 3 freeradius -X -d /none
bg snmpd 6 snmpd -f -Lo -Dagentx udp:127.0.0.1:1611; go snmpd 3 snmpd -f -Lo -c /none tcp:127.0.0.1:8081
printf '[global]\nlog level=3\nlog file=/dev/stdout\nsmb ports=4455\nprivate dir=/t/sb\nlock directory=/t/sb\nstate directory=/t/sb\ncache directory=/t/sb\npid directory=/t/sb\n[s]\npath=/none\n' > smb.conf; mkdir -p sb; bg samba 10 smbd -F --debug-stdout -s smb.conf -d 3; sleep 2; hit 4455; go samba 3 smbd -F --debug-stdout -s /none -d 3
bg rsyslog 5 rsyslogd -n -d -f /none; printf 'module(load="imtcp")\ninput(type="imtcp" port="5140")\n*.* action(type="omfwd" target="127.0.0.1" port="9" protocol="tcp")\n*.* /dev/full\n' > rs.conf; bg rsyslog 10 rsyslogd -n -f /t/rs.conf -i /t/rs.pid; sleep 1; hit 5140
printf '@version: 4.3\nsource s{tcp(port(5141));internal();};destination d{tcp("127.0.0.1" port(9));};destination e{file("/dev/stderr");};log{source(s);destination(d);destination(e);};' > sg.conf; bg syslog-ng 10 syslog-ng -F -e -v -d -f /t/sg.conf --persist-file=/t/sg.p --control=/t/sg.c --pidfile=/t/sg.pid; sleep 1; hit 5141
bg postfix 12 bash -c 'postconf -e maillog_file=/dev/stdout inet_interfaces=127.0.0.1 relayhost=127.0.0.1:9 smtp_connect_timeout=1; sed -i "s/^smtp      inet/2526 inet/" /etc/postfix/master.cf; postfix start-fg'; sleep 4; (printf 'EHLO x\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<nobody@localhost>\r\nRCPT TO:<x@y.zz>\r\nDATA\r\nhi\r\n.\r\nBOGUS\r\nQUIT\r\n'; sleep 3) | timeout 5 nc 127.0.0.1 2526 >/dev/null 2>&1; hit 2526
bg dovecot 10 bash -c 'printf "protocols=imap\nlog_path=/dev/stderr\nauth_debug=yes\nmail_debug=yes\nauth_verbose=yes\nssl=no\nlisten=127.0.0.1\nservice imap-login { inet_listener imap { port=1430 } }\npassdb { driver=pam }\nuserdb { driver=passwd }\nmail_location=maildir:/none/%%u\n" > /t/dc.conf; dovecot -F -c /t/dc.conf'; sleep 3; (printf 'a LOGIN bob bad\r\nb LOGIN\r\nc FOO\r\n'; sleep 3) | timeout 4 nc 127.0.0.1 1430 >/dev/null 2>&1; hit 1430
bg vsftpd 6 vsftpd -olisten=YES -olisten_port=2122 -obackground=NO -oxferlog_enable=YES -ovsftpd_log_file=/dev/stdout -olog_ftp_protocol=YES; sleep 1; hit 2122; bg proftpd 8 bash -c 'printf "ServerType standalone\nPort 2123\nServerName x\nUser nobody\nGroup nogroup\nPidFile /t/pf.pid\nScoreboardFile /t/pf.sb\nDebugLevel 5\n" > /t/pf.conf; proftpd -n -d 5 -c /t/pf.conf'; sleep 2; hit 2123
# --- others
bg prometheus 14 bash -c 'printf "global:\n  scrape_interval: 1s\nscrape_configs:\n- job_name: a\n  static_configs:\n  - targets: [\"127.0.0.1:9\",\"127.0.0.1:8081\"]\nremote_write:\n- url: http://127.0.0.1:9/w\nalerting:\n  alertmanagers:\n  - static_configs:\n    - targets: [\"127.0.0.1:9\"]\n" > /t/p.yml; prometheus --config.file=/t/p.yml --storage.tsdb.path=/t/tsdb --web.listen-address=:9091 --log.level=debug'; sleep 2; curl -s 'localhost:9091/api/v1/query?query=x{' >/dev/null; sleep 8; go prometheus 3 prometheus --config.file=/none; go prometheus 4 prometheus --config.file=/t/p.yml --storage.tsdb.path=/t/tsdb --web.listen-address=:9091
printf 'route: {receiver: a, group_wait: 1s}\nreceivers: [{name: a, webhook_configs: [{url: "http://127.0.0.1:9/"}]}]\n' > am.yml; bg alertmanager 12 prometheus-alertmanager --config.file=am.yml --storage.path=/t/am --log.level=debug --cluster.peer=127.0.0.1:9 --web.listen-address=:9099; sleep 2; curl -s -XPOST -H 'Content-Type: application/json' localhost:9099/api/v2/alerts -d '[{"labels":{"alertname":"x"}}]' >/dev/null; sleep 6; go alertmanager 3 prometheus-alertmanager --config.file=/none
go node-exporter 4 prometheus-node-exporter --log.level=debug --web.listen-address=:9105; go node-exporter 3 prometheus-node-exporter --web.listen-address=:9091
bg registry 8 bash -c 'printf "version: 0.1\nlog: {level: debug}\nstorage: {filesystem: {rootdirectory: /t/reg}}\nhttp: {addr: :5005}\n" > /t/reg.yml; docker-registry serve /t/reg.yml'; sleep 2; for p in /v2/ /v2/a/manifests/x /v2/a/blobs/sha256:0 /v2/a/tags/list; do curl -s localhost:5005$p >/dev/null; done; go registry 3 docker-registry serve /none
bg collectd 10 bash -c 'printf "LoadPlugin logfile\n<Plugin logfile>\nLogLevel info\nFile STDOUT\n</Plugin>\nLoadPlugin cpu\nLoadPlugin nothing\nLoadPlugin network\n<Plugin network>\nServer \"nowhere.invalid\"\n</Plugin>\nInterval 1\nLoadPlugin ping\n" > /t/cd.conf; collectd -f -C /t/cd.conf'
bg monit 8 bash -c 'printf "set daemon 1\nset httpd port 2812\ncheck process a with pidfile /none\ncheck host b with address 127.0.0.1\n if failed port 9 then alert\ncheck filesystem r with path /\n if space usage > 1%% then alert\n" > /t/mo; chmod 600 /t/mo; monit -I -v -c /t/mo'
bg supervisor 12 bash -c 'printf "[supervisord]\nnodaemon=true\nlogfile=/dev/stdout\nlogfile_maxbytes=0\n[program:good]\ncommand=sleep 5\n[program:bad]\ncommand=false\nstartretries=3\n[program:none]\ncommand=/none\n" > /t/su.conf; supervisord -c /t/su.conf'
bg fail2ban 10 bash -c 'mkdir -p /run/fail2ban; fail2ban-server -f --loglevel DEBUG --logtarget STDOUT -c /etc/fail2ban start'
go openvpn 4 openvpn --dev tun --remote 127.0.0.1 9 --ifconfig 10.8.0.1 10.8.0.2 --verb 4; go openvpn 3 openvpn --config /none; go stunnel 4 stunnel4 /none; bg chrony 6 chronyd -d -x -f /dev/null -p /t/ch.pid; go ntpd 5 ntpd -n -g -c /dev/null
bg avahi 5 avahi-daemon --debug --no-drop-root --no-rlimits --no-chroot; bg strongswan 8 ipsec start --nofork; bg asterisk 14 asterisk -f -vvv -d -U root; sleep 3
bg prosody 10 bash -c 'mkdir -p /run/prosody; prosody -F'; sleep 2; hit 5222
bg php-fpm 8 bash -c 'printf "[global]\nerror_log=/dev/stderr\nlog_level=debug\n[w]\nuser=nobody\nlisten=127.0.0.1:9009\npm=dynamic\npm.max_children=2\npm.start_servers=1\npm.min_spare_servers=1\npm.max_spare_servers=1\nrequest_terminate_timeout=1\n" > /t/f.conf; php-fpm8.3 -F -y /t/f.conf'; sleep 1; hit 9009; go php-fpm 2 php-fpm8.3 -F -y /none
bg tomcat 20 bash -c 'export CATALINA_HOME=/usr/share/tomcat10 CATALINA_BASE=/t/tc; mkdir -p /t/tc/{logs,temp,webapps/bad/WEB-INF,work}; cp -r /etc/tomcat10 /t/tc/conf; echo "<web-app" > /t/tc/webapps/bad/WEB-INF/web.xml; /usr/share/tomcat10/bin/catalina.sh run'; sleep 9; hit 8080
bg kea 8 bash -c 'mkdir -p /run/kea /run/lock/kea; printf "{\"Dhcp4\":{\"interfaces-config\":{\"interfaces\":[\"*\"]},\"lease-database\":{\"type\":\"memfile\",\"name\":\"/t/k.csv\"},\"loggers\":[{\"name\":\"kea-dhcp4\",\"severity\":\"DEBUG\",\"debuglevel\":50,\"output_options\":[{\"output\":\"stdout\"}]}]}}" > /t/kea.json; kea-dhcp4 -c /t/kea.json'; go kea 3 kea-dhcp4 -c /none; go dhcpd 4 dhcpd -f -d -cf /dev/null lo; go pgpool 5 pgpool -n -d -f /etc/pgpool2/pgpool.conf; go exim 3 exim4 -bd -d -oX 2527; go cron 3 cron -f -L 15
sleep 5; wc -l $O/*.log | tail -1
