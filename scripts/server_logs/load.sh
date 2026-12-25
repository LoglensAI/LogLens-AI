#!/bin/bash
# heavy real traffic, healthy and failing, on the servers that log every request
O=/out; mkdir -p $O /t /run/mysqld; chmod 777 /t; cd /t; ulimit -n 20000
mkdir -p www; echo hi > www/index.html; for i in $(seq 200); do echo $i > www/p$i.html; done; chmod -R a+rX /t; S=${S:-60}
cat > ngi.conf <<C
error_log /out/nginx-error.log info; pid /t/nginx.pid; daemon off; worker_rlimit_nofile 9000; events{worker_connections 4000;} http{ access_log /out/nginx-access.log; server{ listen 8081; root /t/www; location /up{proxy_pass http://127.0.0.1:9;} } }
C
nginx -c /t/ngi.conf &
cat > h.cfg <<C
global
 log stdout format raw local0 debug
defaults
 mode http
 log global
 option httplog
 timeout connect 200ms
 timeout client 5s
 timeout server 5s
frontend f
 bind :8084
 use_backend dead if { path_beg /up }
 default_backend ok
backend ok
 server a 127.0.0.1:8081
backend dead
 server z 127.0.0.1:9
C
haproxy -f h.cfg > $O/haproxy.log 2>&1 &
python3 -c "
import random
r=random.Random(1)
print('\n'.join('http://127.0.0.1:8084/'+r.choice(['p%d.html'%r.randint(1,200)]*20+['none/%d'%r.randint(1,9999),'up/%d'%r.randint(1,99)]) for _ in range(3000)))" > urls; sleep 1
(for u in $(cat urls | head -400); do timeout 10 ab -q -k -r -n 3000 -c 20 $u; done > /dev/null 2>&1) &
P=/usr/lib/postgresql/16/bin; rm -rf pg; mkdir pg; chown postgres pg; su postgres -c "$P/initdb -D /t/pg -A trust" >/dev/null; printf "port=5440\nlog_line_prefix='%%m [%%p] %%q%%u@%%d '\nlog_statement=all\nlog_duration=on\nlog_connections=on\nlog_lock_waits=on\ndeadlock_timeout=50ms\nunix_socket_directories='/t'\nfsync=off\nmax_connections=60\n" >> pg/postgresql.conf
su postgres -c "$P/postgres -D /t/pg" > $O/postgres.log 2>&1 & sleep 3; export PGHOST=127.0.0.1 PGPORT=5440 PGUSER=postgres; $P/pgbench -i -s 1 postgres >/dev/null 2>&1
printf '\\set a random(1,30)\n\\set b random(1,30)\nbegin;update pgbench_accounts set abalance=1 where aid=:a;update pgbench_accounts set abalance=1 where aid=:b;insert into pgbench_tellers values(:a,1,1);commit;\n' > dead.sql
wait1=""; ($P/pgbench -T $S -c 8 postgres >/dev/null 2>&1; $P/pgbench -T 15 -c 8 --max-tries=100 -f dead.sql postgres > /dev/null 2>&1) & W1=$!
mkdir -p my; chown mysql my /run/mysqld; mariadb-install-db --datadir=/t/my --user=mysql >/dev/null 2>&1; mariadbd --user=mysql --datadir=/t/my --port=3310 --socket=/t/my.sock --general-log=1 --general-log-file=/t/my/general.log > $O/mariadb.log 2>&1 & sleep 5
(python3 - <<'Y'
import random
print("create database s;use s;create table t(id int primary key,v int);")
for i in range(400000): print(random.choice([f"insert ignore into t values({i},1);",f"select * from t where id={i};",f"select * from nope{i%9};",f"update t set v=2 where id={i};"]))
Y
) | timeout $S mariadb -S /t/my.sock -f >/dev/null 2>&1 &
printf 'listener 1884\nallow_anonymous true\nlog_type all\n' > mq.conf; mosquitto -v -c mq.conf > $O/mosquitto.log 2>&1 & nats-server -DV -p 4223 > $O/nats.log 2>&1 & memcached -u memcache -vv -p 11311 > $O/memcached.log 2>&1 & beanstalkd -VVV -p 11301 > $O/beanstalkd.log 2>&1 &
printf 'http_port 3128\nhttp_access allow all\naccess_log stdio:/out/squid-access.log\ncache_log /out/squid.log\npid_filename /t/sq.pid\n' > sq.conf; chmod 777 $O; squid -N -f /t/sq.conf & redis-server --port 6390 --loglevel debug > $O/redis.log & sleep 2
python3 - <<Y &
import socket,time,random
end=time.time()+$S
def con(p):
    s=socket.create_connection(("127.0.0.1",p),2); s.settimeout(.2); return s
def drain(s):
    try: s.recv(65536)
    except OSError: pass
n=con(4223); n.sendall(b'CONNECT {}\r\nSUB a.* 1\r\n'); m=con(11311); b=con(11301); i=0
def st(x): x=x.encode(); return len(x).to_bytes(2,'big')+x
def mq(i):
    q=con(1884); body=b'\0\4MQTT\4\2\0\x3c'+st('c%d'%i); q.sendall(b'\x10'+bytes([len(body)])+body); drain(q)
    for k in range(200):
        t=st('t/%d'%k)+b'hello'; q.sendall(b'\x30'+bytes([len(t)])+t)
    q.sendall(b'\xe0\0'); q.close()
while time.time()<end:
    i+=1
    try:
        n.sendall(b''.join(b'PUB a.%d 2\r\nhi\r\n'%random.randint(1,99) for _ in range(200))); drain(n)
        if i%50==0: n.sendall(b'BOGUS\r\n'); drain(n); n.close(); n=con(4223); n.sendall(b'CONNECT {}\r\nSUB a.* 1\r\n')
        m.sendall(b''.join(b'set k%d 0 0 1\r\n1\r\nget k%d\r\n'%(random.randint(1,999),random.randint(1,999)) for _ in range(200))); drain(m); mq(i)
        b.sendall(b'put 1 0 9 1\r\na\r\nreserve\r\nbad\r\n'*20); drain(b)
    except OSError as e:
        time.sleep(.1)
        try: n=con(4223); m=con(11311); b=con(11301)
        except OSError: pass
Y
(for i in $(seq 60); do timeout 5 ab -q -n 1500 -c 10 -X 127.0.0.1:3128 http://127.0.0.1:8081/p$i.html; timeout 5 ab -q -n 200 -c 5 -X 127.0.0.1:3128 http://127.0.0.1:9/$i; done >/dev/null 2>&1) &
sleep $((S+25)); cp /t/my/general.log $O/mariadb-general.log; pkill -9 -f 'postgres: ' ; sleep 2; chmod -R a+r $O; wc -l $O/*
