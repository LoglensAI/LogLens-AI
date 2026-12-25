"""What running systems say, written by hand for the default model.

The source code of programs says little about what goes wrong around them: machines, containers,
queues, certificates. Subjects are the same for both sides, so only what happened to them counts.
"""

from __future__ import annotations

SUBJECTS = """worker|service|container|pod|node|broker|replica|the primary|database|cache|queue|consumer|producer
|partition|cluster|instance|server|client|connection|session|request|job|task|backup|index|table|volume|disk
|process|thread|gateway|proxy|load balancer|agent|listener|channel|stream|upload|download|message|batch
|transaction|token|certificate|deployment|scheduler|leader|follower|peer|host|endpoint|payment|order|import|export
|segment|snapshot|mailbox|webhook|cron job|migration|build|pipeline|sensor|device""".replace(
    "\n", ""
).split("|")

BAD = """is not responding|stopped responding|does not answer|is unreachable|is not available|is unavailable|is down
|went down|died|has died|exited unexpectedly|terminated abnormally|crashed|keeps crashing|was killed|got killed by the kernel
|was evicted|is unhealthy|marked as unhealthy|marked as dead|is stuck|hangs|hung|has been stuck for minutes|is blocked
|is full|is almost full|is exhausted|ran out of memory|ran out of space|is overloaded|is saturated|reached its limit
|exceeded the limit|exceeded its quota|is falling behind|lags behind|is too slow|is too far behind|is out of sync|is stale
|expired|has expired|is about to expire|was revoked|is invalid|is not valid|is corrupt|is corrupted|is damaged|is broken
|is missing|was not found|does not exist|was lost|got lost|lost its lease|lost quorum|lost its connection|was dropped
|was dropped silently|was discarded because of errors|was rejected|was refused|was denied|was declined|was aborted|gave up
|gave up after many tries|failed|failed again|failed to start|failed its health check|could not start|could not be started
|could not be reached|could not be opened|could not be written|could not be read|cannot be used|cannot start|cannot keep up
|did not start|did not finish in time|did not come back|did not reply|never finished|timed out|missed its deadline
|missed a heartbeat|missed several heartbeats|was restarted too often|keeps restarting|is in a restart loop|was rolled back
|was closed unexpectedly|closed too early|ended too early|was reset by the other side|hung up|was interrupted|was fenced off
|deadlocked|is in a bad state|is read only now|is degraded|runs in degraded mode|has no space left|has no leader
|has no healthy members|has no free slots|has data loss|bounced|came back undeliverable|leaks memory|overflowed|panicked""".replace(
    "\n", ""
).split("|")

GOOD = """is responding|answers|is reachable|is reachable again|is available|is available again|is up|came up|started
|has started|is starting|exited normally|terminated normally|finished|has finished|completed|completed without errors
|was stopped by the operator|is stopping|stopped|was created|is healthy|marked as healthy|is healthy again|recovered|is running
|is still running|is idle|is empty|has free space|is within its limit|is within its quota|caught up|is in sync|is up to date
|was renewed|was issued|is valid|was verified|was validated|was found|exists|was received|was sent|was delivered|was accepted
|was approved|was committed|started on the first try|passed its health check|was opened|was written|was read|is ready
|is ready to accept connections|is in use|replied|replied in time|sent a heartbeat|was restarted by the operator|was rolled out
|was closed|closed normally|ended|was closed by the client|was resumed|is in a good state|is writable|runs in normal mode
|has a leader|has a new leader|has healthy members|has free slots|has no errors|was flushed|was loaded|was saved|was updated
|was registered|was added|was removed by the operator|was scheduled|was assigned|was configured|was enabled|was disabled
|was scaled up|was scaled down|joined the cluster|left the cluster|listens on port|connected|connected again|was connected
|was checked|was refreshed|was archived|was rotated|was compacted|was copied|was moved|was processed|was queued|was picked up""".replace(
    "\n", ""
).split("|")

# Whole messages, as well-known programs write them.
BAD_MESSAGES = """readiness probe failed|startup probe failed|crash loop back off|back off pulling image|image pull back off
|error while pulling image|failed scheduling, insufficient cpu|insufficient memory on all nodes|pod sandbox changed, it will be killed
|node is not ready|node has disk pressure|node has memory pressure|evicting pod because of memory pressure|out of memory, killed process
|memory cgroup out of memory|oom killed|container killed, out of memory|exceeded its memory limit|main process exited, status failure
|unit entered failed state|start request repeated too quickly|dependency failed|watchdog timeout|soft lockup, cpu stuck|hung task blocked for more than
|segfault at address|general protection fault|io error on device|medium error, unrecovered read error|bad sector|smart failure predicted
|file system remounted read only|raid array degraded|link is down|carrier lost|connection refused|connection timed out|connection reset
|connection aborted|broken pipe|network is unreachable|name or service not known|host name lookup failure|address already in use
|too many connections|too many requests|too many redirects|remaining connection slots are reserved|sorry, too many clients already
|deadlock found when trying to get lock|lock wait timeout exceeded|could not serialize access|duplicate key value violates unique constraint
|violates foreign key constraint|relation does not exist|column does not exist|table is marked as crashed|slave stopped, position lost
|replication stopped|wal segment has already been removed|snapshot too old|unable to extend table space|cannot allocate memory
|heap space exhausted|gc overhead limit exceeded|stack overflow|null reference|index out of range|division by zero|type mismatch
|bad gateway|gateway timeout|service unavailable|internal server error|no live upstreams|upstream timed out|upstream sent too big header
|certificate verify failed|unknown certificate authority|handshake failure|no shared cipher|certificate is not yet valid|access denied
|authentication failed|invalid credentials|login failed for user|account locked out|not authorized|token rejected|signature does not match
|quota exceeded|throttled|rate limited|circuit breaker opened|circuit is open|retries exhausted|max retries reached|all attempts failed
|moved to dead letter queue|offset out of range|not enough replicas|under replicated partitions|group coordinator not available
|rebalance failed|cluster state is red|all shards failed|flood stage watermark exceeded|high disk watermark exceeded|cluster is down
|misconf unable to persist|loading the dataset failed|split brain detected|election timeout, no leader|clock skew too great
|checksum error|crc error|unexpected end of file|premature end of file|malformed packet|protocol error|payload too large
|backup failed|restore failed|sync failed|delivery failed|mailbox unavailable|dns resolution failed|webhook returned status""".replace(
    "\n", ""
).split("|")

GOOD_MESSAGES = """readiness probe succeeded|startup probe succeeded|successfully pulled image|pulling image|container image already present
|successfully assigned to node|created container|started container|scaled up replica set|node is ready|node has sufficient memory
|node has no disk pressure|unit entered active state|started daily cleanup|reached target network|listening on socket|link is up
|connection accepted|connection established|connection opened|connection closed normally|name resolved|address assigned
|checkpoint complete|checkpoint starting|database system is ready to accept connections|autovacuum finished|replication started
|slave connected|table created|index created|query finished|garbage collection finished|heap is fine|created|accepted|not modified
|request finished|response sent|upstream is healthy|certificate verified|handshake completed|access granted|authentication succeeded
|login succeeded for user|session opened for user|session closed for user|token accepted|quota is fine|circuit breaker closed
|circuit is closed again|succeeded on the first attempt|all attempts succeeded|offset committed|joined the group|rebalance finished
|cluster state is green|cluster state changed to green|all shards started|disk watermark is fine|dataset loaded|new leader elected
|became the leader|clock is in sync|checksum is right|end of file reached, import finished|no errors found|zero errors|without errors
|backup finished|restore finished|sync finished|delivery succeeded|mail accepted for delivery|dns resolution finished|webhook delivered
|nothing to do|waiting for connections|waiting for work|shutting down on request|configuration reloaded|metrics exported|health check ok
|no failures|nothing failed|errors none|no problem found|deadlock check finished|timeout set to seconds|retry policy configured
|error handler registered|failover test finished|failure detector started|alerts enabled|limits configured""".replace(
    "\n", ""
).split("|")


def phrases() -> list[tuple[str, bool]]:
    """(message, is it a problem)"""
    out = [(f"{s} {what}", bad) for whats, bad in ((BAD, True), (GOOD, False)) for what in whats for s in SUBJECTS]  # fmt: skip
    return out + [(m, True) for m in BAD_MESSAGES * 1] + [(m, False) for m in GOOD_MESSAGES]
