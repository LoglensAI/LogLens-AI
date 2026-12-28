[LogLens AI](../README.md) / [Documentation](README.md)

# Live, containers and load checks

Monitor application and container logs during development, detect regressions and run load checks. Use representative workloads and compare results before adopting performance thresholds.

![Live in VS Code: errors begin right after a file was saved](../images/live.png)

## `loglens live`

What did my last change do to the running application?

```bash
loglens live "npm run dev" --url http://localhost:3000/    # starts it and watches
loglens live                                               # it runs already: its log files and containers
```

It watches together:

* the **program** you name, with everything it starts. Errors of Python programs come with the line that caused them.
* **log files**: `*.log` in the project, `log/`, `logs/`, `var/log/`, `storage/logs/` and `tmp/`, or those of `--log`.
* the **containers** of this computer (Docker; another address with `DOCKER_HOST`): state, health, memory, restarts, and why one ended.
* **web addresses** (`--url`): do they answer, and as fast as usual?

A new problem comes with the change just before it: *4 s after you saved cart.py*. That is a hint and no proof; for the proof there is
[`loglens blame`](BLAME.md). It only looks. It changes nothing, and nothing leaves the computer.

`--json` prints every event as one line, for editors and scripts. On its standard input it takes `{"do": "saved", "file": "..."}`,
`{"do": "restart", "command": "..."}` and `{"do": "stop"}`. It ends, with the program it started, when the input is closed.

For servers and for all day: [`loglens agent`](AGENT.md) and [`loglens serve`](METRICS.md).

## `loglens load`

How many users does it take before it gets slow or fails?

```bash
loglens load http://localhost:8000/ --users 50 --for 30s
loglens load http://localhost:8000/ --find-limit            # up to 512 users; --most 1000 for more
loglens load http://localhost:8000/api/cart -X POST -H "Content-Type: application/json" --body @cart.json
loglens load http://localhost:8000/ --max-p95 300 --max-failed 1    # in a pipeline: exits 1 if it is worse
```

* Each user asks again as soon as it has its answer. That is more than a person does: 50 users here are many more people.
* A good run is compared with the last good run of the same address and number of users.
* The program that asks needs processor time as well. On the same computer as the server the result is lower than on two.
* It does not run a browser, does not follow redirects and asks for one address only.
* Load on a server of somebody else is an attack. An address outside this computer and private networks needs `--mine`, with which
  you say that you may do this.
