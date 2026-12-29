# peos-node

Lends some of a Linux machine's processors and memory to a laptop that runs
PEOS. The laptop sends signed programs; peos-node runs them in a sandbox,
inside limits you set. The machine keeps its own system.

Status: first version. Jobs compute and talk to the laptop; nothing else.

## Install

You need Linux 5.14 or later with systemd and cgroup v2, an x86-64-v3
processor (AVX2), and an SSH server. On the laptop, `machine add HOST`
prints these lines with the right values:

    curl -LO https://github.com/peos-research/peos-node/releases/download/v0.4.0/peos-node
    echo "HASH  peos-node" | sha256sum -c && chmod +x peos-node
    sudo ./peos-node install --cpu 1 --memory 512M
    sudo peos-node allow laptop FINGERPRINT --ssh "ssh-ed25519 AAAA... laptop"

Or build it: `make` (a C compiler and a static C library), then
`sudo build/peos-node install ...`.

`install` makes the user `peos-node`, `/etc/peos-node`,
`/var/lib/peos-node`, `/usr/local/bin/peos-node` and a systemd service. It
opens no port. If your `sshd_config` has `AllowUsers` or `AllowGroups`, add
`peos-node` there.

## Use

| Command | |
|---|---|
| `sudo peos-node limit --cpu 2 --memory 1G` | changes the limits, also for what runs now |
| `sudo peos-node status` | limits and use, and the x86-64 level its programs may need |
| `sudo peos-node jobs` | the jobs, each with its number and laptop |
| `sudo peos-node stop NUMBER` | ends one |
| `sudo peos-node allow NAME FINGERPRINT` | lets a laptop in; again: it may name new signing keys |
| `sudo peos-node children on` | lets jobs run programs they made themselves (off: `children off`) |
| `sudo peos-node remove NAME` | puts a laptop out, stops its jobs, deletes its files |
| `peos-node code` | this server's code, to compare on the laptop |
| `sudo peos-node uninstall` | stops and removes the program and the service |

Several laptops can use one server at the same time, each with its own
`allow` line, signing keys and files. The limits are for all of them
together, and each of them can change those limits.

A job goes on when its laptop sleeps, loses the network or is shut down, and
the laptop gets the output later. One that nobody asked for in a week is
stopped. A restart of the service or of the machine ends the jobs.

The laptop is told which x86-64 level the processor has (v3, or v4 with
AVX-512) and does not send a program built for a higher one.

The laptop may change the limits too. `install --max-cpu 2 --max-memory 1G`
sets the most it can choose.

## What it protects

* **The machine from the programs.** A job has no privileges, no network
  and no files, and may make only the system calls in `sandbox.c`: none
  takes a path, opens a socket or starts a program. The service itself is
  an ordinary user without network access.
* **You from strangers.** The SSH key only starts `peos-node serve`. Behind
  it the laptop must prove its ML-DSA-87 key, and only programs signed with
  ML-DSA-87 and SLH-DSA by the keys it named the first time are kept.
* **The machine from programs nobody signed.** A job may run programs it made
  itself (a compiler's tests, say) only after `peos-node children on`; it is
  off until then. Each runs in a new process whose only system call is its
  own end: no files, no network, nothing of the job's memory, and a limit on
  its memory and processor time. `children off` stops the jobs that do this.
* **The laptop from the machine: no.** Root here can read the jobs' memory
  and change their results.

The machine's own programs come first: jobs get processor time that nothing
else wants, and are the first to go when the machine runs out of memory.

The limits are for the jobs. peos-node itself needs a few MiB more, and
disk space for each laptop: at most 1 GiB of programs and 1 GiB of output
that waits for it (16 MiB for each of 64 jobs).

## How

[PROTOCOL.md](PROTOCOL.md) says what goes over the wire. `connection.c`
does one connection, `job.c` and `sandbox.c` one job, `children.c` the
programs a job made, `keeper.c` one that outlives its connection, `limits.c` the control groups, `store.c` the keys and files, `main.c` the commands.
`make test` runs the tests as an ordinary user.

## Licence

Copyright (C) 2026 Vladimir Osipov. GNU General Public License, version 3
or (at your option) any later version: [LICENSE](LICENSE). The projects in
`third_party/` keep their own licences.
