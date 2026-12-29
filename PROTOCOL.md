# The peos-node protocol, version 1

A laptop starts signed programs on this machine. Everything below runs over
one ordered byte stream: the standard input and output of `peos-node serve`,
which the laptop reaches with an SSH login limited to that command. SSH is
only the way in. Nothing here relies on it: both sides prove who they are,
and the stream is encrypted, by the handshake below.

Integers are little-endian. `H512` and `H256` are BLAKE2b with 64 and 32
bytes of output. `||` joins bytes.

## 1. Identities

Each side has an ML-DSA-87 key pair. A **fingerprint** is `H256(public key)`.

* The server knows a laptop by its fingerprint, which root gave it with
  `peos-node allow NAME FINGERPRINT` (64 hex digits).
* The laptop knows the server by the fingerprint it saw at the first
  connection. The owner compares the **code**: the first 10 bytes of the
  fingerprint in base32 (`A-Z2-7`), four groups of four, `K7QF-2MXA-...`.
  `peos-node allow` and `peos-node code` print it.

## 2. Handshake

    M1  laptop -> server   "PNODE001" || x25519 public (32) || ML-KEM-1024 key (1568)
    M2  server -> laptop   x25519 public (32) || ML-KEM-1024 ciphertext (1568)

Both x25519 and ML-KEM keys are fresh for each connection. Then

    T     = H512(M1 || M2)
    PRK   = H512 keyed with (x25519 secret || ML-KEM secret), of "peos-node 1 keys" || T
    K_l2s = H256 keyed with PRK, of "laptop to server"
    K_s2l = H256 keyed with PRK, of "server to laptop"

An all-zero x25519 secret ends the connection. From here on everything is a
**record**: `u32 n`, then n bytes: XChaCha20-Poly1305 output (16-byte tag,
then the ciphertext), with the 4 length bytes as additional data and the
nonce `u64 record number || 16 zero bytes`, counted from 0 in each
direction. A record holds 1 to 65,536 bytes of plaintext.

    R1  server -> laptop   server public key (2592) || signature (4627)
    R2  laptop -> server   laptop public key (2592) || signature (4627)
    R3  server -> laptop   a REPLY (section 3)

The signatures are ML-DSA-87 (pure, FIPS 204):

* R1 signs `T || H512(server public key)`, context `peos-node 1 server`;
* R2 signs `T || H512(laptop public key) || H512(server public key)`,
  context `peos-node 1 laptop`.

The laptop checks R1 before it sends R2. If it does not know the server yet
it closes the connection, asks its owner about the code, and connects again.
The server closes a connection that has not sent R2 within 30 seconds. R3 is
`REPLY ok`, or `REPLY not-allowed` and the end of the stream.

## 3. Messages

Each record after R2 is one message: `u8 type`, then its fields. The laptop
sends one request at a time and waits for its REPLY; TO_JOB, TAKEN and ALIVE
have none. FROM_JOB and EXIT from the server may come at any time once a job runs, also between
a request and its REPLY.

| Type | Laptop to server | Fields | REPLY's extra |
|---|---|---|---|
| 1 | INFO | | `struct info` |
| 2 | TRUST | `u8 n` (1 to 8), n times: ML-DSA-87 key (2592), SLH-DSA-SHA2-128s key (32) | |
| 3 | LIMIT | `u32 cpu` (thousandths of a CPU), `u64 memory` (bytes); 0 leaves one as it is | `struct info` |
| 4 | HAVE | hash (32) | `u8` 1 or 0 |
| 5 | PUT | hash (32), `u64 size`, `u8 context_len`, context (up to 32), ML-DSA-87 signature (4627), SLH-DSA signature (7856) | |
| 6 | PUT_DATA | the next bytes of the file; no REPLY but for the last | after the last: |
| 7 | START | `u64 memory` (0: the limit), `u32 args_len`, `u8 n` (1 to 8), n times hash (32), `u64 entry_offset`, then the args (up to 49,152) | |
| 8 | TO_JOB | bytes for the job | none sent |
| 9 | STOP | | |
| 10 | KEEP | a title for people (1 to 95 bytes): the next START's job goes on without this connection | that START's: `u32 id` |
| 11 | ATTACH | `u32 id`, `u64 from`: this connection has that job, and its output from there on | `u64 at` |
| 12 | JOBS | | n times `struct job_entry` |
| 13 | KILL | `u32 id` | |
| 14 | FORGET | `u32 id` | |
| 15 | TAKEN | `u64 offset`: the laptop has the output up to there | none sent |
| 16 | ALIVE | | none sent; HERE |
| 17 | CHILDREN | | the next START's job may run programs it made itself (section 6) |

| Type | Server to laptop | Fields |
|---|---|---|
| 128 | REPLY | `u32 status`, then the extra, or a line of text saying why |
| 129 | FROM_JOB | bytes from the job |
| 130 | EXIT | `u32 how` (0 exited, 1 killed by a signal, 2 out of memory, 3 stopped, and of a kept job: 4 another connection has it now, 5 nobody asked for it, 6 lost), `i32 code` |
| 131 | HERE | the answer to ALIVE |

`struct info`, 72 bytes: `u32 version` (1), `u32 cpus` (this machine's), `u64
memory` (this machine's), `u32 cpu_limit`, `u32 cpu_ceiling` (thousandths; 0:
none), `u64 memory_limit`, `u64 memory_ceiling` (0: none), `u64 memory_used`
(by jobs), `u32 jobs`, `u32 trusted` (keys of this laptop), `u32 level` (the
highest x86-64 level its processor and system run: 3 is x86-64-v3, 4
x86-64-v4 with AVX-512; 0: a server from before 0.3.0, which does not say),
`u32 children` (1: root here allows section 6), 8 zero bytes. A program built for a higher level would end with an illegal
instruction, so the laptop does not send it.

`struct job_entry`, 160 bytes: `u32 id`, `u8 state` (0 runs, 1 ended, 2 waits:
its output is full), `u8 how` and, after 2 zero bytes, `i32 code` as EXIT's,
4 zero bytes, `u64 started`, `u64 ended` (seconds since 1970, 0: runs), `u64
cpu` (microseconds), `u64 memory` (bytes), `u64 from`, `u64 to` (the output
kept here), the title (96 bytes, a zero at its end).

Status: 0 ok, 1 not-allowed, 2 bad-request, 3 no-such-file, 4 bad-signature,
5 over-limit, 6 busy (a job runs on this connection), 7 trust-differs,
8 no-space, 9 failed.

* **TRUST** names the keys that may sign this laptop's files. The server
  keeps the first list. The same list again is ok; another one is
  `trust-differs` until root runs `peos-node allow` for the laptop again.
* **PUT** sends one file, at most 256 MiB, of exactly `size` bytes. The
  server keeps it only if its H256 is `hash` and both signatures verify, by
  one pair of the laptop's trusted keys, over the file with the context.
* **START** runs a job: one per connection; a laptop opens more connections
  for more jobs. The first file holds a static x86-64 ELF executable at
  `entry_offset`; section 4 says how it starts. The others are for it to
  read. Closing the connection stops the job, unless it is kept (section 5).
* **LIMIT** sets what all jobs together may use, also for those that run. A
  value above the ceiling is `over-limit`. When jobs use more memory than
  the new limit the newest are stopped (EXIT, how 2) until they fit.

## 4. A job

A job is one process without privileges, network or files. It gets no
file system calls, only the ones in `sandbox.c`'s list. The first file's
loadable segments are mapped at their addresses, private to the job, and it
is entered at its entry point with `rdi` pointing to a `struct job_start`
(`job.h`): the descriptor of its byte channel to the laptop (`TO_JOB`,
`FROM_JOB`: a stream socket, no message borders), of its args, and of its
files, all read-only in memory; the job's memory limit; its CPUs. With the
flag `JOB_SEAL` it may add a seccomp filter of its own, which can only forbid
more: a loader forbids executable memory with it once its code is in place.
A server before 0.4.0 has no such flag, and ends a job that tries. It leaves
with `exit_group`. Status 125 before anything was read from the channel
means "an address I need is taken": the server starts it again, up to 8
times, with another layout.

## 5. Kept jobs

After KEEP a job belongs to the laptop and not to the connection. It has a
number, never used twice, and a process of its own here (`keeper.c`) that
reads what it says into a file. The output is counted in bytes from the
job's start; a connection sends it from the file, and may end at any time.

* **ATTACH** takes the job to this connection: the output from `from` on, or
  from the first byte still kept (`at`), then what comes, then EXIT, also
  when the job ended long ago. A job has one connection at a time: the one
  before gets EXIT, how 4, and the job goes on.
* **TAKEN** frees the output before `offset`. A job whose output is 16 MiB
  ahead of that waits (state 2) until some was taken.
* **EXIT** does not end a kept job's entry. It stays, with its output, until
  **FORGET** (`busy` while it runs) or for 30 days.
* **KILL** ends a job from any connection of the laptop; so does STOP on the
  one that has it. A job no connection had for 7 days is stopped (how 5).
* **JOBS** lists the laptop's own jobs, never another laptop's. It may have
  64, the ended ones too; one more is `busy`.
* When this service or the machine stops, its jobs end; they are listed as
  lost (how 6), with the output they had.
* **ALIVE** is for a laptop that heard nothing for a while: a connection
  whose other end is gone looks like a job that says nothing.

A server without these messages answers KEEP with bad-request, and the
laptop goes on without it: the job ends with its connection.

## 6. Children

A **child** is a program that a job made itself, so nobody signed it. Root
here must allow them (`peos-node children on`; off after `install`), and the
laptop must ask with CHILDREN, without fields, before the START of each job
that may run them. The REPLY is `not-allowed` while root does not allow them
and `bad-request` from a server before 0.4.0. START uses the permission up.
When root takes it back, the jobs that have it are stopped (how 3).

Which of its programs a laptop asks this for is its own decision; the server
cannot check it and says no more than yes or no.

Such a job has the flag `JOB_CHILDREN` and two more descriptors: `area`, 64
MiB of memory of a fixed size, and `children`, a stream socket. It puts a
static x86-64 ELF executable (no interpreter, no segment both writable and
executable) at a multiple of 4,096 in the area, writes a `struct child_run`
to the socket, and reads a `struct child_end` when the child is gone. One
child runs at a time.

The child is a new process each time (`children.c`), in the job's control
group, so inside its limits. It has its own segments, a stack of 1 MiB and
zeroed memory for its output, and is entered with `rdi` pointing to that and
`rsi` its size. It has no descriptor, does not have the area, and its only
system call is `exit_group`; any other ends it. `cpu_seconds` counts its own
processor time, so a busy server does not change how a child ends. Its
output is copied into the area at `out_at` after it ended, whichever way.

| `how` | |
|---|---|
| 0 | it left; `code` is its exit status |
| 1 | a signal ended it; `code` says which (31: it tried a system call) |
| 2 | its processor time was up |
| 3 | the file is damaged, of another kind, or needs more than `memory` |
| 4 | the request is wrong: something is outside the area or its limits |
| 5 | the server could not run it |

A child that uses up the control group's memory ends the job with it (EXIT,
how 2).
