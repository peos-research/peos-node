#!/bin/sh
# run.sh BUILD: the tests, as an ordinary user, the service in a control
# group of its own (systemd-run --user). Nothing is installed.
set -eu
build=$(cd "$1" && pwd)
dir=$(mktemp -d "${TMPDIR:-/tmp}/peos-node.XXXXXX")
mkdir -p "$dir/etc/laptops" "$dir/etc/.ssh" "$dir/state"
printf 'cpu 1000 of 2000\nmemory 67108864 of 134217728\n' > "$dir/state/limits"
print=$("$build/client" make "$dir")
serve() {
    systemd-run --user --scope --quiet -p Delegate=yes "$build/peos-node" --dir "$dir" daemon 2>> "$dir/log" &
    service=$!
    i=0                               # the two minutes only end a test that hangs
    until [ -S "$dir/socket" ] || [ $i = 600 ]; do i=$((i + 1)); sleep 0.2; done
    [ -S "$dir/socket" ] || { cat "$dir/log"; echo "the service did not start"; exit 1; }
}
trap 'kill $service 2>/dev/null || :' EXIT
serve
"$build/peos-node" --dir "$dir" allow tester "$print" --ssh "ssh-ed25519 AAAAC3Nza tester" > "$dir/allow"
grep -q "This server's code: [A-Z2-7-]*" "$dir/allow"
grep -q 'restrict,command=".*peos-node serve" ssh-ed25519 AAAAC3Nza tester' "$dir/etc/.ssh/authorized_keys"
if "$build/peos-node" --dir "$dir" allow 'x"y' "$print" 2>/dev/null; then echo "a bad name was taken"; exit 1; fi
"$build/client" test "$dir" "$build/peos-node" "$build/job.elf" "$build/child.elf" || { cat "$dir/log"; echo "left in $dir"; exit 1; }
if grep -q tester "$dir/etc/.ssh/authorized_keys"; then echo "the SSH line is still there"; exit 1; fi
i=0                                   # the job of a laptop that is removed ends, and nothing of it stays
until [ -z "$(ls "$dir/state/jobs")" ] || [ $i = 400 ]; do i=$((i + 1)); sleep 0.3; done
[ -z "$(ls "$dir/state/jobs")" ] || { echo "a removed laptop left something: $(ls "$dir/state/jobs")"; exit 1; }
[ "$("$build/peos-node" --dir "$dir" jobs)" = "No jobs." ]
# a service that starts again: what ended is still there, what ran is lost and says so
"$build/peos-node" --dir "$dir" allow tester "$print" > /dev/null
"$build/client" before "$dir" "$build/peos-node" "$build/job.elf"
kill $service
wait $service || :
rm -f "$dir/socket"
serve
"$build/client" after "$dir" "$build/peos-node" "$build/job.elf" || { cat "$dir/log"; exit 1; }
"$build/peos-node" --dir "$dir" limit --cpu 0.5 | grep -q 'CPU     0.500 (the most a laptop may set: 2.000)'
rm -r "$dir"
echo "peos-node: ok"
