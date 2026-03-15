#!/bin/bash

for i in {1..150}
do
    # read system logs (Mint uses journal)
    journalctl -n 200 > /dev/null 2>&1

    # network request
    curl -s https://speed.hetzner.de/1MB.bin > /dev/null 2>&1

    # write workload
    dd if=/dev/urandom of=tempfile bs=8K count=$((RANDOM % 800 + 200)) 2>/dev/null

    # read workload
    python3 -c "open('tempfile','rb').read()"

    rm -f tempfile

    sleep 0.05
done


# larger workloads
find /usr/bin -type f -exec cat {} \; > /dev/null

wget -q https://speed.hetzner.de/100MB.bin -O testfile
rm -f testfile

tar -czf test.tar /usr/lib 2>/dev/null
rm -f test.tar

if [ ! -d "temp_repo" ]; then
    git clone --depth 1 https://github.com/git/git.git temp_repo
fi

rm -rf temp_repo