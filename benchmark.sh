#!/bin/bash
echo "Generating 500MB test file..."
dd if=/dev/zero of=testfile bs=1M count=500 status=none

# Sync once to warm up (optional) or just run
for algo in md5 blake2b sha256; do
    echo "----------------------------------------"
    echo "Testing Algorithm: $algo"
    # Measure time. We use -a to imply transfer. Local copy uses checksum for verification.
    start=$(date +%s.%N)
    ./rsync --checksum-choice=$algo -a testfile testfile.$algo
    end=$(date +%s.%N)
    runtime=$(echo "$end - $start" | bc)
    echo "Time: $runtime seconds"
done

# Clean up
rm testfile testfile.*
