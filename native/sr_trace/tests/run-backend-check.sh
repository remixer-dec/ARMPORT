#!/bin/sh
set -eu
test "$#" -eq 1 || { echo 'usage: run-backend-check.sh NEW_OUTPUT'; exit 2; }
output=$1
test ! -e "$output"
mkdir -p "$output"
for mode in record live replay byte-binding unknown-context arguments prepare-mismatch complete-mismatch unadmitted null-source invalid-contract; do
    ./native-recorder "$mode" "$output/$mode.trace" "$output/$mode.payload.bin" \
        "$output/$mode.divergence.json" "$output/$mode.context.bin" > "$output/$mode.log" 2>&1 || {
        echo "sr-e2-backend decision=STOP stage=$mode"; exit 2;
    }
done
./native-byte-api "$output/sandbox.bin" > "$output/byte-api.log" 2>&1 || {
    echo 'sr-e2-backend decision=STOP stage=byte-api'; exit 2;
}
echo 'sr-e2-backend decision=PASS recorder_controls=11 byte_vectors=102 game_replay=NOT_RUN'
