#!/bin/sh
# Component controls only; never a game admission or execution campaign.
set -eu
test "$#" -eq 1 || { echo 'usage: run-api-check.sh NEW_OUTPUT'; exit 2; }
output=$1
test ! -e "$output"
mkdir -p "$output"
for mode in contracts resources logical math query; do
    ./native-shared-api "$mode" > "$output/$mode.log" 2>&1 || {
        echo "sr-e2-api decision=STOP stage=$mode"; exit 2;
    }
done
./native-shared-api file "$output/stream" > "$output/file.log" 2>&1 || {
    echo 'sr-e2-api decision=STOP stage=file'; exit 2;
}
for mode in 0 1 2 3 blocking; do
    ./native-live-api "$mode" "$output/live-$mode" > "$output/live-$mode.log" 2>&1 || {
        echo "sr-e2-api decision=STOP stage=live-$mode"; exit 2;
    }
done
./native-observe > "$output/observe.log" 2>&1 || {
    echo 'sr-e2-api decision=STOP stage=observe'; exit 2;
}
./native-variadic-layout > "$output/variadic-layout.log" 2>&1 || {
    echo 'sr-e2-api decision=STOP stage=variadic-layout'; exit 2;
}
for mode in record reject partial live live-scalar live-padding live-digest live-missing live-corrupt; do
    ./native-variadic "$mode" "$output/$mode.trace" "$output/$mode.payload" > "$output/$mode.log" 2>&1 || {
        echo "sr-e2-api decision=STOP stage=variadic-$mode"; exit 2;
    }
done
./native-hle > "$output/hle.log" 2>&1 || {
    echo 'sr-e2-api decision=STOP stage=hle'; exit 2;
}
echo 'sr-e2-api decision=PASS controls=23 math_vectors=70 file_vectors=350 real_EGL_vectors=10 game_replay=NOT_RUN'
