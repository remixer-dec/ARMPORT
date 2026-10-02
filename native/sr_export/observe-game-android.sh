#!/usr/bin/env bash
# Extend capture-m1-android.sh for the first process only; preserve its first
# failure and leave the game stopped even if collection fails.
set -euo pipefail
[ "$#" -eq 4 ] || { echo 'usage: observe-game-android.sh ADB_HOST SERIAL CAPTURE_DIR SECONDS' >&2; exit 2; }
server=$1
serial=$2
output=$3
duration=$4
# M5 needs a 15-minute live session; collection is still bounded and always
# force-stops on its first failure or when this observation ends.
[[ "$duration" =~ ^[0-9]+$ ]] && (( duration > 0 && duration <= 1800 )) || exit 2
[ -f "$output/logcat.txt" ] && [ ! -e "$output/live-checkpoint.txt" ] || exit 2
package=com.taleworlds.mbwarband
adb_cmd=("${ANDROID_SDK_ROOT:-/opt/android-sdk}/platform-tools/adb" -H "$server" -s "$serial")
device_adb() { timeout 20 "${adb_cmd[@]}" "$@" </dev/null; }
trap 'device_adb shell am force-stop "$package" >/dev/null 2>&1 || true' EXIT
first_pid=$(awk '$6 == "armport-sr:" { print $3; exit }' "$output/logcat.txt")
stamp=$(awk '$6 == "armport-sr:" { print $1 " " $2; exit }' "$output/logcat.txt")
[[ "$first_pid" =~ ^[0-9]+$ ]] || { echo 'SR_E4_FIRST_PID_MISSING' >&2; exit 1; }
deadline=$((SECONDS + duration))
decision=BOUNDED_OBSERVATION_COMPLETE
while :; do
  device_adb logcat -d -v threadtime -T "$stamp" > "$output/game-compat-all-logcat.txt"
  awk -v pid="$first_pid" '$3 == pid' "$output/game-compat-all-logcat.txt" > "$output/game-compat-first-pid.txt"
  if grep -Eq 'SR-REPORT fatal|JNI DETECTED|Fatal signal|FATAL EXCEPTION' "$output/game-compat-first-pid.txt"; then
    decision=FIRST_RUNTIME_FAILURE
    break
  fi
  # Android emits ANRs from system_server, outside the app-PID filter. Bind
  # the package announcement to its PID line on the same reporting thread.
  awk -v pid="$first_pid" -v package="$package" '
    $6 == "ActivityManager:" && $7 == "ANR" && $8 == "in" && $9 == package {
      reporter=$3; thread=$4; announcement=$0; next
    }
    announcement != "" && $3 == reporter && $4 == thread &&
        $6 == "ActivityManager:" && $7 == "PID:" {
      if ($8 == pid) { print announcement; print; exit }
      announcement=""
    }
  ' "$output/game-compat-all-logcat.txt" > "$output/game-compat-first-anr.txt"
  if [ -s "$output/game-compat-first-anr.txt" ]; then
    decision=FIRST_ANR
    break
  fi
  running=$(device_adb shell pidof "$package" | tr -d '\r' || true)
  case " $running " in
    *" $first_pid "*) ;;
    *) decision=FIRST_PROCESS_EXITED; break ;;
  esac
  (( SECONDS < deadline )) || break
  sleep 2
done
device_adb shell am force-stop "$package"
device_adb shell pidof "$package" > "$output/checkpoint-pid.txt" || true
[ ! -s "$output/checkpoint-pid.txt" ] || { echo 'SR_E4_STOP_CHECK_FAILED' >&2; exit 1; }
printf 'game_compatibility=SR-E4\nfirst_pid=%s\nstop=%s\napp=STOPPED\n' "$first_pid" "$decision" > "$output/live-checkpoint.txt"
cat "$output/live-checkpoint.txt"
grep -E 'onCreate.*return|eglSwapBuffers succeeded|glVertexAttribPointer returned|glDrawElements returned|SR-REPORT fatal|Fatal signal' "$output/game-compat-first-pid.txt" || true
