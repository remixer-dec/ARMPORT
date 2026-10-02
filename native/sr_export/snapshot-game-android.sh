#!/system/bin/sh
# Execute on the device through ADB MCP. One short foreground snapshot, no ADB
# binary and no background job. A terminal checkpoint forbids later input.
set -eu
test "$#" -eq 2 || exit 2
out=$1
budget=$2
package=com.taleworlds.mbwarband
case "$budget" in ''|*[!0-9]*) exit 2 ;; esac
test "$budget" -gt 0 && test "$budget" -le 1800 || exit 2
test ! -e "$out/live-checkpoint.txt" || exit 2
first_pid=$(cat "$out/first-pid.txt")
started=$(cat "$out/start-epoch.txt")
case "$first_pid" in ''|*[!0-9]*) exit 2 ;; esac
case "$started" in ''|*[!0-9]*) exit 2 ;; esac
test "$first_pid" -gt 0 && test "$started" -gt 0 || exit 2
stamp=$(cat "$out/stamp.txt")
test -n "$stamp" || exit 2
trap 'status=$?; if test "$status" -ne 0; then am force-stop "$package" || true; fi' EXIT
logcat -d -v threadtime -T "$stamp" > "$out/all-logcat.txt"
awk -v pid="$first_pid" '$3 == pid' "$out/all-logcat.txt" > "$out/first-pid-logcat.txt"
# Compare event order across app and system-server messages. Track each ANR
# reporter/thread independently, resetting it on announcements for other apps.
decision=$(awk -v pid="$first_pid" -v package="$package" '
 function first(kind, line) { if (!earliest || line < earliest) { earliest=line; reason=kind } }
 $3 == pid && /SR-REPORT fatal|JNI DETECTED|Fatal signal|FATAL EXCEPTION/ { first("FIRST_RUNTIME_FAILURE", NR) }
 $6 == "ActivityManager:" && $7 == "ANR" && $8 == "in" {
  key=$3 ":" $4; delete announcement[key]
  if ($9 == package) announcement[key]=NR
 }
 $6 == "ActivityManager:" && $7 == "PID:" {
  key=$3 ":" $4
  if ((key in announcement) && $8 == pid) first("FIRST_ANR", announcement[key])
  delete announcement[key]
 }
 END { print reason ? reason : "CONTINUE" }
' "$out/all-logcat.txt")
running=$(pidof "$package" || true)
elapsed=$(($(date +%s) - started))
if test "$decision" = CONTINUE && test "$elapsed" -lt 0; then
 decision=LIVE_CLOCK_INVALID
fi
if test "$decision" = CONTINUE; then
 case " $running " in *" $first_pid "*) ;; *) decision=FIRST_PROCESS_EXITED ;; esac
fi
if test "$decision" = CONTINUE && test "$elapsed" -ge "$budget"; then
 decision=BOUNDED_OBSERVATION_COMPLETE
fi
if test "$decision" != CONTINUE; then
 am force-stop "$package"
 pidof "$package" > "$out/checkpoint-pid.txt" || true
 test ! -s "$out/checkpoint-pid.txt" || { echo stop=STOP_CHECK_FAILED; exit 1; }
 printf 'family=SR-E4\nfirst_pid=%s\nstop=%s\nelapsed_seconds=%s\napp=STOPPED\n' \
  "$first_pid" "$decision" "$elapsed" > "$out/live-checkpoint.txt"
fi
printf 'live_snapshot=%s first_pid=%s elapsed_seconds=%s\n' "$decision" "$first_pid" "$elapsed"
