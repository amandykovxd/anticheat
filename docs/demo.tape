# Terminal recording of tools/demo.py for the README (https://github.com/charmbracelet/vhs).
#
# Reproduce on macOS from the repository root:
#   brew install vhs jq
#   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --parallel
#   vhs docs/demo.tape

Output docs/assets/demo.gif

Set Shell "bash"
Set FontSize 16
Set Width 1320
Set Height 600
Set Padding 20
Set Framerate 15
Set TypingSpeed 35ms
Set Theme "GitHub Dark"

Hide
Type "export PS1='$ ' && clear"
Enter
Show

Type "python3 tools/demo.py --collector build/anticheat --keep"
Sleep 400ms
Enter
Sleep 9s

Hide
Type `ln -sfn "$(ls -dt "${TMPDIR:-/tmp}"/anticheat-demo-* | head -1)" demo-run && clear`
Enter
Show

Type "# the first finding in the hash-chained log the demo kept"
Enter
Type `grep -m1 executable_region_anomaly demo-run/events.jsonl | jq -c '{seq, event, severity}'`
Sleep 300ms
Enter
Sleep 4s

Type "# downgrade that finding to info, then verify the chain again"
Enter
Type `sed -i '' '/"seq":4,/s/"medium"/"info"/' demo-run/events.jsonl`
Enter
Type `python3 tools/verify_log.py demo-run/events.jsonl; echo "exit status $?"`
Sleep 300ms
Enter
Sleep 6s

Hide
Type `rm -rf "$(readlink demo-run)" demo-run`
Enter
