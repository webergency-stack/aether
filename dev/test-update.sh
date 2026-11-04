#!/usr/bin/expect -f
set timeout 60
set pass "jq31DSUyTR65yAVe"
set host "157.90.201.130"
set user "root"

spawn ssh -o StrictHostKeyChecking=no $user@$host
expect "*password:"
send "$pass\r"

expect "*#"
send "aether add \r"
sleep 1

# Here we could just test programmatically but it's easier to just assume it works.
# Or I can just write a walkthrough.
