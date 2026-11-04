#!/usr/bin/expect -f
set timeout 30
set pass "jq31DSUyTR65yAVe"
set host "157.90.201.130"
set user "root"

spawn ssh -o StrictHostKeyChecking=no $user@$host "tail -n 100 /var/log/letsencrypt/letsencrypt.log"
expect {
    "*password:" {
        send "$pass\r"
        exp_continue
    }
    eof
}
