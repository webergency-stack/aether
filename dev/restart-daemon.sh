#!/usr/bin/expect -f
set timeout 30
set pass "jq31DSUyTR65yAVe"
set host "157.90.201.130"
set user "root"

spawn ssh -o StrictHostKeyChecking=no $user@$host "systemctl stop aether-daemon && cp /root/aether-daemon /root/aether-sandbox /root/aether-cli /root/aether-bundler /usr/local/lib/aether/ && chmod +x /usr/local/lib/aether/aether-* && systemctl start aether-daemon && systemctl status aether-daemon"
expect {
    "*password:" {
        send "$pass\r"
        exp_continue
    }
    eof
}
