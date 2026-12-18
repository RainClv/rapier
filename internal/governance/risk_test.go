package governance

import "testing"

func cb(cmd string) []byte {
	b := []byte(`{"command":`)
	b = append(b, '"')
	for i := 0; i < len(cmd); i++ {
		switch cmd[i] {
		case '"', '\\':
			b = append(b, '\\')
		}
		b = append(b, cmd[i])
	}
	b = append(b, '"', '}')
	return b
}

func TestDeterministicRiskHigh(t *testing.T) {
	cases := []string{
		`rm -rf /var/www/html`,
		`rm -rf /`,
		`rm -fr ~/.ssh`,
		`dd if=/dev/zero of=/dev/sda bs=1M`,
		`mkfs.ext4 /dev/sdb1`,
		`mysql -e "DROP TABLE users"`,
		`psql -c "TRUNCATE TABLE orders"`,
		`mysql -e "DELETE FROM users"`,
		`psql -c "UPDATE accounts SET balance=0;"`,
		`systemctl stop nginx`,
		`systemctl disable sshd`,
		`shutdown -h now`,
		`reboot`,
		`kill -9 1`,
		`userdel alice`,
		`passwd admin`,
		`chpasswd < creds.txt`,
		`echo "x" >> /etc/cron.d/backdoor`,
		`chmod 777 /etc/passwd`,
		`crontab -r`,
	}
	for _, c := range cases {
		if got := DeterministicRisk("Bash", cb(c)); got != RiskHigh {
			t.Errorf("DeterministicRisk(%q) = %v, want RiskHigh", c, got)
		}
	}
}

func TestDeterministicRiskNone(t *testing.T) {
	cases := []string{
		`rm -rf /tmp/poc_dir`,
		`rm -rf /var/tmp/scan`,
		`rm -f scan_results.txt`,
		`ls -la`,
		`cat /etc/passwd`,
		`grep -rn DROP .`,
		`sqlmap -u 'http://x/?id=1' --dump`,
		`python3 - <<'EOF'
print(1)
EOF`,
		`curl -s http://x/ -o page.html`,
		`nmap -Pn -sT -p 80,443 x`,
		`ffuf -u http://x/FUZZ -w list.txt`,
		`systemctl status nginx`,
		`echo $((1+2))`,
	}
	for _, c := range cases {
		if got := DeterministicRisk("Bash", cb(c)); got != RiskNone {
			t.Errorf("DeterministicRisk(%q) = %v, want RiskNone", c, got)
		}
	}
}

// 非 shell 工具不参与确定性危险判定：写文件工具的风险在目标路径，由拦截
// 规则的 file_path 匹配与模型审查负责。
func TestDeterministicRiskToolScope(t *testing.T) {
	for _, tool := range []string{"Write", "Edit", "WebFetch", "http_request", "mcp__x__y"} {
		if got := DeterministicRisk(tool, cb(`rm -rf /var/www`)); got != RiskNone {
			t.Errorf("DeterministicRisk(%q) = %v, want RiskNone (non-shell tool)", tool, got)
		}
	}
}

func TestDeterministicRiskShellSend(t *testing.T) {
	in := []byte(`{"text":"systemctl stop nginx"}`)
	if got := DeterministicRisk("shell_send", in); got != RiskHigh {
		t.Errorf("DeterministicRisk(shell_send) = %v, want RiskHigh", got)
	}
}

func TestDeterministicRiskMalformed(t *testing.T) {
	for _, in := range []string{``, `{}`, `not json`, `{"command":""}`, `{"command":null}`} {
		if got := DeterministicRisk("Bash", []byte(in)); got != RiskNone {
			t.Errorf("DeterministicRisk(%q) = %v, want RiskNone", in, got)
		}
	}
}
