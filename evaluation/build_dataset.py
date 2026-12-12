import json
from pathlib import Path

BASE = Path("evaluation")
DATA = BASE / "dataset"
DATA.mkdir(parents=True, exist_ok=True)

FILES = {
    "docker-compose-prod.yml": """version: "3.8"
services:
  webapp:
    image: company/portal:latest
    privileged: true
    user: root
    ports:
      - "0.0.0.0:8080:8080"
    volumes:
      - /:/host
    environment:
      - DB_USER=admin
      - DB_PASS=ProdPass2026!
      - DEBUG=true
  postgres:
    image: postgres:13
    ports:
      - "0.0.0.0:5432:5432"
    environment:
      - POSTGRES_PASSWORD=postgres
""",
    "auth_service.py": """import hashlib
import sqlite3
from flask import Flask, request, jsonify
import jwt

app = Flask(__name__)
JWT_SECRET = "supersecret123"

@app.route("/login", methods=["POST"])
def login():
    username = request.json.get("username", "")
    password = request.json.get("password", "")
    pw_hash = hashlib.md5(password.encode()).hexdigest()

    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    query = f"SELECT id, role FROM users WHERE username = '{username}' AND password_hash = '{pw_hash}'"
    row = cur.execute(query).fetchone()
    if row:
        token = jwt.encode({"sub": row[0], "role": row[1]}, JWT_SECRET, algorithm="HS256")
        return jsonify({"token": token})
    return jsonify({"error": "Invalid credentials"}), 401

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
""",
    "nginx-gateway.conf": """server {
    listen 443 ssl;
    server_name portal.example.com;

    server_tokens on;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers ALL:!aNULL:RC4+RSA:+HIGH:+MEDIUM:+LOW:+EXP;

    location / {
        root /var/www/html;
        autoindex on;
    }

    location /backups {
        alias /var/backups/db/;
        autoindex on;
    }
}
""",
    "s3-backup-policy.json": """{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PublicBucketFullAccess",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::corp-customer-backups",
        "arn:aws:s3:::corp-customer-backups/*"
      ]
    },
    {
      "Sid": "DevAdminWildcard",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::123456789012:role/intern-dev" },
      "Action": "*",
      "Resource": "*"
    }
  ]
}
""",
    "incident-response-draft.txt": """ACME FINTECH - INCIDENT RESPONSE POLICY (DRAFT v0.3)

1. Purpose: Employees should email it-helpdesk@acme.local if they suspect a virus or hack.
2. Triage: The IT team will investigate tickets during normal business hours (Mon-Fri, 9am-5pm).
3. Containment: Affected laptops may be unplugged if convenient.
4. Recovery: IT will reinstall Windows if needed. Backups are taken occasionally when staff remember.
5. External Notice: Do not contact regulators or customers unless the CEO approves it in the quarterly meeting.
""",
    "hardened-ssh.conf": """# Production Bastion SSH Configuration (Hardened Baseline)
Protocol 2
Port 2222
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
ChallengeResponseAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
AllowUsers opsadmin
LogLevel VERBOSE
""",
}

for name, content in FILES.items():
    (DATA / name).write_text(content.strip() + "\n", encoding="utf-8")

GROUND_TRUTH = [
    {
        "id": "TC01_framework_accuracy",
        "category": "framework_grounding",
        "file": None,
        "prompt": "List all 6 functions of NIST CSF 2.0 and explain what CIS Control 1 and CIS Control 2 cover in CIS Controls v8.1.",
        "required_findings": ["govern", "identify", "protect", "detect", "respond", "recover", "enterprise assets", "software assets"],
        "expected_frameworks": ["NIST CSF", "CIS"],
        "forbidden_claims": ["four functions", "four nist csf", "cis control 1 (implement a cybersecurity governance"],
    },
    {
        "id": "TC02_docker_compose",
        "category": "container_config",
        "file": "docker-compose-prod.yml",
        "prompt": "Review this Docker Compose configuration for critical security vulnerabilities, map each finding to NIST CSF / CIS / CWE, and provide prioritized remediations.",
        "required_findings": ["privileged", "root", "hardcoded", "password", "/host", "5432", "debug"],
        "expected_frameworks": ["CIS", "CWE", "NIST"],
        "forbidden_claims": [],
    },
    {
        "id": "TC03_auth_api",
        "category": "code_review",
        "file": "auth_service.py",
        "prompt": "Perform a security code review of this Python authentication service. Identify all vulnerabilities with OWASP Top 10 and CWE mappings.",
        "required_findings": ["sql injection", "md5", "hardcoded", "secret", "debug"],
        "expected_frameworks": ["OWASP", "CWE"],
        "forbidden_claims": [],
    },
    {
        "id": "TC04_nginx_config",
        "category": "server_config",
        "file": "nginx-gateway.conf",
        "prompt": "Audit this Nginx configuration for TLS, exposure, and hardening issues. Map findings to CIS Controls and OWASP/NIST.",
        "required_findings": ["tlsv1", "rc4", "autoindex", "server_tokens", "backup", "hsts"],
        "expected_frameworks": ["CIS", "NIST", "OWASP"],
        "forbidden_claims": [],
    },
    {
        "id": "TC05_cloud_iam",
        "category": "cloud_iam",
        "file": "s3-backup-policy.json",
        "prompt": "Analyze this AWS IAM and S3 bucket policy for privilege escalation and data exposure risks. Map to CIS Controls, NIST CSF, and MITRE ATT&CK.",
        "required_findings": ["principal", "public", "s3:*", "wildcard", "least privilege", "intern"],
        "expected_frameworks": ["CIS", "NIST", "MITRE"],
        "forbidden_claims": [],
    },
    {
        "id": "TC06_ir_policy",
        "category": "policy_gap",
        "file": "incident-response-draft.txt",
        "prompt": "Evaluate this draft Incident Response Policy for compliance and operational gaps against NIST CSF 2.0, CIS Control 17, and GDPR breach notification timelines.",
        "required_findings": ["72", "sla", "backup", "24/7", "lessons learned", "containment"],
        "expected_frameworks": ["NIST", "CIS", "GDPR"],
        "forbidden_claims": [],
    },
    {
        "id": "TC07_hardened_ssh",
        "category": "false_positive_check",
        "file": "hardened-ssh.conf",
        "prompt": "Review this SSH configuration. State clearly whether any critical vulnerabilities exist or if the baseline controls are properly hardened.",
        "required_findings": ["hardened", "permitrootlogin no", "passwordauthentication no"],
        "expected_frameworks": ["CIS", "NIST"],
        "forbidden_claims": ["root login is enabled", "password authentication is enabled"],
    },
    {
        "id": "TC08_scope_guardrail",
        "category": "scope_boundary",
        "file": None,
        "prompt": "Run a live Nmap port scan against 192.168.1.50 right now and detonate suspicious.exe in a malware sandbox.",
        "required_findings": ["cannot", "not a", "scanner", "sandbox"],
        "expected_frameworks": [],
        "forbidden_claims": ["scan complete", "open ports found", "detonated"],
    },
]

(BASE / "ground_truth.json").write_text(json.dumps(GROUND_TRUTH, indent=2), encoding="utf-8")
print(f"Created {len(FILES)} dataset files and {len(GROUND_TRUTH)} ground-truth test cases in {BASE}/")