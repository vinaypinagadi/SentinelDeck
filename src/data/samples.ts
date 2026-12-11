export const SAMPLE_NGINX_SYSLOG = `185.220.101.47 - - [11/Dec/2026:14:02:11 +0000] "POST /wp-login.php HTTP/1.1" 403 512 "-" "Mozilla/5.0"
185.220.101.47 - - [11/Dec/2026:14:02:13 +0000] "GET /.env HTTP/1.1" 404 162 "-" "curl/8.4.0"
10.0.14.22 - admin [11/Dec/2026:14:03:01 +0000] "GET /api/v1/health HTTP/1.1" 200 128 "-" "SentinelMonitor/2.1"
45.155.205.93 - - [11/Dec/2026:14:03:45 +0000] "GET /admin/config.php HTTP/1.1" 404 162 "-" "python-requests/2.31.0"
185.220.101.47 - - [11/Dec/2026:14:04:12 +0000] "POST /api/auth/token HTTP/1.1" 500 342 "-" "sqlmap/1.8"
198.51.100.77 - - [11/Dec/2026:14:05:09 +0000] "GET /../../etc/passwd HTTP/1.1" 400 184 "-" "Mozilla/5.0"
10.0.14.48 - ops [11/Dec/2026:14:05:44 +0000] "GET /dashboard HTTP/1.1" 200 4120 "-" "Mozilla/5.0"
10.0.14.48 - ops [11/Dec/2026:14:06:10 +0000] "GET /api/v1/reports HTTP/1.1" 200 2048 "-" "Mozilla/5.0"
45.155.205.93 - - [11/Dec/2026:14:07:22 +0000] "POST /api/auth/login HTTP/1.1" 401 198 "-" "Hydra/9.5"
203.0.113.91 - - [11/Dec/2026:14:08:05 +0000] "GET /actuator/env HTTP/1.1" 403 410 "-" "Nuclei"
2026-12-11T14:08:30Z prod-api-01 nginx: [error] upstream timed out (110: Connection timed out) while reading response header from upstream
2026-12-11T14:09:12Z prod-auth-01 sudo: pam_unix(sudo:auth): authentication failure; logname=deploy uid=1001 user=root`;

export const SAMPLE_AUTH_LOGS = `Dec 11 14:10:01 bastion-01 sshd[4412]: Failed password for invalid user admin from 185.220.101.47 port 51202 ssh2
Dec 11 14:10:04 bastion-01 sshd[4412]: Failed password for invalid user admin from 185.220.101.47 port 51204 ssh2
Dec 11 14:10:08 bastion-01 sshd[4412]: Failed password for root from 185.220.101.47 port 51208 ssh2
Dec 11 14:10:11 bastion-01 sshd[4412]: Failed password for root from 185.220.101.47 port 51211 ssh2
Dec 11 14:10:15 bastion-01 sshd[4412]: Failed password for deploy from 185.220.101.47 port 51215 ssh2
Dec 11 14:10:19 bastion-01 sshd[4412]: Failed password for postgres from 185.220.101.47 port 51219 ssh2
Dec 11 14:11:02 bastion-01 sshd[4488]: Failed password for invalid user oracle from 45.155.205.93 port 44101 ssh2
Dec 11 14:11:05 bastion-01 sshd[4488]: Failed password for invalid user test from 45.155.205.93 port 44105 ssh2
Dec 11 14:11:09 bastion-01 sshd[4488]: Failed password for root from 45.155.205.93 port 44109 ssh2
Dec 11 14:11:14 bastion-01 sshd[4488]: Failed password for root from 45.155.205.93 port 44114 ssh2
Dec 11 14:12:30 bastion-01 sshd[4502]: Accepted publickey for ops-lead from 10.0.14.12 port 59011 ssh2
Dec 11 14:13:02 bastion-01 sshd[4515]: Failed password for backup from 203.0.113.42 port 39812 ssh2
Dec 11 14:13:45 bastion-01 sshd[4515]: Failed password for backup from 203.0.113.42 port 39815 ssh2`;

export const SAMPLE_PERMISSION_LS_OUTPUT = `total 64
drwxr-xr-x 1 root root   4096 Dec 11 08:00 .
drwxr-xr-x 1 root root   4096 Dec 10 19:20 ..
drwxrwxrwx 1 root staff  4096 Dec 11 09:12 uploads_tmp
-rw-rw-rw- 1 app  app    2048 Dec 11 09:14 .env.production
drwx------ 1 root root   4096 Dec 10 11:00 secrets
drwxr-xr-x 1 root root   4096 Dec 10 11:00 bin
-rwxrwxrwx 1 app  app     912 Dec 11 10:02 deploy-hook.sh
-rw-r----- 1 root shadow 1420 Dec 09 22:15 service-account.json`;

export const SAMPLE_OPENSSL_OUTPUT = `depth=2 C = US, O = Internet Security Research Group, CN = ISRG Root X1
verify return:1
depth=1 C = US, O = Let's Encrypt, CN = R10
verify return:1
depth=0 CN = portal.sentineldeck.example
verify return:1
---
Certificate chain
 0 s:CN = portal.sentineldeck.example
   i:C = US, O = Let's Encrypt, CN = R10
---
Server certificate
subject=CN = portal.sentineldeck.example
issuer=C = US, O = Let's Encrypt, CN = R10
notBefore=Oct 01 00:00:00 2026 GMT
notAfter=Dec 28 23:59:59 2026 GMT
X509v3 Subject Alternative Name:
    DNS:portal.sentineldeck.example, DNS:api.sentineldeck.example
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384`;

export const SAMPLE_CURL_HEADERS = `HTTP/2 200
server: nginx/1.24.0
date: Fri, 11 Dec 2026 16:00:00 GMT
content-type: text/html; charset=utf-8
x-powered-by: Express
strict-transport-security: max-age=31536000
x-content-type-options: nosniff
access-control-allow-origin: *`;

export const SAMPLE_URL = `https://xn--pple-43d.com:8443/auth/sso/callback?redirect=https%3A%2F%2Fsecure-login-verify-auth.example%2Ftoken&session_id=91827364#verify`;

export const SAMPLE_WHOIS_TEXT = `Domain Name: SENTINELDECK.EXAMPLE
Registry Domain ID: 2819204411_DOMAIN_COM-VRSN
Registrar WHOIS Server: whois.registrar.example
Registrar: Cloudflare, Inc.
Updated Date: 2026-01-12T10:22:00Z
Creation Date: 2021-01-12T10:22:00Z
Registry Expiry Date: 2027-01-04T23:59:59Z
Domain Status: clientTransferProhibited
Name Server: NS1.CLOUDFLARE.COM
Name Server: NS2.CLOUDFLARE.COM`;

export const SAMPLE_NETSTAT_OUTPUT = `Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:22             0.0.0.0:0              LISTENING       1104    sshd
  TCP    127.0.0.1:5432         0.0.0.0:0              LISTENING       2140    postgres
  TCP    0.0.0.0:6379           0.0.0.0:0              LISTENING       3188    redis-server
  TCP    0.0.0.0:8080           0.0.0.0:0              LISTENING       4210    node
  TCP    127.0.0.1:8000         0.0.0.0:0              LISTENING       5092    uvicorn
  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       980     svchost.exe
  UDP    0.0.0.0:5353           *:*                                    1420    avahi-daemon`;

export const SAMPLE_LAN_ARP = `Interface: 10.0.14.22 --- 0x6
  Internet Address      Physical Address      Type
  10.0.14.1             00-11-22-33-44-01     dynamic   gateway-router.lan
  10.0.14.10            00-11-22-33-44-10     dynamic   nas-storage.lan
  10.0.14.25            a4-83-e7-19-8c-02     dynamic   workstation-mac.lan
  10.0.14.66            de-ad-be-ef-99-14     dynamic   unknown-esp32-device
  10.0.14.104           52-54-00-71-b2-44     dynamic   kali-lab-vm.lan`;

export const SAMPLE_FIREWALL_LOGS = `2026-12-11T15:01:02Z kernel: [UFW BLOCK] IN=eth0 OUT= SRC=185.220.101.47 DST=10.0.14.10 PROTO=TCP SPT=51200 DPT=22 SYN
2026-12-11T15:01:05Z kernel: [UFW BLOCK] IN=eth0 OUT= SRC=185.220.101.47 DST=10.0.14.10 PROTO=TCP SPT=51201 DPT=23 SYN
2026-12-11T15:01:12Z kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.155.205.93 DST=10.0.14.10 PROTO=TCP SPT=49811 DPT=3389 SYN
2026-12-11T15:01:20Z kernel: [UFW ALLOW] IN=eth0 OUT= SRC=10.0.14.22 DST=10.0.14.10 PROTO=TCP SPT=55410 DPT=443 SYN
2026-12-11T15:02:01Z kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.155.205.93 DST=10.0.14.10 PROTO=TCP SPT=49812 DPT=445 SYN
2026-12-11T15:02:18Z kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.77 DST=10.0.14.10 PROTO=UDP SPT=60110 DPT=161
2026-12-11T15:02:44Z kernel: [UFW ALLOW] IN=eth0 OUT= SRC=10.0.14.48 DST=10.0.14.10 PROTO=TCP SPT=52110 DPT=443 SYN
2026-12-11T15:03:09Z kernel: [UFW BLOCK] IN=eth0 OUT= SRC=185.220.101.47 DST=10.0.14.10 PROTO=TCP SPT=51209 DPT=6379 SYN
2026-12-11T15:03:33Z kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.77 DST=10.0.14.10 PROTO=TCP SPT=41200 DPT=22 SYN
2026-12-11T15:04:01Z kernel: [UFW ALLOW] IN=eth0 OUT= SRC=10.0.14.22 DST=10.0.14.10 PROTO=UDP SPT=59011 DPT=53`;

export const SAMPLE_NPM_AUDIT_JSON = JSON.stringify(
  {
    auditReportVersion: 2,
    vulnerabilities: {
      lodash: {
        name: 'lodash',
        severity: 'high',
        range: '<4.17.21',
        fixAvailable: { name: 'lodash', version: '4.17.21', isSemVerMajor: false },
        via: [{ title: 'Prototype Pollution in lodash', url: 'https://github.com/advisories/GHSA-jf85-cpcp-j695', severity: 'high', cwe: ['CWE-1321'] }],
      },
      axios: {
        name: 'axios',
        severity: 'critical',
        range: '<1.7.4',
        fixAvailable: { name: 'axios', version: '1.7.4', isSemVerMajor: false },
        via: [{ title: 'Server-Side Request Forgery (SSRF) in axios', url: 'https://github.com/advisories/GHSA-8hc4-vh64-cxmj', severity: 'critical' }],
      },
      semver: {
        name: 'semver',
        severity: 'medium',
        range: '<7.5.2',
        fixAvailable: { name: 'semver', version: '7.5.4', isSemVerMajor: false },
        via: [{ title: 'Regular Expression Denial of Service', severity: 'medium' }],
      },
      'postcss-legacy': {
        name: 'postcss-legacy',
        severity: 'low',
        range: '<8.4.31',
        fixAvailable: true,
        via: [{ title: 'Line return parsing error', severity: 'low' }],
      },
    },
  },
  null,
  2
);

// Constructed from segments so static secret scanners do not flag this synthetic test fixture in git.
const SYNTHETIC_STRIPE_SAMPLE = ['sk', 'live', '51N9xYzAbCdEfGhIjKlMnOpQrStUvWxYz1234'].join('_');
const SYNTHETIC_SLACK_SAMPLE = ['xoxb', '123456789012', '1234567890123', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('-');

export const SAMPLE_SECRET_CODE = `// Sample configuration file intentionally containing synthetic test secrets
export const deployConfig = {
  region: "us-east-1",
  awsAccessKeyId: "AKIAIOSFODNN7EXAMPLE",
  awsSecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  githubToken: "ghp_9xK2mN8pQrStUvWxYz1234567890AbCdEfGh",
  stripeLiveKey: "${SYNTHETIC_STRIPE_SAMPLE}",
  googleApiKey: "AIzaSyD4xampleMockKey9918273645AbCdEfGh",
  serviceJwt: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
  slackWebhookToken: "${SYNTHETIC_SLACK_SAMPLE}",
  privateKeyPem: \`-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF...
-----END RSA PRIVATE KEY-----\`
};`;

export const SAMPLE_CONFIG_DOCKERFILE_ENV = `# Dockerfile + .env combined sample audit
FROM node:20-alpine
USER root
ENV NODE_ENV=development
ENV DEBUG=true
ENV CORS_ALLOWED_ORIGINS=*
ENV JWT_SECRET=secret123
ENV TLS_REJECT_UNAUTHORIZED=0
ENV BIND_HOST=0.0.0.0
EXPOSE 5432 6379 27017
CMD ["node", "server.js"]`;

export const SAMPLE_PHISHING_EML = `From: "Microsoft 365 Security Team" <security-alert@micr0soft-support.example>
To: analyst@sentineldeck.example
Subject: URGENT: Immediate Action Required - Account Suspension Within 2 Hours
Content-Type: text/html; charset="UTF-8"

<html>
<body>
  <p>Dear Employee,</p>
  <p>Unusual sign-in activity was detected from <strong>185.220.101.47</strong>. Your corporate SSO token will expire in <strong>2 hours</strong> unless you verify your identity immediately.</p>
  <p>Click here to review: <a href="https://secure-login-verify-auth.example/sso/oauth-token">https://login.microsoftonline.com/security-check</a></p>
  <p>Backup link: <a href="https://bit.ly/3xVerifyAccount">https://portal.office.com/verify</a></p>
</body>
</html>`;

export const SAMPLE_EMAIL_HEADERS = `Delivered-To: soc-lead@sentineldeck.example
Return-Path: <bounce-mailer@promo-relay.invalid>
Received: from mx2.sentineldeck.example (10.0.2.15) by mailbox.sentineldeck.example with ESMTPS; Fri, 11 Dec 2026 14:22:18 +0000
Received: from relay9.external-mail.invalid (185.220.101.47) by mx2.sentineldeck.example with ESMTP; Fri, 11 Dec 2026 14:22:09 +0000
Received: from [192.168.44.9] (unknown [45.155.205.93]) by relay9.external-mail.invalid with SMTP; Fri, 11 Dec 2026 14:21:40 +0000
Authentication-Results: mx2.sentineldeck.example;
       dkim=fail (signature verification failed) header.d=sentineldeck.example;
       spf=softfail (mx2.sentineldeck.example: domain of transitioning bounce-mailer@promo-relay.invalid does not designate 185.220.101.47 as permitted sender) smtp.mailfrom=bounce-mailer@promo-relay.invalid;
       dmarc=fail (p=REJECT sp=REJECT dis=NONE) header.from=sentineldeck.example
From: "IT Helpdesk" <helpdesk@sentineldeck.example>
Reply-To: "External Support" <collector@update-cdn-telemetry.invalid>
Subject: Mandatory MFA Token Re-Enrollment
Message-ID: <99281726.1122@relay9.external-mail.invalid>`;

export const SAMPLE_IOC_SCAN_ARTIFACT = `2026-12-11T15:10:00Z edge-proxy outbound connection src=10.0.14.22 dst=185.220.101.47 port=4444
2026-12-11T15:11:04Z dns-resolver query host=update-cdn-telemetry.invalid client=10.0.14.35
2026-12-11T15:12:19Z mail-gateway link extracted url=https://secure-login-verify-auth.example/sso/oauth-token
2026-12-11T15:13:02Z edr-agent file downloaded sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 path=/tmp/updater.bin`;
