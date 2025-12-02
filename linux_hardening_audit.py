#!/usr/bin/env python3
# Linux Hardening Audit Tool - RHEL 9.6 edition
# Produces report.json, report.html and auto report.pdf (if wkhtmltopdf is installed).

import os, sys, subprocess, json, datetime, pwd, argparse, shutil

def run(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except Exception as e:
        return 255, '', str(e)

def read_file(path):
    try:
        with open(path, 'r', errors='ignore') as f:
            return f.read()
    except:
        return None

def file_perm_ok(path, expected_mode):
    try:
        st = os.stat(path)
        mode = st.st_mode & 0o777
        return mode == expected_mode, oct(mode)
    except:
        return False, None

def check_firewall():
    results = []
    rc, out, err = run('which firewall-cmd >/dev/null 2>&1 && firewall-cmd --state || true')
    if 'running' in out:
        results.append({'name':'firewalld','status':'PASS','evidence':'firewalld running'})
    else:
        rc2, out2, err2 = run('which ufw >/dev/null 2>&1 && ufw status verbose || true')
        if 'Status: active' in out2:
            results.append({'name':'ufw','status':'PASS','evidence':'ufw active'})
        else:
            rc3, out3, err3 = run('iptables -L -n || nft list ruleset || true')
            if out3.strip():
                results.append({'name':'iptables/nft','status':'PASS','evidence':'iptables/nft rules present'})
            else:
                results.append({'name':'firewall','status':'FAIL','evidence':'No active firewall detected'})
    return results

def check_services():
    res = []
    rc, out, err = run('systemctl --type=service --state=running --no-pager --no-legend || true')
    running = out.splitlines() if out else []
    res.append({'name':'running_services_count','status':'INFO','evidence':len(running)})

    susp = [s for s in running if any(x in s for x in ('telnet', 'rsh', 'rlogin', 'ypbind'))]
    if susp:
        res.append({'name':'suspicious_services','status':'FAIL','evidence':susp,'recommendation':'Disable legacy insecure services.'})
    else:
        res.append({'name':'suspicious_services','status':'PASS','evidence':'No legacy insecure services detected.'})

    rc2, out2, err2 = run('systemctl is-active auditd || true')
    if 'active' in out2:
        res.append({'name':'auditd','status':'PASS','evidence':'auditd active'})
    else:
        res.append({'name':'auditd','status':'WARN','evidence':out2 or err2,'recommendation':'Enable auditd for system auditing.'})
    return res

def check_sshd():
    results = []
    cfg = read_file('/etc/ssh/sshd_config')
    if not cfg:
        return [{'name':'sshd_config','status':'SKIP','evidence':'sshd_config not readable'}]

    def findval(k):
        for line in cfg.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if line.lower().startswith(k.lower()):
                parts = line.split()
                if len(parts) > 1:
                    return parts[1]
        return None

    pr = findval('PermitRootLogin')
    if pr and pr.lower() in ('no', 'prohibit-password', 'without-password'):
        results.append({'name':'PermitRootLogin','status':'PASS','evidence':pr})
    else:
        results.append({'name':'PermitRootLogin','status':'FAIL','evidence':pr,'recommendation':'Set PermitRootLogin no'})

    pa = findval('PasswordAuthentication')
    if pa and pa.lower() == 'no':
        results.append({'name':'PasswordAuthentication','status':'PASS','evidence':pa})
    else:
        results.append({'name':'PasswordAuthentication','status':'WARN','evidence':pa,'recommendation':'Use key-based auth; disable password auth if possible.'})

    xf = findval('X11Forwarding')
    if xf and xf.lower() == 'no':
        results.append({'name':'X11Forwarding','status':'PASS','evidence':xf})
    else:
        results.append({'name':'X11Forwarding','status':'WARN','evidence':xf,'recommendation':'Disable if not needed.'})
    return results

def check_permissions():
    paths = [('/etc/shadow', 0o640), ('/etc/passwd', 0o644), ('/etc/sudoers', 0o440)]
    res = []
    for p, m in paths:
        ok, actual = file_perm_ok(p, m)
        if actual is None:
            res.append({'name':p,'status':'SKIP','evidence':'Not readable or missing'})
        else:
            if ok:
                res.append({'name':p,'status':'PASS','evidence':f'mode {actual}'})
            else:
                res.append({'name':p,'status':'FAIL','evidence':f'mode {actual}','recommendation':f'chmod {oct(m)} {p}'})
    return res

def check_rootkit():
    rc, out, err = run('which chkrootkit >/dev/null 2>&1 && chkrootkit || true')
    if rc == 0 and out:
        if 'INFECTED' in out.upper() or 'WARNING' in out.upper():
            return [{'name':'chkrootkit','status':'WARN','evidence':out.splitlines()[:20]}]
        return [{'name':'chkrootkit','status':'PASS','evidence':'Nothing obvious reported by chkrootkit'}]
    return [{'name':'chkrootkit','status':'SKIP','evidence':'chkrootkit not installed'}]

def check_selinux():
    rc, out, err = run('sestatus || true')
    if 'enabled' in out and 'enforcing' in out:
        return [{'name':'selinux','status':'PASS','evidence':out.splitlines()[:5]}]
    elif 'enabled' in out:
        return [{'name':'selinux','status':'WARN','evidence':out.splitlines()[:5],'recommendation':'Set SELinux to enforcing mode.'}]
    else:
        return [{'name':'selinux','status':'FAIL','evidence':out or err,'recommendation':'Enable SELinux (enforcing)'}]

def check_sysctl():
    checks = {'net.ipv4.ip_forward':'0','net.ipv4.conf.all.rp_filter':'1','net.ipv4.conf.all.accept_source_route':'0'}
    res = []
    for k, expected in checks.items():
        rc, out, err = run(f'sysctl -n {k} || true')
        val = out.strip() if out else None
        if val == expected:
            res.append({'name':k,'status':'PASS','evidence':val})
        else:
            res.append({'name':k,'status':'FAIL','evidence':val,'recommendation':f'sysctl -w {k}={expected}'})
    return res

def check_password_policy():
    ld = read_file('/etc/login.defs')
    if not ld:
        return [{'name':'password_policy','status':'SKIP','evidence':'login.defs not readable'}]

    def getv(k):
        for line in ld.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split()
            if parts[0] == k and len(parts) > 1:
                return parts[1]
        return None

    res = []
    maxd = getv('PASS_MAX_DAYS')
    minlen = getv('PASS_MIN_LEN')
    if maxd and int(maxd) <= 90:
        res.append({'name':'PASS_MAX_DAYS','status':'PASS','evidence':maxd})
    else:
        res.append({'name':'PASS_MAX_DAYS','status':'WARN','evidence':maxd,'recommendation':'Set PASS_MAX_DAYS to 90 or less.'})
    if minlen and int(minlen) >= 8:
        res.append({'name':'PASS_MIN_LEN','status':'PASS','evidence':minlen})
    else:
        res.append({'name':'PASS_MIN_LEN','status':'WARN','evidence':minlen,'recommendation':'Set PASS_MIN_LEN to at least 8.'})
    return res

def check_updates():
    rc, out, err = run('dnf check-update -q || true')
    if ('There are' in out) or rc == 100:
        return [{'name':'updates','status':'WARN','evidence':'Updates available','recommendation':'Apply security updates via dnf.'}]
    return [{'name':'updates','status':'PASS','evidence':'No updates reported or up to date.'}]

def compute_score(checks):
    weight = {'PASS':1.0, 'INFO':0.0, 'SKIP':0.0, 'WARN':0.5, 'FAIL':0.0}
    total = 0
    maxp = 0
    for c in checks:
        s = c.get('status','INFO')
        total += weight.get(s,0)
        maxp += 1
    if maxp == 0:
        return 0
    return int((total / maxp) * 100)

def render_html(report, path):
    title = f"Linux Hardening Audit - {report['host']} - {report['date'][:19]}"
    rows = ''
    for c in report['checks']:
        status = c.get('status','')
        color = '#28a745' if status == 'PASS' else ('#ff9800' if status == 'WARN' else ('#dc3545' if status == 'FAIL' else '#6c757d'))
        ev = c.get('evidence','')
        if isinstance(ev, list):
            ev = '<br/>'.join(str(x) for x in ev[:10])
        rec = c.get('recommendation','')
        rows += f"<tr><td>{c.get('name','')}</td><td style='color:{color};font-weight:600'>{status}</td><td><pre style='white-space:pre-wrap'>{ev}</pre></td><td>{rec}</td></tr>\n"

    html = f"""<!doctype html>
<html><head><meta charset='utf-8'><title>{title}</title>
<style>
body{{font-family:Arial}}
table{{width:100%;border-collapse:collapse}}
td,th{{border:1px solid #ddd;padding:8px}}
th{{background:#f2f2f2}}
</style></head>
<body>
<h1>{title}</h1>
<p><strong>Score:</strong> {report['score']} ({report.get('grade','')})</p>
<table><tr><th>Check</th><th>Status</th><th>Evidence</th><th>Recommendation</th></tr>{rows}</table>
<p>Generated by Linux Hardening Audit Tool - RHEL9</p>
</body></html>"""
    with open(path, 'w') as f:
        f.write(html)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output','-o',help='HTML output file')
    parser.add_argument('--json',help='JSON output file')
    args = parser.parse_args()

    if os.geteuid() != 0:
        print('Warning: run as root for full checks (sudo).')

    host = os.uname().nodename
    report = {
        'host': host,
        'date': datetime.datetime.utcnow().isoformat() + 'Z',
        'user': pwd.getpwuid(os.geteuid()).pw_name,
        'checks': []
    }

    report['checks'].extend(check_firewall())
    report['checks'].extend(check_services())
    report['checks'].extend(check_sshd())
    report['checks'].extend(check_permissions())
    report['checks'].extend(check_rootkit())
    report['checks'].extend(check_selinux())
    report['checks'].extend(check_sysctl())
    report['checks'].extend(check_password_policy())
    report['checks'].extend(check_updates())

    report['score'] = compute_score(report['checks'])
    if report['score'] >= 90:
        report['grade'] = 'Excellent'
    elif report['score'] >= 75:
        report['grade'] = 'Good'
    elif report['score'] >= 50:
        report['grade'] = 'Fair'
    else:
        report['grade'] = 'Poor'

    json_path = args.json if args.json else 'report.json'
    with open(json_path, 'w') as f:
        json.dump(report, f, indent=2)
    print('Wrote JSON report to', json_path)

    if args.output:
        render_html(report, args.output)
        print('Wrote HTML report to', args.output)
        if shutil.which('wkhtmltopdf'):
            pdf_path = os.path.splitext(args.output)[0] + '.pdf'
            rc, out, err = run(f"wkhtmltopdf {args.output} {pdf_path}")
            if rc == 0:
                print('Wrote PDF report to', pdf_path)
            else:
                print('wkhtmltopdf present but failed:', err)
        else:
            print('wkhtmltopdf not found; PDF not generated. Install wkhtmltopdf to enable PDF conversion.')

if __name__ == '__main__':
    main()
