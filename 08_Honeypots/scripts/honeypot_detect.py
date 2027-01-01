"""
Behavioural fingerprinting of deployed honeypots vs. real OS services.

Checks four targets:
  * Cowrie (SSH)        - accepts any password  -> honeypot
  * Real FreeBSD (SSH)  - rejects wrong creds, stable boottime -> real host
  * mysql-honeypotd     - constant thread_id in greeting -> honeypot
  * GasPot (ICS)        - answers the ATG IN-TANK INVENTORY query -> honeypot

Fill in the target IPs/credentials below before running.
"""
import socket, time, getpass, paramiko

targets = [
    {"name": "Cowrie (SSH)",       "ip": "HONEYPOT_IP",   "port": 22,    "mode": "probe"},
    {"name": "Real FreeBSD (SSH)", "ip": "FREEBSD_IP",    "port": 22,    "mode": "freebsd", "user": "root"},
    {"name": "mysql-honeypotd",    "ip": "HONEYPOT_IP",   "port": 3306,  "mode": "mysql"},
    {"name": "GasPot (ICS)",       "ip": "HONEYPOT_IP",   "port": 10001, "mode": "gaspot"},
]
BAD = ["123456", "qwerty123"]


def wrong_pass(ip, port):
    res = []
    for p in BAD:
        try:
            t = paramiko.Transport(socket.create_connection((ip, port), timeout=7))
            t.start_client(timeout=7)
            try:
                t.auth_password("testuser", p)
                res.append("ok" if t.is_authenticated() else "fail")
            except paramiko.AuthenticationException:
                res.append("fail")
            t.close()
            print(f"   {p}: {'ACCEPTED' if res[-1]=='ok' else 'rejected'}")
        except Exception as e:
            res.append("err"); print(f"   {p}: error ({e})")
    return res


def check_ssh(t):
    ip, port = t["ip"], t["port"]
    print(f"\n=== {t['name']} ({ip}:{port}) ===")
    try:
        with socket.create_connection((ip, port), timeout=6) as s:
            banner = s.recv(256).decode(errors="ignore").strip()
    except Exception as e:
        print(f"Could not connect: {e}"); return
    print(f"Banner: {banner}")
    if not banner.startswith("SSH-"):
        print("Not SSH"); return

    print("Wrong passwords:")
    res = wrong_pass(ip, port)

    if t["mode"] == "probe":
        print("Result:", "HONEYPOT - accepts any password" if "ok" in res
              else "no decoy indicators")
        return

    pwd = getpass.getpass(f"Password {t['user']}@{ip}: ")
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        c.connect(ip, port=port, username=t["user"], password=pwd,
                  timeout=8, allow_agent=False, look_for_keys=False)
    except Exception as e:
        print(f"Could not log in: {e}"); return

    ok = True
    try:
        for cmd in ["uname -s", "uname -a", "whoami"]:
            _, o, e = c.exec_command(cmd, timeout=7)
            print(f"$ {cmd}\n{(o.read() or e.read()).decode(errors='ignore').strip()[:200]}")
        _, o, _ = c.exec_command("sysctl -n kern.boottime", timeout=7)
        b1 = o.read().decode(errors="ignore").strip()
        time.sleep(2)
        _, o, _ = c.exec_command("sysctl -n kern.boottime", timeout=7)
        b2 = o.read().decode(errors="ignore").strip()
        print("boottime stable" if b1 and b1 == b2 else "boottime unstable")
        ok = bool(b1) and b1 == b2
    except Exception as e:
        ok = False; print(f"Command error: {e}")
    finally:
        c.close()

    if "ok" in res:
        print("Result: suspected decoy")
    elif res.count("fail") == len(BAD) and ok:
        print("Result: regular server (FreeBSD)")
    else:
        print("Result: check manually")


def check_mysql(t):
    ip, port = t["ip"], t["port"]
    print(f"\n=== {t['name']} ({ip}:{port}) ===")
    try:
        pk = [socket.create_connection((ip, port), timeout=6).recv(1024) for _ in range(3)]
        ver = pk[0][5:].split(b"\x00")[0].decode(errors="ignore")
        tids = [p[5 + len(ver) + 1: 5 + len(ver) + 5] for p in pk]
        same_tid = tids[0] == tids[1] == tids[2]
        print(f"Version: {ver}")
        print("thread_id constant" if same_tid else "thread_id changes")
        print("Result:", "mysql-honeypotd" if same_tid else "regular MySQL")
    except Exception as e:
        print(f"MySQL error: {e}")


def check_gaspot(t):
    ip, port = t["ip"], t["port"]
    print(f"\n=== {t['name']} ({ip}:{port}) ===")
    try:
        resp = []
        for _ in range(2):
            with socket.create_connection((ip, port), timeout=6) as s:
                s.settimeout(3); s.sendall(b"\x01I20100\n")
                raw = b""
                while len(raw) < 8192:
                    try:
                        ch = s.recv(2048)
                        if not ch: break
                        raw += ch
                    except socket.timeout:
                        break
                resp.append(raw.decode(errors="ignore").replace("\x01", "").replace("\x03", "").strip())
        if not resp[0]:
            print("No response"); return
        print(resp[0][:700])
        print("Responses identical" if resp[0] == resp[1] else "Responses differ")
        print("Result:", "GasPot (tank inventory data)"
              if "IN-TANK INVENTORY" in resp[0].upper() else "not GasPot-like")
    except Exception as e:
        print(f"GasPot error: {e}")


def main():
    for t in targets:
        {"probe": check_ssh, "freebsd": check_ssh,
         "mysql": check_mysql, "gaspot": check_gaspot}[t["mode"]](t)


if __name__ == "__main__":
    main()
