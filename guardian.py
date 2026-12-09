
#!/usr/bin/env python3

import csv

import os

import subprocess

import time

from concurrent.futures import ThreadPoolExecutor

from datetime import datetime

import yaml

from netmiko import ConnectHandler



PLAYBOOK = "deploy_golden.yaml"

INVENTORY_FILE = "inventory.yaml"

POLICY_FILE = "desired_state.yaml"





def load_policy():

    with open(POLICY_FILE, "r") as f:

        return yaml.safe_load(f)





def load_devices(inv_file):

    with open(inv_file, "r") as f:

        inv = yaml.safe_load(f)

    common = inv.get("all", {}).get("vars", {})

    devices = []

    for role, group in inv.get("all", {}).get("children", {}).items():

        for name, host_vars in group.get("hosts", {}).items():

            devices.append({

                "name": name,

                "role": "router" if role == "routers" else "switch",

                "netmiko": {

                    "device_type": "cisco_ios",

                    "host": host_vars["ansible_host"],

                    "username": host_vars.get("ansible_user", common.get("ansible_user")),

                    "password": host_vars.get("ansible_password", common.get("ansible_password")),

                    "timeout": 10,

                }

            })

    return devices





def check_hostname(conn, dev_name, xyz):

    expected = f"{dev_name}-{xyz}"

    actual = conn.find_prompt().strip().rstrip("#>")

    status = "COMPLIANT" if actual == expected else "DRIFT"

    return ("GS-01", "hostname", expected, actual, status)





def check_syslog(conn, syslog_ip):

    expected = f"logging host {syslog_ip}"

    out = conn.send_command("show running-config | include logging host")

    if expected in out:

        return ("GS-02", "syslog", expected, expected, "COMPLIANT")

    actual = out.strip() if out.strip() else "missing"

    return ("GS-02", "syslog", expected, actual, "DRIFT")





def check_loopback(conn, lb_cfg):

    lb_name = lb_cfg["name"]

    expected = f"up + {lb_cfg['ip']} + {lb_cfg['description']}"

    out_ip = conn.send_command(f"show ip interface brief {lb_name}")

    out_run = conn.send_command(f"show running-config interface {lb_name}")



    if "Invalid" in out_ip or lb_name not in out_ip:

        return ("GS-03", lb_name, expected, "missing", "DRIFT")



    line = [l for l in out_ip.splitlines() if lb_name in l][0]

    parts = line.split()

    ip_ok = (len(parts) >= 2 and parts[1] == lb_cfg["ip"])

    up_ok = ("administratively down" not in line.lower() and "up" in line.lower())

    desc_line = [l.strip() for l in out_run.splitlines() if l.strip().startswith("description ")]

    actual_desc = desc_line[0].replace("description ", "", 1) if desc_line else "no description"

    desc_ok = (actual_desc == lb_cfg["description"])



    if ip_ok and up_ok and desc_ok:

        return ("GS-03", lb_name, expected, "OK", "COMPLIANT")



    reasons = []

    if not up_ok:

        reasons.append("shutdown")

    if not ip_ok:

        reasons.append(f"ip={parts[1] if len(parts) >= 2 else 'unset'}")

    if not desc_ok:

        reasons.append(f"desc={actual_desc}")

    return ("GS-03", lb_name, expected, ", ".join(reasons), "DRIFT")





def check_vlan(conn, vlan_cfg):

    vid = str(vlan_cfg["id"])

    vname = vlan_cfg["name"]

    out = conn.send_command(f"show vlan id {vid}")

    if "not found" in out.lower() or vid not in out:

        return ("GS-04", f"VLAN {vid}", vname, "missing", "DRIFT")

    for line in out.splitlines():

        parts = line.split()

        if parts and parts[0] == vid:

            actual_name = parts[1] if len(parts) >= 2 else "unknown"

            if actual_name == vname:

                return ("GS-04", f"VLAN {vid}", vname, actual_name, "COMPLIANT")

            return ("GS-04", f"VLAN {vid}", vname, f"renamed to {actual_name}", "DRIFT")

    return ("GS-04", f"VLAN {vid}", vname, "missing", "DRIFT")





def poll_device(dev, policy):

    xyz = str(policy["npm_xyz"])

    syslog_ip = policy["syslog_server"]

    try:

        with ConnectHandler(**dev["netmiko"]) as conn:

            checks = [

                check_hostname(conn, dev["name"], xyz),

                check_syslog(conn, syslog_ip),

            ]

            if dev["role"] == "router":

                checks.append(check_loopback(conn, policy["router_policy"]["loopback"]))

            else:

                checks.append(check_vlan(conn, policy["switch_policy"]["critical_vlan"]))

            return dev["name"], checks, None

    except Exception as e:

        return dev["name"], [], str(e)





def poll_all(devices, policy, max_workers=7):

    with ThreadPoolExecutor(max_workers=max_workers) as pool:

        return list(pool.map(lambda d: poll_device(d, policy), devices))





def run_ansible(hosts):

    limit_str = ",".join(sorted(set(hosts)))

    cmd = ["ansible-playbook", "-i", INVENTORY_FILE, PLAYBOOK, "--limit", limit_str]

    try:

        p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

        recap = p.stdout.split("PLAY RECAP")[-1].strip() if "PLAY RECAP" in p.stdout else p.stderr.strip()

        return p.returncode, recap, limit_str

    except Exception as e:

        return 1, str(e), limit_str





def append_report(report_file, text):

    with open(report_file, "a") as f:

        f.write(text + "\n")





def main():

    policy = load_policy()

    devices = load_devices(INVENTORY_FILE)

    xyz = str(policy["npm_xyz"])

    interval = int(policy["guardian"]["poll_interval"])

    max_attempts = int(policy["guardian"]["max_heal_attempts"])



    csv_file = f"monitoring_log_{xyz}.csv"

    report_file = f"incident_report_{xyz}.md"



    if not os.path.exists(csv_file):

        with open(csv_file, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow(["timestamp", "cycle", "device", "code", "item", "expected", "actual", "status", "action"])



    dev_names = ", ".join([d["name"] for d in devices])

    print(f"[GUARDIAN-{xyz}] monitoring {dev_names} every {interval}s")



    cycle = 0

    incident = None

    incident_counter = 0

    prev_drifted_keys = set()



    while True:

        cycle += 1

        now_dt = datetime.now()

        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")

        print(f"\n[{now_str}] === cycle {cycle} ===")



        t0 = time.time()

        results = poll_all(devices, policy, max_workers=7)

        elapsed = time.time() - t0



        drifted_devices = []

        drifted_rows = []

        unreachable_devices = []

        all_rows = []



        for dev_name, checks, err in results:

            if err:

                unreachable_devices.append(dev_name)

                print(f"[UNREACHABLE] {dev_name}: {err}")

                all_rows.append([now_str, cycle, dev_name, "CONN", "ssh", "reachable", "UNREACHABLE", "UNREACHABLE", "NONE"])

                continue



            for code, item, expected, actual, status in checks:

                if status == "COMPLIANT":

                    print(f"[OK] {dev_name} {code} {item}")

                else:

                    print(f"[DRIFT] {dev_name} {code} {item}: expected {expected}, actual {actual}")

                    drifted_devices.append(dev_name)

                    drifted_rows.append((dev_name, code, item, expected, actual))

                all_rows.append([now_str, cycle, dev_name, code, item, expected, actual, status, "NONE"])



        print(f"polled {len(devices)} devices in {elapsed:.1f}s")



        cycle_action = "NONE"

        current_drifted_keys = {(r[0], r[1]) for r in drifted_rows}



        if drifted_rows:

            if incident is None:

                incident_counter += 1

                incident = {

                    "id": incident_counter,

                    "start_dt": now_dt,

                    "attempts": 0,

                    "escalated": False,

                }

                table_lines = [

                    f"\n## Incident #{incident['id']} detected {now_str}",

                    "| Device | Code | Item | Expected | Actual |",

                    "| --- | --- | --- | --- | --- |",

                ]

                for d_name, code, item, exp, act in drifted_rows:

                    table_lines.append(f"| {d_name} | {code} | {item} | {exp} | {act} |")

                append_report(report_file, "\n".join(table_lines))



            if incident["attempts"] < max_attempts:

                incident["attempts"] += 1

                targets = sorted(set(drifted_devices))

                print(f"[AUTO-HEAL] attempt {incident['attempts']}/{max_attempts}: {PLAYBOOK} --limit {','.join(targets)}")

                rc, recap, limit_str = run_ansible(targets)

                print(f"PLAY RECAP\n{recap}")

                cycle_action = "TRIGGER_ANSIBLE"

                append_report(

                    report_file,

                    f"\n### Remediation attempt {incident['attempts']}\n"

                    f"`--limit {limit_str}` exit {rc}\n```\n{recap}\n```"

                )

            else:

                print("[ESCALATE] auto-heal limit reached, waiting for a human")

                cycle_action = "ESCALATE_HUMAN"

                if not incident["escalated"]:

                    incident["escalated"] = True

                    append_report(

                        report_file,

                        f"\n### Escalation ({now_str})\n"

                        f"Still drifting after {max_attempts} remediation attempts."

                    )



        elif incident is not None and not unreachable_devices:

            ttr = int((now_dt - incident["start_dt"]).total_seconds())

            print(f"[RECOVERED] incident #{incident['id']} closed, time to recover {ttr}s")

            cycle_action = "VERIFIED_RECOVERED"

            append_report(

                report_file,

                f"\n### Verified recovered ({now_str})\n"

                f"Time to recover: {ttr} s after {incident['attempts']} attempt(s)."

            )

            incident = None



        for row in all_rows:

            r_dev, r_code, r_status = row[2], row[3], row[7]

            if r_status == "DRIFT":

                row[8] = cycle_action

            elif cycle_action == "VERIFIED_RECOVERED" and (r_dev, r_code) in prev_drifted_keys:

                row[8] = "VERIFIED_RECOVERED"



        with open(csv_file, "a", newline="") as f:

            writer = csv.writer(f)

            writer.writerows(all_rows)



        prev_drifted_keys = current_drifted_keys

        time.sleep(interval)





if __name__ == "__main__":

    try:

        main()

    except KeyboardInterrupt:

        print("\n[GUARDIAN] stopped by user.")

