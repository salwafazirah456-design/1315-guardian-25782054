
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



def main():

    policy = load_policy()

    devices = load_devices(INVENTORY_FILE)

    interval = int(policy["guardian"]["poll_interval"])



    cycle = 0

    try:

        while True:

            cycle += 1

            print(f"\n=== cycle {cycle} ===")

            t0 = time.time()

            results = poll_all(devices, policy)



            for name, checks, err in results:

                if err:

                    print(f"[ERR] {name}: {err}")

                    continue

                drifts = [c for c in checks if c[4] == "DRIFT"]

                if not drifts:

                    print(f"[OK] {name}")

                else:

                    for cid, item, exp, act, _ in drifts:

                        print(f"[DRIFT] {name} | {cid} ({item}) expected={exp} actual={act}")



            elapsed = time.time() - t0

            print(f"polled {len(devices)} devices in {elapsed:.2f}s")

            time.sleep(interval)

    except KeyboardInterrupt:

        print("\nGuardian stopped by user.")





if __name__ == "__main__":

    main()

