import csv

import os

import re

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



def load_devices():

    with open(INVENTORY_FILE, "r") as f:

        inv = yaml.safe_load(f)


    devices = []

    children = inv.get("all", {}).get("children", {})

    global_vars = inv.get("all", {}).get("vars", {})


    for group_name, group_data in children.items():

        role = "router" if "router" in group_name.lower() else "switch"

        group_vars = group_data.get("vars", {})

        hosts = group_data.get("hosts", {})


        for host_name, host_vars in hosts.items():

            host_vars = host_vars or {}

            merged = {**global_vars, **group_vars, **host_vars}

            devices.append({

                "name": host_name,

                "role": role,

                "netmiko": {

                    "device_type": "cisco_ios",

                    "host": merged.get("ansible_host"),

                    "username": merged.get("ansible_user"),

                    "password": merged.get("ansible_password"),

                    "secret": merged.get("ansible_become_password", merged.get("ansible_password")),

                    "timeout": 10,

                }

            })

    return devices



def check_hostname(conn, dev_name, xyz):

    expected = f"{dev_name}-{xyz}"

    prompt = conn.find_prompt()

    actual = prompt.strip("#> ")

    if actual == expected:

        return ("GS-01", "hostname", expected, actual, "COMPLIANT")

    return ("GS-01", "hostname", expected, f"renamed to {actual}", "DRIFT")



def check_syslog(conn, syslog_ip):

    expected = f"logging host {syslog_ip}"

    out = conn.send_command("show running-config | include logging host")

    if expected in out:

        return ("GS-02", "syslog", expected, "present", "COMPLIANT")

    return ("GS-02", "syslog", expected, "missing", "DRIFT")



def check_loopback(conn, lb_policy):

    lb_name = lb_policy["name"]

    exp_ip = lb_policy["ip"]

    exp_desc = lb_policy["description"]

    expected = f"up + {exp_ip} + {exp_desc}"


    out = conn.send_command(f"show running-config interface {lb_name}")

    if "Invalid input" in out or not out.strip():

        return ("GS-03", lb_name, expected, "missing", "DRIFT")


    if "shutdown" in out and "no shutdown" not in out:

        return ("GS-03", lb_name, expected, "shutdown", "DRIFT")


    if f"ip address {exp_ip}" not in out:

        return ("GS-03", lb_name, expected, "wrong IP", "DRIFT")


    desc_match = re.search(r"description\s+(.+)", out)

    if not desc_match:

        return ("GS-03", lb_name, expected, "missing description", "DRIFT")


    actual_desc = desc_match.group(1).strip()

    if actual_desc != exp_desc:

        return ("GS-03", lb_name, expected, f"renamed to {actual_desc}", "DRIFT")


    return ("GS-03", lb_name, expected, "OK", "COMPLIANT")



def check_vlan(conn, vlan_policy):

    vlan_id = str(vlan_policy["id"])

    exp_name = vlan_policy["name"]

    item = f"VLAN {vlan_id}"


    out = conn.send_command(f"show vlan id {vlan_id}")

    if "not found" in out.lower() or "invalid" in out.lower():

        return ("GS-04", item, exp_name, "missing", "DRIFT")


    for line in out.splitlines():

        parts = line.split()

        if parts and parts[0] == vlan_id:

            actual_name = parts[1]

            if actual_name == exp_name:

                return ("GS-04", item, exp_name, actual_name, "COMPLIANT")

            return ("GS-04", item, exp_name, f"renamed to {actual_name}", "DRIFT")


    return ("GS-04", item, exp_name, "missing", "DRIFT")



def poll_device(dev, policy):

    name = dev["name"]

    xyz = policy["npm_xyz"]

    syslog_ip = policy["syslog_server"]


    try:

        with ConnectHandler(**dev["netmiko"]) as conn:

            conn.enable()

            checks = [

                check_hostname(conn, name, xyz),

                check_syslog(conn, syslog_ip),

            ]

            if dev["role"] == "router":

                checks.append(check_loopback(conn, policy["router_policy"]["loopback"]))

            else:

                checks.append(check_vlan(conn, policy["switch_policy"]["critical_vlan"]))

            return name, checks, None

    except Exception as e:

        return name, [], str(e)



def poll_all(devices, policy):

    with ThreadPoolExecutor(max_workers=7) as pool:

        futures = [pool.submit(poll_device, d, policy) for d in devices]

        return [f.result() for f in futures]



def main():

    policy = load_policy()

    devices = load_devices()

    xyz = policy["npm_xyz"]

    interval = policy["guardian"]["poll_interval"]

    csv_file = f"monitoring_log_{xyz}.csv"


    file_exists = os.path.isfile(csv_file)

    with open(csv_file, "a", newline="") as f:

        writer = csv.writer(f)

        if not file_exists:

            writer.writerow([

                "timestamp", "cycle", "device", "code",

                "item", "expected", "actual", "status", "action"

            ])


    dev_names = ", ".join(d["name"] for d in devices)

    print(f"[GUARDIAN-{xyz}] monitoring {dev_names} every {interval}s")


    cycle = 0

    try:

        while True:

            cycle += 1

            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            print(f"\n[{now_str}] === cycle {cycle} ===")


            t_start = time.time()

            results = poll_all(devices, policy)

            elapsed = time.time() - t_start


            csv_rows = []

            for name, checks, err in results:

                if err:

                    print(f"[UNREACHABLE] {name}: {err}")

                    csv_rows.append([

                        now_str, cycle, name, "CONN",

                        "ssh", "reachable", "UNREACHABLE", "UNREACHABLE", "NONE"

                    ])

                    continue


                for code, item, expected, actual, status in checks:

                    if status == "COMPLIANT":

                        print(f"[OK]    {name:<5} {code} {item}")

                    else:

                        print(f"[DRIFT] {name:<5} {code} {item}: expected {expected}, actual {actual}")


                    csv_rows.append([

                        now_str, cycle, name, code,

                        item, expected, actual, status, "NONE"

                    ])


            print(f"polled {len(devices)} devices in {elapsed:.1f}s")


            with open(csv_file, "a", newline="") as f:

                writer = csv.writer(f)

                writer.writerows(csv_rows)


            time.sleep(interval)


    except KeyboardInterrupt:

        print("\nGuardian stopped by user.")



if __name__ == "__main__":

    main()
