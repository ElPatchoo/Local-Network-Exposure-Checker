"""
exposure_checker.py
Scripting for Cybersecurity - Individual Project
Scenario D: Local Network Exposure Checker

What this script does:
  1. Reads the target list (targets.txt) and port list (ports.txt)
  2. Checks every target is allowed (localhost only) before touching it
  3. Does a TCP connect check on every port -> OPEN / CLOSED / FILTERED
  4. For open ports, tries to identify the service:
       - first reads a banner (some services announce themselves)
       - if no banner, sends a normal HTTP GET request
  5. Gives each port an exposure level and a short explanation
  6. Prints a report and saves it as TXT, CSV and JSON in the output folder
"""

import socket
import ipaddress
import urllib.request
import urllib.error
import http.client
import json
import csv
import os
import sys
from datetime import datetime



# Settings

TARGETS_FILE = "targets.txt"
PORTS_FILE = "ports.txt"
OUTPUT_FOLDER = "output"

# 3 seconds because Windows can take ~2 seconds to report a closed port on localhost.
TIMEOUT = 3


ALLOWED_TARGETS = ["127.0.0.1"]

# 1. Loading the input files

def load_targets(filename):
# Read target addresses from a file, one per line.
    targets = []
    try:
        with open(filename, "r") as file:
            lines = file.readlines()
    except FileNotFoundError:
        print("[ERROR] Targets file not found: " + filename)
        return targets
    except PermissionError:
        print("[ERROR] No permission to read targets file: " + filename)
        return targets

    for line in lines:
        line = line.strip()
        # skip blank lines and comment lines
        if line == "" or line.startswith("#"):
            continue
        # skip duplicates 
        if line in targets:
            continue
        targets.append(line)

    return targets


def load_ports(filename):
    """
    Read ports from a file, one per line.
    Returns two lists: the valid ports, and a list of problems found.
    """
    ports = []
    problems = []

    try:
        with open(filename, "r") as file:
            lines = file.readlines()
    except FileNotFoundError:
        print("[ERROR] Ports file not found: " + filename)
        return ports, problems
    except PermissionError:
        print("[ERROR] No permission to read ports file: " + filename)
        return ports, problems

    line_number = 0
    for line in lines:
        line_number = line_number + 1
        line = line.strip()

        if line == "" or line.startswith("#"):
            continue

        # try to turn the text into a number
        try:
            port = int(line)
        except ValueError:
            problems.append({"line": line_number, "value": line, "reason": "not a number"})
            continue

        # a real TCP port is between 1 and 65535
        if port < 1 or port > 65535:
            problems.append({"line": line_number, "value": line, "reason": "out of range (1-65535)"})
        elif port in ports:
            problems.append({"line": line_number, "value": line, "reason": "duplicate - skipped"})
        else:
            ports.append(port)

    return ports, problems


# 2. Scope check

def check_target_allowed(target):
    """
    Decide if a target is in scope.
    Returns True/False and a reason.
    """
    # check for valid ip address
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        return False, "not a valid IP address"

    if str(ip) in ALLOWED_TARGETS:
        return True, "approved local target"

    # not approved 
    if ip.is_loopback:
        return False, "loopback address not in the approved list"
    elif ip.is_private:
        return False, "private/reserved network address - outside project scope"
    else:
        return False, "public internet address - outside project scope"


def validate_targets(targets):
    """Split the targets into approved and rejected lists."""
    approved = []
    rejected = []
    for target in targets:
        allowed, reason = check_target_allowed(target)
        if allowed:
            approved.append(target)
        else:
            rejected.append({"target": target, "reason": reason})
            print("[BLOCKED] " + target + " was NOT checked: " + reason)
    return approved, rejected


# 3. Checking ports and identifying services

def check_port(target, port):
# Try a TCP connection to the port. Returns OPEN, CLOSED, FILTERED or ERROR.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(TIMEOUT)
    try:
        s.connect((target, port))
        state = "OPEN"              # the 3 way handshake worked
    except ConnectionRefusedError:
        state = "CLOSED"            # nothing found
    except socket.timeout:
        state = "FILTERED"          # no reply before the timeout
    except OSError as error:
        print("[WARNING] Problem checking port " + str(port) + ": " + str(error))
        state = "ERROR"
    finally:
        s.close()
    return state


def grab_banner(target, port):
# Connect and wait to see if the service sends a banner. Returns the text or ''.
    banner = ""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(TIMEOUT)
    try:
        s.connect((target, port))
        data = s.recv(1024)
        # errors="replace" stops a crash if the bytes are not normal text
        banner = data.decode("utf-8", errors="replace").strip()
    except socket.timeout:
        banner = ""                 # service was waiting for us to talk first
    except OSError:
        banner = ""
    finally:
        s.close()
    return banner


def check_http(target, port):
    """
    Send a HTTP GET request to the port.
    Returns a dictionary of details, or None if it isn't a web service.
    """
    url = "http://" + target + ":" + str(port) + "/"

    # ProxyHandler({}) means "use no proxy" so the request never leaves this machine
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    details = {}
    try:
        response = opener.open(url, timeout=TIMEOUT)
        details["status_code"] = response.status
        details["content_type"] = response.headers.get("Content-Type", "not given")
        details["server"] = response.headers.get("Server", "not given")
        body = response.read(200).decode("utf-8", errors="replace")
        details["body_preview"] = body.strip()
        response.close()
    except urllib.error.HTTPError as error:
        # the server answered, just with an error code
        details["status_code"] = error.code
        details["content_type"] = error.headers.get("Content-Type", "not given")
        details["server"] = error.headers.get("Server", "not given")
        details["body_preview"] = ""
    except urllib.error.URLError:
        return None
    except (http.client.HTTPException, ConnectionError, socket.timeout):
        # whatever is on this port doesn't speak HTTP
        return None

    return details


def identify_service(target, port):
    """Work out what's running on an open port."""
    evidence = {
        "service": "Unknown",
        "banner": "",
        "http_status": "",
        "content_type": "",
        "server_header": "",
    }

    banner = grab_banner(target, port)
    if banner != "":
        evidence["service"] = "TCP (banner)"
        evidence["banner"] = banner
        return evidence

    # no banner so try talking HTTP to it
    http_details = check_http(target, port)
    if http_details is not None:
        evidence["service"] = "HTTP"
        evidence["http_status"] = http_details["status_code"]
        evidence["content_type"] = http_details["content_type"]
        evidence["server_header"] = http_details["server"]
        evidence["banner"] = http_details["body_preview"]

    return evidence


# 4. Analysis - what does each result mean?

def has_version_info(text):
    """Look for signs of software/version details, e.g. 'v1.0' or 'Python/3.12'."""
    words = text.lower().split()
    for word in words:
        if "version" in word:
            return True
        if word.startswith("v") and len(word) > 1 and word[1].isdigit():
            return True
        # things like Apache/2.4 or Python/3.12
        if "/" in word:
            for character in word:
                if character.isdigit():
                    return True
    return False


def calculate_exposure(result):
# Give a port an exposure level (NONE / LOW / MEDIUM / REVIEW) and a note.
    if result["state"] != "OPEN":
        return "NONE", "Port is not accepting connections from this host."

    if result["service"] == "Unknown":
        return "REVIEW", "Open but the service could not be identified - find out what is listening."

    evidence = result["banner"] + " " + str(result["server_header"])
    notes = []
    level = "LOW"

    if has_version_info(evidence):
        level = "MEDIUM"
        notes.append("Service discloses software/version details, which helps an attacker fingerprint it and look up known vulnerabilities.")

    if result["service"] == "HTTP":
        notes.append("Plain HTTP - traffic is not encrypted.")

    if len(notes) == 0:
        notes.append("Service is identified and gives away no version details.")

    return level, " ".join(notes)


def scan_target(target, ports):
# Check every port on one target and return a list of result dictionaries.
    results = []
    for port in ports:
        print("  checking port " + str(port) + "...")
        state = check_port(target, port)

        result = {
            "target": target,
            "port": port,
            "state": state,
            "service": "",
            "banner": "",
            "http_status": "",
            "content_type": "",
            "server_header": "",
        }

        if state == "OPEN":
            evidence = identify_service(target, port)
            # copy the evidence into the result one key at a time
            for key in evidence:
                result[key] = evidence[key]

        level, note = calculate_exposure(result)
        result["exposure"] = level
        result["notes"] = note
        results.append(result)

    return results


def summarise(results):
    """Count how many ports are in each state and each exposure level."""
    summary = {
        "total": len(results),
        "OPEN": 0,
        "CLOSED": 0,
        "FILTERED": 0,
        "ERROR": 0,
        "levels": {"NONE": 0, "LOW": 0, "MEDIUM": 0, "REVIEW": 0},
    }
    for result in results:
        summary[result["state"]] = summary[result["state"]] + 1
        summary["levels"][result["exposure"]] = summary["levels"][result["exposure"]] + 1
    return summary


def build_interpretation(summary):
    """Turn the numbers into a few plain-English points for an analyst."""
    points = []
    points.append(str(summary["OPEN"]) + " of " + str(summary["total"]) + " checked ports are open (accepting TCP connections).")

    if summary["OPEN"] == 0:
        points.append("No open ports found. If this is unexpected, check that local_test_services.py is running.")

    if summary["levels"]["MEDIUM"] > 0:
        points.append(str(summary["levels"]["MEDIUM"]) + " port(s) leak software/version info - review these first, as version details let an attacker match the service to known CVEs.")

    if summary["levels"]["REVIEW"] > 0:
        points.append(str(summary["levels"]["REVIEW"]) + " open port(s) could not be identified - an unknown listening service should always be investigated.")

    points.append("An open port is not automatically a vulnerability. It means a service is listening; the risk depends on what that service is, how it is configured and who can reach it.")
    points.append("These checks were made from this machine to 127.0.0.1, so they show what is reachable locally. They do not prove whether the services are reachable from the network.")
    return points


# 5. Reporting

def print_report(results, summary, port_problems, rejected, interpretation):
# Print a readable report to the screen.
    print("")
    print("=" * 78)
    print("  LOCAL NETWORK EXPOSURE REPORT")
    print("  Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    print("=" * 78)

    # header row of the table
    print("{:<11} {:<6} {:<9} {:<13} {:<8} {}".format("TARGET", "PORT", "STATE", "SERVICE", "EXPOSURE", "EVIDENCE"))
    print("-" * 78)
    for r in results:
        evidence = ""
        if r["service"] == "HTTP":
            evidence = "HTTP " + str(r["http_status"]) + ", " + r["content_type"] + ", Server: " + r["server_header"]
        elif r["banner"] != "":
            evidence = "Banner: " + r["banner"]
        print("{:<11} {:<6} {:<9} {:<13} {:<8} {}".format(r["target"], r["port"], r["state"], r["service"], r["exposure"], evidence))

    print("")
    print("SUMMARY: " + str(summary["OPEN"]) + " open, " + str(summary["CLOSED"]) + " closed, "
          + str(summary["FILTERED"]) + " filtered, " + str(summary["ERROR"]) + " error")

    if len(port_problems) > 0:
        print("")
        print("INPUT PROBLEMS (these lines were skipped):")
        for p in port_problems:
            print("  ports file line " + str(p["line"]) + ": '" + p["value"] + "' - " + p["reason"])

    if len(rejected) > 0:
        print("")
        print("BLOCKED TARGETS (never contacted):")
        for r in rejected:
            print("  " + r["target"] + " - " + r["reason"])

    print("")
    print("FINDINGS:")
    if summary["OPEN"] == 0:
        print("  No open ports, so there is nothing to assess.")
    for r in results:
        if r["state"] == "OPEN":
            print("  [" + r["exposure"] + "] port " + str(r["port"]) + ": " + r["notes"])

    print("")
    print("INTERPRETATION:")
    for point in interpretation:
        print("  - " + point)
    print("=" * 78)


def save_txt(results, summary, port_problems, rejected, interpretation, filename):
# Save the report as a plain text file.
    try:
        with open(filename, "w") as file:
            file.write("LOCAL NETWORK EXPOSURE REPORT\n")
            file.write("Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "\n\n")
            for r in results:
                file.write("Target: " + r["target"] + "  Port: " + str(r["port"]) + "\n")
                file.write("  State:    " + r["state"] + "\n")
                if r["state"] == "OPEN":
                    file.write("  Service:  " + r["service"] + "\n")
                    if r["banner"] != "":
                        file.write("  Banner/body: " + r["banner"] + "\n")
                    if r["service"] == "HTTP":
                        file.write("  HTTP status: " + str(r["http_status"]) + "\n")
                        file.write("  Content-Type: " + r["content_type"] + "\n")
                        file.write("  Server header: " + r["server_header"] + "\n")
                file.write("  Exposure: " + r["exposure"] + " - " + r["notes"] + "\n\n")

            file.write("SUMMARY: " + str(summary["OPEN"]) + " open, " + str(summary["CLOSED"]) + " closed, "
                       + str(summary["FILTERED"]) + " filtered, " + str(summary["ERROR"]) + " error\n\n")

            if len(port_problems) > 0:
                file.write("Input problems:\n")
                for p in port_problems:
                    file.write("  line " + str(p["line"]) + ": '" + p["value"] + "' - " + p["reason"] + "\n")
                file.write("\n")
            if len(rejected) > 0:
                file.write("Blocked targets:\n")
                for r in rejected:
                    file.write("  " + r["target"] + " - " + r["reason"] + "\n")
                file.write("\n")

            file.write("Interpretation:\n")
            for point in interpretation:
                file.write("  - " + point + "\n")
        print("[SAVED] " + filename)
    except OSError as error:
        print("[ERROR] Could not save TXT report: " + str(error))


def save_csv(results, filename):
# Save one row per port
    columns = ["target", "port", "state", "service", "banner", "http_status",
               "content_type", "server_header", "exposure", "notes"]
    try:
        with open(filename, "w", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=columns)
            writer.writeheader()
            for r in results:
                writer.writerow(r)
        print("[SAVED] " + filename)
    except OSError as error:
        print("[ERROR] Could not save CSV report: " + str(error))


def save_json(results, summary, port_problems, rejected, interpretation, filename):
    """Save everything as JSON so another tool could read it."""
    report = {
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "summary": summary,
        "results": results,
        "input_problems": port_problems,
        "blocked_targets": rejected,
        "interpretation": interpretation,
    }
    try:
        with open(filename, "w") as file:
            json.dump(report, file, indent=4)
        print("[SAVED] " + filename)
    except OSError as error:
        print("[ERROR] Could not save JSON report: " + str(error))


# 6. Main program

def main():
    print("COMP H2702 - Local Network Exposure Checker")
    print("Scope: approved local targets only " + str(ALLOWED_TARGETS))
    print("")

    # use the default files unless two filenames were given on the command line
    targets_file = TARGETS_FILE
    ports_file = PORTS_FILE
    if len(sys.argv) == 3:
        targets_file = sys.argv[1]
        ports_file = sys.argv[2]
    elif len(sys.argv) != 1:
        print("Usage: python exposure_checker.py [targets_file ports_file]")
        return

    targets = load_targets(targets_file)
    ports, port_problems = load_ports(ports_file)

    if len(targets) == 0:
        print("[STOP] No targets to check. Check " + targets_file)
        return
    if len(ports) == 0:
        print("[STOP] No valid ports to check. Check " + ports_file)
        return

    approved, rejected = validate_targets(targets)
    if len(approved) == 0:
        print("[STOP] None of the targets are in scope, so nothing was checked.")
        return

    print("Loaded " + str(len(approved)) + " approved target(s) and " + str(len(ports)) + " port(s).")

    all_results = []
    for target in approved:
        print("Checking " + target + ":")
        target_results = scan_target(target, ports)
        all_results = all_results + target_results

    summary = summarise(all_results)
    interpretation = build_interpretation(summary)

    print_report(all_results, summary, port_problems, rejected, interpretation)

    # make the output folder if it isn't there yet
    try:
        os.makedirs(OUTPUT_FOLDER, exist_ok=True)
    except OSError as error:
        print("[ERROR] Could not create output folder: " + str(error))
        return

    save_txt(all_results, summary, port_problems, rejected, interpretation,
             os.path.join(OUTPUT_FOLDER, "exposure_report.txt"))
    save_csv(all_results, os.path.join(OUTPUT_FOLDER, "exposure_report.csv"))
    save_json(all_results, summary, port_problems, rejected, interpretation,
              os.path.join(OUTPUT_FOLDER, "exposure_report.json"))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[STOPPED] Scan cancelled by user.")
