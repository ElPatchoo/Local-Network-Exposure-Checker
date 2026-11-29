# Local Network Exposure Checker

Scripting for Cybersecurity, Individual Project, **Scenario D**

A Python tool that checks which of a fixed set of ports are open on **localhost (127.0.0.1) only**. It identifies what is listening on the open ports (server banner or HTTP response), and rates their exposure. The report is output in .txt, .csv and .json files.

## The security problem

Every open port on a pc accepts connections, which opens up its attack surface. An analyst needs to know what's listening, how exposed each service is, and which ports need immediate action. This project answers those questions without ever stepping outside of the approved scope.

## Requirements

- Python 3.8 or newer
- None. Everything used is in the standard library (`socket`, `ipaddress`, `urllib`, `http.client`, `csv`, `json`, `os`, `sys`, `datetime`), so there is no `requirements.txt`.

## Files

| File                          | Purpose                                                                               |
| ----------------------------- | ------------------------------------------------------------------------------------- |
| `exposure_checker.py`         | The checker (my code)                                                                 |
| `local_test_services.py`      | Supplied script that starts the safe local test services                              |
| `targets.txt`                 | Supplied target list (127.0.0.1 only)                                                 |
| `ports.txt`                   | Supplied port list (18080, 19090, 20001, 20002)                                       |
| `test_inputs/bad_ports.txt`   | Deliberately broken port list for testing error handling                              |
| `test_inputs/bad_targets.txt` | Out-of-scope targets for testing the scope check (these are blocked, never contacted) |
| `output/`                     | Created when the tool runs; holds the saved reports                                   |

## How to run

1. Open **Terminal 1** in the project folder and start the test services. Leave it running.

   python local_test_services.py

   ```

   ```

2. Open **Terminal 2** in the same folder and run the checker:

   python exposure_checker.py

   ```

   ```

3. Read the report in the terminal, or open the saved files in `output/`:
   - `exposure_report.txt` for a readable summary
   - `exposure_report.csv` to open in Excel
   - `exposure_report.json` for other tools

To use different input files:

```
python exposure_checker.py <targets_file> <ports_file>
```

To see the error handling:

```
python exposure_checker.py test_inputs/bad_targets.txt test_inputs/bad_ports.txt
```

## Expected result

| Port  | State  | Service                                  | Exposure                                                     |
| ----- | ------ | ---------------------------------------- | ------------------------------------------------------------ |
| 18080 | OPEN   | HTTP (200, text/plain)                   | MEDIUM: Server header discloses software version; plain HTTP |
| 19090 | OPEN   | Banner: "COMP H2702 Banner Service v1.0" | MEDIUM: banner discloses a version                           |
| 20001 | OPEN   | Banner: "COMP H2702 Generic TCP Service" | LOW                                                          |
| 20002 | CLOSED | n/a                                      | NONE                                                         |

## Exposure levels

| Level  | Meaning                                                                    |
| ------ | -------------------------------------------------------------------------- |
| NONE   | Port is closed or not reachable                                            |
| LOW    | Open, service identified, no version details given away                    |
| MEDIUM | Open and the service discloses software/version info (fingerprinting risk) |
| REVIEW | Open but the service could not be identified, so it needs investigating    |

## Scope and safety

- Only targets listed in `ALLOWED_TARGETS` (default `["127.0.0.1"]`) are ever contacted. Anything else is reported as BLOCKED with a reason.
- HTTP requests are sent with proxies disabled so they stay on the local machine.
- Do not add external, university, home-router or cloud addresses. This project is local-only.

## Settings

At the top of `exposure_checker.py`:

- `TIMEOUT` (default 3 seconds) is how long to wait for a connection
- `ALLOWED_TARGETS` is the approved scope
- `OUTPUT_FOLDER` is where reports are saved
