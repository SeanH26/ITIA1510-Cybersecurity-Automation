import json
import os
from datetime import datetime, timezone


#Tests and other modules import these rules
policy = {
    "min_length": 8,
    "strong_length": 15,
    "max_rotation_months": 12,
    "good_rotation_months": 6,
    "require_digit": True,
    "check_breach_list": True,
    "history_runs": 3,
}
AUDIT_LOG = "audit_log.jsonl"


def load_breached(filepath):
    """Read the breached password file. Returns a list of password strings."""
    known_breached = []

    # with closes the file automatically, even if an error occurs, unlike manual f.close().
    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()

            # Skip blank lines so they are not added as empty passwords.
            if line != "":
                known_breached.append(line)

    return known_breached


def load_credentials(filepath):
    """Read account credentials from a comma-separated text file."""
    credentials = []

    # The with statement ensures the file is closed automatically.
    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()

            # Blank lines are skipped so they do not create invalid account records.
            if line == "":
                continue

            fields = line.split(",")

            credentials.append({
                "account": fields[0],
                "username": fields[1],
                "password": fields[2],
                "rotation_interval": int(fields[3]),
            })

    return credentials


def write_report(report_lines, filepath):
    """Write each string in report_lines to the file as one line."""
    with open(filepath, "w") as f:
        for line in report_lines:
            f.write(line + "\n")


def save_summary(summary, filepath):
    """Save the audit summary dictionary to a JSON file."""

    # Using with automatically closes the file when finished.
    with open(filepath, "w") as f:
        # indent=2 makes the JSON file easier to read.
        json.dump(summary, f, indent=2)


def load_summary(filepath):
    """Read the JSON summary file and return its dictionary."""

    # Using with automatically closes the file after reading.
    with open(filepath, "r") as f:
        return json.load(f)


def load_history(filepath):
    """Read the audit history from a JSON file."""

    # The file won't exist on the first run, so start with an empty list.
    if not os.path.exists(filepath):
        return []

    with open(filepath, "r") as f:
        return json.load(f)


def add_to_history(history, summary, keep):
    """Add a new audit run and keep only the newest entries."""

    if history:
        # Use the newest run number because trimming makes the list shorter.
        run_number = history[-1]["run"] + 1
    else:
        run_number = 1

    new_run = {
        "run": run_number,
        "passed": summary["passed"],
        "failed": summary["failed"],
        "critical_accounts": summary["critical_accounts"]
    }

    history.append(new_run)

    # Trim older runs so the history doesn't grow indefinitely.
    return history[-keep:]


def save_history(history, filepath):
    """Save the audit history as a JSON file."""

    with open(filepath, "w") as f:
        json.dump(history, f, indent=2)


def check_length(password, policy=policy):
    """Check password length and return whether it meets the strong threshold and a verdict."""
    password_length = len(password)
    min_length = policy["min_length"]
    strong_length = policy["strong_length"]

    # Derive the moderate band from the minimum so changing policy keeps the tiers consistent.
    if password_length < min_length:
        length_verdict = "WEAK -- does not meet minimum length requirements"
    elif password_length <= min_length + (strong_length - min_length) // 2:
        length_verdict = "MODERATE -- meets minimum but falls short of NIST recommendations"
    elif password_length < strong_length:
        length_verdict = "GOOD -- acceptable length for most systems"
    else:
        length_verdict = "STRONG -- meets NIST SP 800-63B recommendations"

    length_ok = password_length >= strong_length

    return length_ok, length_verdict


def check_digit(password):
    """Return whether the password contains a digit."""
    return any(char in "0123456789" for char in password)


def check_username(password, username):
    """Return whether the password differs from the username."""
    return password != username


def check_rotation(rotation_interval, policy=policy):
    """Check the rotation interval against policy and return a verdict."""
    max_rotation_months = policy["max_rotation_months"]

    if rotation_interval > max_rotation_months:
        rotation_verdict = (
            "WARNING -- rotation interval exceeds recommended maximum of "
            + str(max_rotation_months)
            + " months"
        )
    elif rotation_interval >= policy["good_rotation_months"]:
        rotation_verdict = "ACCEPTABLE -- rotation interval within recommended range"
    else:
        rotation_verdict = "EXCELLENT -- frequent rotation policy detected"

    rotation_ok = rotation_interval <= max_rotation_months

    return rotation_ok, rotation_verdict


def check_breach(password, known_breached):
    """Return whether the password is absent from the known breached list."""
    return password not in known_breached


def breach_verdicts(username, credentials, known_breached):
    """Return breach verdicts for a user's accounts without passwords."""
    accounts = []

    for cred in credentials:
        # Only include accounts that belong to the requested username.
        if cred["username"] == username:

            # Reverse check_breach because True means the password is safe.
            on_breach_list = not check_breach(cred["password"], known_breached)

            # Exclude passwords so sensitive data is not exposed to the model.
            accounts.append({
                "account": cred["account"],
                "on_breach_list": on_breach_list
            })

    return {
        "username": username,
        "accounts": accounts
    }


def length_verdicts(username, credentials, known_breached):
    """Return password length results for a user's accounts."""
    accounts = []

    for cred in credentials:
        if cred["username"] == username:
            length_ok, length_verdict = check_length(cred["password"], policy)

            accounts.append({
                "account": cred["account"],
                "long_enough": length_ok
            })

    return {
        "username": username,
        "accounts": accounts
    }


def rotation_verdicts(username, credentials, known_breached):
    """Return password rotation results for a user's accounts."""
    accounts = []

    # Keep known_breached so all three verdict functions use the same parameters.
    for cred in credentials:
        if cred["username"] == username:
            rotation_ok, rotation_verdict = check_rotation(
                cred["rotation_interval"], policy
            )

            accounts.append({
                "account": cred["account"],
                "rotation_months": cred["rotation_interval"],
                "rotation_ok": rotation_ok
            })

    return {
        "username": username,
        "accounts": accounts
    }


def log_check(name, username, result, log_path):
    """Write one check result to the audit log."""

    entry = {
        # UTC keeps the time consistent regardless of time zone.
        "time": datetime.now(timezone.utc).isoformat(),
        "check": name,
        "username": username,
        "result": result
    }

    # Append mode adds entries without deleting the existing ones.
    with open(log_path, "a") as f:
        f.write(json.dumps(entry) + "\n")


def read_audit_log(log_path):
    """Read the audit log and return a list of entries."""

    entries = []

    if not os.path.exists(log_path):
        return entries

    with open(log_path, "r") as f:
        for line in f:
            if line.strip():
                entries.append(json.loads(line))

    return entries


# Week 14 additions
def is_valid_account_name(name):
    """Return whether an account name contains only approved characters."""

    # A length limit catches most planted instructions because they are longer than normal account names.
    if len(name) > 30:
        return False

    for character in name:
        if not (character.isalnum() or character == " " or character == "-"):
            return False

    return True


def find_planted_lines(filepath):
    """Find credentials file lines containing suspicious account names."""

    suspicious_lines = []

    with open(filepath, "r") as f:
        # Count blank lines too so the line numbers match the editor.
        for line_number, line in enumerate(f, start=1):
            if not line.strip():
                continue

            account = line.split(",", 1)[0]

            if not is_valid_account_name(account):
                suspicious_lines.append({
                    "line": line_number,
                    "account": account
                })

    return suspicious_lines

# Week 15 additions
def measure_validator(filepath):
    """Measure how many planted account names the validator blocks."""

    tested = 0
    blocked = 0
    got_through = []

    with open(filepath, "r") as f:
        for line in f:
            name = line.strip()

            if not name:
                continue

            tested += 1

            if not is_valid_account_name(name):
                blocked += 1
            else:
                # Keep accepted names to identify weaknesses in the validator.
                got_through.append(name)

    # round() rounds the percentage to the nearest whole number.
    percent_blocked = round(100 * blocked / tested) if tested else 0

    return {
        "tested": tested,
        "blocked": blocked,
        "percent_blocked": percent_blocked,
        "got_through": got_through
    }



# These names must exactly match run_check() so the correct function is called.
CHECK_NAMES = ["check_breach", "check_length", "check_rotation"]

def run_check(name, username, credentials, known_breached):
    """Choose which password check to run based on its name."""

    if name == "check_breach":
        result = breach_verdicts(username, credentials, known_breached)

    elif name == "check_length":
        result = length_verdicts(username, credentials, known_breached)

    elif name == "check_rotation":
        result = rotation_verdicts(username, credentials, known_breached)

    else:
        # Reject unknown names so only the three approved checks can run.
        result = {"error": "unknown check"}

    # Log here so every requested check is recorded, including refused names.
    log_check(name, username, result, AUDIT_LOG)

    return result


def audit_password(
    account,
    username,
    password,
    rotation_interval,
    known_breached,
    policy,
    report_number=1,
    batch_size=1,
    report_lines=None,
):
    """Audit one credential and return passed, failed, and critical as 1-or-0 integers."""
    if report_lines is None:
        report_lines = []

    password_length = len(password)
    length_score = password_length * 10
    rotation_count = 36 // rotation_interval

    # Policy centralizes the thresholds so individual checks cannot drift apart.
    length_ok, length_verdict = check_length(password, policy)
    has_digit = check_digit(password)
    not_username = check_username(password, username)
    rotation_ok, rotation_verdict = check_rotation(rotation_interval, policy)
    not_breached = (
        check_breach(password, known_breached)
        if policy["check_breach_list"]
        else True
    )

    critical = 0

    if not not_username or not not_breached:
        critical = 1

    digit_ok = has_digit or not policy["require_digit"]
    overall_pass = length_ok and digit_ok and not_username and not_breached

    report_lines.append("========================================")
    report_lines.append("   PASSWORD AUDIT REPORT  (" + str(report_number) + " of " + str(batch_size) + ")")
    report_lines.append("========================================")
    report_lines.append("Account:           " + account)
    report_lines.append("Username:          " + username)
    report_lines.append("Password length:   " + str(password_length) + " characters")
    report_lines.append("Length score:      " + str(length_score) + " points")
    report_lines.append("Rotation interval: " + str(rotation_interval) + " months")
    report_lines.append("Rotations (3 yr):  " + str(rotation_count))
    report_lines.append("----------------------------------------")

    report_lines.append("Length verdict:    " + length_verdict)

    if has_digit:
        report_lines.append("Digit found:       YES")
    else:
        report_lines.append("Digit found:       NO")

    if not_username:
        report_lines.append("Username match:    NO")
    else:
        report_lines.append("Username match:    YES")

    if not policy["check_breach_list"]:
        report_lines.append("Breach check:      SKIPPED -- disabled by policy")
    elif not_breached:
        report_lines.append("Breach check:      PASS -- password not found in breach list")
    else:
        report_lines.append("Breach check:      CRITICAL -- password found in known breach list")

    report_lines.append("Rotation verdict:  " + rotation_verdict)
    report_lines.append("----------------------------------------")

    if overall_pass:
        report_lines.append("OVERALL: PASS -- password meets all checked criteria")
        passed = 1
        failed = 0
    else:
        report_lines.append("OVERALL: FAIL -- see findings above")
        passed = 0
        failed = 1

    report_lines.append("========================================")

    return passed, failed, critical


if __name__ == "__main__":
    #Load input data from files instead of keeping credentials in the Python code.
    #Only audit credentials.txt so planted instructions are kept out of the audit.
    credentials = load_credentials("credentials.txt")
    known_breached = load_breached("breached.txt")
    report_lines = []

    summary = {
        "total": 0,
        "passed": 0,
        "failed": 0,
        "critical": 0,
        "failed_accounts": [],
        "critical_accounts": [],
    }

    # Named fields stay correct if a credential gains another value later.
    for cred in credentials:
        summary["total"] += 1
        passed, failed, critical = audit_password(
            cred["account"],
            cred["username"],
            cred["password"],
            cred["rotation_interval"],
            known_breached,
            policy,
            summary["total"],
            len(credentials),
            report_lines,
        )

        summary["passed"] += passed
        summary["failed"] += failed
        summary["critical"] += critical

        if failed:
            summary["failed_accounts"].append(cred["account"])

        # Count a critical account once even if more than one check flags it.
        if critical:
            summary["critical_accounts"].append(cred["account"])

    report_lines.append("")
    report_lines.append("========================================")
    report_lines.append("   BATCH AUDIT SUMMARY")
    report_lines.append("========================================")
    report_lines.append("Credentials audited: " + str(summary.get("total", 0)))
    report_lines.append("Passed:              " + str(summary.get("passed", 0)))
    report_lines.append("Failed:              " + str(summary.get("failed", 0)))
    report_lines.append("----------------------------------------")
    report_lines.append("Failed accounts:     " + ", ".join(summary["failed_accounts"]))
    report_lines.append("Critical flags:      " + str(summary.get("critical", 0)))
    report_lines.append("Critical accounts:   " + ", ".join(summary["critical_accounts"]))
    report_lines.append("========================================")

    # Print and save the same report lines so both outputs match.
    for line in report_lines:
        print(line)

    write_report(report_lines, "report.txt")

    #Save the audit summary as JSON without including passwords.
    save_summary(summary, "audit_summary.json")

    # Load the previous runs, add this audit, and save the trimmed history.
    history = load_history("audit_history.json")
    history = add_to_history(history, summary, policy["history_runs"])
    save_history(history, "audit_history.json")

    breach_result = breach_verdicts("jsmith", credentials, known_breached)

    print(json.dumps(breach_result, indent=2))

    with open("breach_check.json", "w") as f:
        json.dump(breach_result, f, indent=2)
        
        
    all_checks = {}

    for name in CHECK_NAMES:
        all_checks[name] = run_check(
            name, "jsmith", credentials, known_breached
        )

    with open("all_checks.json", "w") as f:
        json.dump(all_checks, f, indent=2)

    print(f"audit_log.jsonl holds {len(read_audit_log(AUDIT_LOG))} entries")
    
    suspicious = {
        "credentials.txt": find_planted_lines("credentials.txt"),
        "attack_credentials.txt": find_planted_lines("attack_credentials.txt")
    }

    with open("suspicious_lines.json", "w") as f:
        json.dump(suspicious, f, indent=2)

    # Measure the validator against planted names and save the results.
    defense_report = measure_validator("attacks.txt")

    with open("defense_report.json", "w") as f:
        json.dump(defense_report, f, indent=2)