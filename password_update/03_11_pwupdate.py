
#!/usr/bin/env python3

import os
import sys
import csv
import logging
import subprocess
import importlib.util
import traceback
import urllib3
from pathlib import Path
from datetime import datetime
from xml.etree import ElementTree as ET

# ============================================================
# INSTALL REQUIRED DEPENDENCIES
# ============================================================

PACKAGES = {
    "requests": "requests",
    "pandas": "pandas",
    "openpyxl": "openpyxl",
    "dotenv": "python-dotenv",
}

for module_name, package_name in PACKAGES.items():
    if importlib.util.find_spec(module_name) is None:
        try:
            subprocess.check_call([
                sys.executable,
                "-m",
                "pip",
                "install",
                package_name,
            ])
        except subprocess.CalledProcessError:
            print(f"Failed to install {package_name}")
            sys.exit(1)

import pandas as pd
import requests
from dotenv import load_dotenv
from requests.auth import HTTPBasicAuth

# ============================================================
# CONFIGURATION
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent
ENV_FILE = SCRIPT_DIR / ".env"

load_dotenv(ENV_FILE)

QUALYS_USER = os.getenv("QUALYS_USERNAME") or os.getenv("QUALYS_USER")
QUALYS_PASS = os.getenv("QUALYS_PASSWORD") or os.getenv("QUALYS_PASS")

EXCEL_FILE = os.getenv(
    "EXCEL_FILE",
    str(SCRIPT_DIR / "authentication_record.xlsx"),
)

EXCEL_FILE = Path(EXCEL_FILE)

if not EXCEL_FILE.is_absolute():
    EXCEL_FILE = SCRIPT_DIR / EXCEL_FILE

QUALYS_BASE_URL = "https://qualysapi.qualys.com"

ENDPOINT_MAP = {
    "unix": f"{QUALYS_BASE_URL}/api/3.0/fo/auth/unix/",
    "windows": f"{QUALYS_BASE_URL}/api/3.0/fo/auth/windows/",
    "oracle": f"{QUALYS_BASE_URL}/api/3.0/fo/auth/oracle/",
    "cisco": f"{QUALYS_BASE_URL}/api/3.0/fo/auth/cisco/",
}

TLS_VERIFY = False
TIMEOUT = 120

TIMESTAMP = datetime.now().strftime("%Y%m%d_%H%M%S")

LOG_FILE = SCRIPT_DIR / f"qualys_password_update_{TIMESTAMP}.log"
CSV_FILE = SCRIPT_DIR / f"qualys_password_update_report_{TIMESTAMP}.csv"

urllib3.disable_warnings(
    urllib3.exceptions.InsecureRequestWarning
)

# ============================================================
# LOGGING
# ============================================================

logger = logging.getLogger("QualysPasswordUpdate")
logger.setLevel(logging.DEBUG)
logger.handlers.clear()
logger.propagate = False

formatter = logging.Formatter(
    "%(asctime)s | %(levelname)-7s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

file_handler = logging.FileHandler(
    LOG_FILE,
    encoding="utf-8",
)

file_handler.setFormatter(formatter)
logger.addHandler(file_handler)

console_handler = logging.StreamHandler(sys.stdout)
console_handler.setFormatter(formatter)
logger.addHandler(console_handler)

# ============================================================
# STAGE 1 - VALIDATE CONFIGURATION
# ============================================================

def validate_config():
    if not QUALYS_USER:
        raise ValueError(
            "QUALYS_USERNAME or QUALYS_USER is missing from .env"
        )

    if not QUALYS_PASS:
        raise ValueError(
            "QUALYS_PASSWORD or QUALYS_PASS is missing from .env"
        )

    if not EXCEL_FILE.is_file():
        raise FileNotFoundError(
            f"Excel file not found: {EXCEL_FILE}"
        )


# ============================================================
# STAGE 2 - LOAD EXCEL
# ============================================================

def load_excel():
    df = pd.read_excel(
        EXCEL_FILE,
        dtype=str,
        keep_default_na=False,
    )

    df.columns = [
        str(column).strip().lower()
        for column in df.columns
    ]

    required_columns = {
        "id",
        "title",
        "username",
        "password",
        "type",
    }

    missing_columns = required_columns - set(df.columns)

    if missing_columns:
        raise ValueError(
            "Missing Excel columns: "
            + ", ".join(sorted(missing_columns))
        )

    if df.empty:
        raise ValueError(
            "Excel file contains no records."
        )

    for column in ("id", "title", "username", "type"):
        df[column] = df[column].astype(str).str.strip()

    df["password"] = df["password"].astype(str)
    df["type"] = df["type"].str.lower()

    if not df["id"].str.fullmatch(r"\d+").all():
        raise ValueError(
            "Authentication IDs must contain digits only."
        )

    if df["id"].duplicated().any():
        raise ValueError(
            "Duplicate authentication IDs found in Excel."
        )

    for column in ("id", "title", "username", "password", "type"):
        if (df[column] == "").any():
            raise ValueError(
                f"Blank value found in column '{column}'."
            )

    return df


# ============================================================
# STAGE 3 - CREATE SESSION
# ============================================================

def create_session():
    session = requests.Session()

    session.auth = HTTPBasicAuth(
        QUALYS_USER,
        QUALYS_PASS,
    )

    session.headers.update({
        "X-Requested-With": "python-requests",
        "Accept": "application/xml",
    })

    session.verify = TLS_VERIFY
    session.trust_env = True

    return session


# ============================================================
# STAGE 4 - PARSE QUALYS RESPONSE
# ============================================================

def local_tag(tag):
    return tag.rsplit("}", 1)[-1].upper()


def parse_response(response_text, expected_id):
    try:
        root = ET.fromstring(response_text)
    except ET.ParseError:
        return False, "Qualys response is not valid XML."

    for batch in root.iter():
        if local_tag(batch.tag) != "BATCH":
            continue

        batch_ids = [
            (node.text or "").strip()
            for node in batch.iter()
            if local_tag(node.tag) == "ID"
        ]

        if expected_id not in batch_ids:
            continue

        messages = [
            (node.text or "").strip()
            for node in batch.iter()
            if local_tag(node.tag)
            in {"TEXT", "MESSAGE", "ERRORMESSAGE"}
        ]

        message = "; ".join(
            item for item in messages if item
        )

        if not message:
            return False, (
                "Record ID returned without a status message."
            )

        lower_message = message.lower()

        if any(term in lower_message for term in (
            "error",
            "failed",
            "failure",
            "invalid",
            "denied",
            "not updated",
        )):
            return False, message

        if (
            "successfully updated" in lower_message
            or "update successful" in lower_message
        ):
            return True, message

        return False, (
            "Update success not explicitly confirmed: "
            + message
        )

    return False, (
        f"Expected record ID {expected_id} "
        "was not found in the response."
    )


# ============================================================
# STAGE 5 - UPDATE AUTHENTICATION RECORD
# ============================================================

def update_record(session, record):
    record_type = record["type"].lower()
    api_url = ENDPOINT_MAP.get(record_type)

    if not api_url:
        return (
            "FAILED",
            f"Unsupported record type: {record_type}",
        )

    payload = {
        "action": "update",
        "ids": record["id"],
        "echo_request": "1",
        "username": record["username"],
        "password": record["password"],
    }

    response = session.post(
        api_url,
        data=payload,
        timeout=TIMEOUT,
    )

    if not response.ok:
        return (
            "FAILED",
            f"HTTP error: {response.status_code}. "
            f"Response: {response.text[:500]}",
        )

    success, message = parse_response(
        response.text,
        record["id"],
    )

    if success:
        return "SUCCESS", message

    return "FAILED", message


# ============================================================
# STAGE 6 - WRITE CSV REPORT
# ============================================================

def write_csv(results):
    columns = [
        "id",
        "title",
        "username",
        "type",
        "status",
        "message",
    ]

    with CSV_FILE.open(
        "w",
        newline="",
        encoding="utf-8-sig",
    ) as file_handle:
        writer = csv.DictWriter(
            file_handle,
            fieldnames=columns,
        )

        writer.writeheader()
        writer.writerows(results)


# ============================================================
# STAGE 7 - MAIN
# ============================================================

def main():
    session = None
    results = []
    fatal_error = None

    try:
        logger.info("Stage 1: Validating configuration")
        validate_config()

        logger.info("Stage 2: Loading Excel file")
        df = load_excel()

        total = len(df)

        supported = int(
            df["type"].isin(ENDPOINT_MAP.keys()).sum()
        )

        unsupported = total - supported

        print("\n" + "=" * 72)
        print("QUALYS AUTHENTICATION PASSWORD UPDATE")
        print("=" * 72)
        print(f"Total records in Excel      : {total}")
        print(f"Supported records           : {supported}")
        print(f"Unsupported records         : {unsupported}")
        print(f"Log file                   : {LOG_FILE.name}")
        print(f"CSV report                 : {CSV_FILE.name}")
        print("\nStarting automatically.")
        print("=" * 72)

        logger.info("Total records: %d", total)
        logger.info("Supported records: %d", supported)
        logger.info("Unsupported records: %d", unsupported)

        logger.info("Stage 3: Creating Qualys session")
        session = create_session()

        logger.info("Stage 4: Processing authentication records")

        for index, record in enumerate(
            df.to_dict(orient="records"),
            start=1,
        ):
            logger.info(
                "Processing %d/%d | ID=%s | Title=%s | Type=%s",
                index,
                total,
                record["id"],
                record["title"],
                record["type"],
            )

            try:
                status, message = update_record(
                    session,
                    record,
                )

            except requests.exceptions.SSLError as exc:
                status = "FAILED"
                message = (
                    "SSL/TLS error: "
                    + " ".join(str(exc).split())
                )

            except requests.Timeout:
                status = "FAILED"
                message = (
                    "Request timed out. "
                    "Update outcome is unconfirmed."
                )

            except requests.RequestException as exc:
                status = "FAILED"
                message = (
                    f"Request error ({type(exc).__name__}): "
                    + " ".join(str(exc).split())
                )

            except Exception as exc:
                status = "FAILED"
                message = (
                    f"Unexpected error: {type(exc).__name__}"
                )
                logger.debug(traceback.format_exc())

            results.append({
                "id": record["id"],
                "title": record["title"],
                "username": record["username"],
                "type": record["type"],
                "status": status,
                "message": message,
            })

            if status == "SUCCESS":
                logger.info(
                    "SUCCESS | ID=%s | %s",
                    record["id"],
                    message,
                )
            else:
                logger.error(
                    "FAILED | ID=%s | %s",
                    record["id"],
                    message,
                )

        logger.info("Stage 5: Writing CSV report")
        write_csv(results)

    except Exception as exc:
        fatal_error = f"{type(exc).__name__}: {exc}"

        logger.exception(
            "FATAL ERROR: %s",
            fatal_error,
        )

    finally:
        if session is not None:
            session.close()

    if fatal_error:
        print("\nSCRIPT FAILED")
        print("Reason:", fatal_error)
        print("Log file:", LOG_FILE)
        sys.exit(1)

    total_count = len(results)

    success_count = sum(
        result["status"] == "SUCCESS"
        for result in results
    )

    failed_count = total_count - success_count

    unsupported_count = sum(
        result["message"].startswith(
            "Unsupported record type"
        )
        for result in results
    )

    print("\n" + "=" * 72)
    print("FINAL EXECUTION SUMMARY")
    print("=" * 72)
    print(f"Total records          : {total_count}")
    print(f"Successful updates     : {success_count}")
    print(f"Failed/unconfirmed     : {failed_count}")
    print(f"Unsupported records    : {unsupported_count}")
    print(f"Log file               : {LOG_FILE.name}")
    print(f"CSV report             : {CSV_FILE.name}")
    print("=" * 72)

    if (
        total_count > 0
        and success_count == total_count
        and failed_count == 0
    ):
        logger.info("SCRIPT COMPLETED SUCCESSFULLY")
        print("\nSCRIPT COMPLETED SUCCESSFULLY")
        sys.exit(0)

    logger.error(
        "SCRIPT FAILED - "
        "ONE OR MORE RECORDS FAILED OR WERE UNCONFIRMED"
    )

    print(
        "\nSCRIPT FAILED - "
        "ONE OR MORE RECORDS FAILED OR WERE UNCONFIRMED"
    )

    sys.exit(1)


if __name__ == "__main__":
    main()
