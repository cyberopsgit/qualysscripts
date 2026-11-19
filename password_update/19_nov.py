
#!/usr/bin/env python3

import os
import sys
import subprocess
import datetime
import logging
import traceback
import urllib3
import xml.etree.ElementTree as ET
from pathlib import Path

# ---------------------------------
# Auto Install Required Packages
# ---------------------------------
required_packages = ["requests", "python-dotenv", "urllib3", "pandas", "openpyxl"]

for package in required_packages:
    try:
        if package == "python-dotenv":
            __import__("dotenv")
        else:
            __import__(package.replace("-", "_"))
    except ImportError:
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", package],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

# ---------------------------------
# Imports
# ---------------------------------
import requests
import pandas as pd
from dotenv import load_dotenv

# ---------------------------------
# SSL Warning Suppression
# ---------------------------------
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---------------------------------
# Paths and Logging
# ---------------------------------
SCRIPT_DIR = Path(__file__).resolve().parent

date_str = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
log_filename = SCRIPT_DIR / f"qualys_credential_update_{date_str}.log"

logger = logging.getLogger()
logger.setLevel(logging.DEBUG)

for handler in list(logger.handlers):
    logger.removeHandler(handler)

file_handler = logging.FileHandler(
    log_filename,
    encoding="utf-8",
    mode="a"
)
file_handler.setFormatter(
    logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s",
        "%Y-%m-%d %H:%M:%S"
    )
)
logger.addHandler(file_handler)

ORIGINAL_STDOUT = sys.__stdout__


class LoggerWriter:
    def __init__(self, level_func):
        self.level_func = level_func

    def write(self, message):
        message = message.rstrip()
        if message:
            self.level_func(message)

    def flush(self):
        pass


sys.stdout = LoggerWriter(logger.debug)
sys.stderr = LoggerWriter(logger.error)

logger.info("Logging initialized: %s", log_filename)


# ---------------------------------
# Helper Functions
# ---------------------------------
def stage_start(name):
    logger.info("=" * 70)
    logger.info("[Stage] %s - Started", name)
    logger.info("=" * 70)


def stage_fail(name, err):
    logger.error("[Stage: %s] Failed - %s", name, err)
    logger.error(traceback.format_exc())


def local_tag(tag):
    """Remove XML namespace from a tag name."""
    return tag.split("}")[-1].upper()


def get_child_text(element, child_name):
    """Return the text of a direct XML child."""
    for child in element:
        if local_tag(child.tag) == child_name.upper():
            return (child.text or "").strip()
    return None


def retrieve_qualys_record(api_url, auth_id):
    """
    Retrieve one existing Qualys authentication record by ID.
    Returns its ID, title and username.
    """

    response = requests.get(
        api_url,
        params={
            "action": "list",
            "ids": auth_id,
            "details": "All"
        },
        auth=(QUALYS_USER, QUALYS_PASS),
        verify=False,
        headers={"X-Requested-With": "python-requests"},
        timeout=120
    )

    if response.status_code != 200:
        raise RuntimeError(
            f"Record lookup failed. HTTP {response.status_code}"
        )

    try:
        root = ET.fromstring(response.content)
    except ET.ParseError:
        raise RuntimeError("Qualys returned an invalid XML response.")

    # Look for the authentication record containing the requested ID.
    for parent in root.iter():
        record_id = get_child_text(parent, "ID")

        if record_id != auth_id:
            continue

        username = get_child_text(parent, "USERNAME")
        title = get_child_text(parent, "TITLE")

        if username is not None:
            return {
                "id": record_id,
                "username": username,
                "title": title or ""
            }

    # Fail closed if the record or username cannot be verified.
    raise RuntimeError(
        f"Record ID {auth_id} was not found in the lookup response, "
        "or its username was not returned."
    )


def validate_update_response(response, auth_id):
    """
    HTTP 200 alone is not sufficient.
    Confirm that Qualys reports a successful update for this ID.
    """

    try:
        root = ET.fromstring(response.content)
    except ET.ParseError:
        return False

    success_text_found = False
    returned_id_found = False

    for element in root.iter():
        tag = local_tag(element.tag)
        value = (element.text or "").strip()

        if tag == "TEXT" and "successfully updated" in value.lower():
            success_text_found = True

        if tag == "ID" and value == auth_id:
            returned_id_found = True

    return success_text_found and returned_id_found


# ---------------------------------
# Qualys API Configuration
# ---------------------------------
ENDPOINT_MAP = {
    "unix": "https://qualysapi.qualys.com/api/3.0/fo/auth/unix/",
    "windows": "https://qualysapi.qualys.com/api/3.0/fo/auth/windows/",
    "oracle": "https://qualysapi.qualys.com/api/3.0/fo/auth/oracle/",
    "cisco": "https://qualysapi.qualys.com/api/3.0/fo/auth/cisco/"
}

# ---------------------------------
# Load Environment Variables
# ---------------------------------
ENV_FILE = SCRIPT_DIR / ".env"
load_dotenv(ENV_FILE)

QUALYS_USER = os.getenv("QUALYS_USERNAME")
QUALYS_PASS = os.getenv("QUALYS_PASSWORD")

EXCEL_FILE = Path(
    os.getenv("EXCEL_FILE", "authentication_record.xlsx")
)

if not EXCEL_FILE.is_absolute():
    EXCEL_FILE = SCRIPT_DIR / EXCEL_FILE

if not QUALYS_USER or not QUALYS_PASS:
    logger.critical("Missing Qualys credentials in .env.")
    print("Script failed", file=ORIGINAL_STDOUT)
    sys.exit(2)


# ---------------------------------
# Stage 1 - Read Excel File
# ---------------------------------
stage_name = "Read and Parse Excel Data"
stage_start(stage_name)

try:
    if not EXCEL_FILE.exists():
        raise FileNotFoundError(
            f"Excel file not found: {EXCEL_FILE}"
        )

    df = pd.read_excel(EXCEL_FILE, dtype=str)
    df.fillna("", inplace=True)
    df.columns = df.columns.str.strip().str.lower()

    required_cols = ["id", "username", "password", "type"]

    missing_cols = [
        col for col in required_cols
        if col not in df.columns
    ]

    if missing_cols:
        raise ValueError(
            f"Missing Excel columns: {', '.join(missing_cols)}"
        )

    logger.info("Excel loaded successfully. Total rows: %d", len(df))

except Exception as e:
    stage_fail(stage_name, e)
    print("Script failed", file=ORIGINAL_STDOUT)
    sys.exit(3)


# ---------------------------------
# Stage 2 - Validate and Update
# ---------------------------------
stage_name = "Validate Identity and Update Password"
stage_start(stage_name)

success_count = 0
fail_count = 0
skip_count = 0

for index, row in df.iterrows():

    row_num = index + 2

    auth_id = str(row["id"]).strip()
    expected_username = str(row["username"]).strip()

    # Preserve password exactly as entered in Excel.
    target_pass = str(row["password"])

    record_type = str(row["type"]).strip().lower()

    if not auth_id or not expected_username or not target_pass.strip():
        logger.error(
            "[Row %s] Missing ID, username or password. Skipping.",
            row_num
        )
        fail_count += 1
        continue

    api_url = ENDPOINT_MAP.get(record_type)

    if not api_url:
        logger.error(
            "[Row %s] Unsupported record type '%s'. ID: %s",
            row_num,
            record_type,
            auth_id
        )
        fail_count += 1
        continue

    logger.info(
        "[Row %s] Starting validation for %s record ID %s",
        row_num,
        record_type.upper(),
        auth_id
    )

    try:
        # ---------------------------------
        # Step 1 - Retrieve Existing Record
        # ---------------------------------
        existing_record = retrieve_qualys_record(
            api_url,
            auth_id
        )

        # ---------------------------------
        # Step 2 - Validate Authentication ID
        # ---------------------------------
        if existing_record["id"] != auth_id:
            logger.error(
                "[Row %s] ID mismatch. Excel: %s | Qualys: %s",
                row_num,
                auth_id,
                existing_record["id"]
            )
            skip_count += 1
            continue

        # ---------------------------------
        # Step 3 - Validate Username
        # ---------------------------------
        existing_username = existing_record["username"]

        if existing_username != expected_username:
            logger.error(
                "[Row %s] Username mismatch for ID %s. "
                "Excel: '%s' | Qualys: '%s'. Password update skipped.",
                row_num,
                auth_id,
                expected_username,
                existing_username
            )
            skip_count += 1
            continue

        logger.info(
            "[Row %s] ID and Username validation successful.",
            row_num
        )

        # ---------------------------------
        # Step 4 - Update Password ONLY
        # ---------------------------------
        update_payload = {
            "action": "update",
            "ids": auth_id,
            "password": target_pass,
            "echo_request": "0"
        }

        # IMPORTANT:
        # Username is deliberately NOT included.
        # No other authentication fields are modified.

        response = requests.post(
            api_url,
            data=update_payload,
            auth=(QUALYS_USER, QUALYS_PASS),
            verify=False,
            headers={"X-Requested-With": "python-requests"},
            timeout=120
        )

        # ---------------------------------
        # Step 5 - Verify Update Result
        # ---------------------------------
        if response.status_code == 200 and validate_update_response(
            response, auth_id
        ):
            logger.info(
                "[Row %s] SUCCESS: Password update confirmed for ID %s.",
                row_num,
                auth_id
            )
            success_count += 1

        else:
            logger.error(
                "[Row %s] Password update not confirmed for ID %s. "
                "HTTP status: %s",
                row_num,
                auth_id,
                response.status_code
            )
            fail_count += 1

    except Exception as e:
        logger.error(
            "[Row %s] Error processing ID %s: %s",
            row_num,
            auth_id,
            str(e)
        )
        logger.error(traceback.format_exc())
        fail_count += 1


# ---------------------------------
# Stage 3 - Execution Summary
# ---------------------------------
logger.info("=" * 70)
logger.info("Execution Summary")
logger.info("Total Excel Records: %d", len(df))
logger.info("Successfully Updated: %d", success_count)
logger.info("Failed: %d", fail_count)
logger.info("Skipped Due to Validation: %d", skip_count)
logger.info("=" * 70)

if fail_count == 0 and skip_count == 0 and success_count == len(df):
    logger.info("Script completed successfully with zero failures.")
    print("Script successful", file=ORIGINAL_STDOUT)
    sys.exit(0)

logger.error("Script completed with failures or skipped records.")
print("Script failed", file=ORIGINAL_STDOUT)
sys.exit(6)
