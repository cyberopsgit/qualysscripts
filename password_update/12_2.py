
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
required_packages = [
    "requests",
    "python-dotenv",
    "urllib3",
    "pandas",
    "openpyxl"
]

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
urllib3.disable_warnings(
    urllib3.exceptions.InsecureRequestWarning
)

# ---------------------------------
# Paths and Logging Setup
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

file_handler.setLevel(logging.DEBUG)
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
    logger.error("-" * 70)


def local_tag(tag):
    """Remove XML namespace from tag name."""
    return tag.split("}")[-1].upper()


def get_child_text(element, child_name):
    """Get direct child XML value."""
    for child in element:
        if local_tag(child.tag) == child_name.upper():
            return (child.text or "").strip()
    return None


def normalize_username(username):
    """
    Normalize username for case-insensitive comparison.
    Does not change the actual Qualys username.
    """
    return str(username).strip().casefold()


# ---------------------------------
# Retrieve Existing Qualys Record
# ---------------------------------
def retrieve_qualys_record(api_url, auth_id):

    response = requests.get(
        api_url,
        params={
            "action": "list",
            "ids": auth_id,
            "details": "All"
        },
        auth=(QUALYS_USER, QUALYS_PASS),
        verify=False,
        headers={
            "X-Requested-With": "python-requests"
        },
        timeout=120
    )

    if response.status_code != 200:
        raise RuntimeError(
            f"Record lookup failed. HTTP {response.status_code}. "
            f"Response: {response.text[:500]}"
        )

    try:
        root = ET.fromstring(response.content)
    except ET.ParseError:
        raise RuntimeError(
            "Qualys returned an invalid XML response during record lookup."
        )

    # Find the authentication record containing the requested ID.
    for element in root.iter():

        if get_child_text(element, "ID") != auth_id:
            continue

        username = get_child_text(element, "USERNAME")

        if username is not None:
            return {
                "id": auth_id,
                "username": username
            }

    raise RuntimeError(
        f"Record ID {auth_id} was not found, "
        "or its username was not returned by Qualys."
    )


# ---------------------------------
# Validate Qualys Update Acknowledgement
# ---------------------------------
def validate_update_response(response, auth_id):

    try:
        root = ET.fromstring(response.content)
    except ET.ParseError:
        logger.error(
            "Invalid XML received from Qualys. Response: %s",
            response.text[:500]
        )
        return False

    # Qualys response structure:
    # BATCH_RETURN
    #   RESPONSE
    #     BATCH_LIST
    #       BATCH
    #         TEXT = Successfully Updated
    #         ID_SET
    #           ID = Authentication ID

    for batch in root.iter():

        if local_tag(batch.tag) != "BATCH":
            continue

        acknowledgement = None
        returned_ids = []

        for element in batch.iter():

            tag = local_tag(element.tag)
            value = (element.text or "").strip()

            if tag == "TEXT":
                acknowledgement = value

            elif tag == "ID":
                returned_ids.append(value)

        if (
            acknowledgement
            and acknowledgement.strip().casefold()
            == "successfully updated"
            and auth_id in returned_ids
        ):
            logger.info(
                "Qualys API Acknowledgement: %s | Authentication ID: %s",
                acknowledgement,
                auth_id
            )
            return True

        if acknowledgement:
            logger.warning(
                "Qualys API response for ID %s: %s",
                auth_id,
                acknowledgement
            )

    logger.error(
        "Qualys did not return a valid update acknowledgement for ID %s. "
        "Response: %s",
        auth_id,
        response.text[:500]
    )

    return False


# ---------------------------------
# Qualys API Configuration
# ---------------------------------
ENDPOINT_MAP = {
    "unix": "https://qualysapi.qualys.com/api/3.0/fo/auth/unix/",
    "windows": "https://qualysapi.qualys.com/api/3.0/fo/auth/windows/",
    "oracle": "https://qualysapi.qualys.com/api/3.0/fo/auth/oracle/",
    "cisco": "https://qualysapi.qualys.com/api/3.0/fo/auth/unix/",
    "mssql": "https://qualysapi.qualys.com/api/3.0/fo/auth/ms_sql/"
}


# ---------------------------------
# Load Environment Variables
# ---------------------------------
ENV_FILE = SCRIPT_DIR / ".env"
load_dotenv(ENV_FILE)

QUALYS_USER = os.getenv("QUALYS_USERNAME")

# Accept all three password variable names.
QUALYS_PASS = (
    os.getenv("QUALYS_PASSWORD")
    or os.getenv("QUALYS_PASS")
    or os.getenv("PASSWORD")
)

EXCEL_FILE = Path(
    os.getenv("EXCEL_FILE", "authentication_record.xlsx")
)

if not EXCEL_FILE.is_absolute():
    EXCEL_FILE = SCRIPT_DIR / EXCEL_FILE

if not QUALYS_USER or not QUALYS_PASS:
    logger.critical(
        "Missing Qualys credentials. Check QUALYS_USERNAME "
        "and QUALYS_PASSWORD / QUALYS_PASS / PASSWORD in .env."
    )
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

    df = pd.read_excel(
        EXCEL_FILE,
        dtype=str
    )

    df.fillna("", inplace=True)
    df.columns = df.columns.str.strip().str.lower()

    required_cols = [
        "id",
        "username",
        "password",
        "type"
    ]

    missing_cols = [
        col for col in required_cols
        if col not in df.columns
    ]

    if missing_cols:
        raise ValueError(
            f"Missing Excel columns: {', '.join(missing_cols)}"
        )

    if df.empty:
        raise ValueError("Excel file contains no records.")

    total_rows = len(df)

    logger.info(
        "Excel loaded successfully. Total records: %d",
        total_rows
    )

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

    # Preserve password exactly as provided in Excel.
    target_pass = str(row["password"])

    record_type = str(row["type"]).strip().lower()

    # ---------------------------------
    # Validate Excel Values
    # ---------------------------------
    if not auth_id or not expected_username or not target_pass.strip():

        logger.error(
            "[Row %s] Missing ID, Username or Password. Skipping.",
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

    logger.info("-" * 70)

    logger.info(
        "[Row %s] Processing %s authentication record ID %s",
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
                "[Row %s] Authentication ID mismatch. "
                "Excel: %s | Qualys: %s",
                row_num,
                auth_id,
                existing_record["id"]
            )

            skip_count += 1
            continue

        # ---------------------------------
        # Step 3 - Validate Username
        # Case-insensitive comparison
        # ---------------------------------
        existing_username = existing_record["username"]

        if (
            normalize_username(existing_username)
            != normalize_username(expected_username)
        ):

            logger.error(
                "[Row %s] Username mismatch for ID %s. "
                "Excel: '%s' | Qualys: '%s'. "
                "Password update skipped.",
                row_num,
                auth_id,
                expected_username,
                existing_username
            )

            skip_count += 1
            continue

        logger.info(
            "[Row %s] Authentication ID validation: PASSED",
            row_num
        )

        logger.info(
            "[Row %s] Username validation: PASSED "
            "(case-insensitive comparison)",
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

        # Username is deliberately NOT included.
        # Only the password is sent for updating.

        logger.info(
            "[Row %s] Sending password update request for ID %s.",
            row_num,
            auth_id
        )

        response = requests.post(
            api_url,
            data=update_payload,
            auth=(QUALYS_USER, QUALYS_PASS),
            verify=False,
            headers={
                "X-Requested-With": "python-requests"
            },
            timeout=120
        )

        # ---------------------------------
        # Step 5 - Verify API Acknowledgement
        # ---------------------------------
        if response.status_code == 200:

            update_confirmed = validate_update_response(
                response,
                auth_id
            )

            if update_confirmed:

                logger.info(
                    "[Row %s] SUCCESS: Password updated successfully "
                    "for Authentication ID %s.",
                    row_num,
                    auth_id
                )

                logger.info(
                    "[Row %s] Qualys acknowledgement received. "
                    "Record ID: %s",
                    row_num,
                    auth_id
                )

                success_count += 1

            else:

                logger.error(
                    "[Row %s] Update acknowledgement not confirmed "
                    "for ID %s.",
                    row_num,
                    auth_id
                )

                fail_count += 1

        else:

            logger.error(
                "[Row %s] Update failed for ID %s. "
                "HTTP Status: %s | Response: %s",
                row_num,
                auth_id,
                response.status_code,
                response.text[:500]
            )

            fail_count += 1

    except Exception as e:

        logger.error(
            "[Row %s] Exception processing ID %s: %s",
            row_num,
            auth_id,
            str(e)
        )

        logger.error(traceback.format_exc())

        fail_count += 1


# ---------------------------------
# Stage 3 - Execution Summary
# ---------------------------------
stage_name = "Execution Summary"
stage_start(stage_name)

logger.info("Total Excel Records: %d", len(df))
logger.info("Successfully Updated: %d", success_count)
logger.info("Failed: %d", fail_count)
logger.info("Skipped Due to Validation: %d", skip_count)

logger.info("=" * 70)

# ---------------------------------
# Final Output
# ---------------------------------
if (
    success_count == len(df)
    and fail_count == 0
    and skip_count == 0
):

    logger.info(
        "Script executed successfully with zero failures."
    )

    logger.info(
        "All Qualys password update acknowledgements received."
    )

    print(
        "Script executed successfully",
        file=ORIGINAL_STDOUT
    )

    sys.exit(0)

else:

    logger.error(
        "Script execution completed with failures or skipped records."
    )

    print(
        "Script failed",
        file=ORIGINAL_STDOUT
    )

    sys.exit(6)