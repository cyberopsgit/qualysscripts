#!/usr/bin/env python3

import os
import sys
import subprocess
import datetime
import logging
import traceback
import urllib3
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
# Logging Setup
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

logger.info("Logging initialized. Log file: %s", log_filename)

# ---------------------------------
# Helper Functions
# ---------------------------------
def stage_start(name):
    logger.info("=" * 70)
    logger.info("[Stage] %s — Started", name)
    logger.info("=" * 70)


def stage_fail(name, err):
    logger.error("[Stage: %s] Failed — %s", name, err)
    logger.error(traceback.format_exc())
    logger.error("-" * 70)


# ---------------------------------
# Qualys Configuration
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
    logger.critical("Missing QUALYS_USERNAME or QUALYS_PASSWORD in .env.")
    print("Script failed", file=ORIGINAL_STDOUT)
    sys.exit(2)

# ---------------------------------
# Stage 1 - Read Excel File
# ---------------------------------
stage_name = f"Read and Parse Excel Data ({EXCEL_FILE.name})"
stage_start(stage_name)

overall_ok = True

try:
    if not EXCEL_FILE.exists():
        raise FileNotFoundError(
            f"Could not find the Excel file: {EXCEL_FILE}"
        )

    df = pd.read_excel(EXCEL_FILE, dtype=str)
    df.fillna("", inplace=True)
    df.columns = df.columns.str.strip().str.lower()

    required_cols = ["id", "title", "username", "password", "type"]
    missing_cols = [
        col for col in required_cols
        if col not in df.columns
    ]

    if missing_cols:
        raise ValueError(
            f"Missing columns: {', '.join(missing_cols)}"
        )

    total_rows = len(df)

    logger.info(
        "[Stage: %s] Completed. Loaded %d rows.",
        stage_name,
        total_rows
    )

except Exception as e:
    overall_ok = False
    stage_fail(stage_name, e)
    print("Script failed", file=ORIGINAL_STDOUT)
    sys.exit(3)

# ---------------------------------
# Stage 2 - Process and Update Records
# ---------------------------------
stage_name = "Bulk Update Qualys Credentials"
stage_start(stage_name)

success_count = 0
fail_count = 0

for index, row in df.iterrows():
    auth_id = str(row["id"]).strip()
    record_title = str(row["title"]).strip()
    target_user = str(row["username"]).strip()
    target_pass = str(row["password"]).strip()
    record_type = str(row["type"]).strip().lower()

    row_num = index + 2

    if not auth_id or not record_type:
        logger.warning(
            "[Row %s] Skipping row due to missing ID or Type.",
            row_num
        )
        fail_count += 1
        overall_ok = False
        continue

    api_url = ENDPOINT_MAP.get(record_type)

    if not api_url:
        logger.error(
            "[Row %s] Unsupported Type '%s'. ID: %s",
            row_num,
            record_type,
            auth_id
        )
        fail_count += 1
        overall_ok = False
        continue

    if not target_user and not target_pass:
        logger.warning(
            "[Row %s] ID %s: No username or password provided. Skipping.",
            row_num,
            auth_id
        )
        fail_count += 1
        overall_ok = False
        continue

    update_payload = {
        "action": "update",
        "ids": auth_id,
        "echo_request": "1"
    }

    if target_user:
        update_payload["username"] = target_user

    if target_pass:
        update_payload["password"] = target_pass

    try:
        logger.info(
            "Processing Row %s: Updating %s ID %s (%s)",
            row_num,
            record_type.capitalize(),
            auth_id,
            record_title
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

        if response.status_code == 200:
            logger.info(
                "Success - Credentials for ID %s updated. HTTP %s",
                auth_id,
                response.status_code
            )
            success_count += 1
        else:
            logger.error(
                "Failed - ID %s HTTP %s. Response: %s",
                auth_id,
                response.status_code,
                response.text[:500]
            )
            fail_count += 1
            overall_ok = False

    except Exception as e:
        logger.error(
            "Exception on Row %s (ID %s): %s",
            row_num,
            auth_id,
            str(e)
        )
        logger.error(traceback.format_exc())

        fail_count += 1
        overall_ok = False

# ---------------------------------
# Final Summary
# ---------------------------------
logger.info("=" * 70)
logger.info("Execution Summary:")
logger.info("  Total Processed: %s", success_count + fail_count)
logger.info("  Successful: %s", success_count)
logger.info("  Failed/Skipped: %s", fail_count)
logger.info("=" * 70)

if overall_ok and fail_count == 0:
    logger.info("Script completed with zero failures.")
    print("Script successful", file=ORIGINAL_STDOUT)
    sys.exit(0)

logger.error("Script completed with %s failures.", fail_count)
print("Script failed", file=ORIGINAL_STDOUT)
sys.exit(6)
