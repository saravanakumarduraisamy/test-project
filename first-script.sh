"""
Updated Lambda: Multi-account IAM Users Audit — Single consolidated XLSX

Changes:
- Skip AssumeRole for SOURCE_ACCOUNT (avoids self-assume AccessDenied).
- Normalize all datetimes to timezone-aware UTC before comparisons to avoid
  "can't compare offset-naive and offset-aware datetimes".
- Same output: one single Excel workbook with sheet "IAM Users" uploaded to S3.

Runtime: Python 3.9+ (openpyxl + boto3 available)
"""

import io
import csv
import time
import os
import logging
import datetime
from datetime import timezone
from typing import List, Dict, Any, Optional

import boto3
from botocore.exceptions import ClientError
from openpyxl import Workbook

# ----------------------------- Configuration (from you) -----------------------------
REGION = "ap-south-1"
BUCKET_NAME = "firewall-fortigate-test-bucket"
REPORT_KEY = "reports/iam-details.xlsx"   # base folder for IAM report

SOURCE_ENV = "UAT"
SOURCE_ACCOUNT = "234419249663"

TARGET_ACCOUNTS = [
    {"account_id": "437097720063", "role_name": "PROD-MasterSheet",       "environment": "PROD"},
    {"account_id": "842767159421", "role_name": "Lumiq-MasterSheet",      "environment": "Lumiq"},
    {"account_id": "524566954448", "role_name": "EDM-MasterSheet",        "environment": "EDM"},
    {"account_id": "241462449107", "role_name": "BaNCS-Prod-MasterSheet", "environment": "Prod-BaNCS"},
    {"account_id": "633943721120", "role_name": "BaNCS-UAT-MasterSheet",  "environment": "UAT-BaNCS"},
    {"account_id": "020250723267", "role_name": "SuperAPP-MasterSheet",   "environment": "SuperAPP"},
    {"account_id": "059370851394", "role_name": "Firewall-MasterSheet",   "environment": "Firewall"},
    {"account_id": "772988665532", "role_name": "CIDSPL-Prod-MasterSheet","environment": "CIDSPL-Prod"},
    {"account_id": "248189947188", "role_name": "EDM-Prod-MasterSheet",   "environment": "EDM-Prod"},
    {"account_id": "952035179256", "role_name": "IDAM-MasterSheet",       "environment": "IDAM"},
    {"account_id": "395455308297", "role_name": "CIDSPL-UAT-MasterSheet", "environment": "CIDSPL-UAT"}
]

# Ensure SOURCE_ACCOUNT is in targets (append if missing)
if not any(a.get('account_id') == SOURCE_ACCOUNT for a in TARGET_ACCOUNTS):
    TARGET_ACCOUNTS.append({"account_id": SOURCE_ACCOUNT, "role_name": "UAT-MasterSheet", "environment": SOURCE_ENV})

# ----------------------------- Logging -----------------------------
logger = logging.getLogger()
logger.setLevel(logging.INFO)

# ----------------------------- Helpers -----------------------------
def assume_role(account_id: str, role_name: str, region: str = REGION) -> boto3.Session:
    sts = boto3.client('sts', region_name=region)
    role_arn = f"arn:aws:iam::{account_id}:role/{role_name}"
    logger.info(f"Assuming role {role_arn}")
    resp = sts.assume_role(RoleArn=role_arn, RoleSessionName='iam-users-audit-session')
    creds = resp['Credentials']
    return boto3.Session(
        aws_access_key_id=creds['AccessKeyId'],
        aws_secret_access_key=creds['SecretAccessKey'],
        aws_session_token=creds['SessionToken'],
        region_name=region
    )

def safe_to_utc(dt) -> Optional[datetime.datetime]:
    """
    Convert a datetime-like object or ISO string to a timezone-aware UTC datetime.
    Returns None if dt is falsy or cannot be parsed.
    """
    if not dt:
        return None
    # If it's already a datetime
    if isinstance(dt, datetime.datetime):
        if dt.tzinfo is None:
            # treat naive as UTC
            return dt.replace(tzinfo=timezone.utc)
        else:
            return dt.astimezone(timezone.utc)
    # If string, try parsing common formats from credential report or API
    if isinstance(dt, str):
        s = dt.strip()
        if s in ('N/A', 'no_information', ''):
            return None
        # Common credential report formats: 'YYYY-MM-DDTHH:MM:SSZ' or with +00:00
        for fmt in ('%Y-%m-%dT%H:%M:%SZ', '%Y-%m-%dT%H:%M:%S+00:00', '%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S'):
            try:
                parsed = datetime.datetime.strptime(s, fmt)
                # treat parsed naive as UTC
                return parsed.replace(tzinfo=timezone.utc)
            except Exception:
                continue
    # Not parseable
    return None

def ensure_credential_report(iam_client, max_attempts: int = 8, sleep_seconds: float = 1.0) -> List[Dict[str, str]]:
    """
    Generate & fetch IAM credential report (CSV rows).
    """
    try:
        iam_client.generate_credential_report()
    except ClientError as e:
        logger.debug(f"generate_credential_report() returned: {e}")
    attempt = 0
    while attempt < max_attempts:
        try:
            resp = iam_client.get_credential_report()
            content = resp.get('Content')
            if not content:
                raise RuntimeError("Empty credential report")
            decoded = content.decode('utf-8')
            reader = csv.DictReader(decoded.splitlines())
            rows = [r for r in reader]
            return rows
        except ClientError as e:
            logger.info(f"get_credential_report not ready (attempt {attempt+1}/{max_attempts}): {e}")
        except Exception as e:
            logger.info(f"Credential report parse error (attempt {attempt+1}/{max_attempts}): {e}")
        attempt += 1
        time.sleep(sleep_seconds)
    logger.warning("Unable to obtain credential report after retries.")
    return []

def get_credential_for_user_from_report(user_name: str, cred_rows: List[Dict[str,str]]) -> Dict[str, Any]:
    for r in cred_rows:
        if r.get('user') == user_name:
            return r
    return {}

def list_groups_for_user(iam_client, user_name: str) -> List[str]:
    groups = []
    paginator = iam_client.get_paginator('list_groups_for_user')
    try:
        for page in paginator.paginate(UserName=user_name):
            for g in page.get('Groups', []):
                groups.append(g.get('GroupName'))
    except ClientError as e:
        logger.exception(f"list_groups_for_user error for {user_name}: {e}")
    return groups

def list_user_managed_policies(iam_client, user_name: str) -> List[Dict[str, str]]:
    res = []
    paginator = iam_client.get_paginator('list_attached_user_policies')
    try:
        for page in paginator.paginate(UserName=user_name):
            for p in page.get('AttachedPolicies', []):
                res.append({'PolicyName': p.get('PolicyName'), 'PolicyArn': p.get('PolicyArn')})
    except ClientError as e:
        logger.exception(f"list_attached_user_policies error for {user_name}: {e}")
    return res

def list_user_inline_policies(iam_client, user_name: str) -> List[str]:
    names = []
    paginator = iam_client.get_paginator('list_user_policies')
    try:
        for page in paginator.paginate(UserName=user_name):
            names.extend(page.get('PolicyNames', []))
    except ClientError as e:
        logger.exception(f"list_user_policies error for {user_name}: {e}")
    return names

def list_group_managed_policies(iam_client, group_name: str) -> List[Dict[str, str]]:
    res = []
    paginator = iam_client.get_paginator('list_attached_group_policies')
    try:
        for page in paginator.paginate(GroupName=group_name):
            for p in page.get('AttachedPolicies', []):
                res.append({'PolicyName': p.get('PolicyName'), 'PolicyArn': p.get('PolicyArn')})
    except ClientError as e:
        logger.exception(f"list_attached_group_policies error for {group_name}: {e}")
    return res

def list_group_inline_policies(iam_client, group_name: str) -> List[str]:
    names = []
    paginator = iam_client.get_paginator('list_group_policies')
    try:
        for page in paginator.paginate(GroupName=group_name):
            names.extend(page.get('PolicyNames', []))
    except ClientError as e:
        logger.exception(f"list_group_policies error for {group_name}: {e}")
    return names

def list_access_keys_for_user(iam_client, user_name: str) -> List[Dict[str, Any]]:
    res = []
    paginator = iam_client.get_paginator('list_access_keys')
    try:
        for page in paginator.paginate(UserName=user_name):
            for k in page.get('AccessKeyMetadata', []):
                res.append({
                    'AccessKeyId': k.get('AccessKeyId'),
                    'Status': k.get('Status'),
                    'CreateDate': k.get('CreateDate')
                })
    except ClientError as e:
        logger.exception(f"list_access_keys error for {user_name}: {e}")
    return res

def get_access_key_last_used(iam_client, access_key_id: str) -> Optional[Dict[str, Any]]:
    try:
        resp = iam_client.get_access_key_last_used(AccessKeyId=access_key_id)
        return resp.get('AccessKeyLastUsed')
    except ClientError as e:
        logger.exception(f"get_access_key_last_used error for {access_key_id}: {e}")
    return None

def user_has_console_access(iam_client, user_name: str) -> bool:
    try:
        iam_client.get_login_profile(UserName=user_name)
        return True
    except ClientError as e:
        code = e.response.get('Error', {}).get('Code', '')
        if code == 'NoSuchEntity':
            return False
        logger.exception(f"get_login_profile error for {user_name}: {e}")
        return False

def list_mfa_devices_for_user(iam_client, user_name: str) -> List[Dict[str, Any]]:
    try:
        resp = iam_client.list_mfa_devices(UserName=user_name)
        return resp.get('MFADevices', [])
    except ClientError as e:
        logger.exception(f"list_mfa_devices error for {user_name}: {e}")
    return []

def isoformat_dt(dt):
    if not dt:
        return ''
    if isinstance(dt, str):
        return dt
    # convert to UTC aware then isoformat
    dt_utc = safe_to_utc(dt)
    return dt_utc.isoformat() if dt_utc else ''

# ----------------------------- Report generation -----------------------------
IAM_USERS_HEADERS = [
    "Account",
    "UserName",
    "Path",
    "Groups",
    "LastActivity",
    "MFA",
    "PasswordAge",
    "ConsoleLastSignIn",
    "AccessKeyId",
    "ActiveKeyAge",
    "AccessKeyLastUsed",
    "ARN",
    "CreationTime",
    "ConsoleAccess",
    "PolicyName",
    "PolicyType",       # Managed / Inline / Group
    "AttachedVia"       # Direct / Group:<group>
]

def generate_user_rows_for_account(session: boto3.Session, account_meta: Dict[str,str]) -> List[List[Any]]:
    iam = session.client('iam', region_name=REGION)
    cred_rows = ensure_credential_report(iam)
    rows = []
    account_id = account_meta.get('account_id')

    paginator = iam.get_paginator('list_users')
    for page in paginator.paginate():
        for u in page.get('Users', []):
            user_name = u.get('UserName')
            arn = u.get('Arn')
            path = u.get('Path')
            create_time = u.get('CreateDate')
            create_time_iso = isoformat_dt(create_time)

            groups = list_groups_for_user(iam, user_name)
            groups_str = ','.join(groups) if groups else ''

            cred = get_credential_for_user_from_report(user_name, cred_rows)

            console_last_signin_raw = cred.get('password_last_used') or ''
            console_last_signin_dt = safe_to_utc(console_last_signin_raw)
            console_last_signin_str = console_last_signin_dt.isoformat() if console_last_signin_dt else ''

            pwd_changed_raw = cred.get('password_last_changed') or ''
            pwd_changed_dt = safe_to_utc(pwd_changed_raw)
            password_age_days = ''
            if pwd_changed_dt:
                try:
                    password_age_days = (datetime.datetime.utcnow().replace(tzinfo=timezone.utc) - pwd_changed_dt).days
                except Exception:
                    password_age_days = ''

            mfa_devices = list_mfa_devices_for_user(iam, user_name)
            mfa_str = 'Yes' if mfa_devices else 'No'

            access_keys = list_access_keys_for_user(iam, user_name)
            # enrich keys with LastUsed
            for k in access_keys:
                last_used = get_access_key_last_used(iam, k.get('AccessKeyId'))
                # last_used may contain 'LastUsedDate' as datetime or string; normalize
                if last_used:
                    lu = last_used.get('LastUsedDate')
                    k['LastUsedDate'] = safe_to_utc(lu)
                else:
                    k['LastUsedDate'] = None

            # build policy list
            policies = []
            user_managed = list_user_managed_policies(iam, user_name)
            for p in user_managed:
                policies.append({'PolicyName': p.get('PolicyName'), 'PolicyType': 'Managed', 'AttachedVia': 'Direct'})

            user_inline = list_user_inline_policies(iam, user_name)
            for pname in user_inline:
                policies.append({'PolicyName': pname, 'PolicyType': 'Inline', 'AttachedVia': 'Direct'})

            for g in groups:
                group_managed = list_group_managed_policies(iam, g)
                for p in group_managed:
                    policies.append({'PolicyName': p.get('PolicyName'), 'PolicyType': 'Managed', 'AttachedVia': f'Group:{g}'})
                group_inline = list_group_inline_policies(iam, g)
                for pname in group_inline:
                    policies.append({'PolicyName': pname, 'PolicyType': 'Inline', 'AttachedVia': f'Group:{g}'})

            if not policies:
                policies = [{'PolicyName': '', 'PolicyType': '', 'AttachedVia': ''}]

            if not access_keys:
                access_keys_for_loop = [None]
            else:
                access_keys_for_loop = access_keys

            console_access = 'Yes' if user_has_console_access(iam, user_name) else 'No'

            # LastActivity: build list of timezone-aware datetimes
            last_activity_candidates: List[datetime.datetime] = []
            if console_last_signin_dt:
                last_activity_candidates.append(console_last_signin_dt)
            for k in access_keys:
                lu = k.get('LastUsedDate')
                if lu:
                    # safe_to_utc returned datetime or None; ensure datetime
                    if isinstance(lu, datetime.datetime):
                        last_activity_candidates.append(lu)
                    else:
                        try:
                            maybe = safe_to_utc(lu)
                            if maybe:
                                last_activity_candidates.append(maybe)
                        except Exception:
                            pass

            last_activity_val = ''
            if last_activity_candidates:
                # All entries are timezone-aware UTC datetimes; compare safely
                latest = max(last_activity_candidates)
                last_activity_val = latest.isoformat()

            # produce rows: one per policy x access_key (with Account column)
            for p in policies:
                for k in access_keys_for_loop:
                    access_key_id = k.get('AccessKeyId') if k else ''
                    active_key_age = ''
                    access_key_last_used = ''
                    if k:
                        create_date = k.get('CreateDate')
                        create_date_dt = safe_to_utc(create_date)
                        if create_date_dt:
                            try:
                                active_key_age = (datetime.datetime.utcnow().replace(tzinfo=timezone.utc) - create_date_dt).days
                            except Exception:
                                active_key_age = ''
                        last_used_dt = k.get('LastUsedDate')
                        if isinstance(last_used_dt, datetime.datetime):
                            access_key_last_used = last_used_dt.isoformat()
                        elif last_used_dt:
                            parsed = safe_to_utc(last_used_dt)
                            access_key_last_used = parsed.isoformat() if parsed else ''

                    row = [
                        account_id or '',               # Account
                        user_name,                      # UserName
                        path or '',                     # Path
                        groups_str,                     # Groups
                        last_activity_val or '',        # LastActivity
                        mfa_str,                        # MFA
                        password_age_days,              # PasswordAge
                        console_last_signin_str or '',  # ConsoleLastSignIn
                        access_key_id,                  # AccessKeyId
                        active_key_age,                 # ActiveKeyAge
                        access_key_last_used,           # AccessKeyLastUsed
                        arn or '',                      # ARN
                        create_time_iso,                # CreationTime
                        console_access,                 # ConsoleAccess
                        p.get('PolicyName', ''),        # PolicyName
                        p.get('PolicyType', ''),        # PolicyType
                        p.get('AttachedVia', '')        # AttachedVia
                    ]
                    rows.append(row)

    return rows

def build_workbook_bytes(all_rows: List[List[Any]]) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = 'IAM Users'
    ws.append(IAM_USERS_HEADERS)
    for r in all_rows:
        ws.append([("" if c is None else c) for c in r])
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return buf.read()

def upload_report_to_s3(s3_client, data_bytes: bytes, report_key_base: str) -> str:
    date_str = datetime.datetime.utcnow().strftime('%Y%m%d')
    base, ext = os.path.splitext(report_key_base)
    key = f"{base}/iam_users_audit_{date_str}.xlsx"
    s3_client.put_object(Bucket=BUCKET_NAME, Key=key, Body=data_bytes)
    return key

# ----------------------------- Lambda handler -----------------------------
def lambda_handler(event, context):
    s3 = boto3.client('s3', region_name=REGION)
    all_rows: List[List[Any]] = []
    results = []

    for t in TARGET_ACCOUNTS:
        account_id = t['account_id']
        role_name = t['role_name']
        try:
            # Skip cross-account assume for SOURCE_ACCOUNT to avoid self-assume issues (you chose option B)
            if account_id == SOURCE_ACCOUNT:
                logger.info(f"Using local session for SOURCE account {account_id} (no AssumeRole).")
                session = boto3.Session(region_name=REGION)
            else:
                session = assume_role(account_id, role_name)

            logger.info(f"Collecting IAM users for account {account_id}")
            rows = generate_user_rows_for_account(session, t)
            logger.info(f"Collected {len(rows)} rows for account {account_id}")
            all_rows.extend(rows)
            results.append({"account_id": account_id, "status": "OK", "rows_collected": len(rows)})
        except Exception as e:
            logger.exception(f"Error processing {account_id}: {e}")
            results.append({"account_id": account_id, "status": "FAILED", "error": str(e)})

    # Build single workbook and upload
    try:
        data_bytes = build_workbook_bytes(all_rows)
        key = upload_report_to_s3(s3, data_bytes, REPORT_KEY)
        results.append({"s3_key": key, "total_rows": len(all_rows)})
        logger.info(f"Uploaded consolidated IAM Users report to s3://{BUCKET_NAME}/{key}")
    except Exception as e:
        logger.exception(f"Failed to build/upload workbook: {e}")
        results.append({"upload_status": "FAILED", "error": str(e)})

    return {"timestamp": datetime.datetime.utcnow().isoformat() + "Z", "results": results}
