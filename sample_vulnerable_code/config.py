"""
Sample config file — DELIBERATELY contains fake, non-functional secrets
for demonstrating and testing the secret detector. None of these are
real credentials.
"""

import os

# AWS credentials (fake)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# GitHub token (fake)
GITHUB_TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"

# Database connection (fake)
DATABASE_URL = "postgres://admin:SuperSecret123@db.example.com:5432/production"

# Hardcoded password (fake)
password = "hunter2fakepassword"

# Generic API key (fake)
api_key = "sk_test_51ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh"

# Slack webhook (fake)
SLACK_WEBHOOK = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"

# This is fine — reads from environment, no hardcoded secret
real_api_key = os.environ.get("API_KEY")
