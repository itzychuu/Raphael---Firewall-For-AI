"""Local CLI helper to issue an ADMIN JWT token for RAPHAEL (e.g., for shell_run and /admin/audit)."""
import argparse
import os
import sys

# Ensure project root is importable when invoked as python scripts/issue_dev_token.py
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import load_settings  # noqa: E402
from app.security.auth import issue_access_token  # noqa: E402
from app.security.rbac import Role  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Issue a signed HS256 JWT token for local RAPHAEL administration.")
    parser.add_argument("--user", default="local_admin", help="Subject / user_id for the token")
    parser.add_argument("--role", default="ADMIN", choices=["USER", "OPERATOR", "ADMIN"], help="RBAC role")
    parser.add_argument("--ttl", type=int, default=3600, help="Token TTL in seconds (default: 3600)")
    args = parser.parse_args()

    cfg = load_settings()
    if not cfg.jwt_secret:
        print(
            "ERROR: RAPHAEL_JWT_SECRET is not set in .env.\n"
            "Generate one with:\n"
            "  python -c \"import secrets; print(secrets.token_hex(32))\"\n"
            "and set RAPHAEL_JWT_SECRET=<value> in .env.",
            file=sys.stderr,
        )
        sys.exit(1)

    token = issue_access_token(user_id=args.user, role=Role(args.role), settings=cfg, ttl_seconds=args.ttl)
    print(token)


if __name__ == "__main__":
    main()
