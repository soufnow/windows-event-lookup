"""
Windows Event ID Lookup - Quick reference for common Windows Event IDs.
"""

import argparse
import json
import sys
from typing import Dict, List


EVENT_IDS: List[Dict[str, str]] = [
    {"id": "4624", "category": "Security", "label": "Logon", "description": "An account was successfully logged on"},
    {"id": "4625", "category": "Security", "label": "Logon Failure", "description": "An account failed to log on"},
    {"id": "4634", "category": "Security", "label": "Logoff", "description": "An account was logged off"},
    {"id": "4647", "category": "Security", "label": "User Logoff", "description": "User initiated logoff"},
    {"id": "4688", "category": "Security", "label": "Process Create", "description": "A new process was created"},
    {"id": "4689", "category": "Security", "label": "Process Exit", "description": "A process has exited"},
    {"id": "4697", "category": "Security", "label": "Service Install", "description": "A service was installed"},
    {"id": "4698", "category": "Security", "label": "Scheduled Task", "description": "A scheduled task was created"},
    {"id": "4702", "category": "Security", "label": "Scheduled Task", "description": "A scheduled task was updated"},
    {"id": "4719", "category": "Security", "label": "Audit Policy", "description": "System audit policy changed"},
    {"id": "4720", "category": "Security", "label": "User Created", "description": "A user account was created"},
    {"id": "4722", "category": "Security", "label": "User Enabled", "description": "A user account was enabled"},
    {"id": "4723", "category": "Security", "label": "Password Change", "description": "An attempt was made to change an account password"},
    {"id": "4724", "category": "Security", "label": "Password Reset", "description": "An attempt was made to reset an account password"},
    {"id": "4725", "category": "Security", "label": "User Disabled", "description": "A user account was disabled"},
    {"id": "4726", "category": "Security", "label": "User Deleted", "description": "A user account was deleted"},
    {"id": "4732", "category": "Security", "label": "Group Add", "description": "A member was added to a security-enabled local group"},
    {"id": "4733", "category": "Security", "label": "Group Remove", "description": "A member was removed from a security-enabled local group"},
    {"id": "4738", "category": "Security", "label": "User Changed", "description": "A user account was changed"},
    {"id": "4740", "category": "Security", "label": "Account Lockout", "description": "A user account was locked out"},
    {"id": "4768", "category": "Security", "label": "Kerberos TGT", "description": "A Kerberos authentication ticket was requested"},
    {"id": "4769", "category": "Security", "label": "Kerberos TGS", "description": "A Kerberos service ticket was requested"},
    {"id": "4776", "category": "Security", "label": "NTLM Auth", "description": "NTLM authentication was attempted"},
    {"id": "4798", "category": "Security", "label": "Group Enumeration", "description": "A user's local group membership was enumerated"},
    {"id": "7045", "category": "System", "label": "Service Install", "description": "A service was installed in the system"},
    {"id": "7036", "category": "System", "label": "Service Status", "description": "The service entered a running/stopped state"},
    {"id": "1102", "category": "Security", "label": "Log Cleared", "description": "The audit log was cleared"},
    {"id": "4688", "category": "Security", "label": "Process Create", "description": "A new process was created"},
]


def lookup_by_id(event_id: str) -> List[Dict[str, str]]:
    return [row for row in EVENT_IDS if row["id"] == event_id]


def lookup_by_category(category: str) -> List[Dict[str, str]]:
    category_lower = category.lower()
    return [row for row in EVENT_IDS if row["category"].lower() == category_lower]


def lookup_by_text(query: str) -> List[Dict[str, str]]:
    needle = query.lower()
    return [
        row
        for row in EVENT_IDS
        if needle in row["label"].lower() or needle in row["description"].lower()
    ]


def print_table(rows: List[Dict[str, str]], quiet: bool = False) -> None:
    if not quiet:
        print("=" * 62)
        print("     WINDOWS EVENT ID LOOKUP")
        print("=" * 62)

    if not rows:
        print("No matches found.")
        if not quiet:
            print("\nMore tools: https://entrytocyber.com")
            print("=" * 62)
        return

    header = f"{'ID':<6} {'Category':<10} {'Label':<18} Description"
    print(header)
    print("-" * len(header))
    for row in rows:
        line = f"{row['id']:<6} {row['category']:<10} {row['label']:<18} {row['description']}"
        print(line)

    if not quiet:
        print("\nMore tools: https://entrytocyber.com")
        print("=" * 62)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Windows Event ID Lookup - Find common Event IDs by number or text."
    )
    parser.add_argument("query", nargs="?", help="Event ID, category, or text")
    parser.add_argument("-i", "--id", help="Exact Event ID (e.g., 4624)")
    parser.add_argument("-c", "--category", help="Category filter (Security/System)")
    parser.add_argument("-s", "--search", help="Search by label/description")
    parser.add_argument("--list", action="store_true", help="List all known IDs")
    parser.add_argument("-j", "--json", action="store_true", help="Output JSON")
    parser.add_argument("-q", "--quiet", action="store_true", help="Output rows only")

    args = parser.parse_args()

    if args.list:
        rows = EVENT_IDS
    else:
        event_id = args.id
        category = args.category
        search = args.search

        if args.query and not event_id and not category and not search:
            if args.query.isdigit():
                event_id = args.query
            elif args.query.lower() in {"security", "system", "application"}:
                category = args.query
            else:
                search = args.query

        if event_id:
            rows = lookup_by_id(event_id)
        elif category:
            rows = lookup_by_category(category)
        elif search:
            rows = lookup_by_text(search)
        else:
            parser.print_help()
            return 1

    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print_table(rows, quiet=args.quiet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
