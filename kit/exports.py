"""Files for other tools: spreadsheets and tickets."""

import csv
import io
import json
import re

ISSUE_COLUMNS = (
    "score", "severity", "status", "name", "host", "place", "cves", "exploited", "owner", "first_seen", "last_seen",
    "fixed_at", "accepted_until", "reason", "effort", "first_step", "found_by", "found_through", "description", "id",
)  # fmt: skip
ASSET_COLUMNS = (
    "host", "ips", "ports", "sites", "technologies", "open_issues", "top_score", "new", "first_seen", "last_seen",
    "found_through", "cloud", "ownership", "confidence", "tags",
)  # fmt: skip


# A cell that starts like this runs as a formula. Where the decimal sign is a comma, spreadsheets
# split at semicolons instead, so the text after one can become a cell of its own.
FORMULA = re.compile(r"""(^|;)([\s"]*)(?=[=+\-@|%＝＋－＠])""")


def cell(value):
    """Text for one cell, on one line."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        return value
    text = "; ".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value)
    text = " ".join(text.split())
    return FORMULA.sub(r"\1\2'", text)


def _csv(columns, rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([cell(row[column]) for column in columns])
    return "\ufeff" + out.getvalue()  # Excel reads UTF-8 only with this mark


def _ways(state):
    """{host: how it was found}, e.g. "certificate logs" or "link on www.example.com"."""
    from .view import found_through

    known = {asset["host"] for asset in state["assets"]}
    return {asset["host"]: found_through(asset["host"], asset["path"], known)[1] for asset in state["assets"]}


def issues_csv(state):
    ways = _ways(state)
    return _csv(
        ISSUE_COLUMNS,
        (
            {
                **issue,
                "score": issue["score"]["value"],
                "effort": issue["playbook"]["effort"],
                "first_step": next(iter(issue["playbook"]["steps"]), ""),
                "found_by": issue["module"],
                "found_through": ways.get(issue["host"], ""),
            }
            for issue in state["issues"]
        ),
    )


def assets_csv(state):
    ways = _ways(state)
    return _csv(
        ASSET_COLUMNS,
        (
            {
                **asset,
                "sites": [site["url"] for site in asset["sites"]],
                "technologies": [f"{t['name']} {t['version']}".strip() for t in asset["tech"]],
                "found_through": ways[asset["host"]],
                "cloud": (asset["cloud"] or {}).get("text"),
                "ownership": asset["mine"]["state"],
                "confidence": asset["mine"]["score"],
                "tags": asset["mine"]["tags"],
            }
            for asset in state["assets"]
        ),
    )


def issues_json(state):
    shown = {"target": state["target"]["name"], "generated": state["generated"], "issues": state["issues"]}
    return json.dumps(shown, indent=2) + "\n"
