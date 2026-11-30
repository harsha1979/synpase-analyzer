#!/usr/bin/env python3
"""
run_all.py - run the Synapse analyzer for a fixed list of projects.

Put this file in the folder that contains the projects (next to analyse.py) and run:
    python3 run_all.py

For each project it creates report/<project>/ with report.md, summary.md and report.json.
"""

import os
import subprocess
import sys

# Analyzer script (synapse_analyzer.py from GitHub; renamed to analyse.py here)
ANALYZER = "analyse.py"

# Output folder
OUT = "report"

PROJECTS = [
    "ap167147-api_common_wso2-feature-wso2upgrade",
    "ap167147-wso2-fbt-common-feature-wso2upgrade",
    "ap167147-wso2api-accountrestriction-feature-wso2upgrade",
    "ap167147-wso2api-fbt-apiauthproxy-feature-wso2upgrade",
    "ap167147-wso2api-gnumberretrieval-feature-wso2upgrade",
    "ap167147-wso2api-rest-accountsearch-feature-wso2upgrade",
    "ap167147-wso2api-rest-echo-feature-wso2upgrade",
    "ap167147-wso2api-rest-history-feature-wso2upgrade",
    "ap167147-wso2api-rest-oeinvestor-feature-wso2upgrade",
    "ap167147-wso2api-rest-positions-feature-wso2upgrade",
    "ap167147-wso2api-rest-retirementacctfee-feature-wso2upgrade",
    "ap167147-wso2api-restproxyservice-feature-wso2upgrade",
    "ap167147-wso2api-soapproxyservice-feature-wso2upgrade",
    "ap167147-wso2esb-core-feature-wso2upgrade",
    "ap167147-wso2mi-420-external-reg-main",
    "ap167147-wso2mi-420-log-handler-feature-wso2upgrade",
]

failed = []
for project in PROJECTS:
    out_dir = os.path.join(OUT, project)
    cmd = [
        sys.executable, ANALYZER, project,
        "-o", os.path.join(out_dir, "report.md"),
        "-s", os.path.join(out_dir, "summary.md"),
        "--json", os.path.join(out_dir, "report.json"),
    ]

    print(f"\n=== {project} ===")
    print(" ".join(cmd))
    if not os.path.isdir(project):
        print("  !! project folder not found, skipped")
        failed.append(project)
        continue
    os.makedirs(out_dir, exist_ok=True)
    if subprocess.run(cmd).returncode != 0:
        failed.append(project)

print(f"\nDone. {len(PROJECTS) - len(failed)} of {len(PROJECTS)} succeeded. Reports are in ./{OUT}/")
for p in failed:
    print(f"  failed/skipped: {p}")
