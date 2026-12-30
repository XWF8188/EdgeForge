#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""抽取 docs/index.html 内联 <script> 逐段 node --check。

跳过带 src 的外部脚本与非 JS type（如 application/ld+json）。
任一段语法错误即非零退出并指出段序号；node 不存在也报错
（CI 里 node 是标配，本地缺 node 时明说未检查，不假装通过）。
"""
import re
import shutil
import subprocess
import sys
import tempfile
import os

ROOT = os.path.join(os.path.dirname(__file__), "..")


def extract_scripts(html):
    scripts = []
    for match in re.finditer(r"<script([^>]*)>(.*?)</script>",
                             html, flags=re.S | re.I):
        attrs, body = match.group(1), match.group(2)
        if re.search(r"\bsrc\s*=", attrs, flags=re.I):
            continue
        type_match = re.search(r'type\s*=\s*["\']([^"\']+)["\']',
                               attrs, flags=re.I)
        if type_match and type_match.group(1).lower() not in (
                "text/javascript", "application/javascript", "module"):
            continue
        if body.strip():
            scripts.append(body)
    return scripts


def main():
    node = shutil.which("node")
    if not node:
        print("错误：找不到 node，内联 JS 未检查（不报通过）",
              file=sys.stderr)
        return 1
    with open(os.path.join(ROOT, "docs", "index.html"),
              encoding="utf-8") as f:
        scripts = extract_scripts(f.read())
    if not scripts:
        print("错误：index.html 未抽到内联脚本，检查口径异常",
              file=sys.stderr)
        return 1
    for index, body in enumerate(scripts, 1):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".js", encoding="utf-8",
                delete=False) as tmp:
            tmp.write(body)
            path = tmp.name
        try:
            result = subprocess.run([node, "--check", path],
                                    capture_output=True, text=True,
                                    timeout=60)
        finally:
            os.unlink(path)
        if result.returncode != 0:
            print("内联脚本第 %d 段语法错误：\n%s"
                  % (index, result.stderr), file=sys.stderr)
            return 1
    print("内联 JS 语法检查通过：%d 段" % len(scripts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
