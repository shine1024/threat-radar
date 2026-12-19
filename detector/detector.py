#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Threat Radar — 로그 기반 탐지기 (방식 A)
========================================
nginx combined 포맷 접근 로그를 읽어서, IP(정체)별로 행동을 누적하고
행위 기반 점수를 매겨 악성 세션을 가려낸다.

이 파일이 "탐지 두뇌"다. web/radar.html 의 scoreSession() 과 같은 로직을
서버 쪽 Python 으로 구현한 것. 실전에서는 입력만 '실시간 로그 tail' 로 바꾸면 된다.

사용법:
    python3 detector.py ../samples/access.log
    python3 detector.py ../samples/access.log --json       # 결과를 JSON 으로
    tail -f /var/log/nginx/access.log | python3 detector.py -   # 실시간(stdin)

의존성: 표준 라이브러리만 사용 (설치 불필요)
"""

import sys
import re
import json
import argparse
from datetime import datetime
from collections import defaultdict

# ─────────────────────────────────────────────────────────────
# 설정: 임계값과 가중치 — 실전 튜닝은 여기 숫자만 바꾸면 된다
# ─────────────────────────────────────────────────────────────
RULES = {
    "rate":      {"per_min": 60,  "cap": 35, "label": "요청 속도 과다"},
    "enum":      {"step": 6,      "cap": 30, "label": "순차 ID 열거(enumeration)"},
    "download":  {"step": 9,      "cap": 25, "label": "대량 다운로드"},
    "ua":        {"score": 15,                "label": "비정상 User-Agent"},
    "honeytoken":{"score": 100,               "label": "허니토큰 접근(즉시 악성)"},
    "threshold": {"suspicious": 40, "malicious": 70},
}

# 아무도 모르는 가짜 경로/계정 — 여기 접근 = 100% 악성
HONEYTOKENS = {"/honey/account_7731", "/api/internal/export_all", "/admin/backup.sql"}

# 자동화 도구 흔적 (보조 신호)
BAD_UA = re.compile(r"(curl|wget|python-requests|Go-http-client|libwww|scrapy|^-?$)", re.I)

# 다운로드로 간주할 경로 패턴
DOWNLOAD_PATH = re.compile(r"(/download|/export|\.csv|\.xlsx|\.zip|report)", re.I)

# nginx combined 로그 파서
#   IP - - [18/Dec/2026:10:00:01 +0900] "GET /path?q=1 HTTP/1.1" 200 1234 "ref" "ua"
LOG_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d+) (?P<bytes>\S+) '
    r'"[^"]*" "(?P<ua>[^"]*)"'
)

ID_RE = re.compile(r"[?&]id=(\d+)")


class Session:
    """한 정체(IP)의 누적 행동 상태"""
    __slots__ = ("ip", "first_ts", "last_ts", "total", "enum_run", "last_id",
                 "downloads", "ua_bad", "honeytoken", "score", "verdict",
                 "action", "reasons")

    def __init__(self, ip):
        self.ip = ip
        self.first_ts = None
        self.last_ts = None
        self.total = 0
        self.enum_run = 0
        self.last_id = None
        self.downloads = 0
        self.ua_bad = False
        self.honeytoken = False
        self.score = 0
        self.verdict = "normal"
        self.action = "허용"
        self.reasons = []

    def observe(self, ts, path, ua):
        """요청 1건을 반영 (2단계: 특징 추출)"""
        self.total += 1
        if self.first_ts is None:
            self.first_ts = ts
        self.last_ts = ts

        # 순차 ID 열거 감지
        m = ID_RE.search(path)
        if m:
            cur = int(m.group(1))
            if self.last_id is not None and abs(cur - self.last_id) <= 2:
                self.enum_run += 1
            else:
                self.enum_run = 0
            self.last_id = cur

        # 다운로드
        if DOWNLOAD_PATH.search(path):
            self.downloads += 1

        # UA 이상
        if BAD_UA.search(ua or ""):
            self.ua_bad = True

        # 허니토큰 (경로에서 쿼리 떼고 비교)
        base = path.split("?", 1)[0]
        if base in HONEYTOKENS:
            self.honeytoken = True

    def rpm(self):
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        secs = (self.last_ts - self.first_ts).total_seconds()
        minutes = max(secs / 60.0, 0.05)  # 최소 3초 가정 (0 나눗셈 방지)
        return self.total / minutes

    def score_it(self):
        """3~4단계: 점수화 & 판정"""
        score = 0
        reasons = []

        r = self.rpm()
        if r > RULES["rate"]["per_min"]:
            pts = min((r - RULES["rate"]["per_min"]) / RULES["rate"]["per_min"] * RULES["rate"]["cap"],
                      RULES["rate"]["cap"])
            score += pts
            reasons.append((RULES["rate"]["label"], f"{r:.0f} rpm", pts))

        if self.enum_run > 2:
            pts = min(self.enum_run * RULES["enum"]["step"], RULES["enum"]["cap"])
            score += pts
            reasons.append((RULES["enum"]["label"], f"{self.enum_run}회 연속", pts))

        if self.downloads > 1:
            pts = min(self.downloads * RULES["download"]["step"], RULES["download"]["cap"])
            score += pts
            reasons.append((RULES["download"]["label"], f"{self.downloads}건", pts))

        if self.ua_bad:
            score += RULES["ua"]["score"]
            reasons.append((RULES["ua"]["label"], "탐지됨", RULES["ua"]["score"]))

        if self.honeytoken:
            score = RULES["honeytoken"]["score"]
            reasons = [(RULES["honeytoken"]["label"], "⚠ 확정", 100)]

        self.score = min(round(score), 100)
        self.reasons = reasons

        th = RULES["threshold"]
        if self.score >= th["malicious"]:
            self.verdict = "malicious"
            self.action = "영구 차단" if self.honeytoken else "Tarpit 지연 + 가짜응답"
        elif self.score >= th["suspicious"]:
            self.verdict = "suspicious"
            self.action = "감시 강화 + 레이트리밋"
        else:
            self.verdict = "normal"
            self.action = "허용"
        return self


def parse_time(s):
    try:
        return datetime.strptime(s.split()[0], "%d/%b/%Y:%H:%M:%S")
    except Exception:
        return None


def process(lines):
    """1단계: 정체별로 묶기 + 관찰"""
    sessions = {}
    for line in lines:
        m = LOG_RE.search(line)
        if not m:
            continue
        ip = m.group("ip")
        ts = parse_time(m.group("time"))
        s = sessions.get(ip)
        if s is None:
            s = sessions[ip] = Session(ip)
        s.observe(ts, m.group("path"), m.group("ua"))
    for s in sessions.values():
        s.score_it()
    return sessions


# ─────────────────────────────────────────────────────────────
# 출력
# ─────────────────────────────────────────────────────────────
C = {"malicious": "\033[91m", "suspicious": "\033[93m", "normal": "\033[92m",
     "dim": "\033[2m", "bold": "\033[1m", "reset": "\033[0m"}
VTXT = {"malicious": "악성", "suspicious": "의심", "normal": "정상"}


def report(sessions, use_json=False):
    ordered = sorted(sessions.values(), key=lambda s: -s.score)

    if use_json:
        out = [{
            "ip": s.ip, "score": s.score, "verdict": s.verdict, "action": s.action,
            "requests": s.total, "rpm": round(s.rpm(), 1), "downloads": s.downloads,
            "enum_run": s.enum_run, "ua_bad": s.ua_bad, "honeytoken": s.honeytoken,
            "reasons": [{"label": r[0], "value": r[1], "points": round(r[2])} for r in s.reasons],
        } for s in ordered]
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return

    mal = [s for s in ordered if s.verdict == "malicious"]
    susp = [s for s in ordered if s.verdict == "suspicious"]

    print(f"\n{C['bold']}🛰  THREAT RADAR — 탐지 결과{C['reset']}")
    print(f"   총 세션 {len(ordered)}  |  {C['malicious']}악성 {len(mal)}{C['reset']}"
          f"  |  {C['suspicious']}의심 {len(susp)}{C['reset']}"
          f"  |  {C['normal']}정상 {len(ordered)-len(mal)-len(susp)}{C['reset']}\n")
    print(f"   {'IP':<16}{'점수':>5}  {'판정':<5}{'요청':>5}{'rpm':>7}  대응")
    print("   " + "─" * 62)
    for s in ordered:
        c = C[s.verdict]
        print(f"   {c}{s.ip:<16}{s.score:>5}  {VTXT[s.verdict]:<5}{C['reset']}"
              f"{s.total:>5}{s.rpm():>7.0f}  {c}{s.action}{C['reset']}")
        if s.verdict != "normal":
            for label, val, pts in s.reasons:
                print(f"        {C['dim']}└ {label}: {val} (+{round(pts)}){C['reset']}")

    if mal:
        print(f"\n{C['malicious']}{C['bold']}⛔ 차단 목록 (blocklist){C['reset']}")
        for s in mal:
            print(f"   {s.ip}   # {s.score}점 · {s.action}")
        print(f"\n   {C['dim']}# 실전에선 이 목록을 방화벽/WAF/iptables 로 내보냄{C['reset']}")
        print(f"   {C['dim']}# 예: iptables -A INPUT -s <IP> -j DROP{C['reset']}")
    print()


def main():
    ap = argparse.ArgumentParser(description="Threat Radar 로그 기반 탐지기")
    ap.add_argument("logfile", help="접근 로그 경로 ('-' 는 stdin)")
    ap.add_argument("--json", action="store_true", help="JSON 출력")
    ap.add_argument("--push", action="store_true",
                    help="악성 IP를 WAF IP세트에 반영 (기본 mock 모드)")
    ap.add_argument("--push-mode", choices=["mock", "aws"], default="mock",
                    help="--push 시 반영 방식 (mock: AWS 없이 흉내 / aws: 실제)")
    args = ap.parse_args()

    if args.logfile == "-":
        lines = sys.stdin
        sessions = process(lines)
    else:
        with open(args.logfile, encoding="utf-8", errors="replace") as f:
            sessions = process(f)

    report(sessions, use_json=args.json)

    if args.push:
        bad = [s.ip for s in sessions.values() if s.verdict == "malicious"]
        if bad:
            from waf_sync import sync_blocklist
            print()
            sync_blocklist(bad, mode=args.push_mode)
        else:
            print("\n차단할 악성 IP 없음.")


if __name__ == "__main__":
    main()
