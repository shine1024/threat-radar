#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Threat Radar — 탐지 결과(악성 IP)를 AWS WAF IP 세트에 반영하는 모듈
==================================================================
두뇌(detector)가 "이 IP 나빠" 라고 판정한 목록을 받아서,
AWS WAF 의 IP 세트를 갱신한다. → WAF 가 그 IP를 맨 앞에서 자동 차단.

모드 2가지:
  mock (기본): AWS 없이, "WAF 로 보낼 내용"을 화면에 출력 + blocklist.json 로 저장.
               → 흐름 확인용. 실제 AWS 자격증명 불필요.
  aws        : 실제 AWS WAF IP 세트를 boto3 로 갱신. (자격증명 + IAM 권한 필요)

쓰는 AWS API 는 단 하나: WAFv2 UpdateIPSet
  "이 IP 세트의 내용을 → 이 목록으로 바꿔줘"

코드로:
  from waf_sync import sync_blocklist
  sync_blocklist(["61.177.7.200", "91.240.9.13"], mode="mock")

CLI 로:
  python3 waf_sync.py 61.177.7.200 91.240.9.13 --mode mock
"""

import sys
import json
import argparse
from datetime import datetime, timezone


def _to_cidr(ip):
    """WAF IP 세트는 CIDR 표기를 요구. 단일 IP면 /32 (IPv6면 /128) 붙임."""
    if "/" in ip:
        return ip
    return ip + ("/128" if ":" in ip else "/32")


def sync_blocklist(ips, mode="mock", *,
                   ip_set_name=None, ip_set_id=None,
                   scope="REGIONAL", region=None,
                   out="blocklist.json"):
    """
    악성 IP 목록을 WAF IP 세트에 반영한다.

    ips          : 차단할 IP 문자열 리스트
    mode         : "mock" | "aws"
    ip_set_name  : (aws) WAF IP 세트 이름
    ip_set_id    : (aws) WAF IP 세트 ID
    scope        : (aws) "REGIONAL"(ALB용) 또는 "CLOUDFRONT"
    region       : (aws) 리전 (예: "ap-northeast-2")
    out          : (mock) 결과를 저장할 json 경로
    """
    addresses = sorted({_to_cidr(ip) for ip in ips})

    if mode == "mock":
        return _sync_mock(addresses, out)
    elif mode == "aws":
        return _sync_aws(addresses, ip_set_name, ip_set_id, scope, region)
    else:
        raise ValueError(f"알 수 없는 mode: {mode}")


def _sync_mock(addresses, out):
    payload = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "count": len(addresses),
        "addresses": addresses,
    }
    with open(out, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)

    print("┌─ [MOCK] AWS WAF IP 세트 갱신 (실제 전송 안 함) ─────────")
    print(f"│  API      : wafv2.UpdateIPSet")
    print(f"│  차단 IP   : {len(addresses)}개")
    for a in addresses:
        print(f"│    - {a}")
    print(f"│  저장      : {out}")
    print("└─ 실제 AWS 붙일 땐 mode='aws' 로만 바꾸면 됨 ───────────")
    return payload


def _sync_aws(addresses, ip_set_name, ip_set_id, scope, region):
    if not (ip_set_name and ip_set_id):
        raise ValueError("aws 모드는 ip_set_name 과 ip_set_id 가 필요합니다.")
    try:
        import boto3  # 실제 모드에서만 필요 (mock 은 의존성 없음)
    except ImportError:
        raise SystemExit("boto3 가 필요합니다:  pip install boto3")

    waf = boto3.client("wafv2", region_name=region)

    # 1) 현재 상태 읽기 → LockToken (동시 수정 충돌 방지용) 획득
    cur = waf.get_ip_set(Name=ip_set_name, Scope=scope, Id=ip_set_id)
    lock = cur["LockToken"]

    # 2) "이 목록으로 바꿔줘" 명령
    waf.update_ip_set(
        Name=ip_set_name, Scope=scope, Id=ip_set_id,
        Addresses=addresses, LockToken=lock,
    )
    print(f"[AWS] WAF IP 세트 '{ip_set_name}' 갱신 완료 — {len(addresses)}개 차단")
    return {"count": len(addresses), "addresses": addresses}


def main():
    ap = argparse.ArgumentParser(description="악성 IP → AWS WAF IP 세트 반영")
    ap.add_argument("ips", nargs="*", help="차단할 IP 들")
    ap.add_argument("--mode", choices=["mock", "aws"], default="mock")
    ap.add_argument("--name", help="(aws) IP 세트 이름")
    ap.add_argument("--id", help="(aws) IP 세트 ID")
    ap.add_argument("--scope", default="REGIONAL", help="REGIONAL(ALB) | CLOUDFRONT")
    ap.add_argument("--region", help="(aws) 예: ap-northeast-2")
    ap.add_argument("--out", default="blocklist.json")
    args = ap.parse_args()

    if not args.ips:
        print("차단할 IP 를 넣어주세요. 예:  python3 waf_sync.py 1.2.3.4 5.6.7.8")
        return
    sync_blocklist(args.ips, mode=args.mode, ip_set_name=args.name,
                   ip_set_id=args.id, scope=args.scope, region=args.region,
                   out=args.out)


if __name__ == "__main__":
    main()
