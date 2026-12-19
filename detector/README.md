# detector — 로그 기반 탐지기 (방식 A)

접근 로그를 읽어서 IP별 행동을 누적하고, 행위 기반 점수로 악성 세션을 가려낸다.
표준 라이브러리만 쓰므로 별도 설치가 필요 없다 (Python 3.8+).

## 실행

```bash
# 샘플 로그 분석
python3 detector.py ../samples/access.log

# JSON 출력 (다른 시스템에 넘기거나 레이더에 먹일 때)
python3 detector.py ../samples/access.log --json

# 실시간 모드: 실제 로그를 꼬리물기 (방식 A 실전)
tail -f /var/log/nginx/access.log | python3 detector.py -
```

## 출력 예시

```
🛰  THREAT RADAR — 탐지 결과
   총 세션 6  |  악성 3  |  의심 0  |  정상 3

   IP                 점수  판정      요청    rpm  대응
   ──────────────────────────────────────────────────────
   61.177.7.200      100  악성      10    200  Tarpit 지연 + 가짜응답
        └ 요청 속도 과다: 200 rpm (+35)
        └ 순차 ID 열거: 9회 연속 (+30)
        └ 대량 다운로드: 4건 (+25)
        └ 비정상 User-Agent: 탐지됨 (+15)
   91.240.9.13       100  악성       3     60  영구 차단
        └ 허니토큰 접근: ⚠ 확정 (+100)
   ...
⛔ 차단 목록 (blocklist)
   61.177.7.200   # 100점 · Tarpit 지연 + 가짜응답
```

## 튜닝

`detector.py` 상단 `RULES` 와 `HONEYTOKENS` 만 바꾸면 된다.

- 오탐(정상을 악성으로)이 많다 → `threshold` 를 올리거나 각 `cap` 을 낮춘다
- 놓치는 게 많다 → 반대로
- 우리 서비스의 실제 가짜 경로를 `HONEYTOKENS` 에 등록
- 다운로드로 칠 경로를 `DOWNLOAD_PATH` 정규식에 추가

## 로그 포맷이 다르면

지금은 nginx combined 포맷(`LOG_RE`)을 가정한다.
우리 서비스 로그 샘플을 주면 그에 맞게 파서를 바꿔주면 된다.
핵심 로직(`Session`, `score_it`)은 포맷과 무관하게 그대로 재사용된다.

## 다음 단계

- [ ] 차단 목록을 실제로 iptables/WAF에 반영 (`--emit` 옵션)
- [ ] 세션 상태를 메모리 → Redis 로 (여러 서버 공유, TTL 자동정리)
- [ ] 탐지 결과(JSON)를 web/radar.html 에 실시간 연결 (WebSocket)
- [ ] 운영 스택이 Java/Spring이면 Spring 필터로 포팅
