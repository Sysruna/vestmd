# Sysruna / vestmd

AI 에이전트용 JIT 최소권한 위임, 파라미터 가드 및 연쇄 폐기(Cascade Revocation) 정책 엔진(`:8081`)입니다.

[English README](./README.md) · [`llms.txt`](./llms.txt) · [`llms-full.txt`](./llms-full.txt) · [서비스 매니페스트](./manifest/sysruna-service.json) · [쇼케이스](https://www.sysruna.com/oss/vestmd?lang=ko)

## 핵심 기능
- OpenID AuthZEN 1.0 및 RFC 9449 `DPoP` 기반 JIT 정책 판정 엔진
- L0~L3 부작용 위험도 분류(`/v1/vest/classify-risk`)
- RFC 9457 Problem Details 기반 Fail-Closed 거부 응답

## 빠른 시작
```bash
git clone https://github.com/Sysruna/vestmd.git
```

## 생태계 호환성 및 라이선스
- **독립 실행 우선**: 다른 모듈 없이 단독으로 설치·실행·검증할 수 있습니다.
- **공통 계약**: Draft 2020-12 JSON Schema(`v0.2.2` 바이트 잠금) 및 RFC 9457 Problem Details 준수.
- **MSA 오케스트레이션**: [`Sysruna/ereon`](https://github.com/Sysruna/ereon) 뒤에 표준 HTTP/MCP 인터페이스로 연결됩니다.
- **라이선스 및 기여**: `Apache-2.0` (`git commit -s` DCO 1.1 서명 필수). 보안 제보: [`SECURITY.md`](./SECURITY.md) / `space@sysruna.com`.
