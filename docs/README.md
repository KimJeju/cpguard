# 문서

쓰는 법은 저장소 루트의 [README](../README.ko.md)([English](../README.md))와 앱 안의
[사용 가이드](../cpguard/web/guide.md)에 있습니다. 여기는 설계 결정과 그 근거를 적어 둔 곳입니다.

| 문서 | 내용 | 상태 |
|---|---|---|
| [mcp-server-design.md](mcp-server-design.md) | MCP 서버 설계. 왜 CPGuard 가 요청을 직접 보내지 않고 탐침과 오라클을 내주는지, 도구 9개의 계약 | 구현됨 |
| [large-scale.md](large-scale.md) | 수십 GB 소스와 수만 건 탐지를 다루는 전략. 싱크 사전 필터링, 요약 캐시, 서버측 페이지네이션 | 대부분 구현됨 |
| [bugfix-native-downloads.md](bugfix-native-downloads.md) | 네이티브 창(WebView2)에서만 나던 다운로드 버그 2건의 원인과 수정 | 수정됨 |
| [commercialization.md](commercialization.md) | 상용화를 검토하며 적은 시장 분석과 작업 목록 | 아이디어 |
| [promo-kit.md](promo-kit.md) | 채널별 소개 글 초안 | 초안 |

관련 기록:

- [bench/README.md](../bench/README.md) 정확도 측정 방법, 결과, 개선 기록, 한계
- [bench/tools/README.md](../bench/tools/README.md) 점수가 움직인 원인을 찾는 보조 도구
- [worklog/](../worklog) 날짜별 작업 기록
- 릴리스 노트: [v0.3.0](../packaging/RELEASE_v0.3.0.md), [v0.2.0](../packaging/RELEASE_v0.2.0.md)

`img/` 에는 README 가 쓰는 스크린샷과 구조도가 있습니다.
