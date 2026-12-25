# AI Agent & MCP 보안 감사 | 익명 시나리오 3건

**ILLUSTRATIVE SCENARIO DEMOS** — 실증 연구에서 관찰한 보안 문제 패턴을 바탕으로 재구성한 예시입니다. 실제 유료 고객 사례가 아니며, 아래 위험 등급과 개선 결과는 시나리오상의 판정입니다.

**감사 구성:** `agent-audit-kit v1.1.0` + `skill-audit-guard v4.5.0` + `mcp-runtime-guard v0.4.2`  
**등급 기준:** A가 가장 낮은 위험, F가 가장 높은 위험입니다. P0는 즉시 조치 대상으로 분류한 항목입니다.

### 1. 국내 RAG SaaS 스타트업 — 검색 에이전트의 파일·웹훅 권한 축소

**위험 등급: F → B** · **P0 3건 조치**

- **파일 도구 과다 권한:** 검색에 필요한 문서 경로만 읽도록 제한하고, 쓰기 권한을 제거했습니다.
- **웹훅 도구 과다 권한:** 승인된 목적지만 호출하도록 제한하고, 전송 가능한 필드를 명시했습니다.
- **평문 API 키:** 구성에서 키를 제거하고 기존 키를 폐기·재발급했습니다. 새 키는 시크릿 저장소에서 런타임에 주입하도록 변경했습니다.

**인계 산출물:** 도구별 권한표, 웹훅 허용 정책, 키 교체 체크리스트, 정상 검색·비허용 호출 재검증 결과서.

### 2. 핀테크 사내 MCP 챗봇 — 서버 실행·마운트·응답 통제

**위험 등급: F → B** · **P0 3건 조치**

- **버전 미고정 `npx -y` 실행:** 실행 시점의 패키지 다운로드를 제거하고, 검증한 버전과 잠금 파일을 포함한 배포 산출물로 전환했습니다.
- **광범위한 루트 마운트:** 루트 마운트를 제거하고 업무에 필요한 디렉터리만 읽기 전용으로 연결했습니다.
- **분할 응답의 시크릿 노출:** 응답 조각을 개별 검사하던 방식을 바꿨습니다. 응답을 버퍼링해 조각 경계를 포함한 전체 내용을 검사한 뒤 전달하도록 구성했습니다.

**인계 산출물:** MCP 배포·마운트 설정 변경본, 패키지 버전 검증 체크리스트, 고정된 테스트용 시크릿을 사용한 분할 응답 차단 테스트.

### 3. 개발팀 코딩 에이전트 — 숨은 지시와 셸 실행 위험 차단

**위험 등급: E → B** · **P0 2건 조치 + SARIF CI 게이트 도입**

- **숨은 유니코드 지시:** 스킬 파일에서 비가시 제어문자를 탐지하고, 해당 파일은 에이전트가 로드하기 전에 검토하도록 변경했습니다.
- **`shell=True` 실행 헬퍼:** 셸을 거치지 않는 인자 배열 호출로 교체하고, 허용된 실행 파일과 인자만 받도록 제한했습니다.
- **재발 방지:** 감사 결과를 SARIF로 CI에 게시하고, 신규 P0가 발견되면 병합을 차단하도록 설정했습니다.

**인계 산출물:** 스킬 검토 규칙, 실행 헬퍼 수정 패치, SARIF 리포트 예시, CI 게이트 설정 및 예외 승인 절차.

**English executive summary:** Three illustrative demos based on patterns observed in our empirical study—not paid-client engagements. They show how a RAG SaaS agent (F → B), an internal fintech MCP chatbot (F → B), and a coding agent (E → B) could address their highest-priority risks. Each scenario includes concrete handoff artifacts for implementation and verification.
