# 참고 코드: 파일 버전 관리 + ONLYOFFICE 연동

작성일 2026-12-22 · 대상: safews-file, safews-onlyoffice 개발자와 사내 개발 에이전트

이 폴더는 **실제 개발의 출발점으로 삼을 참고 코드**입니다. 그대로 운영에 쓰는 코드가 아닙니다.
버전 관리 규칙과 ONLYOFFICE 연동 방식을 동작하는 형태로 보여 주는 것이 목적이고, 사내 환경에 맞춰 바꿔야 할 곳을 아래에 정리했습니다.

## 구성

```
07_reference-code/
├── safews-file/                 Spring Boot 참고 구현 (Java 17, Maven)
│   ├── src/main/java/com/safews/file/
│   │   ├── domain/              파일·버전·권한·감사 로그 테이블
│   │   ├── service/             버전 관리 핵심 로직 (FileService), 권한 판정
│   │   ├── storage/             파일 저장소 인터페이스 + 로컬 폴더 구현
│   │   ├── scan/                보안모듈 어댑터 인터페이스 + 가짜 구현
│   │   ├── audit/               감사 로그 (해시 체인)
│   │   ├── onlyoffice/          편집 설정 발급, 파일 전달, 저장 콜백, JWT
│   │   ├── auth/                요청 사용자 (개발용 헤더 방식)
│   │   └── web/                 파일·버전 API
│   ├── src/main/resources/static/index.html   동작 확인용 화면 (Vue 아님)
│   ├── src/test/                동작 규칙을 고정하는 테스트 13개
│   └── docs/schema.sql          테이블 정의 (PostgreSQL)
└── safews-onlyoffice/
    ├── docker-compose.yml       ONLYOFFICE 로컬 실행
    ├── k8s/onlyoffice.yaml      k8s 배포 초안 (미검증)
    └── fonts/                   한글 글꼴을 넣는 폴더
```

## 실행 방법

필요한 것: JDK 17 이상, Maven, Docker. 그리고 ONLYOFFICE 이미지(`onlyoffice/documentserver:10.0.0`)와
Maven 의존성(Spring Boot 3.4.1, H2, PostgreSQL 드라이버)을 받을 수 있는 사내 저장소.

```bash
# 1) ONLYOFFICE 띄우기 (사내에서는 이미지 주소를 사내 저장소로 지정)
cd safews-onlyoffice
ONLYOFFICE_IMAGE=<사내저장소>/onlyoffice/documentserver:10.0.0 docker compose up -d
#    확인: http://localhost:8080/healthcheck 가 true

# 2) safews-file 띄우기
cd ../safews-file
mvn spring-boot:run
#    확인 화면: http://localhost:8081/
```

확인 화면에서 할 수 있는 것: 파일 올리기, 새 버전 올리기, 버전 목록, 이전 버전 다운로드, 되돌리기,
공유 권한 설정, 삭제, 웹 조회, 웹 편집. 상단의 "사용자 ID"를 바꾸면 다른 사용자로 동작합니다.

- 웹 편집은 `docx`, `xlsx`, `pptx`만 됩니다. 그 밖의 형식은 웹 조회만 됩니다.
- 웹 편집을 닫으면 10초쯤 뒤 ONLYOFFICE가 저장 콜백을 보내고, 새 버전(만든 방식 `WEB_EDIT`)이 생깁니다.
- 내용에 `SECRET-BLOCK`이라는 글자가 있는 파일을 올리면 가짜 보안모듈이 반려합니다. 반려 흐름 확인용입니다.
- ONLYOFFICE 없이도 2)만 띄우면 웹 조회·편집을 뺀 나머지 기능은 모두 동작합니다.

테스트 실행: `mvn test`

## 검증한 것과 검증하지 않은 것

| 항목 | 상태 |
| --- | --- |
| `mvn test` 13개 | 통과 (2026-12-22, JDK 21) |
| ONLYOFFICE 10.0.0 Community 와 실제 연동 | 확인. 브라우저에서 웹 편집 → 닫기 → 새 버전 자동 생성, 저장된 파일에 편집 내용 포함 |
| 조회 전용 권한 | 확인. 편집 도구가 사라지고 복사가 차단됨. 편집·다운로드 요청은 서버가 403 으로 거부 |
| `docker-compose.yml` | 확인 (Linux). Windows·Mac 의 Docker Desktop 에서는 미확인 |
| `k8s/onlyoffice.yaml` | **미검증.** 공식 Docker 설정을 옮긴 초안 |
| PostgreSQL 프로필 | **미검증.** H2 로만 실행함 |
| 한글 글꼴 등록, HWP 열기 | **미검증** |
| 여러 명 동시 편집, 대용량 파일 | **미검증** |

## API

모든 요청은 `X-User-Id` 헤더로 사용자를 구분합니다(개발용).

| 메서드와 주소 | 하는 일 | 필요한 권한 |
| --- | --- | --- |
| `GET /api/file/files` | 내가 볼 수 있는 파일 목록 | 로그인 |
| `POST /api/file/files` | 새 파일 올리기 (v1) | 로그인 |
| `POST /api/file/files/{id}/versions` | 새 버전 올리기. `baseVersionNo`를 보내면 충돌 확인 | 편집 |
| `GET /api/file/files/{id}/versions` | 버전 목록 | 보기 (이전 버전 권한이 없으면 현재 버전만) |
| `GET /api/file/files/{id}/download` | 현재 버전 다운로드 | 다운로드 |
| `GET /api/file/files/{id}/versions/{no}/download` | 특정 버전 다운로드 | 다운로드 + 이전 버전 |
| `POST /api/file/files/{id}/versions/{no}/restore` | 이 버전으로 되돌리기 | 편집 + 이전 버전 |
| `PUT /api/file/files/{id}/permissions` | 공유 권한 설정 | 소유자 |
| `DELETE /api/file/files/{id}` | 삭제 (격리 보관) | 소유자 |
| `GET /api/file/onlyoffice/config?fileId=&mode=view\|edit&versionNo=` | 편집기 설정 발급 | 보기 (edit 는 편집) |
| `GET /api/file/onlyoffice/content?versionId=&exp=&sig=` | ONLYOFFICE 가 파일을 받아감 | 서명된 주소 |
| `POST /api/file/onlyoffice/callback?fileId=` | ONLYOFFICE 저장 콜백 | ONLYOFFICE 의 JWT |

## 버전 관리 규칙 (테스트로 고정되어 있음)

1. 파일을 덮어쓰지 않는다. 올릴 때마다 버전이 한 줄 추가된다. 한번 저장한 버전의 내용은 바꾸지 않는다.
2. 새 버전은 보안검사를 통과해야 "현재 버전"이 된다. 반려되면 격리 저장소로 옮기고 직전 버전을 유지한다.
   검사 중 오류가 나도 통과로 보지 않는다.
3. 되돌리기는 옛 버전을 지우지 않는다. 옛 버전의 내용을 복사한 새 버전을 만든다.
4. 업로드할 때 "내가 본 버전 번호"를 보내면, 그 사이 다른 사람이 올린 경우 409 로 알려준다.
5. 이전 버전을 보거나 받으려면 별도 권한(이전 버전)이 필요하다.
6. 삭제하면 화면에서만 사라진다. 모든 버전은 격리 저장소로 옮기고 기록은 남긴다.
7. 성공·거부·반려를 모두 감사 로그에 남긴다. 각 기록은 직전 기록의 해시를 포함해서, 중간을 고치면 검증이 실패한다.
8. 저장 위치: `pending/`(검사 전) → `files/{파일ID}/v{번호}`(정상) 또는 `quarantine/{파일ID}/v{번호}`(반려·삭제).

## ONLYOFFICE 연동 규칙

1. 화면이 `config`를 요청하면 서버가 권한을 확인하고, 권한이 반영된 설정 전체를 JWT 로 서명해 내려준다.
   화면에서 권한 값을 고쳐도 ONLYOFFICE 가 받아들이지 않는다.
2. `document.key`는 `f{파일ID}-v{버전번호}`다. 내용이 바뀌면 key 도 바뀌어야 예전 내용이 캐시에서 열리지 않는다.
3. ONLYOFFICE 에는 원본 경로를 주지 않는다. 특정 버전만 5분 동안 받을 수 있는 서명된 주소를 준다.
4. 다운로드 권한이 없으면 편집기 안의 다운로드·인쇄·복사도 끈다.
5. 콜백은 JWT 서명, key 와 주소의 파일 ID 일치, 편집 결과를 받아올 주소가 우리 ONLYOFFICE 인지를 모두 확인한다.
6. 콜백 `status`가 2(편집 끝) 또는 6(강제 저장)일 때만 새 버전을 저장하고, 응답은 `{"error":0}`이다.

## 실제 개발에서 바꿔야 할 곳

| 참고 코드의 현재 상태 | 바꿀 방향 | 위치 |
| --- | --- | --- |
| `X-User-Id` 헤더를 그대로 믿음. **누구나 남의 ID 를 쓸 수 있음** | safews 의 SSO/JWT 검증 결과에서 사용자를 꺼냄 | `auth/CurrentUser.java` |
| 파일 권한만 판정 | 사용자 유형(임직원/협력사), 관리 권한(시스템관리/보안감사), 접속 IP(RBS) 검사 추가 | `service/PermissionService.java` |
| 가짜 보안모듈 | 실제 보안모듈(cowork skill) 호출. API/MCP 어느 쪽이든 이 인터페이스 구현만 교체 | `scan/SecurityScanAdapter.java` |
| 업로드 요청 안에서 바로 검사 | 검사 대기열에 넣고 비동기 처리, 재시도와 시간 제한, 결과 알림 | `service/FileService.java` |
| 로컬 폴더 저장 | 사내 저장소(NAS, 오브젝트 스토리지), 암호화 저장, 격리 저장소 분리 | `storage/FileStorage.java` |
| 저장소 이동이 DB 와 함께 되돌려지지 않음 | 실패 시 정리하는 보정 작업 추가 | `service/FileService.java` |
| 감사 로그가 서버 1대 기준(메모리 잠금) | DB 잠금이나 사내 로그 플랫폼, 수정 불가 저장소 사용 | `audit/AuditService.java` |
| 테이블 자동 생성(`ddl-auto: update`) | Flyway 등으로 스키마 관리 | `application.yml`, `docs/schema.sql` |
| 설정 파일에 개발용 비밀 값 | k8s Secret 으로 주입. 저장소에 실제 값을 올리지 않음 | `application.yml` |
| NASCA DRM, 반출, 결재, 알림 없음 | 인수인계 문서(README, 기술구조)의 흐름대로 추가 | 신규 |
| 확인용 HTML 화면 | safews-web(Vue)에서 구현. 공식 컴포넌트 `@onlyoffice/document-editor-vue` 사용 가능 | `static/index.html` |
| `content`, `callback` 이 외부에서도 호출 가능 | Gateway 에서 클러스터 내부만 접근하도록 제한 | Ingress/Gateway 설정 |

Spring Boot 버전(3.4.1), Java 버전(17), 빌드 도구(Maven), 패키지 이름(`com.safews.file`), 테이블 접두어(`sf_`)는
임의로 정한 값입니다. **safews 레포의 규칙에 맞춰 바꾸세요.**

## 결정이 필요한 정책 (인수인계 문서의 미결 사항과 연결)

- 웹 편집 저장분도 보안검사를 할지: 참고 코드는 한다(`safews.scan.on-web-edit: true`). 반려되면 그 버전만 격리하고 직전 버전을 유지한다.
- 협력사에게 이전 버전을 보여 줄지: 참고 코드는 공유할 때 "이전 버전" 권한을 따로 켜야 보인다.
- 웹 편집 중에 다른 사람이 새 버전을 업로드하면: 참고 코드는 막지 않는다. 편집이 끝나면 그 뒤 번호의 버전으로 저장되어, 업로드한 내용이 현재 버전에서 밀려난다(이력에는 남는다). 편집 중 업로드를 막거나 경고할지 정해야 한다.
- 버전 보관 기간과 최대 개수: 참고 코드는 제한이 없다.

## 설정 값 (`safews-file/src/main/resources/application.yml`)

| 키 | 뜻 |
| --- | --- |
| `safews.onlyoffice.document-server-url` | **브라우저**가 ONLYOFFICE 에 접속하는 주소 |
| `safews.onlyoffice.document-server-internal-url` | **safews-file**이 ONLYOFFICE 에 접속하는 주소. 비우면 위와 같음. k8s 에서는 `http://onlyoffice.<namespace>.svc` |
| `safews.onlyoffice.file-service-url` | **ONLYOFFICE**가 safews-file 을 부르는 주소. 로컬은 `http://host.docker.internal:8081`, k8s 에서는 `http://safews-file.<namespace>.svc` |
| `safews.onlyoffice.jwt-secret` | ONLYOFFICE 의 `JWT_SECRET`과 같은 값. 32자 이상 권장 |
| `safews.onlyoffice.url-signing-secret` | 파일 주소 서명 키 |
| `safews.onlyoffice.content-url-ttl-seconds` | 파일 주소 유효 시간(초) |
| `safews.scan.on-web-edit` | 웹 편집 저장분의 보안검사 여부 |
| `safews.storage.root` | 로컬 저장 폴더 |

## 자주 막히는 곳

- 편집기가 문서를 내려받지 못했다는 오류를 띄우면: ONLYOFFICE 컨테이너에서 `file-service-url`로 접속되는지,
  `ALLOW_PRIVATE_IP_ADDRESS=true`가 켜져 있는지 확인한다.
- 편집기가 보안 토큰 오류를 띄우면: 양쪽 JWT 비밀 값이 다른 것이다.
- 편집을 닫아도 새 버전이 안 생기면: safews-file 로그에서 콜백 오류를 확인한다. 편집 결과를 받아오는 주소
  (`document-server-internal-url`)에 safews-file 이 접속할 수 있어야 한다.
- 폴더 경로에 한글이 있으면 일부 환경에서 Java 빌드가 실패한다. 코드 폴더는 영문 경로에 둔다.
