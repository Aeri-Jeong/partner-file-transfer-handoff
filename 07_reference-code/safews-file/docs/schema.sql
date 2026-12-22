-- safews-file 테이블 정의 (PostgreSQL 기준, 참고용)
-- 참고 코드는 실행 시 JPA 가 테이블을 자동으로 만든다(ddl-auto: update).
-- 실제 개발에서는 이 파일을 바탕으로 Flyway 등 마이그레이션 도구로 관리한다.

create table sf_file (
    id                 bigserial primary key,
    name               varchar(255) not null,
    owner_id           varchar(100) not null,
    status             varchar(20)  not null,      -- PENDING / ACTIVE / REJECTED / DELETED
    current_version_no integer,                    -- 검사를 통과한 버전만 가리킨다
    last_version_no    integer      not null,      -- 마지막으로 발급한 버전 번호
    created_at         timestamptz  not null,
    updated_at         timestamptz  not null,
    row_version        bigint       not null       -- 동시 업로드 충돌 감지용
);

create table sf_file_version (
    id                       bigserial primary key,
    file_id                  bigint       not null references sf_file (id),
    version_no               integer      not null,
    storage_key              varchar(500) not null,  -- pending/.. · files/.. · quarantine/..
    sha256                   varchar(64)  not null,
    size_bytes               bigint       not null,
    created_by               varchar(100) not null,
    source                   varchar(20)  not null,  -- UPLOAD / WEB_EDIT / RESTORE
    restored_from_version_no integer,
    status                   varchar(20)  not null,  -- PENDING_SCAN / ACTIVE / REJECTED / QUARANTINED
    scan_message             varchar(1000),
    created_at               timestamptz  not null,
    constraint uk_file_version_no unique (file_id, version_no)
);

create table sf_file_permission (
    id               bigserial primary key,
    file_id          bigint       not null references sf_file (id),
    user_id          varchar(100) not null,
    can_view         boolean      not null,
    can_edit         boolean      not null,
    can_download     boolean      not null,
    can_view_history boolean      not null,
    active           boolean      not null,
    constraint uk_file_user unique (file_id, user_id)
);

-- 추가만 한다. 운영에서는 이 테이블에 UPDATE / DELETE 권한을 주지 않는다.
create table sf_audit_log (
    id          bigserial primary key,
    occurred_at timestamptz  not null,
    user_id     varchar(100) not null,
    ip          varchar(64),
    action      varchar(40)  not null,
    file_id     bigint,
    version_no  integer,
    result      varchar(20)  not null,             -- SUCCESS / DENIED / REJECTED / FAILED
    detail      varchar(1000),
    prev_hash   varchar(64)  not null,
    hash        varchar(64)  not null
);
create index ix_audit_file on sf_audit_log (file_id, id);
