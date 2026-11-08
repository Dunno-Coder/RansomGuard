"""
ransomguard — 랜섬웨어 행위 기반 탐지·차단·복구 시스템의 부품 모음

실행은 프로젝트 폴더의 main.py 하나로만 한다 (python main.py --help).
이 폴더 안의 파일은 main.py 가 불러 쓰는 부품이라 직접 실행하지 않는다.

왜 파일을 역할별로 나눴나?
  - 탐지·차단·복구는 각각 다른 팀원이 맡는다. 파일이 나뉘어 있으면 서로의 코드를
    덮어쓰지 않고 동시에 작업할 수 있다 (git 충돌이 적다).
  - 한 부품을 바꿔도 나머지는 그대로 쓸 수 있다. 예: 범인 찾기를 Sysmon 이 아닌
    다른 방식으로 바꿔도 culprit.py 만 고치면 된다.

부품 구성 (경보 이후 흐름: 탐지 → 차단 → 복원 → 검증)
  [공통]
    config.py    설정값, config.json 처리 (모든 부품이 같이 씀)
    logger.py    log.jsonl 기록 (모든 부품이 같은 형식으로 씀)
  [1. 탐지]
    detector.py  폴더 감시 → 신호 수집 → 점수 → 경보 → 대응 연결
    signals.py   신호 4가지(변경률·엔트로피·확장자·미끼)의 점수 계산
    culprit.py   범인 프로세스 찾기 (Sysmon 기록 기반)
    sysmon_setup.py  Sysmon 에 기록 규칙 적용 (python main.py sysmon)
  [2. 차단]
    blocker.py   공격 프로세스 종료 + 재실행 방지 + 차단 목록 관리
  [3. 복구]
    backup.py    시작 시 자동 백업 + 파일별 SHA-256 기록
    recover.py   백업에서 복원 (선택 복원 / 전체 복원)
    verify.py    SHA-256 으로 피해 0 검증
  [시험용]
    testing/setup_test_files.py  더미 파일 만들기
    testing/attack_sim.py        가짜 랜섬웨어 (test_files 만 망가뜨림)
"""
