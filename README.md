# SecureSocketChat

![Python CI](https://github.com/allen8524/secure-socket-chat/actions/workflows/python-tests.yml/badge.svg)

PyNaCl 기반 암호화 채널과 자체 패킷 프로토콜을 구현한 Python 소켓 채팅 프로젝트입니다.

## 핵심 구현

- 클라이언트별 PyNaCl `Box` 암호화 채널 구성
- `4-byte length prefix + JSON header + binary payload` 패킷 framing
- 전체 채팅, 1:1 귓속말, 실험적 E2E 텍스트 whisper
- 이미지·파일 전송 및 SHA-256 무결성 검증
- TOFU 서버 fingerprint 검증과 sequence number 기반 replay 방어
- Tkinter GUI, 접속자 목록, 보안 대시보드, 패킷 관찰 기능
- `pytest`, `ruff`, `bandit`, GitHub Actions 기반 자동 검증

> 기본 구조는 클라이언트-서버 간 암호화 채널입니다. 전체 채팅과 파일 전송은 종단 간 암호화가 아니며, E2E 기능은 1:1 텍스트 whisper에만 적용됩니다.

## 기술 스택

| 영역 | 기술 |
| --- | --- |
| Language | Python 3.10+ |
| Network | socket, threading |
| Encryption | PyNaCl |
| Protocol | Length-prefix, JSON header, binary payload |
| GUI | Tkinter |
| Test / Quality | pytest, pytest-cov, ruff, bandit |
| CI | GitHub Actions |

## 실행 방법

```bash
python -m venv .venv
pip install -r requirements.txt
```

서버 실행:

```bash
python run_server.py --host 127.0.0.1 --port 9999
```

클라이언트 실행:

```bash
python run_client.py --host 127.0.0.1 --port 9999 --name alice
python run_client.py --host 127.0.0.1 --port 9999 --name bob
```

GUI에서 이름을 입력하려면 다음처럼 실행합니다.

```bash
python run_client.py
```

## 주요 명령어

| 기능 | 명령어 |
| --- | --- |
| 귓속말 | `/w 사용자명 메시지` |
| E2E whisper | `/e2e 사용자명 메시지` |
| E2E fingerprint 확인 | `/fingerprint 사용자명` |
| 보안 정보 | `/security` |
| 서버 통계 | `/stats` |
| 접속자 목록 | `/users` |

이미지와 일반 파일은 GUI의 `이미지`, `파일` 버튼으로 전송할 수 있습니다.

## 데모 및 테스트

자동 데모:

```bash
python demo.py
```

테스트와 품질 검사:

```bash
pip install -r requirements-dev.txt
ruff check .
pytest --cov=secure_chat --cov-report=term-missing
bandit -r secure_chat
```

## 문서

- [Architecture](docs/architecture.md)
- [Protocol](docs/protocol.md)
- [Security Notes](docs/security-notes.md)
- [Threat Model](docs/threat-model.md)
- [Testing](docs/testing.md)
- [CI](docs/ci.md)
- [Demo](docs/demo.md)
