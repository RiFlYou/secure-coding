# Secure Coding — Tiny Second-hand Shopping Platform

Flask + Flask-SocketIO로 만든 중고거래 웹 서비스입니다.
회원가입/로그인, 상품 등록·검색·구매, 실시간 채팅(전체/1:1), 신고 및 자동 차단, 관리자 페이지, 유저 간 송금 기능을 제공합니다.

## 1. 환경 설정

미니콘다(또는 아나콘다)가 없다면 먼저 설치하세요: https://docs.anaconda.com/free/miniconda/index.html

\`\`\`bash
git clone <이 저장소 URL>
cd secure-coding
conda env create -f enviroments.yaml
conda activate secure_coding
\`\`\`

## 2. 실행 전 환경변수 설정

| 환경변수 | 필수 여부 | 설명 |
|---|---|---|
| `FLASK_SECRET_KEY` | 필수 | 세션 쿠키 서명용 키. 매번 새로 생성해서 설정 |
| `ADMIN_USERNAMES` | 선택 | 관리자로 지정할 계정명(쉼표로 여러 개 가능). **먼저 회원가입한 뒤** 설정하고 서버를 재시작해야 반영됨 |
| `FLASK_DEBUG` | 선택 | `1`이면 디버그 모드 (로컬 개발용, 기본값 `0`) |
| `FLASK_HTTPS` | 선택 | `1`이면 HTTPS/WSS로 실행 (아래 3-2 참고, 기본값 `0`) |

\`\`\`bash
export FLASK_SECRET_KEY=$(python3 -c "import os; print(os.urandom(32).hex())")
export ADMIN_USERNAMES=관리자로쓸계정명
\`\`\`

## 3. 실행

### 3-1. 기본 실행 (HTTP)

\`\`\`bash
python app.py
\`\`\`

`http://localhost:5000` 으로 접속합니다.

### 3-2. HTTPS/WSS로 실행 (선택)

자체 서명 인증서를 최초 1회 생성한 뒤:

\`\`\`bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 365 -subj "/CN=localhost"
export FLASK_HTTPS=1
python app.py
\`\`\`

`https://localhost:5000` 으로 접속합니다 (자체 서명 인증서라 브라우저 경고가 뜨면 "고급 → 계속 진행"으로 접속).

### 3-3. 관리자 계정 만들기

1. 일반적으로 회원가입 (`/register`)
2. 그 계정명을 `ADMIN_USERNAMES` 환경변수에 설정
3. 서버 재시작 → 해당 계정으로 로그인하면 nav에 "관리자" 메뉴가 나타남

## 4. 외부에서 테스트하고 싶다면 (선택)

\`\`\`bash
sudo snap install ngrok
ngrok http 5000
\`\`\`

## 5. 스키마가 바뀐 경우

개발 중 DB 스키마(컬럼)가 추가/변경된 적이 있다면, 기존 `market.db`가 새 컬럼을 인식하지 못해 에러가 날 수 있습니다. 이 경우:

\`\`\`bash
rm -f market.db
python app.py
\`\`\`

⚠️ 위 명령은 기존에 가입된 계정/상품/채팅 데이터를 전부 삭제합니다.

## 6. 참고

- `secure_coding_checklist.csv`: 보안 체크리스트 원본
- 보안 취약점 패치 및 구현 과정 상세 내용은 별도 보고서(PDF) 참고