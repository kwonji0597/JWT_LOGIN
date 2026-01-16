### 가상환경 설정
`
python -m venv venv
venv\Scripts\activate
`

### 패키지 설치 후
`
pip install flask requests pyjwt pycryptodome flask-cors pytz
`

### 디버그 실행(ctrl + shift + D)
`
create launch.json 
justMyCode": true  : Flask 내부까지 step-in 안되게 설정
`

### 서버 3개를 각각 다른 터미널에서 실행
`
터미널2 (GIVC:5001)
python givc_server.py

터미널3 (chatPRO:5002)
python chatgivc_pro_server.py

터미널1 (AUTH:5000)
python auth_server.py
`
### 브라우저에서 테스트 순서

① GIVC 로그인 화면 접속
➡️ http://127.0.0.1:5001/login

② 로그인 (외부 간편인증 “모의”)
auth_server.py 코드 기준으로 이 계정만 성공합니다:
ID: jiyoung
PW: 1234

③ 로그인 성공 페이지에서 링크 클릭
페이지에 보이는:
ChatGIVC PRO 접속 (AES 암호화 전송)
클릭 → 자동으로 http://localhost:5002/api/auth/verify_encrypted 로 form POST → 처리 후 chatPRO 메인으로 이동

④ chatPRO 화면 확인
정상이라면 chatPRO 메인(/chat_main)이 보이고 사용자 정보/만료시간/갱신 버튼이 뜹니다.


### 디버깅 하기위한 셋팅
1. .vscode / launch.json 파일 추가
2. Run and Debug  후 F5(실행), F10(다음 줄) , F11(함수내부)