### 패키지 설치 후
`
pip freeze > requirements.txt
`
--> 자동 requirements.txt에 포함됨

### 가상환경 설정
`
python -m venv venv
venv\Scripts\activate
`
### 실행
`
uvicorn main:app --reload
`
### ngrok
`
ngrok http 8000
`
https://af24-2001-e60-905d-3f12-cdd0-faad-8cb6-a4ae.ngrok-free.app/test-bot

### GET test (https://url/)
![alt text](image-1.png)

### POST test (https://url/test-bot)
![alt text](image.png)

### 슬랙 테스트 (https://url/slack/events)
![alt text](image-2.png)

### teams 테스트 (https://url/api/messages)
: teams 테스트는 manifests로 로그인 해야되기 때문에 안됨
![alt text](image-3.png)