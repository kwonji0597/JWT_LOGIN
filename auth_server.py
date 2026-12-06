"""
외부 간편인증 서버 (모의 IdP)
────────────────────────────────────────
PASS / 카카오 / 네이버 등의 인증서버 역할을 모의로 구현한 서버입니다.
Access Token + Refresh Token 발급 및 갱신 기능을 제공합니다.
"""
import requests, jwt, html, os

from dotenv import load_dotenv
from flask import Flask, request, jsonify
from datetime import datetime, timedelta, UTC

load_dotenv()          # .env 파일을 읽어옵니다

app = Flask(__name__)

# JWT 서명용 비밀키 (실제 PASS/카카오/네이버는 자체 키 사용)

# 전
# AUTH_SECRET = "auth_server_secret_456"
# AUTH_ALGO = "HS256"

# 후
AUTH_SECRET = os.environ["AUTH_SECRET"]           # 없으면 즉시 에러
AUTH_ALGO = os.getenv("AUTH_ALGO", "HS256")       # 없으면 기본값

DEMO_USER_ID = os.getenv("DEMO_USER_ID", "jiyoung")
DEMO_USER_PW = os.getenv("DEMO_USER_PW", "1234")


# 간편인증(로그인) 엔드포인트(/api/auth) : (access + refresh 토큰 발급)
@app.route("/api/auth", methods=["POST"])
def authenticate():
    """
    ▶ 간편인증(로그인) 엔드포인트
    - GIVC 서버가 사용자 ID/PW를 전달하면
      Access Token + Refresh Token 을 함께 발급합니다.
    """
    data = request.get_json(force=True)
    user_id = data.get("user_id")
    password = data.get("password")

    # 단순 비밀번호 검증 (실제는 OAuth/인증서 기반 API)
    # 전
    #if user_id == "jiyoung" and password == "1234":

    # 후
    if user_id == DEMO_USER_ID and password == DEMO_USER_PW:

        # ✅ Access Token (유효시간: 1분)
        access_payload = {
            "iss": "https://auth.example.com",
            "sub": user_id,
            "type": "access",
            "exp": datetime.now(UTC) + timedelta(minutes=1)
        }
        access_token = jwt.encode(access_payload, AUTH_SECRET, algorithm=AUTH_ALGO)



        # ✅ Refresh Token (유효시간: 5분)
        refresh_payload = {
            "iss": "https://auth.example.com",
            "sub": user_id,
            "type": "refresh",
            "exp": datetime.now(UTC) + timedelta(minutes=5)
        }
        refresh_token = jwt.encode(refresh_payload, AUTH_SECRET, algorithm=AUTH_ALGO)


        return jsonify({
            "status": "success",
            "access_token": access_token,
            "refresh_token": refresh_token,
            "expires_in": 60  # Access Token 만료 (초)
        })
    else:
        return jsonify({"status": "fail", "message": "인증 실패"}), 401



# access 토큰 검증 엔드포인트(/api/verify)
@app.route("/api/verify", methods=["POST"])
def verify_token():
    """
    ▶ Access Token 검증 엔드포인트
    - GIVC 서버가 전달한 Access Token의 유효성을 확인합니다.
    """
    data = request.get_json(force=True)
    access_token = data.get("access_token", "")

    try:
        decoded = jwt.decode(access_token, AUTH_SECRET, algorithms=[AUTH_ALGO])
        if decoded.get("type") != "access":
            return jsonify({"status": "invalid", "message": "토큰 타입이 access가 아닙니다."}), 400
        return jsonify({"status": "valid", "user": decoded})
    except jwt.ExpiredSignatureError:
        return jsonify({"status": "expired"}), 401
    except jwt.InvalidTokenError as e:
        return jsonify({"status": "invalid", "error": str(e)}), 403



# refresh 토큰 검증 엔드포인트(/api/refresh)
@app.route("/api/refresh", methods=["POST"])
def refresh_access_token():
    """
    ▶ Refresh Token을 이용해 새 Access Token 발급
    - GIVC 서버가 전달한 Refresh Token의 유효성을 검증한 뒤
      새 Access Token을 반환합니다.
    """
    data = request.get_json(force=True)
    refresh_token = data.get("refresh_token", "")

    try:
        decoded = jwt.decode(refresh_token, AUTH_SECRET, algorithms=[AUTH_ALGO])
        if decoded.get("type") != "refresh":
            return jsonify({"status": "invalid_type"}), 400

        # 새 Access Token 발급
        new_payload = {
            "iss": "https://auth.example.com",
            "sub": decoded["sub"],
            "type": "access",
            "exp": datetime.now(UTC) + timedelta(minutes=1)
        }
        new_access_token = jwt.encode(new_payload, AUTH_SECRET, algorithm=AUTH_ALGO)

        return jsonify({"status": "success", "access_token": new_access_token})
    except jwt.ExpiredSignatureError:
        return jsonify({"status": "expired"}), 401
    except jwt.InvalidTokenError as e:
        return jsonify({"status": "invalid", "error": str(e)}), 403
    
@app.get("/healthz")
def healthz():
    return {"status": "ok"}, 200

if __name__ == "__main__":
    app.run(port=5000, debug=os.getenv("FLASK_DEBUG") == "1")
