"""
GIVC 분석시스템 서버
────────────────────────────────────────
1️⃣ 사용자가 로그인 시도
2️⃣ 외부 인증서버(IdP)로 로그인 요청
3️⃣ 인증 성공 → Access Token + Refresh Token 수신
4️⃣ Access Token 검증 (만료 시 Refresh로 갱신)
5️⃣ 내부용 JWT 생성
6️⃣ AES-256-GCM으로 JWT 암호화하여 chatGIVC PRO로 전송
"""
import requests, jwt, html, os

from flask import Flask, request, redirect, session, jsonify
from datetime import datetime, timedelta, UTC
from common_crypto import aes_gcm_encrypt
from dotenv import load_dotenv
load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ["GIVC_SESSION_SECRET"]

# 외부 인증서버와 chatGIVC PRO 주소
AUTH_SERVER = os.getenv("AUTH_SERVER", "http://localhost:5000")
CHATPRO = os.getenv("CHATPRO", "http://localhost:5002")

# GIVC JWT 서명용 비밀키
GIVC_SECRET = os.environ["GIVC_SECRET"]
GIVC_ALGO = os.getenv("GIVC_ALGO", "HS256")

@app.route("/login", methods=["GET"])
def login_form():
    """
    ▶ 사용자 로그인 폼
    - 사용자가 ID/PW 입력 → 외부 인증서버로 전달
    """
    return """
    <h2>GIVC 로그인 (외부 간편인증 연동)</h2>
    <form action="/login" method="post">
      아이디: <input name="user_id" /><br>
      비밀번호: <input name="password" type="password" /><br>
      <input type="submit" value="로그인" />
    </form>
    """


# login 시 - Access / Refresh Token 모두 session에 저장
@app.route("/login", methods=["POST"])
def login():
    """
    ▶ 외부 인증서버 호출 → Access Token + Refresh Token 획득
    """
    user_id = request.form.get("user_id")
    password = request.form.get("password")


    # 외부 인증서버(AUTH) 로 로그인 요청 (모의)
    resp = requests.post(f"{AUTH_SERVER}/api/auth", 
                         json={"user_id": user_id, "password": password}, 
                         timeout=5)



    # 외부 인증서버(AUTH) 에서 받아온 (access + refresh) 토큰을 session에 저장
    if resp.status_code == 200 and resp.json().get("status") == "success":
        data = resp.json()
        # ✅ Access / Refresh Token 모두 session에 저장
        session["access_token"] = data["access_token"]
        session["refresh_token"] = data["refresh_token"]
        session["user_id"] = user_id
        safe_user_id = html.escape(str(session.get("user_id", "")), quote=True)

        return f"""
        ✅ 간편인증 성공<br><br>
        Access Token: {session['access_token']}<br>
        Refresh Token: {session['refresh_token']}<br>
        사용자아이디: {safe_user_id}<br><br>
        <a href="/issue_and_send">ChatGIVC PRO 접속 (AES 암호화 전송)</a>
        """
    else:
        return "❌ 간편인증 실패", 401
    

# jwt 토큰을 전송하기 위해, access token 검증 후, 내부 JWT 생성 → AES 암호화 → chatGIVC PRO로 전송
@app.route("/issue_and_send", methods=["GET"])
def issue_and_send():
    """
    ▶ 내부 JWT 생성 → AES 암호화 → chatGIVC PRO 전송
    """
    if "access_token" not in session:
        return redirect("/login")


    # 1. Access Token 검증 (Auth 서버로 부터 받은 access token을 다시 한번더 auth서버에 검증 요청)
    v = requests.post(f"{AUTH_SERVER}/api/verify",
                      json={"access_token": session["access_token"]})


    # 2. Access Token이 만료되었을 경우 refresh_access_token() 호출
    if v.status_code != 200 or v.json().get("status") != "valid":
        print("⚠️ Access Token expired or invalid, attempting refresh...")

        if refresh_access_token():
            v = requests.post(f"{AUTH_SERVER}/api/verify",
                              json={"access_token": session["access_token"]})
        else:
            return "❌ Refresh Token도 만료됨. 다시 로그인 필요.", 401    


    # 3. 새 JWT 생성 (내부용) - exp 2분 (여기서 처음으로 exp 설정)
    payload = {
        "iss": "https://givc.or.kr",
        "aud": "https://chatgivc-pro.kr",
        "user_id": session["user_id"],
        "role": "RESEARCHER",
        "organization": "한국기계산업진흥회",
        "exp": datetime.now(UTC) + timedelta(minutes=2),
        "refresh_token": session["refresh_token"]  # chatGIVC PRO가 필요 시 사용할 수 있도록 포함
    }

    # jwt.encode : 서버가 서명한 JSON 데이터 
    # ([Header].[Payload].[Signature] 각 부분을 Base64URL로 인코딩한 문자열로 붙인 게 최종 JWT)
    # 1. Header 생성 (자동으로) : {"alg": "HS256", "typ": "JWT"}
    # 2. Payload 생성 (위의 payload dict)
    # 3. Signature 생성 (HMAC-SHA256 with GIVC_SECRET)
    # 최종적으로 1.2.3 (Header.Payload.Signature) 를 합친 JWT 문자열을 반환
    jwt_token = jwt.encode(payload, GIVC_SECRET, algorithm=GIVC_ALGO)


    # ④ AES-256-GCM 암호화
    encrypted = aes_gcm_encrypt(jwt_token.encode())



    # 값에 특수문자 있을 수 있어 HTML escape
    iv = html.escape(encrypted["iv"])
    ct = html.escape(encrypted["ciphertext"])
    tag = html.escape(encrypted["tag"])

    
    return f"""
    <!DOCTYPE html>
    <html lang="ko">
    <head>
        <meta charset="UTF-8">
        <title>보안 전송 중...</title>
    </head>
    <body style="font-family:Arial;margin:30px">
        <h3>chatGIVC PRO로 보안 전송 중...</h3>
        <form id="relay" action="{html.escape(CHATPRO)}/api/auth/verify_encrypted" method="post">
            <input type="hidden" name="iv" value="{iv}">
            <input type="hidden" name="ciphertext" value="{ct}">
            <input type="hidden" name="tag" value="{tag}">
        </form>
        <script>
            // ✅ DOM이 완전히 로드된 후 폼 자동 전송
            window.onload = function() {{
                document.getElementById('relay').submit();
            }};
        </script>
    </body>
    </html>
    """


# 1) refresh_token을 인자로 받는 함수로 변경
def refresh_access_token(refresh_token: str) -> str | None:
    """
    외부 인증서버에 refresh_token을 보내 새 access_token을 받는다.
    성공 시 새 access_token 문자열을 반환, 실패 시 None
    """
    try:
        print("🔄 Refreshing Access Token...")
        r = requests.post(f"{AUTH_SERVER}/api/refresh",
                          json={"refresh_token": refresh_token},
                          timeout=5)
        if r.status_code == 200 and r.json().get("status") == "success":
            new_access = r.json()["access_token"]
            print("✅ Access Token refreshed")
            return new_access
        else:
            print("❌ Refresh failed:", r.text)
            return None
    except Exception as e:
        print("❌ Refresh exception:", e)
        return None


#  chatGIVC PRO에서 호출하는 내부 JWT 재발급 API    
@app.route("/api/refresh_jwt", methods=["POST"])
def api_refresh_jwt():

    print("api_refresh_jwt(): called")

    data = request.get_json(force=True) or {}
    refresh_token = data.get("refresh_token")
    user_id = data.get("user_id") or session.get("user_id", "unknown")  # 세션 없으면 body 우선

    
    # ✅ 전달받은 refresh_token 존재 여부 확인
    if not refresh_token:
        return jsonify({"error": "no_refresh_token"}), 400

    # 2-1) 외부 인증서버에 refresh 요청
    new_access = refresh_access_token(refresh_token)
    if not new_access:
        return jsonify({"error": "refresh_failed"}), 401

    # (선택) 새 access_token을 GIVC 세션에 저장해두고 싶다면
    session["access_token"] = new_access

    # 2-2) 새 access_token 검증(옵션) - verify 키 이름은 'token'으로 통일
    try:
        
        v = requests.post(f"{AUTH_SERVER}/api/verify",
                            json={"access_token": session["access_token"]})
            


        if v.status_code != 200 or v.json().get("status") != "valid":
            return jsonify({"error": "verify_failed"}), 401
    except Exception as e:
        return jsonify({"error": f"verify_exception: {e}"}), 500

    # 2-3) 내부용 JWT 재발급 (예: 2분 유효)
    payload = {
        "iss": "https://givc.or.kr",
        "aud": "https://chatgivc-pro.kr",
        "user_id": user_id,
        "role": "RESEARCHER",
        "organization": "한국기계산업진흥회",
        "exp": datetime.now(UTC) + timedelta(minutes=2),
        # (옵션) chatGIVC PRO가 다음 갱신 때 다시 POST 하도록 포함
        "refresh_token": refresh_token
    }
    jwt_token = jwt.encode(payload, GIVC_SECRET, algorithm=GIVC_ALGO)

    # 2-4) AES-256-GCM 암호화로 반환
    encrypted = aes_gcm_encrypt(jwt_token.encode())
    return jsonify(encrypted), 200

@app.get("/healthz")
def healthz():
    return {"status": "ok"}, 200

if __name__ == "__main__":
    app.run(port=5001, debug=os.getenv("FLASK_DEBUG") == "1")
