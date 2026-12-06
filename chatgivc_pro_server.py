"""
chatGIVC PRO 서버
────────────────────────────────────────
1. GIVC 서버로부터 AES 암호문(iv, ciphertext, tag) 수신
2. AES-256-GCM 복호화 → JWT 복원
3. JWT의 서명·만료·audience 검증
4. 검증 성공 시 사용자 세션 생성 및 메인 페이지로 이동
5. 세션 만료 확인 버튼 추가
"""
import requests, jwt, html, os
import pytz  # pip install pytz

from dotenv import load_dotenv
from flask import Flask, request, session, redirect, jsonify, make_response
from flask_cors import CORS   # ✅ 추가
from datetime import datetime, UTC, timezone, timedelta
from common_crypto import aes_gcm_decrypt

load_dotenv()          # .env 파일을 읽어옵니다

app = Flask(__name__)
CORS(app)  # ✅ 모든 출처 허용 (테스트용, 이후 제한 가능)
app.secret_key = os.environ["CHATPRO_SESSION_SECRET"]

# GIVC 서버의 JWT 검증용 키
GIVC_SECRET = os.environ["GIVC_SECRET"]
GIVC_ALGO = os.getenv("GIVC_ALGO", "HS256")





@app.route("/api/auth/verify_encrypted", methods=["POST"])
def verify_encrypted():
    """
    ▶ AES 복호화 + JWT 검증 + 세션 저장
    - 브라우저 form POST (application/x-www-form-urlencoded)
    - 또는 JSON POST 둘 다 지원
    """
    body = request.get_json(silent=True) or request.form
    iv, ciphertext, tag = body.get("iv"), body.get("ciphertext"), body.get("tag")
    if not (iv and ciphertext and tag):
        return "❌ 암호화 데이터 누락", 400

    try:
        # 1️⃣ AES 복호화
        jwt_token = aes_gcm_decrypt(iv, ciphertext, tag).decode()


        # 2️⃣ JWT 검증
        decoded = jwt.decode(
            jwt_token,
            GIVC_SECRET,
            algorithms=[GIVC_ALGO],
            audience="https://chatgivc-pro.kr"
        )

        expiredTime = decoded["exp"]  # 만료 검증용(2분)

        session["refresh_token"] = decoded.get("refresh_token")  # GIVC 서버로부터 받은 refresh token

        #exp_kst_str = changeUCT_KST()
        
        # UTC → KST 변환
        KST = pytz.timezone("Asia/Seoul")
        exp_utc = datetime.fromtimestamp(expiredTime, tz=timezone.utc)
        exp_kst = exp_utc.astimezone(KST)

        # 보기 좋은 문자열로 변환
        exp_kst_str = exp_kst.strftime("%Y-%m-%d %H:%M:%S KST")
        print("만료 예정(한국시간):", exp_kst_str)

        # 3️⃣ 세션 생성
        session["user"] = {
            "id": decoded["user_id"],
            "role": decoded["role"],
            "org": decoded["organization"],
            "expiredTime": expiredTime, # 내가 만든 만료 검증용
           # "exp_epoch": exp_epoch,  # 비교용 UTC epoch 그대로
            "exp_iso": exp_kst_str   # ✅ 표시용은 KST
        }


         # 4️⃣ 자동 이동 (세션 쿠키 포함 redirect)
        return redirect("/chat_main")

    except jwt.ExpiredSignatureError:
        # JWT 만료 → GIVC 서버로 Refresh 요청
        print("🔄 JWT expired → redirect to GIVC for refresh")
        return redirect("http://localhost:5001/issue_and_send") # GIVC 서버의 Refresh 요청 URL

    except jwt.InvalidTokenError as e:
        return f"❌ JWT 검증 실패: {str(e)}", 403   

    #     # 4️⃣ 결과 출력
    #     return f"""
    #     <h3>✅ AES 복호화 + JWT 검증 성공</h3>
    #     사용자: {decoded['user_id']}<br>
    #     역할: {decoded['role']}<br>
    #     소속: {decoded['organization']}<br>
    #     발급자(iss): {decoded['iss']}<br>
    #     수신자(aud): {decoded['aud']}<br>
    #     만료(exp): {datetime.datetime.fromtimestamp(decoded['exp'])}<br><br>
    #     <a href="http://localhost:5002/chat_main">[ChatGIVC PRO 메인]</a>
    #     """
    # except Exception as e:
    #     return f"❌ 검증 실패: {str(e)}", 401


@app.route("/chat_main")
def chat_main():
    """
    ▶ 검증 후 접근 가능한 chatGIVC PRO 메인
    ▶ 세션 확인 + Refresh 유도 버튼
    """
    user = session.get("user")
    if not user:
        # GIVC 서버의 Refresh 요청 URL
         return f"""
        ⚠️ 세션이 없습니다.<br>
        <a href="{"http://localhost:5001/issue_and_send"}">
            <button>GIVC 재인증</button></a>
        """, 401
    
    return f"""
    <html>
    <body style='font-family:Arial;margin:30px'>
        <h2>🎯 ChatGIVC PRO 메인</h2>
        <table border="1" cellpadding="5">
            <tr><td>사용자</td><td>{user['id']}</td></tr>
            <tr><td>역할</td><td>{user['role']}</td></tr>
            <tr><td>소속</td><td>{user['org']}</td></tr>
            <tr><td>만료 예정</td><td>{user['exp_iso']}</td></tr>  <!-- ✅ UTC ISO 표시 -->
        </table>
        <br>

        <a href="http://localhost:5002/refresh_jwt">
            <button style="padding:8px 16px;">🔄 JWT 갱신 (GIVC Refresh)</button>
        </a>
        

        <button style="padding:8px 16px;margin-left:10px;" onclick="checkSession()">🕒 세션 만료 확인</button>
        <p id="session-status" style="margin-top:20px;font-weight:bold;"></p>

        <script>
        async function checkSession() {{
            try {{
                const res = await fetch('http://localhost:5002/check_session');
                if (!res.ok) throw new Error('서버 오류: ' + res.status);
                const data = await res.json();
                const msg = document.getElementById('session-status');
                msg.innerText = data.message;
                msg.style.color = data.status === 'active' ? 'green' : 'red';
            }} catch (err) {{
                alert('세션 확인 중 오류 발생: ' + err.message);
                console.error(err);
            }}
        }}
        </script>
    </body>
    </html>
    """

# def refresh_access_token(refresh_token: str) -> str | None:
# def changeUCT_KST() -> str | None:
#     """
#     ▶ UTC 시간을 KST로 변환하여 반환하는 테스트용 API
#     """

#     user = session.get("user")
#     if not user:
#         return jsonify({"status": "expired", "message": "❌ 세션이 없습니다."})

#     try:
#         expiredTime = user.get("expiredTime")  # 내가 만든 만료 검증용 시간

#         # UTC → KST 변환
#         KST = pytz.timezone("Asia/Seoul")
#         exp_utc = datetime.fromtimestamp(expiredTime, tz=timezone.utc)
#         exp_kst = exp_utc.astimezone(KST)

#         # 보기 좋은 문자열로 변환
#         exp_kst_str = exp_kst.strftime("%Y-%m-%d %H:%M:%S KST")
#         print("만료 예정(한국시간):", exp_kst_str)

#         return exp_kst_str
    
#     except Exception as e:
#         session.clear()
#         return jsonify({"status": "error", "message": f"❌ 세션 확인 오류: {str(e)}"})
    

# 세션 유효 여부 확인 API (AJAX
@app.route("/check_session")
def check_session():
    """
    ▶ 현재 세션 유효 여부 확인 API (JWT exp 비교 포함)
    """
    user = session.get("user")
    if not user:
        return jsonify({"status": "expired", "message": "❌ 세션이 없습니다."})

    try:
        expiredTime = user.get("expiredTime")  # 내가 만든 만료 검증용 시간
        now_epoch = datetime.now(UTC).timestamp()  # 현재 시간 UTC epoch 

        if now_epoch > expiredTime:
            session.clear()
            return jsonify({"status": "expired", "message": "❌ JWT 만료되었습니다."})

        return jsonify({"status": "active", "message": f"✅ 세션이 유효합니다. ({user['id']})"})

    except Exception as e:
        session.clear()
        return jsonify({"status": "error", "message": f"❌ 세션 확인 오류: {str(e)}"})



@app.route("/refresh_jwt", methods=["GET"])
def refresh_jwt():
    """
    chatGIVC PRO → GIVC 서버로 JWT 재발급 요청 (브라우저는 이동하지 않음)
    """
    try:
        refresh_token = session.get("refresh_token")  # ✅ 수정됨
        user = session.get("user")
        

        if not refresh_token:
            return "❌ Refresh Token 없음 (세션에 없음)", 401
        
                
        r = requests.post(
                "http://localhost:5001/api/refresh_jwt",
                json={
                    "refresh_token": refresh_token,  # ✅ 수정됨
                    "user_id": user["id"] if user else "unknown"
                },
                timeout=5
            )
   
        if r.status_code == 200:
            encrypted = r.json()

            # AES 복호화 → 세션 갱신
            jwt_token = aes_gcm_decrypt(encrypted["iv"], encrypted["ciphertext"], encrypted["tag"]).decode()
            decoded = jwt.decode(jwt_token, GIVC_SECRET, algorithms=[GIVC_ALGO], audience="https://chatgivc-pro.kr")

            expiredTime = decoded["exp"]  # 만료 검증용(2분)

            # UTC → KST 변환
            KST = pytz.timezone("Asia/Seoul")
            exp_utc = datetime.fromtimestamp(expiredTime, tz=timezone.utc)
            exp_kst = exp_utc.astimezone(KST)

            # 보기 좋은 문자열로 변환
            exp_kst_str = exp_kst.strftime("%Y-%m-%d %H:%M:%S KST")
            print("만료 예정(한국시간):", exp_kst_str)



            # 3️⃣ 세션 생성
            session["user"] = {
                "id": decoded["user_id"],
                "role": decoded["role"],
                "org": decoded["organization"],
                "expiredTime": expiredTime, # 내가 만든 만료 검증용
                "exp_iso": exp_kst_str   # ✅ 표시용은 KST
            }
            

            # ✅ 새 만료 정보 갱신
            # session["user"]["expiredTime"] = decoded["exp"]
            session["refresh_token"] = decoded.get("refresh_token", refresh_token)  # 새 refresh_token 있을 경우 업데이트
            
            
            return redirect("/chat_main")
        
        else:
            return "❌ GIVC 서버 JWT 갱신 실패", 401
    except Exception as e:
        return f"❌ Refresh 실패: {str(e)}", 500
    
@app.get("/healthz")
def healthz():
    return {"status": "ok"}, 200

if __name__ == "__main__":
    app.run(port=5002, debug=os.getenv("FLASK_DEBUG") == "1")
