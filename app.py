from flask import Flask, request, jsonify, make_response
from config import Config
from data import get_user_by_username, verify_password, create_user
from auth import generate_tokens, verify_token, refresh_access_token, logout, login_required, role_required
from cache import r

app = Flask(__name__)
app.config.from_object(Config)

# ---------- Публичные маршруты ----------
@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    role = data.get('role', 'user')  # можно только 'user' через API, admin создаётся отдельно
    if get_user_by_username(username):
        return jsonify({'error': 'Username exists'}), 400
    user_id = create_user(username, email, password, role)
    return jsonify({'message': 'User created', 'user_id': user_id}), 201

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    user = get_user_by_username(username)
    if not user or not verify_password(user, password):
        return jsonify({'error': 'Invalid credentials'}), 401
    access_token, refresh_token = generate_tokens(user.id, user.username, user.role)
    resp = make_response(jsonify({'message': 'Login successful'}))
    # HttpOnly, Secure (в продакшене Secure=True), SameSite=Lax
    resp.set_cookie('access_token', access_token, httponly=True, max_age=Config.JWT_ACCESS_EXP, samesite='Lax')
    resp.set_cookie('refresh_token', refresh_token, httponly=True, max_age=Config.JWT_REFRESH_EXP, samesite='Lax')
    return resp

@app.route('/refresh', methods=['POST'])
def refresh():
    refresh_token = request.cookies.get('refresh_token')
    if not refresh_token:
        return jsonify({'error': 'No refresh token'}), 401
    new_access = refresh_access_token(refresh_token)
    if not new_access:
        return jsonify({'error': 'Invalid refresh token'}), 401
    resp = make_response(jsonify({'message': 'Token refreshed'}))
    resp.set_cookie('access_token', new_access, httponly=True, max_age=Config.JWT_ACCESS_EXP, samesite='Lax')
    return resp

@app.route('/logout', methods=['POST'])
@login_required
def do_logout():
    access_token = request.cookies.get('access_token')
    refresh_token = request.cookies.get('refresh_token')
    if access_token and refresh_token:
        logout(refresh_token, access_token)
    resp = make_response(jsonify({'message': 'Logged out'}))
    resp.delete_cookie('access_token')
    resp.delete_cookie('refresh_token')
    return resp

# ---------- Защищённые маршруты с контентом (роли) ----------
@app.route('/api/public', methods=['GET'])
def public_content():
    return jsonify({'content': 'This is public for everyone'})

@app.route('/api/common', methods=['GET'])
@login_required
def common_content():
    return jsonify({'content': 'This content is for all authenticated users'})

@app.route('/api/user', methods=['GET'])
@login_required
@role_required('user')
def user_content():
    return jsonify({'content': 'User‑specific content', 'role': request.user.get('role')})

@app.route('/api/admin', methods=['GET'])
@login_required
@role_required('admin')
def admin_content():
    return jsonify({'content': 'Admin‑only dashboard', 'role': request.user.get('role')})

# ---------- Защита от кражи (демо fingerprint) ----------
@app.before_request
def check_fingerprint():
    """Простая проверка: если IP изменился – отзываем токены (демо)"""
    if request.endpoint and login_required in [request.endpoint]:
        access_token = request.cookies.get('access_token')
        if access_token:
            payload = verify_token(access_token, 'access')
            if payload:
                current_fp = hashlib.sha256(f"{request.remote_addr}{request.user_agent.string}".encode()).hexdigest()
                stored_fp = r.get(f"fp:{payload['user_id']}")
                if stored_fp and stored_fp != current_fp:
                    # Подозрительно – отзываем токены
                    logout(request.cookies.get('refresh_token'), access_token)
                    return jsonify({'error': 'Session compromised, please login again'}), 401
                # Обновляем fingerprint каждые 5 минут
                r.setex(f"fp:{payload['user_id']}", 300, current_fp)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)