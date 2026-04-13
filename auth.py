import jwt
import hashlib
import time
from datetime import datetime, timedelta
from flask import request, current_app, jsonify
from functools import wraps
from cache import r
from config import Config

def generate_tokens(user_id, username, role):
    """Генерирует access и refresh JWT, добавляет refresh в белый список"""
    access_payload = {
        'user_id': user_id,
        'username': username,
        'role': role,
        'exp': datetime.utcnow() + timedelta(seconds=Config.JWT_ACCESS_EXP),
        'type': 'access'
    }
    refresh_payload = {
        'user_id': user_id,
        'username': username,
        'role': role,
        'exp': datetime.utcnow() + timedelta(seconds=Config.JWT_REFRESH_EXP),
        'type': 'refresh'
    }
    access_token = jwt.encode(access_payload, Config.JWT_SECRET, algorithm='HS256')
    refresh_token = jwt.encode(refresh_payload, Config.JWT_SECRET, algorithm='HS256')

    # Белый список refresh-токенов (храним до истечения)
    r.setex(f"refresh_whitelist:{refresh_token}", Config.JWT_REFRESH_EXP, str(user_id))
    return access_token, refresh_token

def verify_token(token, token_type='access'):
    """Проверяет JWT, наличие в чёрном списке, тип токена"""
    try:
        payload = jwt.decode(token, Config.JWT_SECRET, algorithms=['HS256'])
        if payload.get('type') != token_type:
            return None
        # Проверка чёрного списка
        if r.exists(f"blacklist:{token}"):
            return None
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

def revoke_token(token):
    """Добавляет токен в чёрный список (access или refresh)"""
    try:
        payload = jwt.decode(token, Config.JWT_SECRET, algorithms=['HS256'], options={'verify_exp': False})
        exp = payload.get('exp')
        if exp:
            ttl = max(0, int(exp - time.time()))
            r.setex(f"blacklist:{token}", ttl, 'revoked')
    except:
        pass

def refresh_access_token(refresh_token):
    """Выдаёт новый access-токен по валидному refresh-токену"""
    payload = verify_token(refresh_token, token_type='refresh')
    if not payload:
        return None
    # Проверяем, есть ли refresh в белом списке
    if not r.exists(f"refresh_whitelist:{refresh_token}"):
        return None
    # Генерируем новый access
    new_access = jwt.encode({
        'user_id': payload['user_id'],
        'username': payload['username'],
        'role': payload['role'],
        'exp': datetime.utcnow() + timedelta(seconds=Config.JWT_ACCESS_EXP),
        'type': 'access'
    }, Config.JWT_SECRET, algorithm='HS256')
    return new_access

def logout(refresh_token, access_token):
    """Отзывает оба токена и удаляет refresh из белого списка"""
    revoke_token(access_token)
    revoke_token(refresh_token)
    r.delete(f"refresh_whitelist:{refresh_token}")

# Декоратор для защиты маршрутов
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        access_token = request.cookies.get('access_token')
        if not access_token:
            return jsonify({'error': 'Missing access token'}), 401
        payload = verify_token(access_token, 'access')
        if not payload:
            return jsonify({'error': 'Invalid or expired token'}), 401
        request.user = payload
        return f(*args, **kwargs)
    return decorated

# Декоратор для проверки роли
def role_required(role):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            user_role = request.user.get('role')
            if user_role != role and user_role != 'admin':  # admin имеет все права
                return jsonify({'error': 'Forbidden'}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator