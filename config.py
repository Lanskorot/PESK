import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'dev-secret-key-change')
    JWT_SECRET = os.getenv('JWT_SECRET', 'jwt-secret-change')
    JWT_ACCESS_EXP = 900          # 15 минут
    JWT_REFRESH_EXP = 604800      # 7 дней

    REDIS_HOST = os.getenv('REDIS_HOST', 'localhost')
    REDIS_PORT = int(os.getenv('REDIS_PORT', 6379))
    REDIS_DB = 0

    SQLALCHEMY_DATABASE_URI = 'sqlite:///users.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False