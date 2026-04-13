from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, scoped_session
from werkzeug.security import generate_password_hash, check_password_hash
from config import Config

engine = create_engine('sqlite:///data/users.db', connect_args={'check_same_thread': False})
Base = declarative_base()
Session = scoped_session(sessionmaker(bind=engine))
session = Session()

class User(Base):
    __tablename__ = 'users'
    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, nullable=False)
    email = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)
    role = Column(String, default='user')  # 'user' или 'admin'

Base.metadata.create_all(engine)

def create_user(username, email, password, role='user'):
    hashed = generate_password_hash(password)
    user = User(username=username, email=email, password_hash=hashed, role=role)
    session.add(user)
    session.commit()
    return user.id

def get_user_by_username(username):
    return session.query(User).filter(User.username == username).first()

def get_user_by_id(user_id):
    return session.query(User).filter(User.id == user_id).first()

def verify_password(user, password):
    return check_password_hash(user.password_hash, password)