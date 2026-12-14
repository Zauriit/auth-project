from fastapi import FastAPI, HTTPException, Response, Depends
from authx import AuthX, AuthXConfig
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from passlib.context import CryptContext

# --- база данных SQLite ---
engine = create_engine("sqlite:///users.db", connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)

Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# --- приложение ---
app = FastAPI()

config = AuthXConfig()
config.JWT_SECRET_KEY = "SECRET_KEY"
config.JWT_ACCESS_COOKIE_NAME = "my_access_token"
config.JWT_TOKEN_LOCATION = ["cookies"]
config.JWT_COOKIE_SECURE = False
security = AuthX(config=config)

pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")

class AuthSchema(BaseModel):
    username: str
    password: str

@app.post("/register")
def register(data: AuthSchema, db: Session = Depends(get_db)):
    if db.query(User).filter(User.username == data.username).first():
        raise HTTPException(400, "User already exists")
    user = User(username=data.username, password_hash=pwd.hash(data.password))
    db.add(user)
    db.commit()
    return {"message": "registered"}

@app.post("/login")
def login(data: AuthSchema, response: Response, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == data.username).first()
    if not user or not pwd.verify(data.password, user.password_hash):
        raise HTTPException(401, "Incorrect username or password")
    token = security.create_access_token(uid=str(user.id))
    security.set_access_cookies(token, response)
    return {"access_token": token}

@app.get("/protected", dependencies=[Depends(security.access_token_required)])
def protected():
    return {"data": "TOP secret"}