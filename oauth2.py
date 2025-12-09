from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, OAuth2PasswordBearer
from jose import jwt, JWTError

from sqlalchemy.orm import Session


from datetime import datetime, timedelta, timezone

from auth.utils.password import verify_password
from database import get_db
import models
from schemas import User


http_bearer = HTTPBearer()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

SECRET_KEY = "secretkeys"
ALGORITHM = "HS256"


def get_user(db: Session, username: str):
    return db.query(models.User).filter(models.User.username == username).first()


def authenticate_user(db: Session, username: str, password: str):

    user = get_user(db, username)
    if not user:
        return False
    if not verify_password(password, user.password):
        return False
    return user


def encode_jwt(
    payload: dict,
    expire_minutes: int = 15,
    expire_delta: timedelta | None = None,
):
    to_encode = payload.copy()

    if expire_delta:
        expire = datetime.now(timezone.utc) + expire_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=expire_minutes)
    to_encode.update({"exp": expire})

    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_jwt(
    token: str | bytes,
    public_key: str = 'secretkeys',
    algorithm: str = 'HS256',
) -> dict:
    decoded = jwt.decode(
        token,
        public_key,
        algorithms=[algorithm],
    )
    return decoded


TOKEN_TYPE_FIELD = "type"


def create_jwt_token(
    token_type: str,
    token_data: dict,
    expire_timedelta: timedelta | None = None,
    expire_minutes: int = 15,
):

    jwt_payload = {TOKEN_TYPE_FIELD: token_type}
    jwt_payload.update(token_data)
    return encode_jwt(
        payload=jwt_payload,
        expire_minutes=expire_minutes,
        expire_delta=expire_timedelta,
    )


def create_access_token(user: User):
    jwt_payload = {
        "sub": user.username,
        "username": user.username,
    }
    return create_jwt_token(
        token_type="access_token", token_data=jwt_payload, expire_minutes=1
    )


def create_refresh_token(user: User):
    jwt_payload = {"sub": user.username}
    return create_jwt_token(
        token_type="refresh_token",
        token_data=jwt_payload,
        expire_timedelta=timedelta(days=30),
    )


def get_current_user(
    db: Session = Depends(get_db), token: str = Depends(oauth2_scheme)
):

    credentials_exceptions = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str | None = payload.get("sub")
        if username is None:
            raise credentials_exceptions

    except JWTError:
        raise credentials_exceptions

    user = get_user(db, username)

    if user is None:
        raise credentials_exceptions
    return user
