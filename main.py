from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from datetime import timedelta
from sqlalchemy.orm import Session

from oauth2 import (
    authenticate_user,
    create_access_token,
    create_refresh_token,
    get_current_user,
)
from auth.utils.password import get_password_hash
from database import get_db
import models
from schemas import User, UserCreate, TokenInfo
from database import engine


models.Base.metadata.create_all(bind=engine)
app = FastAPI(title="Authentication Demo", version="1.0.0")


@app.get("/")
def root():
    return {"message": "Welcome to FastAPI Authentication Demo"}


@app.post("/register")
def create_user(user: UserCreate, db: Session = Depends(get_db)):

    hashed_password = get_password_hash(user.password)

    new_user = models.User(username=user.username, password=hashed_password)

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return {"status": "user created"}


@app.post("/login", response_model=TokenInfo)
def login_for_access_token(
    form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)
):

    user = authenticate_user(db, form_data.username, form_data.password)

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token = create_access_token(user)
    refresh_token = create_refresh_token(user)

    return TokenInfo(access_token=access_token, refresh_token=refresh_token)


# @app.get("/protected")
# async def protected_route(current_user: User = Depends(get_current_user)):
#     return {"message": f"Hello {current_user.username}, this is a protected route!"}


@app.get("/protected")
def protected_route(
    current_user: User = Depends(get_current_user), db: Session = Depends(get_db)
):
    return {"message": f"hello this is protected route"}
